"""Out-of-band Telegram HTTP alert notifier.

Always delivers `CRITICAL` alerts when enabled, plus any event types listed in
`telegram.notify_event_types` regardless of severity.
"""

import asyncio
import html
import json
import logging
from datetime import UTC, datetime
from types import TracebackType
from typing import Self

import httpx

from netpresence.config import TelegramConfig
from netpresence.models import SecurityAlert
from netpresence.redaction import describe_http_error

logger = logging.getLogger(__name__)


def _parse_retry_after(response: httpx.Response) -> float | None:
    """Extract the wait duration requested by Telegram on HTTP 429, or `None` if absent.

    Prefers `parameters.retry_after` from the JSON response body and falls back to the standard
    `Retry-After` HTTP header.
    """
    try:
        body = response.json()
    except ValueError:
        body = None
    if isinstance(body, dict):
        parameters = body.get("parameters")
        if isinstance(parameters, dict):
            value = parameters.get("retry_after")
            if isinstance(value, int | float) and value >= 0:
                return float(value)
    header = response.headers.get("Retry-After")
    if header is None:
        return None
    try:
        seconds = float(header)
    except ValueError:
        return None
    return seconds if seconds >= 0 else None


def format_telegram_alert(alert: SecurityAlert) -> str:
    """Format a `SecurityAlert` as escaped HTML for Telegram's `sendMessage` API."""
    utc_time = datetime.fromtimestamp(alert.timestamp, tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    ip_text = html.escape(alert.ip or "unknown")
    mac_text = html.escape(alert.mac)
    event_text = html.escape(alert.event_type)
    severity_text = html.escape(alert.severity)
    details_json = html.escape(json.dumps(alert.details, ensure_ascii=False, sort_keys=True))
    return (
        f"<b>[NetPresence Sentinel - {severity_text}]</b>\n"
        f"<b>Event:</b> <code>{event_text}</code>\n"
        f"<b>MAC:</b> <code>{mac_text}</code>\n"
        f"<b>IP:</b> <code>{ip_text}</code>\n"
        f"<b>Time:</b> {utc_time}\n"
        f"<b>Details:</b> <pre>{details_json}</pre>"
    )


class TelegramNotifier:
    """Delivers Telegram alerts independently of MQTT or Home Assistant availability.

    `enqueue_alert` is strictly non-blocking: actual HTTP delivery runs inside `run()` so a slow or
    unreachable Telegram endpoint never stalls presence evaluation. `run()` paces sends to at most
    one message per `min_send_interval_sec` (Telegram's per-chat rate limit) and honors HTTP 429
    `retry_after` hints up to `max_retry_after_sec`.
    """

    def __init__(
        self,
        config: TelegramConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        request_timeout_sec: float = 10.0,
        retry_delay_sec: float = 0.2,
        max_pending: int = 100,
        shutdown_flush_sec: float = 5.0,
        min_send_interval_sec: float = 1.0,
        max_retry_after_sec: float = 30.0,
    ) -> None:
        self._config = config
        self._retry_delay_sec = retry_delay_sec
        self._shutdown_flush_sec = shutdown_flush_sec
        self._min_send_interval_sec = min_send_interval_sec
        self._max_retry_after_sec = max_retry_after_sec
        self._stop_event: asyncio.Event | None = None
        self._client = httpx.AsyncClient(timeout=request_timeout_sec, transport=transport)
        self._pending: asyncio.Queue[SecurityAlert] = asyncio.Queue(maxsize=max_pending)
        self._closed = False

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    @property
    def pending_count(self) -> int:
        """Number of queued alerts waiting to be delivered."""
        return self._pending.qsize()

    def should_notify(self, alert: SecurityAlert) -> bool:
        """Return whether `alert` qualifies for Telegram (`CRITICAL` or in `notify_event_types`)."""
        return self._config.enabled and (
            alert.severity == "CRITICAL" or alert.event_type in self._config.notify_event_types
        )

    def enqueue_alert(self, alert: SecurityAlert) -> bool:
        """Enqueue `alert` for background delivery if `should_notify` accepts it.

        Never blocks the caller; returns `False` when filtered out or when the queue is full.
        """
        if not self.should_notify(alert):
            return False
        try:
            self._pending.put_nowait(alert)
        except asyncio.QueueFull:
            logger.error(
                "Telegram queue full (%d pending); dropping %s alert (mac=%s)",
                self._pending.qsize(),
                alert.event_type,
                alert.mac,
            )
            return False
        return True

    async def send_alert(self, alert: SecurityAlert) -> bool:
        """Deliver `alert` over `httpx` if eligible; return whether delivery succeeded."""
        if not self.should_notify(alert):
            logger.debug("Alert %s is not configured for Telegram; skipped", alert.event_type)
            return False

        # The endpoint path embeds the bot token; never log the URL or raw exception strings.
        url = f"https://api.telegram.org/bot{self._config.bot_token}/sendMessage"
        payload = {
            "chat_id": self._config.chat_id,
            "text": format_telegram_alert(alert),
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }

        for attempt in range(2):
            try:
                response = await self._client.post(url, json=payload)
                response.raise_for_status()
                logger.info(
                    "Sent %s %s alert via Telegram (mac=%s)",
                    alert.severity,
                    alert.event_type,
                    alert.mac,
                )
                return True
            except (httpx.HTTPError, OSError) as exc:
                reason = describe_http_error(exc, (self._config.bot_token,))
                if attempt == 0:
                    delay = self._retry_delay_for(exc)
                    logger.warning(
                        "Transient failure sending Telegram alert (%s); retrying in %.1fs",
                        reason,
                        delay,
                    )
                    if await self._sleep_unless_stopping(delay):
                        logger.error(
                            "Shutdown in progress: abandoning retry for Telegram %s alert",
                            alert.event_type,
                        )
                        return False
                else:
                    logger.error(
                        "Failed to deliver %s %s alert via Telegram: %s",
                        alert.severity,
                        alert.event_type,
                        reason,
                    )
        return False

    def _retry_delay_for(self, exc: BaseException) -> float:
        """Compute retry backoff, honoring Telegram's `retry_after` on HTTP 429 responses."""
        if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code == 429:
            retry_after = _parse_retry_after(exc.response)
            if retry_after is not None:
                return min(max(retry_after, self._retry_delay_sec), self._max_retry_after_sec)
        return self._retry_delay_sec

    async def _sleep_unless_stopping(self, delay_sec: float) -> bool:
        """Sleep up to `delay_sec`, waking early on shutdown; return `True` if stopping."""
        stop_event = self._stop_event
        if stop_event is None:
            await asyncio.sleep(delay_sec)
            return False
        if stop_event.is_set() or delay_sec <= 0:
            return stop_event.is_set()
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=delay_sec)
        except TimeoutError:
            return False
        return True

    async def flush(self) -> None:
        """Immediately deliver all currently queued alerts."""
        while not self._pending.empty():
            await self.send_alert(self._pending.get_nowait())

    async def run(self, stop_event: asyncio.Event) -> None:
        """Drain the alert queue and deliver messages to Telegram until `stop_event` is set."""
        self._stop_event = stop_event
        stop_waiter = asyncio.create_task(stop_event.wait())
        try:
            while not stop_event.is_set():
                getter = asyncio.create_task(self._pending.get())
                await asyncio.wait({getter, stop_waiter}, return_when=asyncio.FIRST_COMPLETED)
                if not getter.done():
                    # Cancelling `Queue.get()` before it completes leaves any pending item intact.
                    getter.cancel()
                    await asyncio.wait({getter})
                if getter.cancelled():
                    continue
                await self.send_alert(getter.result())
                # Telegram allows roughly 1 message/s per chat; pacing bursts (such as initial
                # `NEW_DEVICE` discovery on first startup) avoids hitting HTTP 429 throttling.
                if await self._sleep_unless_stopping(self._min_send_interval_sec):
                    break
        finally:
            stop_waiter.cancel()
            await asyncio.gather(stop_waiter, return_exceptions=True)

        await self._flush_on_shutdown()

    async def _flush_on_shutdown(self) -> None:
        if self._pending.empty():
            return
        try:
            async with asyncio.timeout(self._shutdown_flush_sec):
                await self.flush()
        except TimeoutError:
            # Add 1 because `flush()` already popped the in-flight alert from `_pending` when
            # `shutdown_flush_sec` expired.
            logger.error(
                "Shutdown timeout: %d Telegram alerts could not be delivered in time",
                self._pending.qsize() + 1,
            )

    async def close(self) -> None:
        """Close the underlying asynchronous HTTP client."""
        if not self._closed:
            await self._client.aclose()
            self._closed = True
