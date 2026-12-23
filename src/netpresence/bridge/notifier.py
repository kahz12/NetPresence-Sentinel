"""Out-of-band alert delivery via Telegram and HTTP webhooks with quiet hours and burst digests.

`CRITICAL` alerts always bypass quiet hours and deliver to every enabled channel. Additional event
types can opt into Telegram or individual webhooks via `notify_event_types`.
"""

import asyncio
import contextlib
import hashlib
import hmac
import html
import json
import logging
import time
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime
from types import TracebackType
from typing import Any, Protocol, Self
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

import httpx

from netpresence.config import NotificationsConfig, TelegramConfig, WebhookConfig
from netpresence.models import SecurityAlert
from netpresence.redaction import describe_http_error

logger = logging.getLogger(__name__)

_DISCORD_COLOR_BY_SEVERITY: dict[str, int] = {
    "CRITICAL": 0xE74C3C,
    "WARNING": 0xF39C12,
    "INFO": 0x3498DB,
}


class AlertNotifierProtocol(Protocol):
    """Minimal non-blocking enqueue interface shared by `TelegramNotifier` and `NotificationHub`."""

    def enqueue_alert(self, alert: SecurityAlert) -> bool: ...


def _parse_retry_after(response: httpx.Response) -> float | None:
    """Extract the wait duration requested by an HTTP 429 response, or `None` if absent.

    Prefers Telegram's `parameters.retry_after` in JSON bodies and falls back to the standard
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


def _parse_hhmm(raw: str) -> int:
    hours_s, minutes_s = raw.split(":", 1)
    return int(hours_s) * 60 + int(minutes_s)


def is_in_quiet_hours(
    quiet_hours: str | None,
    *,
    timezone_name: str | None = None,
    now: float | None = None,
) -> bool:
    """Return whether `now` falls inside `quiet_hours` (`HH:MM-HH:MM`) in the target timezone."""
    if not quiet_hours:
        return False
    start_str, end_str = quiet_hours.split("-", 1)
    start_min = _parse_hhmm(start_str)
    end_min = _parse_hhmm(end_str)

    ts = time.time() if now is None else now
    if timezone_name:
        dt = datetime.fromtimestamp(ts, tz=ZoneInfo(timezone_name))
    else:
        dt = datetime.fromtimestamp(ts).astimezone()
    current_min = dt.hour * 60 + dt.minute

    if start_min < end_min:
        return start_min <= current_min < end_min
    # Overnight window crossing midnight (e.g. `23:00-07:00`).
    return current_min >= start_min or current_min < end_min


def _format_alert_summary(alert: SecurityAlert) -> str:
    """Render a compact plain-text summary shared across webhook providers."""
    utc_time = datetime.fromtimestamp(alert.timestamp, tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    if alert.details.get("digest") is True and isinstance(alert.details.get("devices"), list):
        devices = alert.details["devices"]
        lines = [
            f"NetPresence Sentinel [{alert.severity}] {alert.event_type} burst digest "
            f"({len(devices)} new devices) at {utc_time}:"
        ]
        for item in devices:
            if not isinstance(item, dict):
                continue
            mac = item.get("mac", "unknown")
            ip = item.get("ip") or "no-ip"
            vendor = item.get("vendor") or (
                "Randomized MAC" if item.get("is_randomized_mac") else "Unknown"
            )
            model = item.get("device_model") or item.get("os_hint")
            suffix = f" [{model}]" if model else ""
            lines.append(f"- {mac} ({ip}) {vendor}{suffix}")
        return "\n".join(lines)

    ip_text = alert.ip or "unknown"
    details_json = json.dumps(alert.details, ensure_ascii=False, sort_keys=True)
    return (
        f"[{alert.severity}] {alert.event_type} | MAC: {alert.mac} | IP: {ip_text} | "
        f"Time: {utc_time} | Details: {details_json}"
    )


def format_telegram_alert(alert: SecurityAlert) -> str:
    """Format a `SecurityAlert` as escaped HTML for Telegram's `sendMessage` API."""
    utc_time = datetime.fromtimestamp(alert.timestamp, tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    severity_text = html.escape(alert.severity)
    event_text = html.escape(alert.event_type)

    if alert.details.get("digest") is True and isinstance(alert.details.get("devices"), list):
        devices = alert.details["devices"]
        lines = [
            f"<b>[NetPresence Sentinel - {severity_text}]</b>",
            f"<b>Event:</b> <code>{event_text}</code> (burst digest: {len(devices)} devices)",
            f"<b>Time:</b> {utc_time}",
        ]
        for item in devices:
            if not isinstance(item, dict):
                continue
            mac_s = html.escape(str(item.get("mac", "unknown")))
            ip_s = html.escape(str(item.get("ip") or "unknown"))
            vendor_s = html.escape(
                str(
                    item.get("vendor")
                    or ("Randomized MAC" if item.get("is_randomized_mac") else "Unknown")
                )
            )
            model = item.get("device_model") or item.get("os_hint")
            model_s = f" [{html.escape(str(model))}]" if model else ""
            lines.append(f"• <code>{mac_s}</code> ({ip_s}) - {vendor_s}{model_s}")
        return "\n".join(lines)

    ip_text = html.escape(alert.ip or "unknown")
    mac_text = html.escape(alert.mac)
    details_json = html.escape(json.dumps(alert.details, ensure_ascii=False, sort_keys=True))
    return (
        f"<b>[NetPresence Sentinel - {severity_text}]</b>\n"
        f"<b>Event:</b> <code>{event_text}</code>\n"
        f"<b>MAC:</b> <code>{mac_text}</code>\n"
        f"<b>IP:</b> <code>{ip_text}</code>\n"
        f"<b>Time:</b> {utc_time}\n"
        f"<b>Details:</b> <pre>{details_json}</pre>"
    )


def _webhook_secrets(hook: WebhookConfig) -> tuple[str, ...]:
    """Collect every secret substring associated with a webhook so logs never expose tokens."""
    secrets: list[str] = [hook.url]
    if hook.token:
        secrets.append(hook.token)
    parsed = urlsplit(hook.url)
    # Discord/Slack webhook URLs embed authentication tokens in the path, and ntfy topics often
    # act as bearer secrets; redact non-trivial path and query components alongside the full URL.
    if parsed.path and len(parsed.path) > 1:
        secrets.append(parsed.path)
    if parsed.query:
        secrets.append(parsed.query)
    return tuple(secrets)


def build_webhook_request(
    hook: WebhookConfig,
    alert: SecurityAlert,
) -> tuple[dict[str, str], dict[str, Any] | None, bytes | None]:
    """Build `(headers, json_body, raw_content)` tailored to `hook.provider`."""
    headers: dict[str, str] = {}
    token = hook.token.strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"

    summary = _format_alert_summary(alert)
    title = f"NetPresence Sentinel [{alert.severity}] {alert.event_type}"

    if hook.provider == "ntfy":
        headers["Title"] = title
        headers["Priority"] = "urgent" if alert.severity == "CRITICAL" else "default"
        headers["Tags"] = "rotating_light" if alert.severity == "CRITICAL" else "warning"
        return headers, None, summary.encode("utf-8")

    if hook.provider == "discord":
        iso_ts = datetime.fromtimestamp(alert.timestamp, tz=UTC).isoformat()
        details_text = json.dumps(alert.details, ensure_ascii=False, sort_keys=True)
        embed: dict[str, Any] = {
            "title": title,
            "description": summary if alert.details.get("digest") else None,
            "color": _DISCORD_COLOR_BY_SEVERITY.get(alert.severity, 0x95A5A6),
            "timestamp": iso_ts,
            "fields": [
                {"name": "MAC", "value": f"`{alert.mac}`", "inline": True},
                {"name": "IP", "value": f"`{alert.ip or 'unknown'}`", "inline": True},
                {
                    "name": "Details",
                    "value": f"```json\n{details_text[:950]}\n```",
                    "inline": False,
                },
            ],
        }
        if embed["description"] is None:
            del embed["description"]
        return headers, {"embeds": [embed]}, None

    if hook.provider == "slack":
        blocks: list[dict[str, Any]] = [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": title[:150]},
            },
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"```{summary[:2900]}```"},
            },
        ]
        return headers, {"text": summary, "blocks": blocks}, None

    # Generic JSON webhook with optional HMAC-SHA256 signature when `token` is configured.
    body_dict: dict[str, Any] = {
        "severity": alert.severity,
        "event_type": alert.event_type,
        "mac": alert.mac,
        "ip": alert.ip,
        "timestamp": alert.timestamp,
        "details": alert.details,
        "summary": summary,
    }
    encoded = json.dumps(body_dict, ensure_ascii=False, sort_keys=True).encode("utf-8")
    headers["Content-Type"] = "application/json"
    if token:
        sig = hmac.new(token.encode("utf-8"), encoded, hashlib.sha256).hexdigest()
        headers["X-NetPresence-Signature"] = f"sha256={sig}"
    return headers, None, encoded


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

    def update_config(self, config: TelegramConfig) -> None:
        """Apply updated Telegram settings in place (used by hot-reload)."""
        self._config = config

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


class NotificationHub:
    """Routes security alerts across Telegram and HTTP webhooks with quiet hours and burst digests.

    * `CRITICAL` alerts always bypass `notifications.quiet_hours`.
    * `NEW_DEVICE` bursts exceeding `burst_digest_threshold` within `burst_window_sec` coalesce
      into a single summary notification instead of flooding external channels.
    * All webhook URLs and bearer tokens are redacted before logging transport errors.
    """

    def __init__(
        self,
        telegram_config: TelegramConfig,
        notifications_config: NotificationsConfig | None = None,
        *,
        telegram_transport: httpx.AsyncBaseTransport | None = None,
        webhook_transport: httpx.AsyncBaseTransport | None = None,
        request_timeout_sec: float = 10.0,
        retry_delay_sec: float = 0.2,
        max_pending: int = 100,
        shutdown_flush_sec: float = 5.0,
        min_send_interval_sec: float = 1.0,
        max_retry_after_sec: float = 30.0,
        clock: Callable[[], float] = time.time,
        monotonic_clock: Callable[[], float] | None = None,
    ) -> None:
        self._telegram = TelegramNotifier(
            telegram_config,
            transport=telegram_transport,
            request_timeout_sec=request_timeout_sec,
            retry_delay_sec=retry_delay_sec,
            max_pending=max_pending,
            shutdown_flush_sec=shutdown_flush_sec,
            min_send_interval_sec=min_send_interval_sec,
            max_retry_after_sec=max_retry_after_sec,
        )
        self._notifications = notifications_config or NotificationsConfig()
        self._retry_delay_sec = retry_delay_sec
        self._shutdown_flush_sec = shutdown_flush_sec
        self._max_retry_after_sec = max_retry_after_sec
        self._clock = clock
        self._monotonic: Callable[[], float] = monotonic_clock or (
            time.monotonic if clock is time.time else clock
        )
        self._webhook_client = httpx.AsyncClient(
            timeout=request_timeout_sec,
            transport=webhook_transport,
        )
        self._webhook_queue: asyncio.Queue[tuple[WebhookConfig, SecurityAlert]] = asyncio.Queue(
            maxsize=max_pending
        )
        self._new_device_times: deque[float] = deque()
        self._digest_buffer: list[SecurityAlert] = []
        self._digest_flush_task: asyncio.Task[None] | None = None
        self._stop_event: asyncio.Event | None = None
        self._closed = False

    def update_config(
        self,
        telegram_config: TelegramConfig,
        notifications_config: NotificationsConfig,
    ) -> None:
        """Apply updated Telegram, webhook, quiet-hours, and digest settings live."""
        self._telegram.update_config(telegram_config)
        self._notifications = notifications_config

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
        """Total pending deliveries across Telegram, webhooks, and any open burst digest."""
        return self._telegram.pending_count + self._webhook_queue.qsize() + len(self._digest_buffer)

    def _webhook_should_notify(self, hook: WebhookConfig, alert: SecurityAlert) -> bool:
        return alert.severity == "CRITICAL" or alert.event_type in hook.notify_event_types

    def _any_channel_accepts(self, alert: SecurityAlert) -> bool:
        if self._telegram.should_notify(alert):
            return True
        return any(
            self._webhook_should_notify(hook, alert) for hook in self._notifications.webhooks
        )

    def _is_silenced_by_quiet_hours(self, alert: SecurityAlert) -> bool:
        if alert.severity == "CRITICAL":
            return False
        return is_in_quiet_hours(
            self._notifications.quiet_hours,
            timezone_name=self._notifications.timezone,
            now=self._clock(),
        )

    def _dispatch_to_channels(self, alert: SecurityAlert) -> bool:
        accepted = False
        if self._telegram.enqueue_alert(alert):
            accepted = True
        for hook in self._notifications.webhooks:
            if not self._webhook_should_notify(hook, alert):
                continue
            try:
                self._webhook_queue.put_nowait((hook, alert))
                accepted = True
            except asyncio.QueueFull:
                logger.error(
                    "Webhook queue full (%d pending); dropping %s alert for '%s'",
                    self._webhook_queue.qsize(),
                    alert.event_type,
                    hook.name,
                )
        return accepted

    def _build_digest_alert(self, items: list[SecurityAlert]) -> SecurityAlert:
        return SecurityAlert(
            severity="WARNING",
            event_type="NEW_DEVICE",
            mac=items[0].mac,
            ip=items[0].ip,
            details={
                "digest": True,
                "count": len(items),
                "window_sec": self._notifications.burst_window_sec,
                "devices": [
                    {
                        "mac": item.mac,
                        "ip": item.ip,
                        "vendor": item.details.get("vendor"),
                        "device_model": item.details.get("device_model"),
                        "os_hint": item.details.get("os_hint"),
                        "hostname": item.details.get("hostname"),
                        "is_randomized_mac": item.details.get("is_randomized_mac"),
                    }
                    for item in items
                ],
            },
            timestamp=items[-1].timestamp,
        )

    def _flush_digest_buffer_now(self) -> bool:
        if not self._digest_buffer:
            return False
        items = list(self._digest_buffer)
        self._digest_buffer.clear()
        digest = self._build_digest_alert(items)
        if self._is_silenced_by_quiet_hours(digest):
            logger.info(
                "Suppressed NEW_DEVICE burst digest (%d devices) during quiet_hours",
                len(items),
            )
            return False
        return self._dispatch_to_channels(digest)

    async def _run_digest_timer(self) -> None:
        delay = self._notifications.burst_window_sec
        stop_event = self._stop_event
        try:
            if stop_event is not None:
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(stop_event.wait(), timeout=delay)
            else:
                await asyncio.sleep(delay)
        except asyncio.CancelledError:
            return
        self._flush_digest_buffer_now()

    def _ensure_digest_timer(self) -> None:
        if self._digest_flush_task is not None and not self._digest_flush_task.done():
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._digest_flush_task = loop.create_task(self._run_digest_timer())

    def enqueue_alert(self, alert: SecurityAlert) -> bool:
        """Route `alert` through quiet hours, optional `NEW_DEVICE` burst digest, and channels."""
        if not self._any_channel_accepts(alert):
            return False
        if self._is_silenced_by_quiet_hours(alert):
            logger.info(
                "Suppressed %s %s notification during quiet_hours (mac=%s)",
                alert.severity,
                alert.event_type,
                alert.mac,
            )
            return False

        threshold = self._notifications.burst_digest_threshold
        window_sec = self._notifications.burst_window_sec
        if alert.event_type == "NEW_DEVICE" and threshold > 0:
            mono_now = self._monotonic()
            cutoff = mono_now - window_sec
            while self._new_device_times and self._new_device_times[0] < cutoff:
                self._new_device_times.popleft()
            if self._digest_buffer or len(self._new_device_times) >= threshold:
                self._digest_buffer.append(alert)
                self._ensure_digest_timer()
                return True
            self._new_device_times.append(mono_now)

        return self._dispatch_to_channels(alert)

    async def send_webhook(self, hook: WebhookConfig, alert: SecurityAlert) -> bool:
        """Deliver `alert` to a single configured webhook with retry and full secret redaction."""
        headers, json_body, raw_content = build_webhook_request(hook, alert)
        secrets = _webhook_secrets(hook)

        for attempt in range(2):
            try:
                response = await self._webhook_client.post(
                    hook.url,
                    headers=headers,
                    json=json_body,
                    content=raw_content,
                )
                response.raise_for_status()
                logger.info(
                    "Sent %s %s alert via webhook '%s' (%s, mac=%s)",
                    alert.severity,
                    alert.event_type,
                    hook.name,
                    hook.provider,
                    alert.mac,
                )
                return True
            except (httpx.HTTPError, OSError) as exc:
                reason = describe_http_error(exc, secrets)
                if attempt == 0:
                    delay = self._retry_delay_for(exc)
                    logger.warning(
                        "Transient failure sending webhook '%s' (%s); retrying in %.1fs",
                        hook.name,
                        reason,
                        delay,
                    )
                    if await self._sleep_unless_stopping(delay):
                        return False
                else:
                    logger.error(
                        "Failed to deliver %s %s alert via webhook '%s': %s",
                        alert.severity,
                        alert.event_type,
                        hook.name,
                        reason,
                    )
        return False

    def _retry_delay_for(self, exc: BaseException) -> float:
        if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code == 429:
            retry_after = _parse_retry_after(exc.response)
            if retry_after is not None:
                return min(max(retry_after, self._retry_delay_sec), self._max_retry_after_sec)
        return self._retry_delay_sec

    async def _sleep_unless_stopping(self, delay_sec: float) -> bool:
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

    async def _run_webhooks(self, stop_event: asyncio.Event) -> None:
        stop_waiter = asyncio.create_task(stop_event.wait())
        try:
            while not stop_event.is_set():
                getter = asyncio.create_task(self._webhook_queue.get())
                await asyncio.wait({getter, stop_waiter}, return_when=asyncio.FIRST_COMPLETED)
                if not getter.done():
                    getter.cancel()
                    await asyncio.wait({getter})
                if getter.cancelled():
                    continue
                hook, alert = getter.result()
                await self.send_webhook(hook, alert)
        finally:
            stop_waiter.cancel()
            await asyncio.gather(stop_waiter, return_exceptions=True)

    async def flush(self) -> None:
        """Flush any open burst digest and deliver all queued Telegram and webhook alerts."""
        if self._digest_flush_task is not None and not self._digest_flush_task.done():
            self._digest_flush_task.cancel()
            await asyncio.gather(self._digest_flush_task, return_exceptions=True)
        self._flush_digest_buffer_now()
        await self._telegram.flush()
        while not self._webhook_queue.empty():
            hook, alert = self._webhook_queue.get_nowait()
            await self.send_webhook(hook, alert)

    async def run(self, stop_event: asyncio.Event) -> None:
        """Run Telegram and webhook delivery loops concurrently until `stop_event` is set."""
        self._stop_event = stop_event
        try:
            async with asyncio.TaskGroup() as task_group:
                task_group.create_task(self._telegram.run(stop_event))
                task_group.create_task(self._run_webhooks(stop_event))
        finally:
            if self._digest_flush_task is not None and not self._digest_flush_task.done():
                self._digest_flush_task.cancel()
                await asyncio.gather(self._digest_flush_task, return_exceptions=True)
            self._flush_digest_buffer_now()
            if not self._webhook_queue.empty() or self._telegram.pending_count > 0:
                try:
                    async with asyncio.timeout(self._shutdown_flush_sec):
                        await self._telegram.flush()
                        while not self._webhook_queue.empty():
                            hook, alert = self._webhook_queue.get_nowait()
                            await self.send_webhook(hook, alert)
                except TimeoutError:
                    logger.error(
                        "Shutdown timeout: %d notification deliveries could not finish in time",
                        self._telegram.pending_count + self._webhook_queue.qsize(),
                    )

    async def close(self) -> None:
        """Close both Telegram and webhook HTTP clients."""
        if not self._closed:
            await self._telegram.close()
            await self._webhook_client.aclose()
            self._closed = True
