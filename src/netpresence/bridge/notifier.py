"""Notificador out-of-band de alertas mediante la API HTTP de Telegram.

Envía siempre las alertas `CRITICAL` y, además, las de los tipos listados en
`telegram.notify_event_types`.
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
    """Segundos de espera que pide Telegram en un HTTP 429, o `None` si no los indica.

    Se prefiere `parameters.retry_after` del cuerpo JSON; si no viene, se usa la cabecera
    `Retry-After`.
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
    """Formatea una `SecurityAlert` en HTML seguro para la API de Telegram."""
    utc_time = datetime.fromtimestamp(alert.timestamp, tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    ip_text = html.escape(alert.ip or "desconocida")
    mac_text = html.escape(alert.mac)
    event_text = html.escape(alert.event_type)
    severity_text = html.escape(alert.severity)
    details_json = html.escape(json.dumps(alert.details, ensure_ascii=False, sort_keys=True))
    return (
        f"<b>[NetPresence Sentinel - {severity_text}]</b>\n"
        f"<b>Evento:</b> <code>{event_text}</code>\n"
        f"<b>MAC:</b> <code>{mac_text}</code>\n"
        f"<b>IP:</b> <code>{ip_text}</code>\n"
        f"<b>Hora:</b> {utc_time}\n"
        f"<b>Detalles:</b> <pre>{details_json}</pre>"
    )


class TelegramNotifier:
    """Envía alertas por Telegram sin depender de que MQTT o Home Assistant estén activos.

    `enqueue_alert` no bloquea: las alertas se envían desde `run`, de modo que un Telegram lento
    o inalcanzable nunca detiene la máquina de estados ni el resto del demonio. `run` envía como
    máximo un mensaje cada `min_send_interval_sec` (límite de Telegram por chat) y, ante un
    HTTP 429, espera el `retry_after` indicado (hasta `max_retry_after_sec`) antes de reintentar.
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
        """Número de alertas encoladas pendientes de envío."""
        return self._pending.qsize()

    def should_notify(self, alert: SecurityAlert) -> bool:
        """Indica si la alerta va a Telegram: `CRITICAL` o tipo en `notify_event_types`."""
        return self._config.enabled and (
            alert.severity == "CRITICAL" or alert.event_type in self._config.notify_event_types
        )

    def enqueue_alert(self, alert: SecurityAlert) -> bool:
        """Encola la alerta para envío en segundo plano si `should_notify` la acepta.

        No bloquea al llamador; retorna `False` si la alerta no va a Telegram o la cola está llena.
        """
        if not self.should_notify(alert):
            return False
        try:
            self._pending.put_nowait(alert)
        except asyncio.QueueFull:
            logger.error(
                "Cola de Telegram llena (%d pendientes); descartando alerta %s (mac=%s)",
                self._pending.qsize(),
                alert.event_type,
                alert.mac,
            )
            return False
        return True

    async def send_alert(self, alert: SecurityAlert) -> bool:
        """Envía la alerta vía `httpx` si `should_notify` la acepta; retorna si se entregó."""
        if not self.should_notify(alert):
            logger.debug("Alerta %s no configurada para Telegram; omitida", alert.event_type)
            return False

        # La URL contiene el token del bot: nunca debe registrarse en logs ni en excepciones.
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
                    "Alerta %s %s enviada vía Telegram (mac=%s)",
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
                        "Error transitorio enviando alerta Telegram (%s); reintentando en %.1fs",
                        reason,
                        delay,
                    )
                    if await self._sleep_unless_stopping(delay):
                        logger.error(
                            "Apagado en curso: se abandona el reintento de la alerta %s por "
                            "Telegram",
                            alert.event_type,
                        )
                        return False
                else:
                    logger.error(
                        "No se pudo enviar la alerta %s %s por Telegram: %s",
                        alert.severity,
                        alert.event_type,
                        reason,
                    )
        return False

    def _retry_delay_for(self, exc: BaseException) -> float:
        """Pausa antes del reintento: el `retry_after` de Telegram en un HTTP 429, si lo hay."""
        if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code == 429:
            retry_after = _parse_retry_after(exc.response)
            if retry_after is not None:
                return min(max(retry_after, self._retry_delay_sec), self._max_retry_after_sec)
        return self._retry_delay_sec

    async def _sleep_unless_stopping(self, delay_sec: float) -> bool:
        """Espera `delay_sec`, o menos si el demonio se detiene; retorna `True` si se detiene."""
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
        """Envía de inmediato todas las alertas encoladas pendientes."""
        while not self._pending.empty():
            await self.send_alert(self._pending.get_nowait())

    async def run(self, stop_event: asyncio.Event) -> None:
        """Consume la cola de alertas y las envía por Telegram hasta recibir `stop_event`."""
        self._stop_event = stop_event
        stop_waiter = asyncio.create_task(stop_event.wait())
        try:
            while not stop_event.is_set():
                getter = asyncio.create_task(self._pending.get())
                await asyncio.wait({getter, stop_waiter}, return_when=asyncio.FIRST_COMPLETED)
                if not getter.done():
                    # Cancelar `Queue.get` antes de que entregue el elemento lo deja en la cola.
                    getter.cancel()
                    await asyncio.wait({getter})
                if getter.cancelled():
                    continue
                await self.send_alert(getter.result())
                # Telegram admite ~1 mensaje/s por chat: en ráfagas (p. ej. NEW_DEVICE en el
                # primer arranque) se espera entre envíos para no recibir HTTP 429.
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
            # Se suma 1 porque `flush` ya extrajo de `_pending` la alerta cuyo envío en curso
            # quedó interrumpido al vencer `shutdown_flush_sec`.
            logger.error(
                "Apagado: %d alertas no se pudieron enviar por Telegram a tiempo",
                self._pending.qsize() + 1,
            )

    async def close(self) -> None:
        """Libera el cliente HTTP asíncrono subyacente."""
        if not self._closed:
            await self._client.aclose()
            self._closed = True
