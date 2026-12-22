"""Conector asíncrono opcional de logs DNS para AdGuard Home y Pi-hole (v6 / v5)."""

import asyncio
import ipaddress
import logging
import time
from collections.abc import Awaitable, Callable, Iterable, Sequence
from datetime import datetime
from types import TracebackType
from typing import Any, Self

import httpx

from netpresence.config import DnsConfig
from netpresence.models import DnsQueryEntry
from netpresence.redaction import describe_http_error

logger = logging.getLogger(__name__)

QueryConsumer = Callable[[Sequence[DnsQueryEntry]], Awaitable[Any]]
CursorPersister = Callable[[float], Awaitable[None]]

# Códigos de estado de FTLDNS en Pi-hole v5 que corresponden a consultas permitidas: 2 (reenviada a
# upstream), 3 (respondida desde caché), 12 (reintentada), 13 (reintento ignorado, habitual durante
# la validación DNSSEC), 14 (ya reenviada) y 17 (respondida desde caché caducada). Cualquier otro
# código se trata como bloqueo: listas, expresiones regulares, cadenas CNAME o dominios especiales.
_PIHOLE_V5_ALLOWED_STATUSES = frozenset({2, 3, 12, 13, 14, 17})


def normalize_domain(raw: object) -> str | None:
    """Normaliza un nombre de dominio DNS en minúsculas sin punto final."""
    if raw is None:
        return None
    cleaned = str(raw).strip().rstrip(".").lower()
    if not cleaned or len(cleaned) > 253:
        return None
    if any(char.isspace() or char in {"/", ":"} for char in cleaned):
        return None
    return cleaned


def _clean_client_ip(raw: object) -> str | None:
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _parse_iso_or_epoch(raw: object) -> float | None:
    if isinstance(raw, (int, float)):
        return float(raw)
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    try:
        return float(text)
    except ValueError:
        pass
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return None


def parse_adguard_querylog(payload: dict[str, Any]) -> list[DnsQueryEntry]:
    """Parsea la respuesta JSON de `/control/querylog` de AdGuard Home."""
    raw_items = payload.get("data")
    if not isinstance(raw_items, list):
        return []

    entries: list[DnsQueryEntry] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        # AdGuard Home evolucionó de claves compactas (`T`, `IP`, `QH`, `QT`) a un objeto
        # estructurado (`time`, `client`, `question`); se aceptan ambos formatos.
        ts = _parse_iso_or_epoch(item.get("time") or item.get("T"))
        client_ip = _clean_client_ip(item.get("client") or item.get("IP"))
        question = item.get("question")
        if isinstance(question, dict):
            domain = normalize_domain(question.get("name"))
            qtype = str(question.get("type") or "A").upper()
        else:
            domain = normalize_domain(item.get("QH"))
            qtype = str(item.get("QT") or "A").upper()

        if ts is None or client_ip is None or domain is None:
            continue

        reason = str(item.get("reason") or "")
        blocked = reason.startswith(("Filtered", "Blocked"))
        entries.append(
            DnsQueryEntry(
                timestamp=ts,
                client_ip=client_ip,
                domain=domain,
                query_type=qtype,
                blocked=blocked,
            )
        )
    return entries


def parse_pihole_v6_queries(payload: dict[str, Any]) -> list[DnsQueryEntry]:
    """Parsea la respuesta JSON de `/api/queries` de Pi-hole v6."""
    raw_items = payload.get("queries")
    if not isinstance(raw_items, list):
        return []

    entries: list[DnsQueryEntry] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        ts = _parse_iso_or_epoch(item.get("time"))
        domain = normalize_domain(item.get("domain"))
        raw_client = item.get("client")
        # Según la versión de FTL, `client` puede venir como objeto `{"ip": ...}` o cadena directa.
        client_ip = (
            _clean_client_ip(raw_client.get("ip"))
            if isinstance(raw_client, dict)
            else _clean_client_ip(raw_client)
        )
        if ts is None or client_ip is None or domain is None:
            continue

        qtype = str(item.get("type") or "A").upper()
        status = str(item.get("status") or "").upper()
        blocked = any(token in status for token in ("GRAVITY", "BLOCK", "DENY", "REGEX"))
        entries.append(
            DnsQueryEntry(
                timestamp=ts,
                client_ip=client_ip,
                domain=domain,
                query_type=qtype,
                blocked=blocked,
            )
        )
    return entries


def parse_pihole_v5_queries(payload: dict[str, Any]) -> list[DnsQueryEntry]:
    """Parsea la respuesta JSON de `/admin/api.php?getAllQueries=...` de Pi-hole v5."""
    raw_items = payload.get("data")
    if not isinstance(raw_items, list):
        return []

    entries: list[DnsQueryEntry] = []
    for row in raw_items:
        if not isinstance(row, list) or len(row) < 5:
            continue
        ts = _parse_iso_or_epoch(row[0])
        qtype = str(row[1] or "A").upper()
        domain = normalize_domain(row[2])
        client_ip = _clean_client_ip(row[3])
        if ts is None or client_ip is None or domain is None:
            continue

        try:
            status_code = int(row[4])
            blocked = status_code not in _PIHOLE_V5_ALLOWED_STATUSES
        except (TypeError, ValueError):
            blocked = False

        entries.append(
            DnsQueryEntry(
                timestamp=ts,
                client_ip=client_ip,
                domain=domain,
                query_type=qtype,
                blocked=blocked,
            )
        )
    return entries


class DnsLogCollector:
    """Recolector periódico asíncrono de logs DNS con deduplicación por cursor temporal."""

    def __init__(
        self,
        config: DnsConfig,
        *,
        on_queries: QueryConsumer | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        request_timeout_sec: float = 10.0,
        initial_cursor_ts: float | None = None,
        initial_seen_at_cursor: Iterable[tuple[str, str, str]] = (),
        on_cursor_advanced: CursorPersister | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._config = config
        self._on_queries = on_queries
        self._on_cursor_advanced = on_cursor_advanced
        self._clock = clock
        auth = (
            httpx.BasicAuth(config.username, config.password or "")
            if config.provider == "adguard" and config.username
            else None
        )
        self._client = httpx.AsyncClient(
            timeout=request_timeout_sec,
            transport=transport,
            auth=auth,
        )
        self._closed = False
        self._pihole_sid: str | None = None
        # Por defecto arranca mirando solo la última ventana `poll_interval_sec` para evitar
        # reproducir consultas históricas antiguas (con asignaciones DHCP ya obsoletas) en cada
        # arranque en frío.
        default_cursor = max(0.0, clock() - config.poll_interval_sec)
        self._last_cursor_ts: float = (
            default_cursor if initial_cursor_ts is None else max(0.0, initial_cursor_ts)
        )
        self._seen_at_cursor: set[tuple[str, str, str]] = set(initial_seen_at_cursor)

    @property
    def last_cursor_ts(self) -> float:
        """Marca temporal más reciente procesada por el colector DNS."""
        return self._last_cursor_ts

    @property
    def seen_at_cursor(self) -> frozenset[tuple[str, str, str]]:
        """Firmas `(client_ip, domain, query_type)` ya procesadas en `last_cursor_ts`."""
        return frozenset(self._seen_at_cursor)

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    async def _fetch_adguard(self) -> list[DnsQueryEntry]:
        response = await self._client.get(
            f"{self._config.base_url}/control/querylog",
            params={"limit": self._config.query_limit},
        )
        response.raise_for_status()
        body = response.json()
        if not isinstance(body, dict):
            return []
        return parse_adguard_querylog(body)

    async def _authenticate_pihole_v6(self) -> str | None:
        if not self._config.password:
            return None
        response = await self._client.post(
            f"{self._config.base_url}/api/auth",
            json={"password": self._config.password},
        )
        response.raise_for_status()
        body = response.json()
        session = body.get("session") if isinstance(body, dict) else None
        if not isinstance(session, dict) or not session.get("valid") or not session.get("sid"):
            raise ValueError("Autenticación rechazada por Pi-hole v6 API")
        sid = str(session["sid"])
        self._pihole_sid = sid
        return sid

    async def _fetch_pihole_v6(self) -> list[DnsQueryEntry]:
        # Pi-hole v6 usa sesiones temporales vía `X-FTL-SID`: si caduca entre sondeos (HTTP 401),
        # se invalida el SID en caché y se reautentica una vez dentro del mismo ciclo.
        for attempt in range(2):
            headers: dict[str, str] = {}
            if self._config.password:
                sid = self._pihole_sid or await self._authenticate_pihole_v6()
                if sid:
                    headers["X-FTL-SID"] = sid

            response = await self._client.get(
                f"{self._config.base_url}/api/queries",
                params={"length": self._config.query_limit},
                headers=headers,
            )
            if response.status_code == 401 and attempt == 0 and self._config.password:
                self._pihole_sid = None
                continue
            response.raise_for_status()
            body = response.json()
            if not isinstance(body, dict):
                return []
            return parse_pihole_v6_queries(body)
        return []

    async def _fetch_pihole_v5(self) -> list[DnsQueryEntry]:
        params: dict[str, str | int] = {"getAllQueries": self._config.query_limit}
        if self._config.password:
            params["auth"] = self._config.password
        response = await self._client.get(
            f"{self._config.base_url}/admin/api.php",
            params=params,
        )
        response.raise_for_status()
        body = response.json()
        if not isinstance(body, dict):
            return []
        return parse_pihole_v5_queries(body)

    def _filter_new_entries(self, entries: Sequence[DnsQueryEntry]) -> list[DnsQueryEntry]:
        """Deduplica ventanas solapadas de consultas mediante cursor temporal y firma de empate.

        Las APIs DNS devuelven las últimas N consultas y varias peticiones distintas pueden caer en
        el mismo segundo. Guardar `_seen_at_cursor` solo para `_last_cursor_ts` evita tanto omitir
        consultas simultáneas como reprocesar entradas previas, acotando la memoria a un instante.
        """
        ordered = sorted(entries, key=lambda item: item.timestamp)
        fresh: list[DnsQueryEntry] = []

        for entry in ordered:
            sig = (entry.client_ip, entry.domain, entry.query_type)
            if entry.timestamp < self._last_cursor_ts:
                continue
            if entry.timestamp == self._last_cursor_ts and sig in self._seen_at_cursor:
                continue

            if entry.timestamp > self._last_cursor_ts:
                self._last_cursor_ts = entry.timestamp
                self._seen_at_cursor = {sig}
            else:
                self._seen_at_cursor.add(sig)
            fresh.append(entry)

        return fresh

    async def poll_once(self) -> list[DnsQueryEntry]:
        """Consulta nuevas entradas del resolver DNS configurado y notifica a `on_queries`."""
        try:
            if self._config.provider == "adguard":
                fetched = await self._fetch_adguard()
            elif self._config.provider == "pihole":
                fetched = await self._fetch_pihole_v6()
            else:
                fetched = await self._fetch_pihole_v5()
        except (httpx.HTTPError, OSError, ValueError, KeyError) as exc:
            # Pi-hole v5 envía la contraseña en la query (`auth=`): nunca registrar la URL.
            logger.warning(
                "Error consultando logs DNS (%s en %s): %s",
                self._config.provider,
                self._config.base_url,
                describe_http_error(exc, (self._config.password,)),
            )
            return []

        new_entries = self._filter_new_entries(fetched)
        if new_entries and self._on_queries is not None:
            await self._on_queries(new_entries)
        if new_entries and self._on_cursor_advanced is not None:
            await self._on_cursor_advanced(self._last_cursor_ts)
        return new_entries

    async def run(self, stop_event: asyncio.Event) -> None:
        """Ejecuta el sondeo periódico de logs DNS hasta recibir señal de parada."""
        if not self._config.enabled:
            logger.debug("Correlación DNS deshabilitada por configuración")
            await stop_event.wait()
            return

        logger.info(
            "DnsLogCollector iniciado (provider=%s, url=%s, interval=%ds)",
            self._config.provider,
            self._config.base_url,
            self._config.poll_interval_sec,
        )
        while not stop_event.is_set():
            await self.poll_once()
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=self._config.poll_interval_sec)
            except TimeoutError:
                continue
            return

    async def close(self) -> None:
        """Cierra el cliente HTTP asíncrono subyacente."""
        if not self._closed:
            await self._client.aclose()
            self._closed = True
