"""Optional asynchronous DNS query log collector for AdGuard Home and Pi-hole (v6 / v5)."""

import asyncio
import ipaddress
import logging
import time
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import replace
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

# Pi-hole v5 FTLDNS status codes representing allowed queries: 2 (forwarded upstream), 3 (replied
# from cache), 12 (retried), 13 (retried but ignored, common during DNSSEC validation), 14 (already
# forwarded), and 17 (replied from stale cache). All other status codes denote blocks via gravity
# lists, regex rules, CNAME inspection, or special-domain policies.
_PIHOLE_V5_ALLOWED_STATUSES = frozenset({2, 3, 12, 13, 14, 17})


def normalize_domain(raw: object) -> str | None:
    """Normalize a DNS domain name to lowercase without a trailing root dot."""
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
    """Parse the JSON response body returned by AdGuard Home's `/control/querylog`."""
    raw_items = payload.get("data")
    if not isinstance(raw_items, list):
        return []

    entries: list[DnsQueryEntry] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        # AdGuard Home evolved from compact keys (`T`, `IP`, `QH`, `QT`) to structured objects
        # (`time`, `client`, `question`); support both response schemas seamlessly.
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
    """Parse the JSON response body returned by Pi-hole v6's `/api/queries`."""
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
        # Depending on FTL version, `client` is serialized either as `{"ip": ...}` or a raw string.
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
    """Parse the tabular JSON response returned by Pi-hole v5's `/admin/api.php?getAllQueries`."""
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
    """Periodic asynchronous DNS log poller with cursor-based overlap deduplication."""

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
        monotonic_clock: Callable[[], float] | None = None,
    ) -> None:
        self._config = config
        self._on_queries = on_queries
        self._on_cursor_advanced = on_cursor_advanced
        self._clock = clock
        self._monotonic: Callable[[], float] = monotonic_clock or (
            time.monotonic if clock is time.time else clock
        )
        self._client = httpx.AsyncClient(
            timeout=request_timeout_sec,
            transport=transport,
        )
        self._closed = False
        self._pihole_sid: str | None = None
        # On a cold start look back only one `poll_interval_sec` window so historical DNS entries
        # belonging to expired DHCP leases are never replayed against newly connected devices.
        default_cursor = max(0.0, clock() - config.poll_interval_sec)
        self._last_cursor_ts: float = (
            default_cursor if initial_cursor_ts is None else max(0.0, initial_cursor_ts)
        )
        self._seen_at_cursor: set[tuple[str, str, str]] = set(initial_seen_at_cursor)

    @property
    def seen_at_cursor(self) -> frozenset[tuple[str, str, str]]:
        """Signatures `(client_ip, domain, query_type)` already seen at the current cursor."""
        return frozenset(self._seen_at_cursor)

    def update_config(self, config: DnsConfig) -> None:
        """Apply updated DNS resolver URL, credentials, and poll interval live."""
        self._config = config
        self._pihole_sid = None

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
        auth = (
            httpx.BasicAuth(self._config.username, self._config.password or "")
            if self._config.username
            else None
        )
        response = await self._client.get(
            f"{self._config.base_url}/control/querylog",
            params={"limit": self._config.query_limit},
            auth=auth,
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
            raise ValueError("Authentication rejected by Pi-hole v6 API")
        sid = str(session["sid"])
        self._pihole_sid = sid
        return sid

    async def _fetch_pihole_v6(self) -> list[DnsQueryEntry]:
        # Pi-hole v6 issues expiring session IDs via `X-FTL-SID`; on HTTP 401 invalidate the
        # cached SID and re-authenticate once within the same poll cycle.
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
        """Deduplicate overlapping poll windows using a timestamp cursor and boundary tie-breaker.

        DNS APIs return the latest N queries and multiple queries frequently share the same
        timestamp. Retaining `_seen_at_cursor` strictly for `_last_cursor_ts` avoids both dropping
        same-second queries and replaying older entries while bounding memory to a single instant.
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
        """Fetch unseen DNS entries from the configured resolver and forward to `on_queries`."""
        try:
            if self._config.provider == "adguard":
                fetched = await self._fetch_adguard()
            elif self._config.provider == "pihole":
                fetched = await self._fetch_pihole_v6()
            else:
                fetched = await self._fetch_pihole_v5()
        except (httpx.HTTPError, OSError, ValueError, KeyError) as exc:
            # Pi-hole v5 transmits the API token in the `auth=` query param; never log the URL.
            logger.warning(
                "Failed to query DNS logs (%s at %s): %s",
                self._config.provider,
                self._config.base_url,
                describe_http_error(exc, (self._config.password,)),
            )
            return []

        raw_new = self._filter_new_entries(fetched)
        # Stamp each batch with the local monotonic clock so downstream alert cooldowns and state
        # pruning stay on a single monotonic timebase independent of resolver clock skew or NTP.
        poll_mono = self._monotonic()
        new_entries = [replace(entry, monotonic_ts=poll_mono) for entry in raw_new]
        if new_entries and self._on_queries is not None:
            await self._on_queries(new_entries)
        if new_entries and self._on_cursor_advanced is not None:
            await self._on_cursor_advanced(self._last_cursor_ts)
        return new_entries

    async def run(self, stop_event: asyncio.Event) -> None:
        """Poll DNS logs periodically until `stop_event` is set."""
        if not self._config.enabled:
            logger.debug("DNS correlation disabled by configuration")
            await stop_event.wait()
            return

        logger.info(
            "DnsLogCollector started (provider=%s, url=%s, interval=%ds)",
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
        """Close the underlying asynchronous HTTP client."""
        if not self._closed:
            await self._client.aclose()
            self._closed = True
