"""Unit and integration tests for DNS correlation (AdGuard Home and Pi-hole v6/v5)."""

import asyncio
import json
import logging
from collections.abc import AsyncIterator, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any, Self
from urllib.parse import quote, quote_plus

import aiomqtt
import httpx
import pytest
from scapy.layers.l2 import ARP, Ether

from netpresence.bridge.mqtt_client import MqttBridge, MqttClientProtocol
from netpresence.bridge.notifier import TelegramNotifier
from netpresence.config import (
    AppConfig,
    DeviceConfig,
    DnsConfig,
    MqttConfig,
    NetworkConfig,
    TelegramConfig,
)
from netpresence.core.security import SecurityMonitor, classify_suspicious_domain
from netpresence.ingestor.dns_collector import DnsLogCollector
from netpresence.ingestor.sniffer import SnifferBackendProtocol
from netpresence.main import configure_logging, run_daemon
from netpresence.models import DnsQueryEntry, IotScanTarget
from netpresence.storage.repository import DeviceRepository


async def _no_sweep(_ips: Sequence[str]) -> list[tuple[str, str]]:
    """Stub soft-sweep transport so tests never transmit live ARP frames."""
    return []


async def test_adguard_collector_parsing_auth_and_cursor_deduplication() -> None:
    """Validate Basic Auth, RFC3339Nano parsing, and overlap deduplication for AdGuard Home."""
    poll_num = 0
    seen_auth_headers: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal poll_num
        poll_num += 1
        seen_auth_headers.append(request.headers.get("authorization", ""))
        assert request.url.path == "/control/querylog"
        assert request.url.params["limit"] == "100"

        if poll_num == 1:
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "time": "2026-12-06T17:30:02.500000000Z",
                            "question": {"name": "api.tuyaus.com.", "type": "A"},
                            "client": "192.168.1.60",
                            "reason": "NotFilteredNotFound",
                        },
                        {
                            "time": "2026-12-06T17:30:01.000000000Z",
                            "question": {"name": "ads.tracker.net", "type": "AAAA"},
                            "client": "192.168.1.60",
                            "reason": "FilteredBlackList",
                        },
                    ]
                },
            )

        # Second poll returns an overlapping window: repeats an entry already seen at the cursor
        # timestamp, adds a distinct query at that exact same timestamp, and adds a newer entry—
        # exercising both cursor advancement and same-timestamp tie-breaking.
        return httpx.Response(
            200,
            json={
                "data": [
                    {
                        "time": "2026-12-06T17:30:05.000000000Z",
                        "question": {"name": "pool.ntp.org", "type": "A"},
                        "client": "192.168.1.60",
                        "reason": "NotFilteredNotFound",
                    },
                    {
                        "time": "2026-12-06T17:30:02.500000000Z",
                        "question": {"name": "api.tuyaus.com", "type": "A"},
                        "client": "192.168.1.60",
                        "reason": "NotFilteredNotFound",
                    },
                    {
                        "time": "2026-12-06T17:30:02.500000000Z",
                        "question": {"name": "backup.tuyaus.com", "type": "A"},
                        "client": "192.168.1.60",
                        "reason": "NotFilteredNotFound",
                    },
                ]
            },
        )

    cfg = DnsConfig(
        enabled=True,
        provider="adguard",
        base_url="http://192.168.1.2:3000",
        username="admin",
        password="secret",
        query_limit=100,
    )
    async with DnsLogCollector(
        cfg,
        transport=httpx.MockTransport(handler),
        initial_cursor_ts=0.0,
    ) as collector:
        first_batch = await collector.poll_once()
        assert [e.domain for e in first_batch] == ["ads.tracker.net", "api.tuyaus.com"]
        assert first_batch[0].blocked is True
        assert first_batch[1].blocked is False
        assert seen_auth_headers[0].startswith("Basic ")

        second_batch = await collector.poll_once()
        assert [e.domain for e in second_batch] == ["backup.tuyaus.com", "pool.ntp.org"]


async def test_pihole_v6_session_auth_reauth_on_401_and_query_parsing() -> None:
    """Validate `/api/auth` session login, HTTP 401 re-authentication, and Pi-hole v6 parsing."""
    auth_calls = 0
    query_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal auth_calls, query_calls
        if request.url.path == "/api/auth":
            auth_calls += 1
            return httpx.Response(
                200,
                json={"session": {"valid": True, "sid": f"sid-{auth_calls}"}},
            )
        if request.url.path == "/api/queries":
            query_calls += 1
            sid = request.headers.get("x-ftl-sid")
            if query_calls == 2 and sid == "sid-1":
                return httpx.Response(401, json={"error": "session expired"})
            return httpx.Response(
                200,
                json={
                    "queries": [
                        {
                            "time": 1700000000.0 + query_calls,
                            "type": "A",
                            "domain": f"host{query_calls}.iot.example.com",
                            "client": {"ip": "192.168.1.60", "name": "cam-living"},
                            "status": "GRAVITY" if query_calls == 1 else "FORWARDED",
                        }
                    ]
                },
            )
        return httpx.Response(404)

    cfg = DnsConfig(
        enabled=True,
        provider="pihole",
        base_url="http://192.168.1.3",
        password="app-password",
        query_limit=50,
    )
    async with DnsLogCollector(
        cfg,
        transport=httpx.MockTransport(handler),
        initial_cursor_ts=0.0,
    ) as collector:
        first = await collector.poll_once()
        assert len(first) == 1
        assert first[0].domain == "host1.iot.example.com"
        assert first[0].blocked is True
        assert auth_calls == 1

        # On the second poll the server expires `sid-1` with HTTP 401; the collector invalidates
        # its cached SID, obtains `sid-2` via `/api/auth`, and completes the read in the same cycle.
        second = await collector.poll_once()
        assert len(second) == 1
        assert second[0].domain == "host3.iot.example.com"
        assert second[0].blocked is False
        assert auth_calls == 2


async def test_pihole_v5_legacy_api_parsing() -> None:
    """Validate querying and parsing Pi-hole v5's tabular `/admin/api.php` response."""

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/admin/api.php"
        assert request.url.params["getAllQueries"] == "50"
        assert request.url.params["auth"] == "legacy-token"
        return httpx.Response(
            200,
            json={
                "data": [
                    ["1700000100", "A", "mqtt.tuyaus.com", "192.168.1.60", "2"],
                    ["1700000105", "A", "telemetry.evil.bit", "192.168.1.60", "1"],
                ]
            },
        )

    cfg = DnsConfig(
        enabled=True,
        provider="pihole_v5",
        base_url="http://192.168.1.4",
        password="legacy-token",
        query_limit=50,
    )
    async with DnsLogCollector(
        cfg,
        transport=httpx.MockTransport(handler),
        initial_cursor_ts=0.0,
    ) as collector:
        entries = await collector.poll_once()
        assert len(entries) == 2
        assert entries[0].domain == "mqtt.tuyaus.com"
        assert entries[0].blocked is False
        assert entries[1].domain == "telemetry.evil.bit"
        assert entries[1].blocked is True


def test_classify_suspicious_domain_precision() -> None:
    """Verify suffix, tunnel-length, and DGA heuristics without false positives on CDN hosts."""
    suffixes = DnsConfig().suspicious_suffixes

    # Legitimate cloud and CDN hostnames must remain unclassified.
    for benign in (
        "pool.ntp.org",
        "firmware-update-production.vendor.com",
        "ec2-54-239-28-85-compute-1.amazonaws.com",
        "d111111abcdef8.cloudfront.net",
        "iotgatewayproductionserver.example.com",
    ):
        assert classify_suspicious_domain(benign, suffixes) is None

    assert classify_suspicious_domain("hidden.service.onion", suffixes) == "suspicious_suffix"
    assert classify_suspicious_domain("c2.attacker.duckdns.org", suffixes) == "suspicious_suffix"
    assert (
        classify_suspicious_domain(f"{'a' * 55}.exfil.example.com", suffixes)
        == "dns_tunneling_length"
    )
    assert (
        classify_suspicious_domain("a8f9c2d1e4b70912a3f8c9d0e1f2.bad.com", suffixes)
        == "high_entropy_subdomain"
    )
    assert (
        classify_suspicious_domain("x9k2m7q4w8p1z5v3n6b0j8r4t2y9.c2.net", suffixes)
        == "high_entropy_subdomain"
    )


async def test_iot_dns_correlation_learning_window_drift_and_critical_exfil(
    tmp_path: Path,
) -> None:
    """Verify 24 h SQLite baseline learning, post-learning WARNING drift, and CRITICAL exfil."""
    telegram_sent: list[dict[str, Any]] = []

    def tg_handler(request: httpx.Request) -> httpx.Response:
        telegram_sent.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    config = AppConfig(
        telegram=TelegramConfig(enabled=True, bot_token="123:DNS", chat_id="-100555"),
        dns=DnsConfig(enabled=True, learning_period_hours=24.0),
        devices=[
            DeviceConfig(
                mac="aa:bb:cc:dd:ee:20",
                slug="cam_living",
                name="Living Room Camera",
                role="iot",
            )
        ],
    )
    targets = [IotScanTarget(mac="aa:bb:cc:dd:ee:20", ip="192.168.1.60", slug="cam_living")]
    mqtt_bridge = MqttBridge(MqttConfig(), devices=config.devices)

    async with (
        DeviceRepository(tmp_path / "dns_baseline.db") as repo,
        TelegramNotifier(config.telegram, transport=httpx.MockTransport(tg_handler)) as notifier,
    ):
        monitor = SecurityMonitor(
            config,
            repository=repo,
            mqtt_bridge=mqtt_bridge,
            notifier=notifier,
            iot_targets_provider=lambda: targets,
        )
        await monitor.initialize()

        # During learning, benign IoT domains populate the baseline. Queries from non-IoT IPs
        # (`.50`) and ignored local suffixes (`.local`) are skipped. A suspicious domain emits
        # `CRITICAL` immediately even during the learning period.
        batch1 = [
            DnsQueryEntry(timestamp=10_000.0, client_ip="192.168.1.50", domain="youtube.com"),
            DnsQueryEntry(timestamp=10_001.0, client_ip="192.168.1.60", domain="printer.local"),
            DnsQueryEntry(timestamp=10_002.0, client_ip="192.168.1.60", domain="pool.ntp.org"),
            DnsQueryEntry(timestamp=10_003.0, client_ip="192.168.1.60", domain="mqtt.tuyaus.com"),
            DnsQueryEntry(
                timestamp=10_004.0,
                client_ip="192.168.1.60",
                domain="c2.evil.duckdns.org",
                blocked=True,
            ),
        ]
        alerts1 = await monitor.inspect_dns_queries(batch1)
        assert len(alerts1) == 1
        assert alerts1[0].event_type == "DNS_ANOMALY"
        assert alerts1[0].severity == "CRITICAL"
        assert alerts1[0].mac == "aa:bb:cc:dd:ee:20"
        assert alerts1[0].details["reason"] == "suspicious_suffix"
        assert alerts1[0].details["blocked_by_resolver"] is True
        await notifier.flush()
        assert len(telegram_sent) == 1

        # Suspicious domains must never enter the baseline, otherwise repeat queries would go quiet.
        started_at, baseline_domains = await repo.get_iot_dns_baseline("aa:bb:cc:dd:ee:20")
        assert started_at is not None
        assert baseline_domains == {"pool.ntp.org", "mqtt.tuyaus.com"}

        # After 25 h (`learning_period_hours=24`): learned domains remain silent while an unseen
        # domain emits a single `WARNING` even if queried twice in the same batch.
        after_learning = 10_002.0 + (25 * 3600.0)
        batch2 = [
            DnsQueryEntry(
                timestamp=after_learning,
                client_ip="192.168.1.60",
                domain="pool.ntp.org",
            ),
            DnsQueryEntry(
                timestamp=after_learning + 1.0,
                client_ip="192.168.1.60",
                domain="analytics.unknown-vendor.io",
            ),
            DnsQueryEntry(
                timestamp=after_learning + 2.0,
                client_ip="192.168.1.60",
                domain="analytics.unknown-vendor.io",
            ),
        ]
        alerts2 = await monitor.inspect_dns_queries(batch2)
        assert len(alerts2) == 1
        assert alerts2[0].event_type == "DNS_ANOMALY"
        assert alerts2[0].severity == "WARNING"
        assert alerts2[0].details["reason"] == "new_domain"
        assert alerts2[0].details["domain"] == "analytics.unknown-vendor.io"
        # `WARNING` alerts skip Telegram when `notify_event_types` is empty.
        await notifier.flush()
        assert len(telegram_sent) == 1


@dataclass(frozen=True, slots=True)
class _DnsFakeMsg:
    """Minimal incoming MQTT message double compatible with `MqttBridge`."""

    topic: str
    payload: bytes | str
    retain: bool = False


class _DnsTestMqttClient:
    """MQTT client double with event queues for deterministic end-to-end assertions."""

    def __init__(self, will: aiomqtt.Will) -> None:
        self.will = will
        self.published: list[tuple[str, str | bytes | None, int, bool]] = []
        self.online_published: asyncio.Queue[int] = asyncio.Queue()
        self.topic_published: asyncio.Queue[tuple[str, str | bytes | None]] = asyncio.Queue()
        self._incoming: asyncio.Queue[_DnsFakeMsg] = asyncio.Queue()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        return None

    @property
    def messages(self) -> AsyncIterator[_DnsFakeMsg]:
        return self._iter_messages()

    async def _iter_messages(self) -> AsyncIterator[_DnsFakeMsg]:
        while True:
            yield await self._incoming.get()

    async def subscribe(self, /, topic: str, qos: int = 0) -> object:
        return ()

    async def publish(
        self,
        /,
        topic: str,
        payload: str | bytes | None = None,
        qos: int = 0,
        retain: bool = False,
    ) -> None:
        self.published.append((topic, payload, qos, retain))
        self.topic_published.put_nowait((topic, payload))
        if topic.endswith("/status") and payload == "online":
            self.online_published.put_nowait(len(self.published))


@pytest.fixture
def dns_daemon_config_file(tmp_path: Path) -> Path:
    """Create a temporary YAML configuration with DNS correlation enabled for daemon E2E tests."""
    cfg_path = tmp_path / "dns_daemon.yaml"
    db_path = tmp_path / "dns_daemon.db"
    cfg_path.write_text(
        "\n".join(
            [
                "storage:",
                f"  db_path: '{db_path.as_posix()}'",
                "mqtt:",
                "  host: '127.0.0.1'",
                "  reconnect_initial_sec: 0.01",
                "  reconnect_max_sec: 0.02",
                "telegram:",
                "  enabled: true",
                "  bot_token: '123:E2E'",
                "  chat_id: '-100888'",
                "security:",
                "  port_drift_enabled: false",
                "dns:",
                "  enabled: true",
                "  provider: 'adguard'",
                "  base_url: 'http://192.168.1.2:3000'",
                "  poll_interval_sec: 5",
                "devices:",
                "  - mac: 'aa:bb:cc:dd:ee:20'",
                "    slug: 'cam_living'",
                "    name: 'Living Room Camera'",
                "    role: 'iot'",
            ]
        ),
        encoding="utf-8",
    )
    return cfg_path


async def test_run_daemon_dns_correlation_end_to_end(dns_daemon_config_file: Path) -> None:
    """Verify full daemon flow: ARP activates an IoT host, AdGuard correlates, alerts fire."""
    mqtt_clients: asyncio.Queue[_DnsTestMqttClient] = asyncio.Queue()
    sniffer_cbs: list[Callable[[Any], None]] = []
    telegram_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

    class _FakeSniffer:
        def __init__(
            self,
            on_packet: Callable[[Any], None],
            on_started: Callable[[], None],
        ) -> None:
            self._on_packet = on_packet
            self._on_started = on_started
            self.running = False
            self.exception: Exception | None = None

        def start(self) -> None:
            self.running = True
            sniffer_cbs.append(self._on_packet)
            self._on_started()

        def stop(self, join: bool = True) -> None:
            self.running = False

    def mqtt_factory(_cfg: MqttConfig, will: aiomqtt.Will) -> MqttClientProtocol:
        client = _DnsTestMqttClient(will)
        mqtt_clients.put_nowait(client)
        return client

    def sniffer_factory(
        _cfg: NetworkConfig,
        on_packet: Callable[[Any], None],
        on_started: Callable[[], None],
    ) -> SnifferBackendProtocol:
        return _FakeSniffer(on_packet, on_started)

    # First run starts from an empty DB and learns the camera's IP via ARP. The second run
    # hydrates that IP from SQLite before the initial DNS poll, correlating a fresh query past the
    # persisted cursor and dispatching alerts to both MQTT and Telegram.
    base_time = datetime.now(UTC).timestamp()
    query_ts = [base_time]

    def dns_handler(_request: httpx.Request) -> httpx.Response:
        iso_ts = datetime.fromtimestamp(query_ts[0], tz=UTC).isoformat().replace("+00:00", "Z")
        return httpx.Response(
            200,
            json={
                "data": [
                    {
                        "time": iso_ts,
                        "question": {"name": "exfil.evil.onion", "type": "A"},
                        "client": "192.168.1.60",
                        "reason": "NotFilteredNotFound",
                    }
                ]
            },
        )

    def tg_handler(request: httpx.Request) -> httpx.Response:
        telegram_queue.put_nowait(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    async def noop_probe(_ip: str, _mac: str) -> bool:
        return False

    # First boot with an empty database: the injected ARP brings the camera `online` with
    # `192.168.1.60` in SQLite. Because the initial DNS poll runs right at startup (usually before
    # ARP arrives), this boot only establishes the persisted device IP.
    stop_event = asyncio.Event()
    daemon_task = asyncio.create_task(
        run_daemon(
            dns_daemon_config_file,
            stop_event=stop_event,
            client_factory=mqtt_factory,
            sniffer_factory=sniffer_factory,
            probe_transport=noop_probe,
            sweep_transport=_no_sweep,
            telegram_transport=httpx.MockTransport(tg_handler),
            dns_transport=httpx.MockTransport(dns_handler),
        )
    )

    client = await asyncio.wait_for(mqtt_clients.get(), timeout=1.0)
    await asyncio.wait_for(client.online_published.get(), timeout=1.0)

    sniffer_cbs[0](
        Ether(src="aa:bb:cc:dd:ee:20", dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=1, hwsrc="aa:bb:cc:dd:ee:20", psrc="192.168.1.60", pdst="192.168.1.1")
    )

    while True:
        topic, payload = await asyncio.wait_for(client.topic_published.get(), timeout=1.0)
        if topic == "netpresence/iot/cam_living/state" and payload == "online":
            break

    # Second boot: the camera IP is already hydrated from SQLite when the first AdGuard poll runs.
    # Restarting is faster and more deterministic than waiting out `poll_interval_sec=5`, while
    # also exercising cursor persistence across clean shutdowns.
    stop_event.set()
    await asyncio.wait_for(daemon_task, timeout=1.0)

    # Fresh query 1 s later advances past the cursor persisted during the first run.
    query_ts[0] = base_time + 1.0
    stop_event2 = asyncio.Event()
    daemon_task2 = asyncio.create_task(
        run_daemon(
            dns_daemon_config_file,
            stop_event=stop_event2,
            client_factory=mqtt_factory,
            sniffer_factory=sniffer_factory,
            probe_transport=noop_probe,
            sweep_transport=_no_sweep,
            telegram_transport=httpx.MockTransport(tg_handler),
            dns_transport=httpx.MockTransport(dns_handler),
        )
    )

    client2 = await asyncio.wait_for(mqtt_clients.get(), timeout=1.0)
    await asyncio.wait_for(client2.online_published.get(), timeout=1.0)

    tg_payload = await asyncio.wait_for(telegram_queue.get(), timeout=1.5)
    assert tg_payload["chat_id"] == "-100888"
    assert "DNS_ANOMALY" in str(tg_payload["text"])
    assert "exfil.evil.onion" in str(tg_payload["text"])

    while True:
        topic, payload = await asyncio.wait_for(client2.topic_published.get(), timeout=1.0)
        if topic == "netpresence/security/alert/state" and payload == "ON":
            break

    stop_event2.set()
    await asyncio.wait_for(daemon_task2, timeout=1.0)


async def test_pihole_v5_password_never_reaches_logs(
    caplog: pytest.LogCaptureFixture,
    restore_http_loggers: None,
) -> None:
    """Verify Pi-hole v5's `auth=` query password never leaks into logs on HTTP or network errors.

    Exercises both failure paths that could expose the URL: an HTTP 500 status response and a
    transport exception embedding the full request URL with percent-encoded credentials.
    """
    configure_logging("DEBUG")
    caplog.set_level(logging.DEBUG)

    password = "S3cr3t/P@ss word+&="
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(500, text="Internal Server Error")
        # Transport error whose message includes the full URL with the encoded password.
        raise httpx.ConnectError(f"connection failed for {request.url}", request=request)

    async with DnsLogCollector(
        DnsConfig(
            enabled=True,
            provider="pihole_v5",
            base_url="http://192.168.1.2",
            password=password,
        ),
        transport=httpx.MockTransport(handler),
    ) as collector:
        assert await collector.poll_once() == []
        assert await collector.poll_once() == []

    assert calls == 2
    for variant in (password, quote(password, safe=""), quote_plus(password)):
        assert variant not in caplog.text
    assert "HTTP 500 Internal Server Error" in caplog.text
    assert "auth=***" in caplog.text


async def test_dns_collector_cold_start_ignores_stale_history_and_persists_cursor() -> None:
    """Ignore queries older than `poll_interval_sec` on cold start and persist cursor state."""
    now = 1_700_000_500.0
    saved_cursors: list[float] = []

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "queries": [
                    {
                        "time": now - 3600.0,
                        "type": "A",
                        "domain": "old-dhcp-lease.evil.onion",
                        "client": "192.168.1.60",
                        "status": "FORWARDED",
                    },
                    {
                        "time": now - 10.0,
                        "type": "A",
                        "domain": "recent.vendor.com",
                        "client": "192.168.1.60",
                        "status": "FORWARDED",
                    },
                ]
            },
        )

    async def persist_cursor(ts: float) -> None:
        saved_cursors.append(ts)

    cfg = DnsConfig(enabled=True, provider="pihole", poll_interval_sec=60)
    async with DnsLogCollector(
        cfg,
        transport=httpx.MockTransport(handler),
        on_cursor_advanced=persist_cursor,
        clock=lambda: now,
    ) as collector:
        fresh = await collector.poll_once()
        assert [entry.domain for entry in fresh] == ["recent.vendor.com"]
        assert saved_cursors == [now - 10.0]

    # Restarting immediately with the persisted cursor and boundary signatures skips the already
    # processed query at that exact timestamp.
    async with DnsLogCollector(
        cfg,
        transport=httpx.MockTransport(handler),
        initial_cursor_ts=saved_cursors[-1],
        initial_seen_at_cursor=collector.seen_at_cursor,
        clock=lambda: now + 5.0,
    ) as restarted:
        assert await restarted.poll_once() == []


async def test_dns_new_domain_alerts_are_grouped_and_cooldown_bounded(tmp_path: Path) -> None:
    """Coalesce a burst of unseen benign domains into one cooldown-gated `WARNING` alert."""
    config = AppConfig(
        dns=DnsConfig(enabled=True, learning_period_hours=1.0),
        devices=[
            DeviceConfig(
                mac="aa:bb:cc:dd:ee:20",
                slug="smart_tv",
                name="Smart TV",
                role="iot",
            )
        ],
    )
    targets = [IotScanTarget(mac="aa:bb:cc:dd:ee:20", ip="192.168.1.60", slug="smart_tv")]
    async with DeviceRepository(tmp_path / "dns_group.db") as repo:
        monitor = SecurityMonitor(
            config,
            repository=repo,
            iot_targets_provider=lambda: targets,
            alert_cooldown_sec=60.0,
        )
        await monitor.initialize()

        # Initial learning query seeds the baseline timestamp.
        assert (
            await monitor.inspect_dns_queries(
                [DnsQueryEntry(timestamp=1000.0, client_ip="192.168.1.60", domain="ntp.org")]
            )
            == []
        )

        # Past `learning_period_hours`, 3 unseen domains in one batch coalesce into 1 alert.
        after = 1000.0 + 3700.0
        alerts = await monitor.inspect_dns_queries(
            [
                DnsQueryEntry(timestamp=after, client_ip="192.168.1.60", domain="cdn1.tv.example"),
                DnsQueryEntry(
                    timestamp=after + 1.0, client_ip="192.168.1.60", domain="cdn2.tv.example"
                ),
                DnsQueryEntry(
                    timestamp=after + 2.0, client_ip="192.168.1.60", domain="cdn3.tv.example"
                ),
            ]
        )
        assert len(alerts) == 1
        assert alerts[0].severity == "WARNING"
        assert alerts[0].details["domain"] == "cdn1.tv.example"
        assert alerts[0].details["domains"] == [
            "cdn1.tv.example",
            "cdn2.tv.example",
            "cdn3.tv.example",
        ]

        # Another unseen benign domain inside the cooldown still joins the baseline silently.
        suppressed = await monitor.inspect_dns_queries(
            [
                DnsQueryEntry(
                    timestamp=after + 10.0,
                    client_ip="192.168.1.60",
                    domain="cdn4.tv.example",
                )
            ]
        )
        assert suppressed == []
        _started, known = await repo.get_iot_dns_baseline("aa:bb:cc:dd:ee:20")
        assert {"cdn1.tv.example", "cdn2.tv.example", "cdn3.tv.example", "cdn4.tv.example"} <= known

        # Once the cooldown expires, a fresh unseen domain raises a new `WARNING`.
        resumed = await monitor.inspect_dns_queries(
            [
                DnsQueryEntry(
                    timestamp=after + 70.0,
                    client_ip="192.168.1.60",
                    domain="cdn5.tv.example",
                )
            ]
        )
        assert len(resumed) == 1
        assert resumed[0].details["domain"] == "cdn5.tv.example"


async def test_dns_alert_cooldowns_use_monotonic_clock_and_are_pruned() -> None:
    """Stamp DNS batches with monotonic time so `prune_stale_state` evicts expired DNS cooldowns."""
    wall_now = 1_798_000_000.0
    mono_now = 200.0

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "queries": [
                    {
                        "time": wall_now,
                        "type": "A",
                        "domain": "c2.exfil.onion",
                        "client": {"ip": "192.168.1.60"},
                        "status": "FORWARDED",
                    }
                ]
            },
        )

    config = AppConfig(
        dns=DnsConfig(enabled=True, provider="pihole", poll_interval_sec=60),
        devices=[
            DeviceConfig(mac="aa:bb:cc:dd:ee:20", slug="cam_living", name="Camera", role="iot")
        ],
    )
    targets = [IotScanTarget(mac="aa:bb:cc:dd:ee:20", ip="192.168.1.60", slug="cam_living")]
    monitor = SecurityMonitor(
        config,
        iot_targets_provider=lambda: targets,
        alert_cooldown_sec=60.0,
        clock=lambda: wall_now,
        monotonic_clock=lambda: mono_now,
    )

    async with DnsLogCollector(
        config.dns,
        on_queries=monitor.inspect_dns_queries,
        transport=httpx.MockTransport(handler),
        initial_cursor_ts=0.0,
        clock=lambda: wall_now,
        monotonic_clock=lambda: mono_now,
    ) as collector:
        entries = await collector.poll_once()
        assert len(entries) == 1
        assert entries[0].monotonic_ts == mono_now

    assert ("DNS_ANOMALY", "aa:bb:cc:dd:ee:20:c2.exfil.onion") in monitor._last_alert_at
    # Advancing the monotonic clock past `alert_cooldown_sec` evicts the DNS entry cleanly even
    # though `entry.timestamp` is a billion-scale Unix epoch.
    monitor.prune_stale_state(mono_now + 61.0)
    assert monitor._last_alert_at == {}
