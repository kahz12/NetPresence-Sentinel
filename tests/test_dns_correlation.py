"""Pruebas unitarias e integración para correlación DNS (AdGuard Home y Pi-hole v6/v5)."""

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
    """Barrido suave simulado: los tests nunca envían tráfico ARP real."""
    return []


async def test_adguard_collector_parsing_auth_and_cursor_deduplication() -> None:
    """Valida Basic Auth, parseo RFC3339Nano y cursor sin duplicados en AdGuard Home."""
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

        # La segunda consulta devuelve entradas solapadas: repite un registro ya procesado en el
        # mismo instante, añade otro distinto con idéntica marca temporal y suma uno posterior,
        # ejercitando tanto el avance del cursor como el desempate en el borde temporal.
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
    """Valida autenticación /api/auth, re-autenticación ante 401 y parseo de Pi-hole v6."""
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

        # En el segundo ciclo el servidor invalida sid-1 con HTTP 401; el colector descarta la
        # sesión en caché, solicita sid-2 mediante `/api/auth` y completa la lectura en ese ciclo.
        second = await collector.poll_once()
        assert len(second) == 1
        assert second[0].domain == "host3.iot.example.com"
        assert second[0].blocked is False
        assert auth_calls == 2


async def test_pihole_v5_legacy_api_parsing() -> None:
    """Valida consulta y parseo matricial de Pi-hole v5 (/admin/api.php)."""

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
    """Valida detección de sufijos, túneles DNS y DGA sin falsos positivos en CDNs."""
    suffixes = DnsConfig().suspicious_suffixes

    # Dominios legítimos / CDN deben pasar limpios.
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
    """Valida aprendizaje 24h en SQLite, alerta WARNING por deriva y CRITICAL por exfiltración."""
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
                name="Cámara Sala",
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

        # Durante el aprendizaje los dominios benignos del IoT pasan a su línea base. Se ignoran
        # las consultas de IPs que no son IoT (el celular en .50) y los sufijos internos como
        # `.local`. Un dominio sospechoso alerta como CRITICAL aunque siga en aprendizaje.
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

        # El dominio sospechoso no entra en la línea base: si lo hiciera, dejaría de alertar.
        started_at, baseline_domains = await repo.get_iot_dns_baseline("aa:bb:cc:dd:ee:20")
        assert started_at is not None
        assert baseline_domains == {"pool.ntp.org", "mqtt.tuyaus.com"}

        # Pasadas 25 h (learning_period_hours=24): un dominio aprendido no alerta y uno nuevo
        # emite un único WARNING aunque aparezca dos veces en el mismo lote.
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
        # Un WARNING no va a Telegram: esta configuración no tiene `notify_event_types`.
        await notifier.flush()
        assert len(telegram_sent) == 1


@dataclass(frozen=True, slots=True)
class _DnsFakeMsg:
    """Mensaje MQTT mínimo compatible con el iterador entrante de `MqttBridge`."""

    topic: str
    payload: bytes | str
    retain: bool = False


class _DnsTestMqttClient:
    """Doble MQTT con colas de sincronización para pruebas integrales sin esperas arbitrarias."""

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
    """Genera configuración YAML con correlación DNS habilitada para prueba integral del demonio."""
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
                "    name: 'Cámara Sala'",
                "    role: 'iot'",
            ]
        ),
        encoding="utf-8",
    )
    return cfg_path


async def test_run_daemon_dns_correlation_end_to_end(dns_daemon_config_file: Path) -> None:
    """Verifica el flujo completo: ARP activa un IoT, AdGuard correlaciona y dispara alertas."""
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

    # En el primer arranque con la base vacía se registra la cámara vía ARP. Durante el segundo
    # arranque se restaura su IP desde SQLite y llega una consulta DNS nueva (posterior al cursor
    # persistido del primer arranque), que se correlaciona con ella y dispara MQTT + Telegram.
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

    # Primer arranque con la base de datos vacía: el ARP inyectado registra la cámara como
    # `online` con la IP 192.168.1.60 en SQLite. El collector DNS consulta AdGuard nada más
    # arrancar, normalmente antes de conocer esa IP, así que este arranque no comprueba la alerta.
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

    # Segundo arranque: la cámara se restaura desde SQLite con su IP, así que la primera consulta
    # a AdGuard ya se correlaciona con ella. Reiniciar es más rápido y determinista que esperar al
    # siguiente sondeo (poll_interval_sec=5), y además ejercita la parada limpia del demonio.
    stop_event.set()
    await asyncio.wait_for(daemon_task, timeout=1.0)

    # Nueva consulta 1 s después: supera el cursor persistido en el primer arranque.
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
    """La contraseña de Pi-hole v5 viaja en la URL (`auth=`) y nunca debe llegar a los logs.

    Se ejercitan los dos caminos que podrían filtrarla: una respuesta HTTP 500 y un fallo de
    transporte cuya excepción incluye la URL completa, tanto literal como codificada para URL.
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
        # Fallo de transporte cuya excepción incluye la URL completa con la contraseña codificada.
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
    """En arranque en frío ignora consultas previas a `poll_interval_sec` y persiste el cursor."""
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

    # Al reiniciar inmediatamente con el cursor y las firmas guardadas, la consulta ya procesada
    # en ese mismo instante no se reproduce.
    async with DnsLogCollector(
        cfg,
        transport=httpx.MockTransport(handler),
        initial_cursor_ts=saved_cursors[-1],
        initial_seen_at_cursor=collector.seen_at_cursor,
        clock=lambda: now + 5.0,
    ) as restarted:
        assert await restarted.poll_once() == []


async def test_dns_new_domain_alerts_are_grouped_and_cooldown_bounded(tmp_path: Path) -> None:
    """Una ráfaga de dominios benignos inéditos genera una sola alerta agrupada con cooldown."""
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

        # Aprendizaje inicial.
        assert (
            await monitor.inspect_dns_queries(
                [DnsQueryEntry(timestamp=1000.0, client_ip="192.168.1.60", domain="ntp.org")]
            )
            == []
        )

        # Tras vencer `learning_period_hours`, 3 dominios nuevos en un mismo lote se agrupan en 1.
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

        # Dentro del cooldown otro dominio benigno se incorpora a la línea base sin generar ruido.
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

        # Pasado el cooldown vuelve a alertar ante otro dominio inédito.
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
