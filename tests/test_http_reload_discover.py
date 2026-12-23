"""Unit and integration tests for CLI `--discover`, hot-reload (`SIGHUP`), and `LocalHttpServer`."""

import asyncio
import logging
import os
import signal
import socket
from collections.abc import AsyncIterator, Callable, Sequence
from pathlib import Path
from types import TracebackType
from typing import Any, Self

import aiomqtt
import httpx
import pytest
import yaml

from netpresence.bridge.mqtt_client import MqttClientProtocol, MqttMessageProtocol
from netpresence.config import AppConfig, DeviceConfig, HttpConfig, MqttConfig, NetworkConfig
from netpresence.discover import (
    DiscoveredHost,
    active_discover_hosts,
    format_discover_yaml,
)
from netpresence.http_server import HttpCallbacks, LocalHttpServer
from netpresence.main import cli, find_restart_required_changes, run_daemon
from netpresence.models import PresenceState
from netpresence.storage.repository import DeviceRepository


class _FakeMqttClient:
    """Minimal MQTT client double capturing published envelopes for hot-reload tests."""

    def __init__(self, will: aiomqtt.Will) -> None:
        self.will = will
        self.published: list[tuple[str, str | bytes | None, int, bool]] = []
        self.online_published: asyncio.Queue[int] = asyncio.Queue()
        self._incoming: asyncio.Queue[MqttMessageProtocol] = asyncio.Queue()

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
    def messages(self) -> AsyncIterator[MqttMessageProtocol]:
        return self._iter_messages()

    async def _iter_messages(self) -> AsyncIterator[MqttMessageProtocol]:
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
        if topic.endswith("/status") and payload == "online":
            self.online_published.put_nowait(len(self.published))


def _pick_free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_discover_yaml_format_is_valid_config_and_deduplicates_slugs() -> None:
    """Emit paste-ready YAML whose entries pass Pydantic `DeviceConfig` validation cleanly."""
    hosts = [
        DiscoveredHost(
            mac="02:aa:bb:cc:dd:01",
            ip="192.168.1.90",
            ipv6="2001:db8::90",
            vendor="Apple",
            hostname="Alex's iPhone",
            device_model="Apple iPhone (iPhone15,2)",
            os_hint="iOS",
            mdns_services=("_airplay._tcp", "_companion-link._tcp"),
            is_randomized=True,
            last_seen=1_700_000_100.0,
        ),
        DiscoveredHost(
            mac="aa:bb:cc:dd:ee:77",
            ip="192.168.1.91",
            vendor="Espressif",
            hostname="Alex's iPhone",
            device_model="ESPHome Device",
            os_hint="ESPHome",
            mdns_services=("_esphomelib._tcp",),
            is_randomized=False,
            last_seen=1_700_000_050.0,
        ),
    ]
    yaml_text = format_discover_yaml(hosts, existing_slugs={"alex_s_iphone"})
    parsed = yaml.safe_load(yaml_text)
    assert isinstance(parsed, dict)
    validated = AppConfig.model_validate(parsed)
    assert len(validated.devices) == 2
    assert validated.devices[0].slug == "alex_s_iphone_2"
    assert validated.devices[0].role == "person"
    assert validated.devices[1].slug == "alex_s_iphone_3"
    assert validated.devices[1].role == "iot"

    assert format_discover_yaml([]) == "# No unknown devices discovered yet."


@pytest.mark.usefixtures("restore_http_loggers")
def test_cli_discover_reads_untrusted_devices_from_sqlite(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Run `netpresence --discover` in read-only mode, excluding configured devices and gateway."""
    db_path = tmp_path / "discover.db"
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(
        "\n".join(
            [
                "network:",
                "  gateway_ip: '192.168.1.1'",
                "  gateway_mac: 'aa:bb:cc:dd:ee:01'",
                "storage:",
                f"  db_path: '{db_path.as_posix()}'",
                "devices:",
                "  - mac: 'aa:bb:cc:dd:ee:10'",
                "    slug: 'known_phone'",
                "    name: 'Known Phone'",
                "    role: 'person'",
            ]
        ),
        encoding="utf-8",
    )

    async def seed() -> None:
        async with DeviceRepository(db_path) as repo:
            await repo.upsert_device(
                mac="aa:bb:cc:dd:ee:01",
                timestamp=1_700_000_000.0,
                role="untrusted",
                last_ip="192.168.1.1",
                state=PresenceState.HOME,
            )
            await repo.upsert_device(
                mac="aa:bb:cc:dd:ee:10",
                timestamp=1_700_000_001.0,
                slug="known_phone",
                name="Known Phone",
                role="person",
                last_ip="192.168.1.50",
                state=PresenceState.HOME,
            )
            await repo.upsert_device(
                mac="aa:bb:cc:dd:ee:88",
                timestamp=1_700_000_002.0,
                role="untrusted",
                vendor="Espressif",
                last_ip="192.168.1.88",
                device_model="ESPHome Device",
                os_hint="ESPHome",
                mdns_services=("_esphomelib._tcp",),
                state=PresenceState.HOME,
            )

    asyncio.run(seed())
    cli(["--config", str(cfg_path), "--discover"])
    out = capsys.readouterr().out
    parsed = yaml.safe_load(out)
    assert len(parsed["devices"]) == 1
    assert parsed["devices"][0]["mac"] == "aa:bb:cc:dd:ee:88"
    assert parsed["devices"][0]["role"] == "iot"


async def test_active_discover_merges_arp_mdns_and_excludes_configured(tmp_path: Path) -> None:
    """Merge active ARP sweep and mDNS probe results without requiring an existing database."""
    config = AppConfig(
        network=NetworkConfig(
            subnet="192.168.50.0/29",
            gateway_ip="192.168.50.1",
            gateway_mac="aa:bb:cc:dd:ee:01",
        ),
        storage={"db_path": tmp_path / "does_not_exist.db"},  # type: ignore[arg-type]
        devices=[
            DeviceConfig(mac="aa:bb:cc:dd:ee:10", slug="mine", name="Mine", role="person"),
        ],
    )

    async def fake_sweep(_ips: Sequence[str]) -> list[tuple[str, str]]:
        return [
            ("192.168.50.1", "aa:bb:cc:dd:ee:01"),
            ("192.168.50.2", "aa:bb:cc:dd:ee:10"),
            ("192.168.50.4", "02:aa:bb:cc:dd:44"),
        ]

    def fake_mdns(_iface: str, _sec: float) -> list[tuple[str, dict[str, object]]]:
        return [
            (
                "02:aa:bb:cc:dd:44",
                {
                    "hostname": "guest-iphone",
                    "device_model": "Apple iPhone (iPhone15,2)",
                    "os_hint": "iOS",
                    "mdns_services": ("_airplay._tcp",),
                },
            )
        ]

    hosts = await active_discover_hosts(
        config,
        mdns_listen_sec=0.01,
        sweep_transport=fake_sweep,
        mdns_probe=fake_mdns,
    )
    assert len(hosts) == 1
    assert hosts[0].mac == "02:aa:bb:cc:dd:44"
    assert hosts[0].ip == "192.168.50.4"
    assert hosts[0].hostname == "guest-iphone"
    assert hosts[0].device_model == "Apple iPhone (iPhone15,2)"
    assert hosts[0].mdns_services == ("_airplay._tcp",)


async def test_local_http_server_endpoints_auth_metrics_and_hardening() -> None:
    """Exercise `/`, `/healthz`, `/metrics`, `/api/*`, Bearer auth, and error handling over TCP."""
    bpf_ok = True
    cleared = 0
    reload_result = (True, "Reloaded configuration (1 devices)")

    async def on_clear() -> None:
        nonlocal cleared
        cleared += 1

    async def on_sweep() -> int:
        return 4

    async def on_reload() -> tuple[bool, str]:
        return reload_result

    async def on_reset(target: str) -> tuple[int, int]:
        if target == "bad":
            raise ValueError("Invalid MAC address")
        return (3, 2)

    async def get_events(limit: int) -> list[dict[str, Any]]:
        return [{"id": 1, "timestamp": 100.0, "mac": "aa:bb:cc:dd:ee:10", "event_type": "TEST"}][
            :limit
        ]

    callbacks = HttpCallbacks(
        get_health=lambda: {
            "bpf_capturing": bpf_ok,
            "mqtt_connected": True,
            "uptime_sec": 42.5,
            "devices_online": 2,
            "metrics": {
                "online_total": 2,
                "persons_home": 1,
                "iot_online": 1,
                "infra_online": 0,
                "untrusted_online": 0,
            },
            "alert_counts": {("IP_SPOOF", "CRITICAL"): 1},
            "mqtt_dropped_total": 3,
        },
        get_status=lambda: {"devices": [], "bpf_capturing": bpf_ok},
        get_events=get_events,
        get_discover=lambda: {"count": 0, "devices": [], "yaml": "# None"},
        on_clear_alert=on_clear,
        on_sweep=on_sweep,
        on_reload=on_reload,
        on_reset_baseline=on_reset,
    )

    # A loopback server without `auth_token` serves read-only GET endpoints, but refuses every
    # operational POST with 403 because there is no credential to authorize it against.
    port_no_auth = _pick_free_tcp_port()
    srv_no_auth = LocalHttpServer(
        HttpConfig(enabled=True, host="127.0.0.1", port=port_no_auth, auth_token=""),
        callbacks,
    )
    await srv_no_auth.start()
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port_no_auth}") as client:
            root = await client.get("/")
            assert root.status_code == 200
            assert "NetPresence Sentinel" in root.text
            assert "default-src 'none'" in root.headers["content-security-policy"]
            assert root.headers["x-frame-options"] == "DENY"

            hz = await client.get("/healthz")
            assert hz.status_code == 200
            assert hz.json()["bpf_capturing"] is True

            bpf_ok = False
            hz_down = await client.get("/healthz")
            assert hz_down.status_code == 503
            assert hz_down.json()["status"] == "degraded"
            bpf_ok = True

            prom = await client.get("/metrics")
            assert prom.status_code == 200
            assert 'netpresence_devices_online{role="person"} 1' in prom.text
            assert 'netpresence_alerts_emitted_total{type="IP_SPOOF",severity="CRITICAL"} 1' in (
                prom.text
            )
            assert "netpresence_mqtt_dropped_total 3" in prom.text

            post_forbidden = await client.post("/api/clear-alert")
            assert post_forbidden.status_code == 403

            bad_method = await client.delete("/api/status")
            assert bad_method.status_code == 405
    finally:
        await srv_no_auth.stop()

    # Once `auth_token` is set, `/metrics`, `/api/*`, and every POST require a matching Bearer
    # token.
    port_auth = _pick_free_tcp_port()
    srv_auth = LocalHttpServer(
        HttpConfig(enabled=True, host="127.0.0.1", port=port_auth, auth_token="secret-token-123"),
        callbacks,
    )
    await srv_auth.start()
    try:
        auth_headers = {"Authorization": "Bearer secret-token-123"}
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port_auth}") as client:
            assert (await client.get("/metrics")).status_code == 401
            assert (await client.get("/api/status")).status_code == 401
            assert (await client.post("/api/clear-alert")).status_code == 401
            assert (
                await client.post(
                    "/api/clear-alert",
                    headers={"Authorization": "Bearer wrong-token"},
                )
            ).status_code == 401

            assert (await client.get("/api/status", headers=auth_headers)).status_code == 200
            ev_res = await client.get("/api/events?limit=5", headers=auth_headers)
            assert ev_res.status_code == 200
            assert len(ev_res.json()["events"]) == 1

            clear_res = await client.post("/api/clear-alert", headers=auth_headers)
            assert clear_res.status_code == 200
            assert cleared == 1

            sweep_res = await client.post("/api/sweep", headers=auth_headers)
            assert sweep_res.status_code == 200
            assert sweep_res.json()["responders"] == 4

            reset_bad = await client.post("/api/reset-baseline", headers=auth_headers, json={})
            assert reset_bad.status_code == 400
            reset_ok = await client.post(
                "/api/reset-baseline",
                headers=auth_headers,
                json={"target": "cam_living"},
            )
            assert reset_ok.status_code == 200
            assert reset_ok.json() == {"dns_deleted": 2, "ok": True, "ports_deleted": 3}

            reload_ok = await client.post("/api/reload", headers=auth_headers)
            assert reload_ok.status_code == 200

            reload_result = (False, "Invalid YAML")
            reload_err = await client.post("/api/reload", headers=auth_headers)
            assert reload_err.status_code == 422

            # Bodies above the server's size limit are rejected with 413 Payload Too Large.
            too_big = await client.post(
                "/api/reset-baseline",
                headers=auth_headers,
                content=b"x" * 70_000,
            )
            assert too_big.status_code == 413
    finally:
        await srv_auth.stop()


async def test_run_daemon_sighup_and_http_hot_reload_end_to_end(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Verify SIGHUP and HTTP hot-reload apply live changes and reject invalid edits safely."""
    db_path = tmp_path / "reload.db"
    cfg_path = tmp_path / "config.yaml"
    http_port = _pick_free_tcp_port()

    def write_cfg(
        *,
        devices_yaml: list[str],
        interface: str = "eth0",
        token: str = "tok-v1",
    ) -> None:
        cfg_path.write_text(
            "\n".join(
                [
                    "network:",
                    f"  interface: '{interface}'",
                    "presence:",
                    "  sweep_enabled: false",
                    "storage:",
                    f"  db_path: '{db_path.as_posix()}'",
                    "mqtt:",
                    "  host: '127.0.0.1'",
                    "  reconnect_initial_sec: 0.01",
                    "  reconnect_max_sec: 0.02",
                    "http:",
                    "  enabled: true",
                    "  host: '127.0.0.1'",
                    f"  port: {http_port}",
                    f"  auth_token: '{token}'",
                    "security:",
                    "  port_drift_enabled: false",
                    "devices:",
                    *devices_yaml,
                ]
            ),
            encoding="utf-8",
        )

    write_cfg(
        devices_yaml=[
            "  - mac: 'aa:bb:cc:dd:ee:10'",
            "    slug: 'phone_one'",
            "    name: 'Phone One'",
            "    role: 'person'",
        ]
    )

    created: asyncio.Queue[_FakeMqttClient] = asyncio.Queue()

    class _FakeSniffer:
        def __init__(
            self,
            _on_packet: Callable[[Any], None],
            on_started: Callable[[], None],
        ) -> None:
            self._on_started = on_started
            self.running = False
            self.exception: Exception | None = None

        def start(self) -> None:
            self.running = True
            self._on_started()

        def stop(self, join: bool = True) -> None:
            self.running = False

    def make_client(_cfg: MqttConfig, will: aiomqtt.Will) -> MqttClientProtocol:
        cli_inst = _FakeMqttClient(will)
        created.put_nowait(cli_inst)
        return cli_inst

    async def no_sweep(_ips: Sequence[str]) -> list[tuple[str, str]]:
        return []

    http_ready = asyncio.Event()
    stop_event = asyncio.Event()
    daemon_task = asyncio.create_task(
        run_daemon(
            cfg_path,
            stop_event=stop_event,
            client_factory=make_client,
            sniffer_factory=lambda _c, cb, st: _FakeSniffer(cb, st),
            sweep_transport=no_sweep,
            on_http_started=lambda _port: http_ready.set(),
        )
    )

    try:
        client = await asyncio.wait_for(created.get(), timeout=1.0)
        await asyncio.wait_for(client.online_published.get(), timeout=1.0)
        await asyncio.wait_for(http_ready.wait(), timeout=1.0)

        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{http_port}") as http_client:
            # Before any reload, the API reflects the device declared in the original file.
            st1 = await http_client.get("/api/status", headers={"Authorization": "Bearer tok-v1"})
            assert st1.status_code == 200
            assert [d["slug"] for d in st1.json()["devices"]] == ["phone_one"]

            # A malformed edit makes the HTTP reload return 422 without echoing file contents; the
            # active configuration stays in effect.
            cfg_path.write_text("mqtt:\n  password: 'SECRET_BAD\n", encoding="utf-8")
            bad = await http_client.post("/api/reload", headers={"Authorization": "Bearer tok-v1"})
            assert bad.status_code == 422
            assert "SECRET_BAD" not in bad.text

            # A valid edit applied through SIGHUP swaps the device and rotates the HTTP token live.
            # It also changes `network.interface`, which only takes effect after a restart.
            write_cfg(
                devices_yaml=[
                    "  - mac: 'aa:bb:cc:dd:ee:20'",
                    "    slug: 'cam_new'",
                    "    name: 'New Camera'",
                    "    role: 'iot'",
                ],
                interface="wlan0",
                token="tok-v2",
            )
            with caplog.at_level(logging.WARNING, logger="netpresence.main"):
                os.kill(os.getpid(), signal.SIGHUP)
                # Poll `/api/status` with the new token until reload completes.
                reloaded_status: dict[str, Any] | None = None
                for _ in range(50):
                    res = await http_client.get(
                        "/api/status",
                        headers={"Authorization": "Bearer tok-v2"},
                    )
                    if res.status_code == 200:
                        reloaded_status = res.json()
                        break
                    await asyncio.sleep(0.02)

            assert reloaded_status is not None
            slugs = [d["slug"] for d in reloaded_status["devices"] if d["slug"] is not None]
            assert slugs == ["cam_new"]
            # The operator is warned that `network.interface` needs a restart to take effect.
            assert any("network.interface" in rec.message for rec in caplog.records)
            # MQTT discovery published `cam_new` and cleared retired `phone_one` live.
            published_pairs = [(t, p) for t, p, _q, _r in client.published]
            assert (
                "homeassistant/device_tracker/netpresence_phone_one/config",
                "",
            ) in published_pairs
            assert any(
                t == "homeassistant/binary_sensor/netpresence_cam_new/config" and bool(p)
                for t, p in published_pairs
            )
    finally:
        stop_event.set()
        await asyncio.wait_for(daemon_task, timeout=2.0)


def test_find_restart_required_changes() -> None:
    """Identify exactly the transport/storage settings that cannot be hot-reloaded."""
    old = AppConfig()
    same_transport = AppConfig(
        devices=[DeviceConfig(mac="aa:bb:cc:dd:ee:10", slug="p", name="P", role="person")]
    )
    assert find_restart_required_changes(old, same_transport) == []

    changed = AppConfig(
        network=NetworkConfig(interface="wlan0"),
        mqtt=MqttConfig(host="10.0.0.5"),
    )
    assert find_restart_required_changes(old, changed) == ["network.interface", "mqtt.host"]
