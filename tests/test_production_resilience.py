"""Pruebas de resiliencia 24/7: cortes de energía, reinicios de Mosquitto y despliegue seguro."""

import asyncio
import configparser
import json
import re
import shutil
import subprocess
from collections.abc import AsyncIterator, Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Any, Self

import aiomqtt
import aiosqlite
import pytest
import yaml
from scapy.layers.l2 import ARP, Ether

from netpresence.bridge.mqtt_client import MqttBridge, MqttClientProtocol
from netpresence.config import (
    AppConfig,
    DeviceConfig,
    MqttConfig,
    NetworkConfig,
    StorageConfig,
)
from netpresence.core.security import SecurityMonitor
from netpresence.core.state_engine import StateEngine
from netpresence.ingestor.prober import ActiveProber
from netpresence.ingestor.sniffer import PacketSniffer, SnifferBackendProtocol
from netpresence.main import run_daemon
from netpresence.models import NetworkEvent, PresenceState, SecurityAlert, StateTransition
from netpresence.storage.repository import DeviceRepository


async def _no_sweep(_ips: Sequence[str]) -> list[tuple[str, str]]:
    """Barrido suave simulado: los tests nunca envían tráfico ARP real."""
    return []


@dataclass(frozen=True, slots=True)
class _FakeMsg:
    """Mensaje MQTT simulado para inyectar entradas en el iterador del cliente de prueba."""

    topic: str
    payload: bytes | str
    retain: bool = False


class _ResilienceMqttClient:
    """Cliente MQTT simulado para validar múltiples caídas de Mosquitto y cold boots."""

    def __init__(self, will: aiomqtt.Will, *, fail_connect: bool = False) -> None:
        self.will = will
        self.fail_connect = fail_connect
        self.published: list[tuple[str, str | bytes | None, int, bool]] = []
        self.online_published: asyncio.Queue[int] = asyncio.Queue()
        self.topic_published: asyncio.Queue[tuple[str, str | bytes | None]] = asyncio.Queue()
        self._incoming: asyncio.Queue[_FakeMsg | BaseException] = asyncio.Queue()

    async def __aenter__(self) -> Self:
        if self.fail_connect:
            raise aiomqtt.MqttError("Mosquitto reiniciando")
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        return None

    @property
    def messages(self) -> AsyncIterator[_FakeMsg]:
        return self._iter_messages()

    async def _iter_messages(self) -> AsyncIterator[_FakeMsg]:
        while True:
            item = await self._incoming.get()
            if isinstance(item, BaseException):
                raise item
            yield item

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

    def crash_broker(self) -> None:
        self._incoming.put_nowait(aiomqtt.MqttError("Broker connection reset"))


class _FlappingSnifferBackend:
    """Backend Scapy simulado capaz de emular caídas de enlace (interface flap)."""

    def __init__(
        self,
        on_packet: Callable[[Any], None],
        on_started: Callable[[], None],
        *,
        fail_start: bool = False,
    ) -> None:
        self._on_packet = on_packet
        self._on_started = on_started
        self.running = False
        self.exception: Exception | None = OSError("Network is down") if fail_start else None

    def start(self) -> None:
        if self.exception is not None:
            self._on_started()
            return
        self.running = True
        self._on_started()

    def stop(self, join: bool = True) -> None:
        self.running = False

    def drop_link(self) -> None:
        """Simula cierre del socket raw por caída del enlace físico."""
        self.running = False

    def inject(self, packet: Any) -> None:
        self._on_packet(packet)


@pytest.fixture
def powercut_config_file(tmp_path: Path) -> Path:
    """Genera configuración temporal persistente para pruebas de corte de energía."""
    config_file = tmp_path / "powercut.yaml"
    db_file = tmp_path / "powercut.db"
    config_file.write_text(
        "\n".join(
            [
                "network:",
                "  gateway_ip: '192.168.1.1'",
                "  gateway_mac: 'aa:bb:cc:dd:ee:01'",
                "presence:",
                "  inactivity_threshold_sec: 60",
                "  probe_interval_sec: 1",
                "  default_grace_period_sec: 240",
                "  iot_grace_period_sec: 90",
                "storage:",
                f"  db_path: '{db_file.as_posix()}'",
                "  retention_days: 30",
                "mqtt:",
                "  host: '127.0.0.1'",
                "  port: 1883",
                "  reconnect_initial_sec: 0.01",
                "  reconnect_max_sec: 0.02",
                "security:",
                "  detect_unknown_macs: true",
                "  port_drift_enabled: false",
                "devices:",
                "  - mac: 'aa:bb:cc:dd:ee:10'",
                "    slug: 'phone_primary'",
                "    name: 'Teléfono Principal'",
                "    role: 'person'",
                "  - mac: 'aa:bb:cc:dd:ee:20'",
                "    slug: 'cam_living'",
                "    name: 'Cámara Sala'",
                "    role: 'iot'",
            ]
        ),
        encoding="utf-8",
    )
    return config_file


async def test_power_cut_recovery_and_mosquitto_cold_boot_resync(
    powercut_config_file: Path,
    tmp_path: Path,
) -> None:
    """Valida recuperación tras corte eléctrico y broker vacío sin duplicar alertas."""
    # Primer arranque, antes del corte de luz.
    run1_clients: asyncio.Queue[_ResilienceMqttClient] = asyncio.Queue()
    run1_sniffers: list[_FlappingSnifferBackend] = []

    def factory1(_cfg: MqttConfig, will: aiomqtt.Will) -> MqttClientProtocol:
        client = _ResilienceMqttClient(will)
        run1_clients.put_nowait(client)
        return client

    def sniffer_factory1(
        _cfg: NetworkConfig,
        on_packet: Callable[[Any], None],
        on_started: Callable[[], None],
    ) -> SnifferBackendProtocol:
        backend = _FlappingSnifferBackend(on_packet, on_started)
        run1_sniffers.append(backend)
        return backend

    async def noop_probe(_ip: str, _mac: str) -> bool:
        return False

    stop1 = asyncio.Event()
    task1 = asyncio.create_task(
        run_daemon(
            powercut_config_file,
            stop_event=stop1,
            client_factory=factory1,
            sniffer_factory=sniffer_factory1,
            probe_transport=noop_probe,
            sweep_transport=_no_sweep,
        )
    )
    client1 = await asyncio.wait_for(run1_clients.get(), timeout=1.0)
    await asyncio.wait_for(client1.online_published.get(), timeout=1.0)

    # El teléfono llega a casa y se conecta un invitado; la cámara sigue AWAY.
    run1_sniffers[0].inject(
        Ether(src="aa:bb:cc:dd:ee:10", dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=1, hwsrc="aa:bb:cc:dd:ee:10", psrc="192.168.1.50", pdst="192.168.1.1")
    )
    run1_sniffers[0].inject(
        Ether(src="02:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=1, hwsrc="02:11:22:33:44:55", psrc="192.168.1.90", pdst="192.168.1.1")
    )

    seen_home = False
    seen_alert = False
    while not (seen_home and seen_alert):
        topic, payload = await asyncio.wait_for(client1.topic_published.get(), timeout=1.0)
        if topic == "netpresence/presence/phone_primary" and payload == "home":
            seen_home = True
        if topic == "netpresence/security/alert/state" and payload == "ON":
            seen_alert = True

    stop1.set()
    await asyncio.wait_for(task1, timeout=1.0)

    # Simula el tiempo sin luz envejeciendo el last_seen del teléfono directamente en SQLite: al
    # volver, su último paquete queda muy por detrás de inactivity_threshold_sec.
    async with aiosqlite.connect(tmp_path / "powercut.db") as conn:
        await conn.execute(
            "UPDATE devices SET last_seen = 100.0 WHERE mac = ?",
            ("aa:bb:cc:dd:ee:10",),
        )
        await conn.commit()

    # Vuelve la luz: el demonio arranca con un Mosquitto recién iniciado, sin mensajes retenidos,
    # y con el prober activo.
    run2_clients: asyncio.Queue[_ResilienceMqttClient] = asyncio.Queue()
    run2_sniffers: list[_FlappingSnifferBackend] = []
    probed_after_boot: asyncio.Queue[tuple[str, str]] = asyncio.Queue()

    def factory2(_cfg: MqttConfig, will: aiomqtt.Will) -> MqttClientProtocol:
        client = _ResilienceMqttClient(will)
        run2_clients.put_nowait(client)
        return client

    def sniffer_factory2(
        _cfg: NetworkConfig,
        on_packet: Callable[[Any], None],
        on_started: Callable[[], None],
    ) -> SnifferBackendProtocol:
        backend = _FlappingSnifferBackend(on_packet, on_started)
        run2_sniffers.append(backend)
        return backend

    async def wake_phone_probe(ip: str, mac: str) -> bool:
        probed_after_boot.put_nowait((ip, mac))
        return mac == "aa:bb:cc:dd:ee:10"

    stop2 = asyncio.Event()
    task2 = asyncio.create_task(
        run_daemon(
            powercut_config_file,
            stop_event=stop2,
            client_factory=factory2,
            sniffer_factory=sniffer_factory2,
            probe_transport=wake_phone_probe,
            sweep_transport=_no_sweep,
        )
    )

    client2 = await asyncio.wait_for(run2_clients.get(), timeout=1.0)
    await asyncio.wait_for(client2.online_published.get(), timeout=1.0)

    # El broker vacío recibe el estado restaurado de todos los dispositivos configurados. El
    # teléfono sigue `home`: se restaura en GRACE, que Home Assistant no distingue de HOME.
    published_map = {topic: payload for topic, payload, _qos, _retain in client2.published}
    assert published_map["netpresence/presence/phone_primary"] == "home"
    assert published_map["netpresence/iot/cam_living/state"] == "offline"
    assert published_map["netpresence/security/alert/state"] == "OFF"
    assert published_map["netpresence/status"] == "online"

    # Al estar en GRACE, el prober sondea al teléfono en cuanto arranca para confirmar si sigue.
    probed_ip, probed_mac = await asyncio.wait_for(probed_after_boot.get(), timeout=1.0)
    assert (probed_ip, probed_mac) == ("192.168.1.50", "aa:bb:cc:dd:ee:10")

    # El invitado ya quedó registrado en SQLite antes del corte: reaparecer no repite NEW_DEVICE.
    run2_sniffers[0].inject(
        Ether(src="02:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=1, hwsrc="02:11:22:33:44:55", psrc="192.168.1.90", pdst="192.168.1.1")
    )
    await asyncio.sleep(0.05)
    assert all(
        not (topic == "netpresence/security/alert/state" and payload == "ON")
        for topic, payload, _qos, _retain in client2.published
    )

    stop2.set()
    await asyncio.wait_for(task2, timeout=1.0)


async def test_mosquitto_multiple_restarts_under_live_traffic() -> None:
    """Valida reconexión tras 3 reinicios consecutivos de Mosquitto sin perder estado."""
    created: asyncio.Queue[_ResilienceMqttClient] = asyncio.Queue()
    attempt = 0

    def factory(_cfg: MqttConfig, will: aiomqtt.Will) -> MqttClientProtocol:
        nonlocal attempt
        attempt += 1
        # Los intentos de conexión 2 y 4 fallan, como si Mosquitto aún estuviera reiniciando.
        client = _ResilienceMqttClient(will, fail_connect=attempt in {2, 4})
        created.put_nowait(client)
        return client

    devices = [
        DeviceConfig(mac="aa:bb:cc:dd:ee:10", slug="phone_primary", name="Teléfono", role="person")
    ]
    bridge = MqttBridge(
        MqttConfig(reconnect_initial_sec=0.01, reconnect_max_sec=0.02),
        devices=devices,
        client_factory=factory,
    )
    stop_event = asyncio.Event()
    runner = asyncio.create_task(bridge.connect_and_run(stop_event))

    # Sesión 1: conecta correctamente y cae Mosquitto antes de publicarse la transición a HOME.
    session1 = await asyncio.wait_for(created.get(), timeout=1.0)
    await asyncio.wait_for(session1.online_published.get(), timeout=1.0)
    session1.crash_broker()

    await bridge.publish_presence(
        StateTransition(
            mac="aa:bb:cc:dd:ee:10",
            slug="phone_primary",
            role="person",
            previous_state=PresenceState.AWAY,
            new_state=PresenceState.HOME,
            timestamp=100.0,
        )
    )

    # El intento 2 falla durante el reinicio del broker; el intento 3 reconecta y resincroniza
    # el estado `home` retenido en `_latest_state_by_topic`.
    failed_attempt2 = await asyncio.wait_for(created.get(), timeout=1.0)
    assert failed_attempt2.fail_connect is True
    session2 = await asyncio.wait_for(created.get(), timeout=1.0)
    await asyncio.wait_for(session2.online_published.get(), timeout=1.0)
    session2_map = {topic: payload for topic, payload, _qos, _retain in session2.published}
    assert session2_map["netpresence/presence/phone_primary"] == "home"

    # La sesión 2 cae de nuevo y, mientras el broker no está disponible, el teléfono pasa a AWAY y
    # se registra una alerta de seguridad.
    session2.crash_broker()
    await bridge.publish_presence(
        StateTransition(
            mac="aa:bb:cc:dd:ee:10",
            slug="phone_primary",
            role="person",
            previous_state=PresenceState.GRACE,
            new_state=PresenceState.AWAY,
            timestamp=400.0,
        )
    )
    await bridge.publish_alert(
        SecurityAlert(
            severity="WARNING",
            event_type="PORT_DRIFT",
            mac="aa:bb:cc:dd:ee:20",
            ip="192.168.1.60",
            details={"new_ports": [23]},
            timestamp=401.0,
        )
    )

    # El intento 4 falla y el intento 5 reconecta sincronizando `not_home` y la alerta `ON`.
    failed_attempt4 = await asyncio.wait_for(created.get(), timeout=1.0)
    assert failed_attempt4.fail_connect is True
    session3 = await asyncio.wait_for(created.get(), timeout=1.0)
    await asyncio.wait_for(session3.online_published.get(), timeout=1.0)

    session3_map = {topic: payload for topic, payload, _qos, _retain in session3.published}
    assert session3_map["netpresence/presence/phone_primary"] == "not_home"
    assert session3_map["netpresence/security/alert/state"] == "ON"
    attrs = json.loads(str(session3_map["netpresence/security/alert/attrs"]))
    assert attrs["event_type"] == "PORT_DRIFT"

    stop_event.set()
    await asyncio.wait_for(runner, timeout=1.0)
    assert session3.published[-1] == ("netpresence/status", "offline", 1, True)


async def test_sniffer_interface_flap_auto_recovery() -> None:
    """Valida que PacketSniffer.supervise recupere la captura BPF tras una caída del enlace."""
    queue: asyncio.Queue[NetworkEvent] = asyncio.Queue(maxsize=128)
    created: asyncio.Queue[_FlappingSnifferBackend] = asyncio.Queue()
    attempt = 0

    def sniffer_factory(
        _cfg: NetworkConfig,
        on_packet: Callable[[Any], None],
        on_started: Callable[[], None],
    ) -> SnifferBackendProtocol:
        nonlocal attempt
        attempt += 1
        # Intento 2 simula interfaz aún caída; intento 3 ya está arriba.
        backend = _FlappingSnifferBackend(on_packet, on_started, fail_start=(attempt == 2))
        created.put_nowait(backend)
        return backend

    sniffer = PacketSniffer(
        NetworkConfig(),
        queue,
        sniffer_factory=sniffer_factory,
        supervise_interval_sec=0.01,
        reconnect_initial_sec=0.01,
        reconnect_max_sec=0.02,
    )
    await sniffer.start()
    first = await asyncio.wait_for(created.get(), timeout=1.0)

    stop_event = asyncio.Event()
    supervisor = asyncio.create_task(sniffer.supervise(stop_event))

    # Simula un corte físico del enlace: el backend de Scapy marca `running = False` y el
    # supervisor debe detectar la caída y reabrir la captura con backoff exponencial.
    first.drop_link()

    failed_second = await asyncio.wait_for(created.get(), timeout=1.0)
    assert failed_second.exception is not None
    recovered_third = await asyncio.wait_for(created.get(), timeout=1.0)
    assert recovered_third.running is True

    recovered_third.inject(
        Ether(src="aa:bb:cc:dd:ee:10", dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=1, hwsrc="aa:bb:cc:dd:ee:10", psrc="192.168.1.50", pdst="192.168.1.1")
    )
    event = await asyncio.wait_for(queue.get(), timeout=1.0)
    assert event.mac == "aa:bb:cc:dd:ee:10"

    stop_event.set()
    await asyncio.wait_for(supervisor, timeout=1.0)
    await sniffer.stop()


async def test_events_log_retention_pruning_and_security_window_cleanup(tmp_path: Path) -> None:
    """Valida poda por retención en events_log y limpieza de ventanas expiradas en memoria."""
    now = 10_000_000.0
    old_ts = now - (40 * 86_400.0)
    recent_ts = now - (1 * 86_400.0)

    config = AppConfig(storage=StorageConfig(db_path=tmp_path / "retention.db", retention_days=30))
    async with DeviceRepository(config.storage.db_path) as repo:
        await repo.log_event(
            timestamp=old_ts,
            mac="aa:bb:cc:dd:ee:10",
            event_type="STATE_CHANGE",
            payload={"old": True},
        )
        await repo.log_event(
            timestamp=recent_ts,
            mac="aa:bb:cc:dd:ee:10",
            event_type="STATE_CHANGE",
            payload={"old": False},
        )

        engine = StateEngine(config, asyncio.Queue(), repository=repo, clock=lambda: now)
        await engine.initialize(now=now)

        remaining = await repo.list_recent_events(limit=10)
        assert len(remaining) == 1
        assert remaining[0]["payload"]["old"] is False

    monitor = SecurityMonitor(
        config,
        arp_storm_window_sec=10.0,
        alert_cooldown_sec=60.0,
    )
    await monitor.inspect_event(
        NetworkEvent(timestamp=1000.0, mac="02:aa:bb:cc:dd:01", ip="192.168.1.51", source="arp")
    )
    assert len(monitor._arp_timestamps) == 1
    monitor.prune_stale_state(1100.0)
    assert monitor._arp_timestamps == {}
    assert monitor._last_alert_at == {}


_DAY = 86_400.0
_GATEWAY = "aa:bb:cc:dd:ee:01"
_PHONE = "aa:bb:cc:dd:ee:10"
_VISITOR = "02:aa:bb:cc:dd:01"
_NEIGHBOR = "02:aa:bb:cc:dd:02"


def _untrusted_retention_config(db_path: Path) -> AppConfig:
    return AppConfig(
        network=NetworkConfig(gateway_ip="192.168.1.1", gateway_mac=_GATEWAY),
        storage=StorageConfig(db_path=db_path, untrusted_retention_days=7),
        devices=[DeviceConfig(mac=_PHONE, slug="phone_primary", name="Teléfono", role="person")],
    )


async def test_stale_untrusted_are_evicted_daily_and_alert_again(tmp_path: Path) -> None:
    """La poda diaria olvida visitas antiguas en RAM, SQLite y SecurityMonitor a la vez."""
    start = 10_000_000.0
    config = _untrusted_retention_config(tmp_path / "evict.db")
    async with DeviceRepository(config.storage.db_path) as repo:
        monitor = SecurityMonitor(config, repository=repo)
        await monitor.initialize()
        engine = StateEngine(config, asyncio.Queue(), repository=repo, security_monitor=monitor)
        await engine.initialize(now=start)

        async def see(mac: str, ts: float) -> None:
            await engine.process_event(NetworkEvent(timestamp=ts, mac=mac, source="arp"))

        async def new_device_alerts(mac: str) -> int:
            return sum(
                event["mac"] == mac and event["payload"].get("alert_type") == "NEW_DEVICE"
                for event in await repo.list_recent_events(limit=1000)
            )

        for mac in (_GATEWAY, _PHONE, _VISITOR, _NEIGHBOR):
            await see(mac, start)
        await engine.evaluate_timeouts(start + 60.0)
        await engine.evaluate_timeouts(start + 300.0)
        assert engine.get_device_state(_VISITOR) == PresenceState.AWAY

        # El vecino sigue reapareciendo a diario; el resto no vuelve a verse.
        for day in range(1, 8):
            await see(_NEIGHBOR, start + day * _DAY)
            await engine.evaluate_timeouts(start + day * _DAY)
        # Siete días exactos: todavía dentro del plazo.
        assert engine.get_device_state(_VISITOR) == PresenceState.AWAY
        assert await repo.get_device(_VISITOR) is not None

        await engine.evaluate_timeouts(start + 8 * _DAY)
        assert engine.get_device_state(_VISITOR) is None
        assert await repo.get_device(_VISITOR) is None
        assert _VISITOR not in monitor._known_macs

        # Ni el dispositivo configurado, ni el gateway, ni el vecino activo se tocan.
        assert set(engine._devices) == {_GATEWAY, _PHONE, _NEIGHBOR}
        assert {record.mac for record in await repo.list_devices()} == set(engine._devices)
        assert monitor._known_macs == set(engine._devices)

        # Al volver, el visitante alerta otra vez (una sola); los conservados, no.
        assert await new_device_alerts(_VISITOR) == 1
        for mac in (_VISITOR, _VISITOR, _GATEWAY, _PHONE, _NEIGHBOR):
            await see(mac, start + 8 * _DAY + 10.0)
        assert await new_device_alerts(_VISITOR) == 2
        assert await new_device_alerts(_NEIGHBOR) == 1
        assert await new_device_alerts(_GATEWAY) == 0
        assert await new_device_alerts(_PHONE) == 0


async def test_stale_untrusted_are_evicted_at_startup(tmp_path: Path) -> None:
    """Al arrancar se podan las filas heredadas, salvo las que se restauran en GRACE."""
    now = 10_000_000.0
    stale_ts = now - 30 * _DAY
    config = _untrusted_retention_config(tmp_path / "inherited.db")
    async with DeviceRepository(config.storage.db_path) as repo:
        for index in range(50):
            await repo.upsert_device(mac=f"02:00:00:00:00:{index:02x}", timestamp=stale_ts)
        await repo.upsert_device(mac=_GATEWAY, timestamp=stale_ts)
        await repo.upsert_device(
            mac=_PHONE, timestamp=stale_ts, slug="phone_primary", role="person"
        )
        # Estaba presente al cortarse la luz: se verifica en GRACE antes de poder olvidarlo.
        await repo.upsert_device(mac=_VISITOR, timestamp=stale_ts, state=PresenceState.HOME)

        monitor = SecurityMonitor(config, repository=repo)
        await monitor.initialize()
        engine = StateEngine(config, asyncio.Queue(), repository=repo, security_monitor=monitor)
        await engine.initialize(now=now)

        expected = {_GATEWAY, _PHONE, _VISITOR}
        assert set(engine._devices) == expected
        assert {record.mac for record in await repo.list_devices()} == expected
        assert monitor._known_macs == expected
        assert engine.get_device_state(_VISITOR) == PresenceState.GRACE

        # Agotada la gracia sin respuesta, la siguiente poda diaria sí lo elimina.
        await engine.evaluate_timeouts(now + 240.0)
        assert engine.get_device_state(_VISITOR) == PresenceState.AWAY
        await engine.evaluate_timeouts(now + _DAY)
        assert engine.get_device_state(_VISITOR) is None
        assert await repo.get_device(_VISITOR) is None


async def test_untrusted_eviction_without_repository_and_role_guard(tmp_path: Path) -> None:
    """La memoria se acota también sin SQLite, y el borrado nunca afecta a roles de confianza."""
    start = 10_000_000.0
    engine = StateEngine(_untrusted_retention_config(tmp_path / "unused.db"), asyncio.Queue())
    await engine.process_event(NetworkEvent(timestamp=start, mac=_VISITOR, source="arp"))
    await engine.evaluate_timeouts(start + 60.0)
    await engine.evaluate_timeouts(start + 300.0)
    await engine.evaluate_timeouts(start + 8 * _DAY)
    assert set(engine._devices) == {_PHONE}

    async with DeviceRepository(tmp_path / "guard.db") as repo:
        await repo.upsert_device(mac=_PHONE, timestamp=start, slug="phone", role="person")
        await repo.upsert_device(mac=_VISITOR, timestamp=start)
        assert await repo.delete_untrusted_devices([]) == 0
        assert await repo.delete_untrusted_devices([_PHONE, _VISITOR.upper()]) == 1
        assert [record.mac for record in await repo.list_devices()] == [_PHONE]


def test_deployment_manifests_least_privilege_invariants() -> None:
    """Verifica invariantes de mínimo privilegio en Docker, Compose, .dockerignore y systemd."""
    root = Path(__file__).resolve().parent.parent

    # docker-compose.yml: red del host, raíz de solo lectura y solo las capacidades necesarias.
    compose = yaml.safe_load((root / "deploy" / "docker-compose.yml").read_text(encoding="utf-8"))
    svc = compose["services"]["netpresence-sentinel"]
    assert svc["restart"] == "unless-stopped"
    assert svc["network_mode"] == "host"
    # Docker no concede capacidades efectivas a un usuario distinto de root, así que el
    # contenedor arranca como root y el ENTRYPOINT del Dockerfile baja a 1000:1000 con setpriv.
    assert svc["user"] == "0:0"
    assert svc["read_only"] is True
    assert svc["cap_drop"] == ["ALL"]
    assert set(svc["cap_add"]) == {"NET_RAW", "NET_ADMIN", "SETUID", "SETGID"}
    assert "no-new-privileges:true" in svc["security_opt"]
    assert "../config.yaml:/app/config.yaml:ro" in svc["volumes"]
    assert svc["logging"]["options"]["max-size"] == "10m"
    assert "command" not in svc and "entrypoint" not in svc

    # Dockerfile: sin directiva USER; setpriv ejecuta el demonio como 1000:1000 conservando solo
    # NET_RAW y NET_ADMIN como capacidades ambient.
    dockerfile = (root / "deploy" / "Dockerfile").read_text(encoding="utf-8")
    instructions = dockerfile.replace("\\\n", " ")
    assert re.search(r"^USER\b", instructions, re.MULTILINE) is None
    assert "setpriv --version" in instructions
    assert "STOPSIGNAL SIGTERM" in instructions
    # El HEALTHCHECK lee el heartbeat que el demonio escribe; debe vivir en /tmp porque es el
    # único tmpfs escribible de un contenedor con la raíz de solo lectura.
    healthcheck = re.search(r"^HEALTHCHECK\s.*?\bCMD\s+(\[.*\])\s*$", instructions, re.MULTILINE)
    assert healthcheck is not None
    health_cmd = json.loads(healthcheck.group(1))
    assert health_cmd[:3] == ["python3", "-m", "netpresence.health"]
    heartbeat_path = health_cmd[3]
    assert heartbeat_path.startswith("/tmp/")
    assert any(mount.startswith("/tmp:rw") for mount in svc["tmpfs"])

    def _exec_form(instruction: str) -> list[str]:
        match = re.search(rf"^{instruction}\s+(\[.*\])\s*$", instructions, re.MULTILINE)
        assert match is not None, f"{instruction} debe usar la forma exec (JSON)"
        parsed = json.loads(match.group(1))
        assert isinstance(parsed, list)
        return [str(item) for item in parsed]

    entrypoint = _exec_form("ENTRYPOINT")
    assert entrypoint[0] == "setpriv"
    assert entrypoint[-1] == "--"
    setpriv_flags = set(entrypoint[1:-1])
    assert {"--reuid=1000", "--regid=1000", "--clear-groups", "--no-new-privs"} <= setpriv_flags
    assert "--inh-caps=-all,+net_raw,+net_admin" in setpriv_flags
    assert "--ambient-caps=-all,+net_raw,+net_admin" in setpriv_flags
    assert _exec_form("CMD") == [
        "netpresence",
        "--config",
        "/app/config.yaml",
        "--heartbeat-file",
        heartbeat_path,
    ]

    # SETUID y SETGID solo los necesita setpriv para cambiar de usuario: las capacidades ambient
    # del demonio deben ser exactamente las de red que concede compose.
    ambient_flag = next(f for f in setpriv_flags if f.startswith("--ambient-caps="))
    ambient_caps = {
        cap.lstrip("+").upper()
        for cap in ambient_flag.split("=", 1)[1].split(",")
        if cap.startswith("+")
    }
    assert ambient_caps == set(svc["cap_add"]) - {"SETUID", "SETGID"}

    dockerignore = (root / ".dockerignore").read_text(encoding="utf-8")
    assert "config.yaml" in dockerignore
    assert ".venv/" in dockerignore
    assert "data/" in dockerignore

    # Unidad systemd: usuario propio, reinicio siempre y las mismas dos capacidades.
    unit = configparser.ConfigParser(interpolation=None, strict=False)
    unit.read(root / "deploy" / "netpresence.service", encoding="utf-8")
    service = unit["Service"]
    assert service["Type"] == "notify"
    assert service["NotifyAccess"] == "main"
    assert service["WatchdogSec"] == "60"
    assert service["User"] == "netpresence"
    assert service["Group"] == "netpresence"
    assert service["Restart"] == "always"
    assert service["NoNewPrivileges"] == "true"
    assert service["ProtectSystem"] == "strict"
    assert service["AmbientCapabilities"] == "CAP_NET_RAW CAP_NET_ADMIN"
    assert service["CapabilityBoundingSet"] == "CAP_NET_RAW CAP_NET_ADMIN"
    assert service["UMask"] == "0077"
    # PrivateUsers=true metería el servicio en un espacio de nombres de usuario propio: sus
    # capacidades dejarían de valer en la red del host y la captura raw fallaría. ProcSubset=pid
    # ocultaría /proc/net, que Scapy lee para resolver interfaces y rutas.
    assert "PrivateUsers" not in service
    assert "ProcSubset" not in service


def test_gitignore_and_repository_sanitization_invariants() -> None:
    """Verifica que secretos, certificados, capturas y bases locales queden ignorados y ausentes."""
    root = Path(__file__).resolve().parent.parent
    gitignore = (root / ".gitignore").read_text(encoding="utf-8")
    dockerignore = (root / ".dockerignore").read_text(encoding="utf-8")

    for pattern in (
        "config.yaml",
        "config.yml",
        "docker-compose.override.yml",
        ".env",
        "certs/",
        "mqtt-ca/",
        "*.key",
        "*.pem",
        "*.crt",
        "*.csr",
        "*.srl",
        "*.pcap",
        "*.pcapng",
        "data/*",
    ):
        assert pattern in gitignore

    assert "!config.example.yaml" in gitignore
    assert "!data/.gitkeep" in gitignore

    for pattern in (
        "**/config.yaml",
        "**/config.yml",
        "**/docker-compose.override.yml",
        "**/.env",
        "**/certs/",
        "**/mqtt-ca/",
        "**/*.key",
        "**/*.pem",
        "**/*.crt",
        "**/*.csr",
        "**/*.srl",
        "**/*.pcap",
        "**/*.pcapng",
        "data/",
    ):
        assert pattern in dockerignore

    if not (root / ".git").exists() or shutil.which("git") is None:
        return

    sensitive_samples = [
        "config.yaml",
        "config.yml",
        "deploy/docker-compose.override.yml",
        ".env.local",
        "ca.key",
        "ca.crt",
        "server.pem",
        "server.csr",
        "ca.srl",
        "certs/ca.crt",
        "mqtt-ca/ca.key",
        "data/netpresence.db",
        "data/netpresence.db-wal",
        "capture.pcap",
        "capture.pcapng",
    ]
    ignored_proc = subprocess.run(
        ["git", "check-ignore", "--", *sensitive_samples],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    ignored = set(ignored_proc.stdout.splitlines())
    assert ignored == set(sensitive_samples)

    # La plantilla y el marcador de directorio vacío deben seguir versionándose.
    kept_proc = subprocess.run(
        ["git", "check-ignore", "--", "config.example.yaml", "data/.gitkeep"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert kept_proc.stdout.splitlines() == []

    # Ningún archivo versionado debe contener un bloque PEM de clave privada.
    private_key_re = re.compile(r"-----" + r"BEGIN [A-Z ]*PRIVATE KEY" + r"-----")
    tracked = subprocess.check_output(["git", "ls-files"], cwd=root, text=True).splitlines()
    offenders = [
        rel for rel in tracked if private_key_re.search((root / rel).read_text(encoding="utf-8"))
    ]
    assert offenders == []


async def test_monotonic_clocks_survive_forward_and_backward_ntp_jumps() -> None:
    """Los saltos NTP en el reloj de pared no corrompen GRACE, sondeos ni cooldowns."""
    wall = 1_700_000_000.0
    mono = 500.0
    cam = "aa:bb:cc:dd:ee:20"
    config = AppConfig(
        devices=[DeviceConfig(mac=cam, slug="cam_living", name="Cámara", role="iot")],
    )
    queue: asyncio.Queue[NetworkEvent] = asyncio.Queue()
    bridge = MqttBridge(MqttConfig(), devices=config.devices)
    monitor = SecurityMonitor(
        config,
        mqtt_bridge=bridge,
        clock=lambda: wall,
        monotonic_clock=lambda: mono,
    )
    engine = StateEngine(
        config,
        queue,
        mqtt_bridge=bridge,
        security_monitor=monitor,
        clock=lambda: wall,
        monotonic_clock=lambda: mono,
    )
    probed: list[tuple[str, str]] = []

    async def probe_transport(ip: str, mac: str) -> bool:
        probed.append((ip, mac))
        return False

    prober = ActiveProber(
        config.network,
        config.presence,
        queue,
        targets_provider=engine.get_grace_targets,
        probe_transport=probe_transport,
        clock=lambda: wall,
        monotonic_clock=lambda: mono,
    )
    await engine.initialize(now=wall, mono_now=mono)
    await engine.process_event(
        NetworkEvent(
            timestamp=wall,
            mac=cam,
            ip="192.168.1.60",
            source="arp",
            monotonic_ts=mono,
        )
    )
    # Dispara una alerta para validar `alert_hold_sec` (300 s) frente a saltos NTP.
    await monitor.inspect_event(
        NetworkEvent(
            timestamp=wall,
            mac="02:aa:bb:cc:dd:99",
            ip="192.168.1.99",
            source="arp",
            monotonic_ts=mono,
        )
    )
    assert bridge.security_alert_active is True

    # Salto NTP +3 horas en el reloj de pared, mientras el reloj monotónico solo avanza 10 s:
    # ni la cámara sale de HOME ni la alerta caduca prematuramente.
    wall += 3 * 3600.0
    mono += 10.0
    assert await engine.evaluate_timeouts(wall, mono_now=mono) == []
    assert engine.get_device_state(cam) == PresenceState.HOME
    assert await monitor.clear_expired_alert() is False

    # Salto NTP -2 horas hacia atrás mientras el reloj monotónico completa los 60 s de inactividad:
    # la cámara entra a GRACE puntualmente y el prober sondea al ritmo monotónico (cada 20 s).
    wall -= 2 * 3600.0
    mono += 50.0
    entered = await engine.evaluate_timeouts(wall, mono_now=mono)
    assert [tr.new_state for tr in entered] == [PresenceState.GRACE]
    assert await prober.probe_due_targets() == 1

    wall -= 3600.0
    mono += 20.0
    assert await prober.probe_due_targets() == 1
    assert len(probed) == 2

    # Al cumplirse exactamente los 90 s de gracia IoT en reloj monotónico, pasa a AWAY.
    mono += 70.0
    away = await engine.evaluate_timeouts(wall, mono_now=mono)
    assert [tr.new_state for tr in away] == [PresenceState.AWAY]
