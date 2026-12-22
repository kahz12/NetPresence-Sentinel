"""Pruebas unitarias y asíncronas para MQTT LWT, Auto-Discovery, reconexión y orquestador."""

import asyncio
import contextlib
import json
import logging
import socket
import ssl
import threading
from collections.abc import AsyncIterator, Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Any, Self

import aiomqtt
import httpx
import pytest
from scapy.layers.l2 import ARP, Ether

from netpresence.bridge.mqtt_client import (
    MqttBridge,
    MqttClientProtocol,
    _default_client_factory,
    build_discovery_envelopes,
    build_presence_envelope,
)
from netpresence.config import DeviceConfig, MqttConfig, NetworkConfig
from netpresence.health import main as health_check
from netpresence.ingestor.sniffer import SnifferBackendProtocol
from netpresence.main import run_daemon
from netpresence.models import MetricsSummary, PresenceState, SecurityAlert, StateTransition
from netpresence.storage.repository import DeviceRepository


async def _no_sweep(_ips: Sequence[str]) -> list[tuple[str, str]]:
    """Barrido suave simulado: los tests nunca envían tráfico ARP real."""
    return []


@dataclass(frozen=True, slots=True)
class FakeMessage:
    """Mensaje MQTT simulado para pruebas de suscripción.

    `retain=True` imita lo que el broker entrega al suscribirse a un tópico con mensaje retenido;
    las publicaciones reenviadas en vivo llegan siempre con `retain=False`.
    """

    topic: str
    payload: bytes | str
    retain: bool = False


class FakeMqttClient:
    """Doble de prueba asíncrono compatible con `MqttClientProtocol`."""

    def __init__(
        self,
        will: aiomqtt.Will,
        *,
        fail_connect: bool = False,
    ) -> None:
        self.will = will
        self.fail_connect = fail_connect
        self.published: list[tuple[str, str | bytes | None, int, bool]] = []
        self.subscribed: list[tuple[str, int]] = []
        self.connected_event = asyncio.Event()
        self.disconnected_event = asyncio.Event()
        self.online_published: asyncio.Queue[int] = asyncio.Queue()
        self.topic_published: asyncio.Queue[tuple[str, str | bytes | None]] = asyncio.Queue()
        self._incoming: asyncio.Queue[FakeMessage | BaseException] = asyncio.Queue()

    async def __aenter__(self) -> Self:
        if self.fail_connect:
            raise aiomqtt.MqttError("Broker temporalmente no disponible")
        self.connected_event.set()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.disconnected_event.set()

    @property
    def messages(self) -> AsyncIterator[FakeMessage]:
        return self._iter_messages()

    async def _iter_messages(self) -> AsyncIterator[FakeMessage]:
        while True:
            item = await self._incoming.get()
            if isinstance(item, BaseException):
                raise item
            yield item

    async def subscribe(self, /, topic: str, qos: int = 0) -> object:
        self.subscribed.append((topic, qos))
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

    def push_message(self, topic: str, payload: bytes | str, *, retain: bool = False) -> None:
        """Inyecta un mensaje entrante en el iterador `messages`."""
        self._incoming.put_nowait(FakeMessage(topic=topic, payload=payload, retain=retain))

    def drop_connection(self, reason: str = "Mosquitto reiniciado") -> None:
        """Simula una desconexión inesperada del broker."""
        self._incoming.put_nowait(aiomqtt.MqttError(reason))


def _sample_devices() -> list[DeviceConfig]:
    return [
        DeviceConfig(
            mac="aa:bb:cc:dd:ee:10",
            slug="phone_primary",
            name="Teléfono Principal",
            role="person",
        ),
        DeviceConfig(
            mac="aa:bb:cc:dd:ee:20",
            slug="cam_living",
            name="Cámara Sala",
            role="iot",
        ),
        DeviceConfig(
            mac="aa:bb:cc:dd:ee:30",
            slug="home_server",
            name="Servidor Local",
            role="infra",
        ),
    ]


@pytest.fixture
def sample_config_file(tmp_path: Path) -> Path:
    """Crea un archivo YAML válido temporal fuera del loop asíncrono."""
    config_file = tmp_path / "config.yaml"
    db_file = tmp_path / "netpresence.db"
    config_file.write_text(
        "\n".join(
            [
                "storage:",
                f"  db_path: '{db_file.as_posix()}'",
                "mqtt:",
                "  host: '127.0.0.1'",
                "  port: 1883",
                "  reconnect_initial_sec: 0.01",
                "  reconnect_max_sec: 0.02",
                "devices:",
                "  - mac: 'aa:bb:cc:dd:ee:10'",
                "    slug: 'phone_primary'",
                "    name: 'Teléfono Principal'",
                "    role: 'person'",
            ]
        ),
        encoding="utf-8",
    )
    return config_file


def test_ha_discovery_payloads_for_entities() -> None:
    """Valida payloads de discovery para device_tracker, binary_sensor y sensor."""
    config = MqttConfig(base_topic="netpresence", discovery_prefix="homeassistant")
    envelopes = build_discovery_envelopes(config, _sample_devices())
    by_topic = {env.topic: json.loads(env.payload) for env in envelopes}

    assert all(env.retain and env.qos == 1 for env in envelopes)
    assert set(by_topic) == {
        "homeassistant/device_tracker/netpresence_phone_primary/config",
        "homeassistant/binary_sensor/netpresence_cam_living/config",
        "homeassistant/binary_sensor/netpresence_home_server/config",
        "homeassistant/binary_sensor/netpresence_security_alert/config",
        "homeassistant/sensor/netpresence_online_devices/config",
    }

    tracker = by_topic["homeassistant/device_tracker/netpresence_phone_primary/config"]
    assert tracker["state_topic"] == "netpresence/presence/phone_primary"
    assert tracker["payload_home"] == "home"
    assert tracker["payload_not_home"] == "not_home"
    assert tracker["device"]["name"] == "NetPresence Sentinel"
    assert tracker["availability"] == [
        {
            "topic": "netpresence/status",
            "payload_available": "online",
            "payload_not_available": "offline",
        }
    ]

    iot = by_topic["homeassistant/binary_sensor/netpresence_cam_living/config"]
    assert iot["device_class"] == "connectivity"
    assert iot["state_topic"] == "netpresence/iot/cam_living/state"
    assert iot["payload_on"] == "online"
    assert iot["payload_off"] == "offline"

    infra = by_topic["homeassistant/binary_sensor/netpresence_home_server/config"]
    assert infra["device_class"] == "connectivity"
    assert infra["state_topic"] == "netpresence/iot/home_server/state"

    alert = by_topic["homeassistant/binary_sensor/netpresence_security_alert/config"]
    assert alert["device_class"] == "problem"
    assert alert["state_topic"] == "netpresence/security/alert/state"
    assert alert["json_attributes_topic"] == "netpresence/security/alert/attrs"

    metrics = by_topic["homeassistant/sensor/netpresence_online_devices/config"]
    assert metrics["state_class"] == "measurement"
    assert metrics["state_topic"] == "netpresence/metrics/summary"
    assert metrics["value_template"] == "{{ value_json.online_total }}"


def test_ha_discovery_isolates_multiple_instances_by_base_topic() -> None:
    """Dos instancias con distinto `base_topic` no colisionan en tópicos ni en `unique_id`."""
    main_envelopes = build_discovery_envelopes(
        MqttConfig(base_topic="netpresence_lan"),
        _sample_devices(),
    )
    iot_envelopes = build_discovery_envelopes(
        MqttConfig(base_topic="home/netpresence_iot"),
        _sample_devices(),
    )

    main_topics = {env.topic for env in main_envelopes}
    iot_topics = {env.topic for env in iot_envelopes}
    assert main_topics.isdisjoint(iot_topics)

    main_ids = {json.loads(env.payload)["unique_id"] for env in main_envelopes}
    iot_ids = {json.loads(env.payload)["unique_id"] for env in iot_envelopes}
    assert main_ids.isdisjoint(iot_ids)
    assert "homeassistant/binary_sensor/home_netpresence_iot_security_alert/config" in iot_topics
    assert "home_netpresence_iot_online_devices" in iot_ids
    iot_device = json.loads(iot_envelopes[0].payload)["device"]
    assert iot_device["identifiers"] == ["home/netpresence_iot_sentinel"]
    assert iot_device["name"] == "NetPresence Sentinel (home/netpresence_iot)"


def test_build_presence_envelope_hysteresis_rules() -> None:
    """Valida mapeo de estados visibles y silencio en transiciones GRACE."""
    config = MqttConfig()

    person_home = build_presence_envelope(
        config,
        StateTransition(
            mac="aa:bb:cc:dd:ee:10",
            slug="phone_primary",
            role="person",
            previous_state=PresenceState.AWAY,
            new_state=PresenceState.HOME,
            timestamp=100.0,
        ),
    )
    assert person_home is not None
    assert person_home.topic == "netpresence/presence/phone_primary"
    assert person_home.payload == "home"
    assert person_home.retain is True

    silent_grace = build_presence_envelope(
        config,
        StateTransition(
            mac="aa:bb:cc:dd:ee:10",
            slug="phone_primary",
            role="person",
            previous_state=PresenceState.HOME,
            new_state=PresenceState.GRACE,
            timestamp=160.0,
        ),
    )
    assert silent_grace is None

    silent_recovery = build_presence_envelope(
        config,
        StateTransition(
            mac="aa:bb:cc:dd:ee:10",
            slug="phone_primary",
            role="person",
            previous_state=PresenceState.GRACE,
            new_state=PresenceState.HOME,
            timestamp=180.0,
        ),
    )
    assert silent_recovery is None

    iot_away = build_presence_envelope(
        config,
        StateTransition(
            mac="aa:bb:cc:dd:ee:20",
            slug="cam_living",
            role="iot",
            previous_state=PresenceState.GRACE,
            new_state=PresenceState.AWAY,
            timestamp=250.0,
        ),
    )
    assert iot_away is not None
    assert iot_away.topic == "netpresence/iot/cam_living/state"
    assert iot_away.payload == "offline"


async def test_lwt_availability_and_clean_shutdown() -> None:
    """Valida LWT offline, publicación online al conectar y offline en apagado limpio."""
    created: asyncio.Queue[FakeMqttClient] = asyncio.Queue()

    def factory(_cfg: MqttConfig, will: aiomqtt.Will) -> MqttClientProtocol:
        client = FakeMqttClient(will)
        created.put_nowait(client)
        return client

    bridge = MqttBridge(MqttConfig(), devices=_sample_devices(), client_factory=factory)
    stop_event = asyncio.Event()
    runner = asyncio.create_task(bridge.connect_and_run(stop_event))

    client = await asyncio.wait_for(created.get(), timeout=1.0)
    await asyncio.wait_for(client.online_published.get(), timeout=1.0)

    assert client.will.topic == "netpresence/status"
    assert client.will.payload == "offline"
    assert client.will.qos == 1
    assert client.will.retain is True
    assert ("homeassistant/status", 1) in client.subscribed

    topics_before_stop = [
        (topic, payload, retain) for topic, payload, _qos, retain in client.published
    ]
    assert ("netpresence/status", "online", True) in topics_before_stop
    assert ("netpresence/security/alert/state", "OFF", True) in topics_before_stop

    stop_event.set()
    await asyncio.wait_for(runner, timeout=1.0)

    assert client.disconnected_event.is_set()
    assert client.published[-1] == ("netpresence/status", "offline", 1, True)


async def test_exponential_reconnect_and_state_resync() -> None:
    """Valida reconexión exponencial tras fallo inicial y caída en caliente con resincronización."""
    created: asyncio.Queue[FakeMqttClient] = asyncio.Queue()
    call_count = 0

    def factory(_cfg: MqttConfig, will: aiomqtt.Will) -> MqttClientProtocol:
        nonlocal call_count
        call_count += 1
        client = FakeMqttClient(will, fail_connect=(call_count == 1))
        created.put_nowait(client)
        return client

    mqtt_cfg = MqttConfig(reconnect_initial_sec=0.01, reconnect_max_sec=0.04)
    bridge = MqttBridge(mqtt_cfg, devices=_sample_devices(), client_factory=factory)

    # Se encolan presencia y alerta antes de conectar: `_latest_state_by_topic` conserva la
    # instantánea autoritativa por tópico para republicarla incluso tras vaciar la cola al conectar.
    await bridge.publish_presence(
        StateTransition(
            mac="aa:bb:cc:dd:ee:10",
            slug="phone_primary",
            role="person",
            previous_state=PresenceState.AWAY,
            new_state=PresenceState.HOME,
            timestamp=1_700_000_000.0,
        )
    )
    await bridge.publish_alert(
        SecurityAlert(
            severity="CRITICAL",
            event_type="IP_SPOOF",
            mac="11:22:33:44:55:66",
            ip="192.168.1.1",
            details={"expected_mac": "aa:bb:cc:dd:ee:01"},
            timestamp=1_700_000_001.0,
        )
    )
    await bridge.publish_metrics(MetricsSummary(online_total=2, persons_home=1, iot_online=1))

    stop_event = asyncio.Event()
    runner = asyncio.create_task(bridge.connect_and_run(stop_event))

    # El primer intento falla en `__aenter__`; el segundo establece sesión y resincroniza el estado.
    first_client = await asyncio.wait_for(created.get(), timeout=1.0)
    assert first_client.fail_connect is True

    second_client = await asyncio.wait_for(created.get(), timeout=1.0)
    await asyncio.wait_for(second_client.online_published.get(), timeout=1.0)

    second_map = {topic: payload for topic, payload, _qos, _retain in second_client.published}
    assert second_map["netpresence/presence/phone_primary"] == "home"
    assert second_map["netpresence/security/alert/state"] == "ON"
    assert second_map["netpresence/status"] == "online"

    # Simula caída de Mosquitto y verifica reconexión en el intento 3 con estado preservado.
    second_client.drop_connection()
    third_client = await asyncio.wait_for(created.get(), timeout=1.0)
    await asyncio.wait_for(third_client.online_published.get(), timeout=1.0)

    third_map = {topic: payload for topic, payload, _qos, _retain in third_client.published}
    assert third_map["netpresence/presence/phone_primary"] == "home"
    assert third_map["netpresence/security/alert/state"] == "ON"
    assert third_map["netpresence/status"] == "online"

    stop_event.set()
    await asyncio.wait_for(runner, timeout=1.0)
    assert third_client.published[-1] == ("netpresence/status", "offline", 1, True)


async def test_outbound_queue_is_bounded_and_resyncs_after_overflow() -> None:
    """Con la cola llena se descarta lo más antiguo sin bloquear y luego se republica el estado."""
    devices = [
        DeviceConfig(mac="aa:bb:cc:dd:ee:10", slug="phone_primary", name="Tel", role="person"),
    ]
    bridge = MqttBridge(MqttConfig(), devices=devices, max_outbound=3)

    # Broker lento o caído: publicar nunca bloquea al motor de estados.
    for persons_home in range(5):
        summary = MetricsSummary(online_total=persons_home, persons_home=persons_home)
        await asyncio.wait_for(bridge.publish_metrics(summary), timeout=0.5)
    assert bridge.outbound_pending == 3
    assert bridge.dropped_since_resync == 2

    client = FakeMqttClient(aiomqtt.Will(topic="netpresence/status", payload="offline"))
    sender = asyncio.create_task(bridge._sender_loop(client))
    await asyncio.wait_for(client.online_published.get(), timeout=1.0)
    sender.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await sender

    # Primero los 3 mensajes que sobrevivieron (los más recientes), luego el estado completo.
    metrics_sent = [
        json.loads(str(payload))["persons_home"]
        for topic, payload, _qos, _retain in client.published
        if topic == bridge.metrics_summary_topic
    ]
    assert metrics_sent[:3] == [2, 3, 4]
    assert metrics_sent[-1] == 4
    published_topics = [topic for topic, _payload, _qos, _retain in client.published]
    assert "homeassistant/device_tracker/netpresence_phone_primary/config" in published_topics
    assert client.published[-1] == ("netpresence/status", "online", 1, True)
    assert bridge.dropped_since_resync == 0
    assert bridge.outbound_pending == 0


async def test_ha_birth_message_triggers_rediscovery() -> None:
    """Verifica que recibir `online` en `homeassistant/status` re-publique discovery y estado."""
    created: asyncio.Queue[FakeMqttClient] = asyncio.Queue()

    def factory(_cfg: MqttConfig, will: aiomqtt.Will) -> MqttClientProtocol:
        client = FakeMqttClient(will)
        created.put_nowait(client)
        return client

    bridge = MqttBridge(MqttConfig(), devices=_sample_devices(), client_factory=factory)
    stop_event = asyncio.Event()
    runner = asyncio.create_task(bridge.connect_and_run(stop_event))

    client = await asyncio.wait_for(created.get(), timeout=1.0)
    initial_count = await asyncio.wait_for(client.online_published.get(), timeout=1.0)

    client.push_message("homeassistant/status", b"online")
    second_count = await asyncio.wait_for(client.online_published.get(), timeout=1.0)

    assert second_count > initial_count
    online_publishes = [
        item for item in client.published if item[0] == "netpresence/status" and item[1] == "online"
    ]
    assert len(online_publishes) == 2

    stop_event.set()
    await asyncio.wait_for(runner, timeout=1.0)


async def test_retained_ha_birth_message_on_connect_does_not_duplicate_discovery() -> None:
    """Un `homeassistant/status` retenido al suscribirse no debe duplicar el discovery inicial."""
    created: asyncio.Queue[FakeMqttClient] = asyncio.Queue()

    def factory(_cfg: MqttConfig, will: aiomqtt.Will) -> MqttClientProtocol:
        client = FakeMqttClient(will)
        created.put_nowait(client)
        return client

    bridge = MqttBridge(MqttConfig(), devices=_sample_devices(), client_factory=factory)
    stop_event = asyncio.Event()
    runner = asyncio.create_task(bridge.connect_and_run(stop_event))

    client = await asyncio.wait_for(created.get(), timeout=1.0)
    await asyncio.wait_for(client.online_published.get(), timeout=1.0)

    # El broker entrega el último `online` retenido de HA al suscribirse (`retain=True`): debe
    # ignorarse porque acabamos de publicar el discovery y estados al conectar.
    client.push_message("homeassistant/status", b"online", retain=True)
    # Luego HA se reinicia de verdad y llega en vivo (`retain=False`): ahora sí debe republicar.
    client.push_message("homeassistant/status", b"online", retain=False)
    await asyncio.wait_for(client.online_published.get(), timeout=1.0)

    online_publishes = [
        item for item in client.published if item[0] == "netpresence/status" and item[1] == "online"
    ]
    assert len(online_publishes) == 2

    stop_event.set()
    await asyncio.wait_for(runner, timeout=1.0)


async def test_orphan_retained_messages_are_cleared_on_connect() -> None:
    """Al conectar se borran los retenidos propios que ya no corresponden a config.yaml.

    Cubre un dispositivo retirado, un cambio de rol (`phone_primary` es `person`, así que su
    antiguo binary_sensor sobra) y estados por dispositivo de slugs o roles antiguos. Respeta lo
    vigente, las entidades de otras integraciones, los payloads ilegibles o vacíos y los
    reenvíos en vivo, que llegan sin la marca retain.
    """
    created: asyncio.Queue[FakeMqttClient] = asyncio.Queue()

    def factory(_cfg: MqttConfig, will: aiomqtt.Will) -> MqttClientProtocol:
        client = FakeMqttClient(will)
        created.put_nowait(client)
        return client

    bridge = MqttBridge(MqttConfig(), devices=_sample_devices(), client_factory=factory)
    stop_event = asyncio.Event()
    runner = asyncio.create_task(bridge.connect_and_run(stop_event))
    client = await asyncio.wait_for(created.get(), timeout=1.0)
    await asyncio.wait_for(client.online_published.get(), timeout=1.0)

    for orphan_filter in (*bridge.discovery_filters, *bridge.device_state_filters):
        assert (orphan_filter, 1) in client.subscribed

    own_device = {"identifiers": ["netpresence_sentinel"], "name": "NetPresence Sentinel"}
    other_device = {"identifiers": ["zigbee2mqtt_0x00158d"], "name": "Sensor puerta"}
    orphans = {
        "homeassistant/binary_sensor/netpresence_old_tablet/config": json.dumps(
            {"unique_id": "netpresence_iot_old_tablet", "device": own_device}
        ),
        "homeassistant/binary_sensor/netpresence_phone_primary/config": json.dumps(
            {"unique_id": "netpresence_iot_phone_primary", "device": own_device}
        ),
        "netpresence/iot/old_tablet/state": "online",
        "netpresence/presence/cam_living": "home",
    }
    kept = {
        "homeassistant/device_tracker/netpresence_phone_primary/config": json.dumps(
            {"unique_id": "netpresence_tracker_phone_primary", "device": own_device}
        ),
        "homeassistant/binary_sensor/netpresence_security_alert/config": json.dumps(
            {"unique_id": "netpresence_security_alert", "device": own_device}
        ),
        "netpresence/presence/phone_primary": "home",
        "netpresence/iot/cam_living/state": "online",
        "homeassistant/binary_sensor/zigbee_door/config": json.dumps({"device": other_device}),
        "homeassistant/sensor/netpresence_unreadable/config": "{no es JSON",
        "homeassistant/binary_sensor/netpresence_already_gone/config": "",
    }
    for topic, payload in {**orphans, **kept}.items():
        client.push_message(topic, payload, retain=True)
    client.push_message("netpresence/iot/live_echo/state", "online")

    # El birth message de Home Assistant hace de barrera: el listener procesa en orden, así que
    # cuando vuelve a publicarse `online` ya se han evaluado todos los retenidos anteriores.
    client.push_message("homeassistant/status", b"online")
    await asyncio.wait_for(client.online_published.get(), timeout=1.0)

    async def wait_for_cleanup() -> None:
        pending = set(orphans)
        while pending:
            topic, payload = await client.topic_published.get()
            if payload == "":
                pending.discard(topic)

    # Los borrados salen por la cola en el orden en que se detectaron: tras el último huérfano
    # no debe quedar nada pendiente, y ningún tópico vigente o ajeno puede haberse borrado.
    await asyncio.wait_for(wait_for_cleanup(), timeout=1.0)
    assert bridge.outbound_pending == 0
    cleared = {topic for topic, payload, _qos, retain in client.published if retain and not payload}
    assert cleared == set(orphans)

    stop_event.set()
    await asyncio.wait_for(runner, timeout=1.0)


async def test_run_daemon_orchestrates_startup_and_shutdown(
    sample_config_file: Path,
    tmp_path: Path,
) -> None:
    """Verifica la integración de `run_daemon` desde el sniffer hasta SQLite WAL y MQTT."""
    created: asyncio.Queue[FakeMqttClient] = asyncio.Queue()
    sniffer_callbacks: list[Callable[[Any], None]] = []

    class _DaemonFakeSniffer:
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
            sniffer_callbacks.append(self._on_packet)
            self._on_started()

        def stop(self, join: bool = True) -> None:
            self.running = False

    def factory(_cfg: MqttConfig, will: aiomqtt.Will) -> MqttClientProtocol:
        client = FakeMqttClient(will)
        created.put_nowait(client)
        return client

    def sniffer_factory(
        _cfg: NetworkConfig,
        on_packet: Callable[[Any], None],
        on_started: Callable[[], None],
    ) -> SnifferBackendProtocol:
        return _DaemonFakeSniffer(on_packet, on_started)

    async def noop_probe(_ip: str, _mac: str) -> bool:
        return False

    heartbeat = tmp_path / "netpresence.heartbeat"
    stop_event = asyncio.Event()
    daemon_task = asyncio.create_task(
        run_daemon(
            sample_config_file,
            stop_event=stop_event,
            client_factory=factory,
            sniffer_factory=sniffer_factory,
            probe_transport=noop_probe,
            sweep_transport=_no_sweep,
            heartbeat_file=heartbeat,
            heartbeat_interval_sec=0.01,
        )
    )

    client = await asyncio.wait_for(created.get(), timeout=1.0)
    await asyncio.wait_for(client.online_published.get(), timeout=1.0)

    # Con la captura BPF activa el HEALTHCHECK de Docker pasa.
    for _ in range(100):
        if heartbeat.exists():
            break
        await asyncio.sleep(0.01)
    assert health_check([str(heartbeat)]) == 0

    assert any(
        topic == "homeassistant/device_tracker/netpresence_phone_primary/config"
        for topic, _payload, _qos, _retain in client.published
    )
    assert ("netpresence/presence/phone_primary", "not_home", 1, True) in client.published

    # Inyecta paquete ARP real del teléfono y verifica publicación `home` en MQTT.
    arp_pkt = Ether(src="aa:bb:cc:dd:ee:10", dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=1,
        hwsrc="aa:bb:cc:dd:ee:10",
        psrc="192.168.1.50",
        pdst="192.168.1.1",
    )
    sniffer_callbacks[0](arp_pkt)

    while True:
        topic, payload = await asyncio.wait_for(client.topic_published.get(), timeout=1.0)
        if topic == "netpresence/presence/phone_primary" and payload == "home":
            break

    stop_event.set()
    await asyncio.wait_for(daemon_task, timeout=1.0)
    assert client.published[-1] == ("netpresence/status", "offline", 1, True)
    # Un demonio detenido nunca aparece como sano.
    assert not heartbeat.exists()
    assert health_check([str(heartbeat)]) == 1

    async with DeviceRepository(tmp_path / "netpresence.db") as repo:
        record = await repo.get_device("aa:bb:cc:dd:ee:10")
        assert record is not None
        assert record.state == PresenceState.HOME
        assert record.last_ip == "192.168.1.50"


@pytest.fixture
def security_config_file(tmp_path: Path) -> Path:
    """Crea config.yaml temporal con gateway_mac y Telegram habilitado."""
    config_file = tmp_path / "security_config.yaml"
    db_file = tmp_path / "security.db"
    config_file.write_text(
        "\n".join(
            [
                "network:",
                "  gateway_ip: '192.168.1.1'",
                "  gateway_mac: 'aa:bb:cc:dd:ee:01'",
                "storage:",
                f"  db_path: '{db_file.as_posix()}'",
                "mqtt:",
                "  host: '127.0.0.1'",
                "  port: 1883",
                "  reconnect_initial_sec: 0.01",
                "  reconnect_max_sec: 0.02",
                "telegram:",
                "  enabled: true",
                "  bot_token: '123:SEC'",
                "  chat_id: '-100777'",
                "security:",
                "  detect_unknown_macs: true",
                "  port_drift_enabled: false",
                "devices:",
                "  - mac: 'aa:bb:cc:dd:ee:10'",
                "    slug: 'phone_primary'",
                "    name: 'Teléfono Principal'",
                "    role: 'person'",
            ]
        ),
        encoding="utf-8",
    )
    return config_file


async def test_run_daemon_security_alerts_end_to_end(
    security_config_file: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Comprueba que intrusos y spoofing en `run_daemon` publiquen en MQTT y notifiquen Telegram.

    `NEW_DEVICE` (WARNING) enciende el sensor en Home Assistant sin enviar a Telegram; un
    `IP_SPOOF` contra el gateway (CRITICAL) rearma el sensor y despacha la alerta por Telegram. La
    IP del propio host queda protegida sin declararla en config.yaml.
    """
    sniffer_module = "netpresence.ingestor.sniffer"
    monkeypatch.setattr(f"{sniffer_module}._resolve_interface_mac", lambda _: "aa:bb:cc:00:00:05")
    monkeypatch.setattr(f"{sniffer_module}._resolve_interface_ip", lambda _: "192.168.1.5")
    created: asyncio.Queue[FakeMqttClient] = asyncio.Queue()
    sniffer_callbacks: list[Callable[[Any], None]] = []
    telegram_sent: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

    class _SecurityFakeSniffer:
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
            sniffer_callbacks.append(self._on_packet)
            self._on_started()

        def stop(self, join: bool = True) -> None:
            self.running = False

    def factory(_cfg: MqttConfig, will: aiomqtt.Will) -> MqttClientProtocol:
        client = FakeMqttClient(will)
        created.put_nowait(client)
        return client

    def sniffer_factory(
        _cfg: NetworkConfig,
        on_packet: Callable[[Any], None],
        on_started: Callable[[], None],
    ) -> SnifferBackendProtocol:
        return _SecurityFakeSniffer(on_packet, on_started)

    def telegram_handler(request: httpx.Request) -> httpx.Response:
        telegram_sent.put_nowait(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    async def noop_probe(_ip: str, _mac: str) -> bool:
        return False

    stop_event = asyncio.Event()
    daemon_task = asyncio.create_task(
        run_daemon(
            security_config_file,
            stop_event=stop_event,
            client_factory=factory,
            sniffer_factory=sniffer_factory,
            probe_transport=noop_probe,
            sweep_transport=_no_sweep,
            telegram_transport=httpx.MockTransport(telegram_handler),
        )
    )

    client = await asyncio.wait_for(created.get(), timeout=1.0)
    await asyncio.wait_for(client.online_published.get(), timeout=1.0)

    # Un dispositivo desconocido que se conecta enciende el sensor de problema en Home Assistant.
    intruder_pkt = Ether(src="02:aa:bb:cc:dd:77", dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=1,
        hwsrc="02:aa:bb:cc:dd:77",
        psrc="192.168.1.77",
        pdst="192.168.1.1",
    )
    sniffer_callbacks[0](intruder_pkt)

    new_device_attrs: dict[str, Any] | None = None
    while True:
        topic, payload = await asyncio.wait_for(client.topic_published.get(), timeout=1.0)
        if topic == "netpresence/security/alert/attrs" and payload != "{}":
            new_device_attrs = json.loads(str(payload))
        if topic == "netpresence/security/alert/state" and payload == "ON":
            break

    assert new_device_attrs is not None
    assert new_device_attrs["event_type"] == "NEW_DEVICE"
    assert new_device_attrs["details"]["is_randomized_mac"] is True
    assert telegram_sent.empty()

    # Un ARP que suplanta al gateway emite un CRITICAL por MQTT y por Telegram.
    spoof_pkt = Ether(src="de:ad:be:ef:00:99", dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=2,
        hwsrc="de:ad:be:ef:00:99",
        psrc="192.168.1.1",
        pdst="192.168.1.1",
    )
    sniffer_callbacks[0](spoof_pkt)

    # El sensor seguía en ON por el intruso: la alerta nueva publica primero OFF y luego ON para
    # generar un flanco ascendente que dispare automatizaciones en Home Assistant.
    alert_states: list[str] = []
    while not alert_states or alert_states[-1] != "ON":
        topic, payload = await asyncio.wait_for(client.topic_published.get(), timeout=1.0)
        if topic == "netpresence/security/alert/state":
            alert_states.append(str(payload))
    assert alert_states == ["OFF", "ON"]

    tg_body = await asyncio.wait_for(telegram_sent.get(), timeout=1.0)
    assert tg_body["chat_id"] == "-100777"
    assert "IP_SPOOF" in str(tg_body["text"])

    # El mismo atacante reclama la IP del host de Sentinel, la otra mitad del intermediario.
    sniffer_callbacks[0](
        Ether(src="de:ad:be:ef:00:99", dst="aa:bb:cc:00:00:05")
        / ARP(op=2, hwsrc="de:ad:be:ef:00:99", psrc="192.168.1.5", pdst="192.168.1.5")
    )
    host_attrs: dict[str, Any] = {}
    while host_attrs.get("ip") != "192.168.1.5":
        topic, payload = await asyncio.wait_for(client.topic_published.get(), timeout=1.0)
        if topic == "netpresence/security/alert/attrs":
            host_attrs = json.loads(str(payload))
    assert host_attrs["event_type"] == "IP_SPOOF"
    assert host_attrs["details"]["owner"] == "sentinel"

    stop_event.set()
    await asyncio.wait_for(daemon_task, timeout=1.0)
    assert client.published[-1] == ("netpresence/status", "offline", 1, True)


def _run_tls_handshake(
    client_ctx: ssl.SSLContext,
    server_ctx: ssl.SSLContext,
    server_hostname: str,
) -> None:
    """Ejecuta un handshake TLS en memoria sobre `socket.socketpair` sin abrir puertos."""
    srv_sock, cli_sock = socket.socketpair()

    def _serve() -> None:
        try:
            with server_ctx.wrap_socket(srv_sock, server_side=True) as tls_srv:
                tls_srv.recv(4)
        except OSError:
            pass
        finally:
            srv_sock.close()

    server_thread = threading.Thread(target=_serve, daemon=True)
    server_thread.start()
    try:
        with client_ctx.wrap_socket(cli_sock, server_hostname=server_hostname) as tls_cli:
            tls_cli.sendall(b"ping")
    finally:
        cli_sock.close()
        server_thread.join(timeout=2.0)


async def test_default_client_factory_plain_tcp_skips_tls_params(
    tls_cert_files: dict[str, Path],
) -> None:
    """Con `tls_enabled=False` no configura TLS ni pasa `tls_insecure` (evita ValueError)."""
    cfg = MqttConfig(
        host="127.0.0.1",
        port=1883,
        tls_enabled=False,
        ca_cert=tls_cert_files["ca"],
        tls_insecure=True,
    )
    will = aiomqtt.Will(topic="netpresence/status", payload="offline", qos=1, retain=True)
    client = _default_client_factory(cfg, will)
    assert isinstance(client, aiomqtt.Client)
    assert client._tls_params is None
    assert client._tls_insecure is None

    # Ejercita `_set_tls_params` directamente porque paho-mqtt rechaza con `ValueError`
    # cualquier valor booleano de `tls_insecure` cuando no existe un contexto SSL previo.
    client._set_tls_params()
    assert client._client._ssl_context is None


async def test_default_client_factory_tls_handshakes(
    tls_cert_files: dict[str, Path],
) -> None:
    """Verifica TLS con CA del sistema, CA propia, hostname check y rechazo de CA atacante."""
    will = aiomqtt.Will(topic="netpresence/status", payload="offline", qos=1, retain=True)

    # TLS con CA del sistema (`ca_cert=None`): verifica certificado y hostname por defecto.
    sys_cfg = MqttConfig(host="broker.example", port=8883, tls_enabled=True)
    sys_client = _default_client_factory(sys_cfg, will)
    assert isinstance(sys_client, aiomqtt.Client)
    assert sys_client._tls_params == aiomqtt.TLSParameters(ca_certs=None)
    assert sys_client._tls_insecure is False
    sys_client._set_tls_params()
    sys_ctx = sys_client._client._ssl_context
    assert sys_ctx is not None
    assert sys_ctx.verify_mode == ssl.CERT_REQUIRED
    assert sys_ctx.check_hostname is True

    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(
        certfile=tls_cert_files["server_cert"],
        keyfile=tls_cert_files["server_key"],
    )

    def _build_client_ctx(host: str, ca: Path, *, insecure: bool) -> ssl.SSLContext:
        cfg = MqttConfig(
            host=host,
            port=8883,
            tls_enabled=True,
            ca_cert=ca,
            tls_insecure=insecure,
        )
        client = _default_client_factory(cfg, will)
        assert isinstance(client, aiomqtt.Client)
        assert client._tls_params == aiomqtt.TLSParameters(ca_certs=str(ca))
        assert client._tls_insecure is insecure
        client._set_tls_params()
        ctx = client._client._ssl_context
        assert ctx is not None
        return ctx

    # Con certificado firmado por la CA configurada y un host presente como IP o DNS en
    # `subjectAltName`, el handshake prospera con la verificación de identidad estricta.
    _run_tls_handshake(
        _build_client_ctx("127.0.0.1", tls_cert_files["ca"], insecure=False),
        server_ctx,
        "127.0.0.1",
    )
    _run_tls_handshake(
        _build_client_ctx("mosquitto.lan", tls_cert_files["ca"], insecure=False),
        server_ctx,
        "mosquitto.lan",
    )

    # Un host ausente de `subjectAltName` se rechaza con `tls_insecure=False` aunque la firma
    # criptográfica de la CA sea válida.
    with pytest.raises(ssl.SSLCertVerificationError):
        _run_tls_handshake(
            _build_client_ctx("192.168.1.10", tls_cert_files["ca"], insecure=False),
            server_ctx,
            "192.168.1.10",
        )

    # `tls_insecure=True` desactiva únicamente `check_hostname`, permitiendo conectar cuando el
    # nombre o la IP no coinciden con el SAN pero el certificado sí procede de la CA esperada.
    _run_tls_handshake(
        _build_client_ctx("192.168.1.10", tls_cert_files["ca"], insecure=True),
        server_ctx,
        "192.168.1.10",
    )

    # La verificación de firma contra la CA (`CERT_REQUIRED`) permanece activa incluso con
    # `tls_insecure=True`, de modo que un certificado emitido por otra autoridad se rechaza.
    with pytest.raises(ssl.SSLCertVerificationError):
        _run_tls_handshake(
            _build_client_ctx("192.168.1.10", tls_cert_files["other_ca"], insecure=True),
            server_ctx,
            "192.168.1.10",
        )


async def test_connect_and_run_logs_tls_status_and_insecure_warning(
    tls_cert_files: dict[str, Path],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Al conectar con TLS registra `(TLS)` y advierte una vez si `tls_insecure=true`."""
    created: asyncio.Queue[FakeMqttClient] = asyncio.Queue()

    def factory(_cfg: MqttConfig, will: aiomqtt.Will) -> MqttClientProtocol:
        client = FakeMqttClient(will)
        created.put_nowait(client)
        return client

    cfg = MqttConfig(
        host="192.168.1.10",
        port=8883,
        tls_enabled=True,
        ca_cert=tls_cert_files["ca"],
        tls_insecure=True,
    )
    bridge = MqttBridge(cfg, devices=_sample_devices(), client_factory=factory)
    stop_event = asyncio.Event()

    with caplog.at_level(logging.INFO, logger="netpresence.bridge.mqtt_client"):
        runner = asyncio.create_task(bridge.connect_and_run(stop_event))
        client = await asyncio.wait_for(created.get(), timeout=1.0)
        await asyncio.wait_for(client.online_published.get(), timeout=1.0)
        stop_event.set()
        await asyncio.wait_for(runner, timeout=1.0)

    assert any(
        record.levelno == logging.WARNING and "tls_insecure=true" in record.message
        for record in caplog.records
    )
    assert any(
        record.levelno == logging.INFO
        and "Conectado al broker MQTT 192.168.1.10:8883 (TLS)" in record.message
        for record in caplog.records
    )
