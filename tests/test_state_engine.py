"""Pruebas unitarias para modelos de dominio y máquina de estados finitos StateEngine."""

import asyncio
import json
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from netpresence.bridge.mqtt_client import MqttBridge
from netpresence.config import (
    AppConfig,
    DeviceConfig,
    MqttConfig,
    NetworkConfig,
    PresenceConfig,
    SecurityConfig,
)
from netpresence.core.security import SecurityMonitor
from netpresence.core.state_engine import StateEngine
from netpresence.ingestor.prober import ActiveProber
from netpresence.models import MetricsSummary, NetworkEvent, PresenceState, StateTransition
from netpresence.storage.repository import DeviceRepository


def _build_test_config() -> AppConfig:
    return AppConfig(
        presence=PresenceConfig(
            inactivity_threshold_sec=60,
            probe_interval_sec=20,
            default_grace_period_sec=240,
            iot_grace_period_sec=90,
        ),
        devices=[
            DeviceConfig(
                mac="aa:bb:cc:dd:ee:10",
                slug="phone_primary",
                name="Teléfono Principal",
                role="person",
                grace_period_sec=300,
            ),
            DeviceConfig(
                mac="aa:bb:cc:dd:ee:20",
                slug="cam_living",
                name="Cámara Sala",
                role="iot",
            ),
        ],
    )


def test_network_event_is_immutable() -> None:
    """Verifica que NetworkEvent sea inmutable (frozen=True, slots=True) y normalice la MAC."""
    event = NetworkEvent(
        timestamp=1_700_000_000.0,
        mac="AA-BB-CC-DD-EE-10",
        ip="192.168.1.50",
        source="arp",
    )
    # Asignar directamente `event.mac = ...` falla bajo `mypy --strict`, y pasar un literal fijo a
    # `setattr` dispara Ruff `B010`; guardar el nombre en una variable ejercita la inmutabilidad
    # en tiempo de ejecución satisfaciendo ambas comprobaciones estáticas.
    attr = "mac"

    assert event.mac == "aa:bb:cc:dd:ee:10"
    with pytest.raises(FrozenInstanceError):
        setattr(event, attr, "00:00:00:00:00:00")

    assert PresenceState.HOME == "HOME"
    assert PresenceState.GRACE == "GRACE"
    assert PresenceState.AWAY == "AWAY"


async def test_fsm_transition_away_to_home(tmp_path: Path) -> None:
    """Comprueba la transición inmediata de AWAY a HOME, su persistencia en SQLite y MQTT."""
    config = _build_test_config()
    queue: asyncio.Queue[NetworkEvent] = asyncio.Queue()
    mqtt_bridge = MqttBridge(MqttConfig(), devices=config.devices)

    async with DeviceRepository(tmp_path / "state.db") as repo:
        engine = StateEngine(config, queue, repository=repo, mqtt_bridge=mqtt_bridge)
        await engine.initialize(now=1000.0)

        assert engine.get_device_state("aa:bb:cc:dd:ee:10") == PresenceState.AWAY

        transition = await engine.process_event(
            NetworkEvent(
                timestamp=1010.0,
                mac="aa:bb:cc:dd:ee:10",
                ip="192.168.1.50",
                source="arp",
            )
        )
        assert transition is not None
        assert transition.previous_state == PresenceState.AWAY
        assert transition.new_state == PresenceState.HOME
        assert engine.get_device_state("aa:bb:cc:dd:ee:10") == PresenceState.HOME

        # Segundo paquete estando HOME no dispara transición redundante.
        noop = await engine.process_event(
            NetworkEvent(
                timestamp=1015.0,
                mac="aa:bb:cc:dd:ee:10",
                ip="192.168.1.50",
                source="mdns",
            )
        )
        assert noop is None

        record = await repo.get_device("aa:bb:cc:dd:ee:10")
        assert record is not None
        assert record.state == PresenceState.HOME
        assert record.last_ip == "192.168.1.50"

        metrics = engine.compute_metrics()
        assert metrics.online_total == 1
        assert metrics.persons_home == 1


async def test_fsm_doze_two_hours_no_false_positives_then_exact_grace_away(
    tmp_path: Path,
) -> None:
    """Simula 2 horas de Doze sin falsos `not_home` y transición exacta tras grace_period_sec."""
    config = _build_test_config()
    queue: asyncio.Queue[NetworkEvent] = asyncio.Queue()
    mqtt_bridge = MqttBridge(MqttConfig(), devices=config.devices)
    now = 10_000.0
    wifi_enabled = True
    phone_mac = "aa:bb:cc:dd:ee:10"

    async def fake_probe_transport(_ip: str, _mac: str) -> bool:
        return wifi_enabled

    async with DeviceRepository(tmp_path / "doze.db") as repo:
        engine = StateEngine(
            config,
            queue,
            repository=repo,
            mqtt_bridge=mqtt_bridge,
            clock=lambda: now,
        )
        prober = ActiveProber(
            config.network,
            config.presence,
            queue,
            targets_provider=engine.get_grace_targets,
            probe_transport=fake_probe_transport,
            clock=lambda: now,
        )
        await engine.initialize(now=now)

        # Llega el celular a casa en t=0.
        await engine.process_event(
            NetworkEvent(timestamp=now, mac=phone_mac, ip="192.168.1.50", source="arp")
        )
        assert engine.get_device_state(phone_mac) == PresenceState.HOME

        # Simula 2 horas en Doze avanzando el reloj en 720 pasos de 10 s. El teléfono no emite
        # tráfico propio y solo responde a los sondeos del prober cuando está en GRACE.
        for _step in range(720):
            now += 10.0
            transitions = await engine.evaluate_timeouts(now)
            assert all(t.new_state != PresenceState.AWAY for t in transitions)

            await prober.probe_due_targets()
            while not queue.empty():
                await engine.process_event(queue.get_nowait())

        assert engine.get_device_state(phone_mac) in (PresenceState.HOME, PresenceState.GRACE)
        assert engine.compute_metrics().persons_home == 1

        # Si aún está HOME, avanzamos exactamente hasta entrar en GRACE.
        if engine.get_device_state(phone_mac) == PresenceState.HOME:
            now += config.presence.inactivity_threshold_sec
            entered_grace = await engine.evaluate_timeouts(now)
            assert len(entered_grace) == 1
            assert entered_grace[0].new_state == PresenceState.GRACE

        # Apagamos el Wi-Fi del celular: ya no responderá a los nudges del prober.
        wifi_enabled = False
        grace_start = now

        # Un segundo antes de cumplir grace_period_sec (300s) sigue en GRACE (HA sigue `home`).
        now = grace_start + 299.0
        await prober.probe_due_targets()
        assert queue.empty()
        assert await engine.evaluate_timeouts(now) == []
        assert engine.get_device_state(phone_mac) == PresenceState.GRACE
        assert engine.compute_metrics().persons_home == 1

        # Exactamente al cumplir grace_period_sec (300s) transiciona a AWAY (`not_home`).
        now = grace_start + 300.0
        away_transitions = await engine.evaluate_timeouts(now)
        assert len(away_transitions) == 1
        assert away_transitions[0].previous_state == PresenceState.GRACE
        assert away_transitions[0].new_state == PresenceState.AWAY
        assert engine.get_device_state(phone_mac) == PresenceState.AWAY
        assert engine.compute_metrics().persons_home == 0


async def test_iot_grace_period_untrusted_tracking_and_reboot_hydration(tmp_path: Path) -> None:
    """Valida grace IoT (90s), registro untrusted e hidratación segura tras reinicio."""
    config = _build_test_config()
    db_path = tmp_path / "reboot.db"
    queue: asyncio.Queue[NetworkEvent] = asyncio.Queue()

    async with DeviceRepository(db_path) as repo:
        engine = StateEngine(config, queue, repository=repo)
        await engine.initialize(now=1000.0)

        # IoT entra HOME y luego expira exactamente tras 60s inactivity + 90s iot_grace_period_sec.
        await engine.process_event(
            NetworkEvent(timestamp=1000.0, mac="aa:bb:cc:dd:ee:20", ip="192.168.1.60", source="arp")
        )
        # Celular también queda HOME para verificar hidratación tras reinicio.
        await engine.process_event(
            NetworkEvent(timestamp=1000.0, mac="aa:bb:cc:dd:ee:10", ip="192.168.1.50", source="arp")
        )
        # Dispositivo desconocido se registra como untrusted sin entrar en grace targets.
        untrusted_tr = await engine.process_event(
            NetworkEvent(timestamp=1005.0, mac="02:aa:bb:cc:dd:99", ip="192.168.1.99", source="arp")
        )
        assert untrusted_tr is not None
        assert untrusted_tr.role == "untrusted"
        assert engine.compute_metrics().untrusted_online == 1

        # A t=1060s, IoT y teléfono entran a GRACE (solo los conocidos se devuelven al prober).
        await engine.evaluate_timeouts(1060.0)
        assert engine.get_device_state("aa:bb:cc:dd:ee:20") == PresenceState.GRACE
        assert engine.get_device_state("aa:bb:cc:dd:ee:10") == PresenceState.GRACE
        # Untrusted (last_seen=1005) entra en GRACE a t=1065s, pero NO debe ser sondeado.
        await engine.evaluate_timeouts(1065.0)
        grace_macs = {target.mac for target in engine.get_grace_targets()}
        assert grace_macs == {"aa:bb:cc:dd:ee:10", "aa:bb:cc:dd:ee:20"}

        # A t=1150s (1060 + 90s), IoT expira a AWAY mientras el celular (300s) sigue en GRACE.
        iot_away = await engine.evaluate_timeouts(1150.0)
        assert any(
            tr.mac == "aa:bb:cc:dd:ee:20" and tr.new_state == PresenceState.AWAY for tr in iot_away
        )
        assert engine.get_device_state("aa:bb:cc:dd:ee:10") == PresenceState.GRACE

    # Simula reinicio del proceso 10 minutos después con una nueva instancia de StateEngine.
    async with DeviceRepository(db_path) as repo2:
        # Marcamos el celular como HOME antiguo en SQLite para probar degradación segura a GRACE.
        await repo2.update_device_state("aa:bb:cc:dd:ee:10", PresenceState.HOME, last_seen=1000.0)
        restarted_engine = StateEngine(config, asyncio.Queue(), repository=repo2)
        await restarted_engine.initialize(now=1600.0)

        assert restarted_engine.get_device_state("aa:bb:cc:dd:ee:10") == PresenceState.GRACE
        assert restarted_engine.get_device_state("aa:bb:cc:dd:ee:20") == PresenceState.AWAY
        assert [t.mac for t in restarted_engine.get_grace_targets()] == ["aa:bb:cc:dd:ee:10"]


async def test_reused_and_swapped_slugs_do_not_break_startup(tmp_path: Path) -> None:
    """Reasignar un slug a otra MAC no viola la restricción UNIQUE de `devices.slug` en SQLite.

    Ocurre al sustituir un teléfono conservando su slug (y su entidad de Home Assistant), o al
    intercambiar los slugs de dos dispositivos en config.yaml.
    """
    old_phone = "aa:bb:cc:dd:ee:10"
    new_phone = "aa:bb:cc:dd:ee:11"
    cam = "aa:bb:cc:dd:ee:20"
    db_path = tmp_path / "slug_reuse.db"

    initial = AppConfig(
        devices=[
            DeviceConfig(mac=old_phone, slug="phone_primary", name="Teléfono", role="person"),
            DeviceConfig(mac=cam, slug="cam_living", name="Cámara Sala", role="iot"),
        ],
    )
    async with DeviceRepository(db_path) as repo:
        engine = StateEngine(initial, asyncio.Queue(), repository=repo)
        await engine.initialize(now=1000.0)
        await engine.process_event(
            NetworkEvent(timestamp=1000.0, mac=old_phone, ip="192.168.1.50", source="arp")
        )

    # Teléfono sustituido: la MAC nueva hereda el slug de la anterior en config.yaml.
    replaced = AppConfig(
        devices=[
            DeviceConfig(mac=new_phone, slug="phone_primary", name="Teléfono", role="person"),
            DeviceConfig(mac=cam, slug="cam_living", name="Cámara Sala", role="iot"),
        ],
    )
    bridge = MqttBridge(MqttConfig(), devices=replaced.devices)
    async with DeviceRepository(db_path) as repo:
        engine = StateEngine(replaced, asyncio.Queue(), repository=repo, mqtt_bridge=bridge)
        await engine.initialize(now=1100.0)

        new_record = await repo.get_device(new_phone)
        assert new_record is not None
        assert (new_record.slug, new_record.role) == ("phone_primary", "person")
        old_record = await repo.get_device(old_phone)
        assert old_record is not None
        assert (old_record.slug, old_record.role) == (None, "untrusted")

        # El teléfono retirado (aún en GRACE) no publica `home` en el tópico del nuevo.
        phone_payloads: list[str] = []
        while not bridge._outbound_queue.empty():
            envelope = bridge._outbound_queue.get_nowait()
            if envelope.topic == "netpresence/presence/phone_primary":
                phone_payloads.append(envelope.payload)
        assert phone_payloads == ["not_home"]

        # Si el teléfono viejo reaparece, se trata como untrusted y no se sondea.
        assert all(target.mac != old_phone for target in engine.get_grace_targets())
        transition = await engine.process_event(
            NetworkEvent(timestamp=1101.0, mac=old_phone, ip="192.168.1.50", source="arp")
        )
        assert transition is not None
        assert transition.role == "untrusted"

    # Dos dispositivos configurados intercambian sus slugs.
    swapped = AppConfig(
        devices=[
            DeviceConfig(mac=new_phone, slug="cam_living", name="Teléfono", role="person"),
            DeviceConfig(mac=cam, slug="phone_primary", name="Cámara Sala", role="iot"),
        ],
    )
    async with DeviceRepository(db_path) as repo:
        engine = StateEngine(swapped, asyncio.Queue(), repository=repo)
        await engine.initialize(now=1200.0)

        slugs = {record.mac: record.slug for record in await repo.list_devices()}
        assert slugs == {old_phone: None, new_phone: "cam_living", cam: "phone_primary"}


async def test_iot_offline_alert_only_for_iot_devices(tmp_path: Path) -> None:
    """IOT_OFFLINE (WARNING) al agotar la gracia de un dispositivo `iot`; nunca person ni infra."""
    phone, cam, server = "aa:bb:cc:dd:ee:10", "aa:bb:cc:dd:ee:20", "aa:bb:cc:dd:ee:30"
    config = AppConfig(
        devices=[
            DeviceConfig(mac=phone, slug="phone_primary", name="Teléfono", role="person"),
            DeviceConfig(mac=cam, slug="cam_living", name="Cámara Sala", role="iot"),
            DeviceConfig(mac=server, slug="home_server", name="Servidor", role="infra"),
        ],
    )
    bridge = MqttBridge(MqttConfig(), devices=config.devices)

    def latest_alert_attrs() -> dict[str, object]:
        payload = bridge._latest_state_by_topic[bridge.security_alert_attrs_topic].payload
        attrs = json.loads(payload)
        assert isinstance(attrs, dict)
        return attrs

    async with DeviceRepository(tmp_path / "iot_offline.db") as repo:
        monitor = SecurityMonitor(config, repository=repo, mqtt_bridge=bridge)
        engine = StateEngine(
            config,
            asyncio.Queue(),
            repository=repo,
            mqtt_bridge=bridge,
            security_monitor=monitor,
        )
        await engine.initialize(now=1000.0)
        for mac, ip in ((phone, "192.168.1.50"), (cam, "192.168.1.60"), (server, "192.168.1.70")):
            await engine.process_event(NetworkEvent(timestamp=1000.0, mac=mac, ip=ip, source="arp"))

        # GRACE (t=1060) no alerta: Home Assistant sigue viéndolos en línea.
        await engine.evaluate_timeouts(1060.0)
        assert bridge.security_alert_active is False

        # La cámara agota `iot_grace_period_sec` (90 s), pasa a AWAY y emite `IOT_OFFLINE` WARNING.
        await engine.evaluate_timeouts(1150.0)
        assert engine.get_device_state(cam) == PresenceState.AWAY
        assert bridge.security_alert_active is True
        attrs = latest_alert_attrs()
        assert (attrs["severity"], attrs["event_type"]) == ("WARNING", "IOT_OFFLINE")
        assert (attrs["mac"], attrs["ip"]) == (cam, "192.168.1.60")
        assert attrs["details"] == {
            "slug": "cam_living",
            "last_seen": 1000.0,
            "offline_after_sec": 150.0,
            "grace_period_sec": 90,
        }

        # Teléfono e infra agotan su gracia (240s) a t=1300 sin nuevas alertas.
        await engine.evaluate_timeouts(1300.0)
        assert engine.get_device_state(phone) == PresenceState.AWAY
        assert engine.get_device_state(server) == PresenceState.AWAY
        alerts = [
            event["payload"]["alert_type"]
            for event in await repo.list_recent_events(limit=50)
            if event["event_type"] == "SECURITY_ALERT"
        ]
        assert alerts == ["IOT_OFFLINE"]

    # Deshabilitado por configuración: no se emite.
    quiet = AppConfig(security=SecurityConfig(iot_offline_alerts=False), devices=config.devices)
    quiet_monitor = SecurityMonitor(quiet, mqtt_bridge=MqttBridge(MqttConfig()))
    offline = StateTransition(
        mac=cam,
        slug="cam_living",
        role="iot",
        previous_state=PresenceState.GRACE,
        new_state=PresenceState.AWAY,
        timestamp=1150.0,
    )
    quiet_alert = await quiet_monitor.report_iot_offline(
        offline,
        last_seen=1000.0,
        grace_period_sec=90,
    )
    assert quiet_alert is None


async def test_metrics_count_gateway_as_infra_and_vendor_is_persisted(tmp_path: Path) -> None:
    """El gateway configurado no infla `untrusted_online` y el fabricante llega a SQLite."""
    gateway, phone, stranger = "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:10", "b8:27:eb:12:34:56"
    config = AppConfig(
        network=NetworkConfig(gateway_ip="192.168.1.1", gateway_mac=gateway),
        devices=[DeviceConfig(mac=phone, slug="phone_primary", name="Teléfono", role="person")],
    )

    async with DeviceRepository(tmp_path / "metrics.db") as repo:
        engine = StateEngine(config, asyncio.Queue(), repository=repo)
        await engine.initialize(now=1000.0)
        seen = ((gateway, "192.168.1.1"), (phone, "192.168.1.50"), (stranger, "192.168.1.99"))
        for mac, ip in seen:
            await engine.process_event(NetworkEvent(timestamp=1000.0, mac=mac, ip=ip, source="arp"))

        assert engine.compute_metrics() == MetricsSummary(
            online_total=3,
            persons_home=1,
            iot_online=0,
            infra_online=1,
            untrusted_online=1,
        )

        record = await repo.get_device(stranger)
        assert record is not None
        assert record.vendor == "Raspberry Pi Foundation"


async def test_new_device_upserts_once_and_run_throttles_timeout_evaluations(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NEW_DEVICE hace un único upsert en SQLite y `run()` no evalúa timeouts por cada paquete."""
    config = _build_test_config()
    queue: asyncio.Queue[NetworkEvent] = asyncio.Queue()

    async with DeviceRepository(tmp_path / "single_upsert.db") as repo:
        monitor = SecurityMonitor(config, repository=repo)
        await monitor.initialize()
        engine = StateEngine(
            config,
            queue,
            repository=repo,
            security_monitor=monitor,
            eval_interval_sec=10.0,
        )
        await engine.initialize(now=1000.0)

        upsert_calls = 0
        original_upsert = repo.upsert_device

        async def counting_upsert(*args: object, **kwargs: object) -> None:
            nonlocal upsert_calls
            upsert_calls += 1
            await original_upsert(*args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(repo, "upsert_device", counting_upsert)

        await engine.process_event(
            NetworkEvent(timestamp=1005.0, mac="02:aa:bb:cc:dd:77", ip="192.168.1.77", source="arp")
        )
        assert upsert_calls == 1

        eval_calls = 0
        original_eval = engine.evaluate_timeouts

        async def counting_eval(
            now: float, *, mono_now: float | None = None
        ) -> list[StateTransition]:
            nonlocal eval_calls
            eval_calls += 1
            return await original_eval(now, mono_now=mono_now)

        monkeypatch.setattr(engine, "evaluate_timeouts", counting_eval)

        stop_event = asyncio.Event()
        runner = asyncio.create_task(engine.run(stop_event))
        for idx in range(5):
            queue.put_nowait(
                NetworkEvent(
                    timestamp=1010.0 + idx,
                    mac="aa:bb:cc:dd:ee:10",
                    ip="192.168.1.50",
                    source="arp",
                )
            )
        await asyncio.sleep(0.05)
        stop_event.set()
        await asyncio.wait_for(runner, timeout=1.0)
        assert eval_calls == 0
