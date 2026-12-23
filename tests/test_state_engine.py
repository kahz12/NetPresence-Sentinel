"""Unit tests for domain models and the `StateEngine` presence finite-state machine."""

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
                name="Primary Phone",
                role="person",
                grace_period_sec=300,
            ),
            DeviceConfig(
                mac="aa:bb:cc:dd:ee:20",
                slug="cam_living",
                name="Living Room Camera",
                role="iot",
            ),
        ],
    )


def test_network_event_is_immutable() -> None:
    """Verify `NetworkEvent` is immutable (`frozen=True`, `slots=True`) and normalizes MACs."""
    event = NetworkEvent(
        timestamp=1_700_000_000.0,
        mac="AA-BB-CC-DD-EE-10",
        ip="192.168.1.50",
        source="arp",
    )
    # Direct attribute assignment fails `mypy --strict`, while a literal attribute name in
    # `setattr` trips Ruff `B010`; binding the name in a variable tests runtime immutability
    # cleanly under both static checks.
    attr = "mac"

    assert event.mac == "aa:bb:cc:dd:ee:10"
    with pytest.raises(FrozenInstanceError):
        setattr(event, attr, "00:00:00:00:00:00")

    assert PresenceState.HOME == "HOME"
    assert PresenceState.GRACE == "GRACE"
    assert PresenceState.AWAY == "AWAY"


async def test_fsm_transition_away_to_home(tmp_path: Path) -> None:
    """Verify immediate `AWAY -> HOME` transition, SQLite persistence, and metrics updates."""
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

        # Subsequent packets while already `HOME` do not emit duplicate transitions.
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
    """Simulate 2 hours of Doze with zero false `not_home` flips, then exact grace expiry."""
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

        # Phone arrives home at t=0.
        await engine.process_event(
            NetworkEvent(timestamp=now, mac=phone_mac, ip="192.168.1.50", source="arp")
        )
        assert engine.get_device_state(phone_mac) == PresenceState.HOME

        # Advance 2 hours in 720 steps of 10 s. The phone emits no spontaneous traffic and answers
        # only active probes while in `GRACE`.
        for _step in range(720):
            now += 10.0
            transitions = await engine.evaluate_timeouts(now)
            assert all(t.new_state != PresenceState.AWAY for t in transitions)

            await prober.probe_due_targets()
            while not queue.empty():
                await engine.process_event(queue.get_nowait())

        assert engine.get_device_state(phone_mac) in (PresenceState.HOME, PresenceState.GRACE)
        assert engine.compute_metrics().persons_home == 1

        # If currently `HOME`, step forward cleanly to enter `GRACE`.
        if engine.get_device_state(phone_mac) == PresenceState.HOME:
            now += config.presence.inactivity_threshold_sec
            entered_grace = await engine.evaluate_timeouts(now)
            assert len(entered_grace) == 1
            assert entered_grace[0].new_state == PresenceState.GRACE

        # Phone leaves Wi-Fi: probes will now go unanswered.
        wifi_enabled = False
        grace_start = now

        # One second before `grace_period_sec` (300 s) elapses, the host remains in `GRACE`.
        now = grace_start + 299.0
        await prober.probe_due_targets()
        assert queue.empty()
        assert await engine.evaluate_timeouts(now) == []
        assert engine.get_device_state(phone_mac) == PresenceState.GRACE
        assert engine.compute_metrics().persons_home == 1

        # At exactly `grace_period_sec` (300 s), the host transitions to `AWAY` (`not_home`).
        now = grace_start + 300.0
        away_transitions = await engine.evaluate_timeouts(now)
        assert len(away_transitions) == 1
        assert away_transitions[0].previous_state == PresenceState.GRACE
        assert away_transitions[0].new_state == PresenceState.AWAY
        assert engine.get_device_state(phone_mac) == PresenceState.AWAY
        assert engine.compute_metrics().persons_home == 0


async def test_iot_grace_period_untrusted_tracking_and_reboot_hydration(tmp_path: Path) -> None:
    """Validate IoT grace (90 s), `untrusted` tracking, and safe restart hydration."""
    config = _build_test_config()
    db_path = tmp_path / "reboot.db"
    queue: asyncio.Queue[NetworkEvent] = asyncio.Queue()

    async with DeviceRepository(db_path) as repo:
        engine = StateEngine(config, queue, repository=repo)
        await engine.initialize(now=1000.0)

        # IoT host enters `HOME` and later expires after 60 s inactivity + 90 s `iot_grace_period`.
        await engine.process_event(
            NetworkEvent(timestamp=1000.0, mac="aa:bb:cc:dd:ee:20", ip="192.168.1.60", source="arp")
        )
        # Phone also enters `HOME` to verify restart hydration below.
        await engine.process_event(
            NetworkEvent(timestamp=1000.0, mac="aa:bb:cc:dd:ee:10", ip="192.168.1.50", source="arp")
        )
        # Unknown MAC is tracked as `untrusted` without becoming an active probe target.
        untrusted_tr = await engine.process_event(
            NetworkEvent(timestamp=1005.0, mac="02:aa:bb:cc:dd:99", ip="192.168.1.99", source="arp")
        )
        assert untrusted_tr is not None
        assert untrusted_tr.role == "untrusted"
        assert engine.compute_metrics().untrusted_online == 1

        # At t=1060 s, phone and IoT enter `GRACE` (only configured devices become probe targets).
        await engine.evaluate_timeouts(1060.0)
        assert engine.get_device_state("aa:bb:cc:dd:ee:20") == PresenceState.GRACE
        assert engine.get_device_state("aa:bb:cc:dd:ee:10") == PresenceState.GRACE
        # The `untrusted` host (last_seen=1005) enters `GRACE` at t=1065 s, but is never probed.
        await engine.evaluate_timeouts(1065.0)
        grace_macs = {target.mac for target in engine.get_grace_targets()}
        assert grace_macs == {"aa:bb:cc:dd:ee:10", "aa:bb:cc:dd:ee:20"}

        # At t=1150 s (1060 + 90 s), the IoT device expires to `AWAY` while the phone stays `GRACE`.
        iot_away = await engine.evaluate_timeouts(1150.0)
        assert any(
            tr.mac == "aa:bb:cc:dd:ee:20" and tr.new_state == PresenceState.AWAY for tr in iot_away
        )
        assert engine.get_device_state("aa:bb:cc:dd:ee:10") == PresenceState.GRACE

    # Simulate a daemon restart 10 minutes later against the same SQLite database.
    async with DeviceRepository(db_path) as repo2:
        # Mark the phone as stale `HOME` in SQLite to verify graceful degradation into `GRACE`.
        await repo2.update_device_state("aa:bb:cc:dd:ee:10", PresenceState.HOME, last_seen=1000.0)
        restarted_engine = StateEngine(config, asyncio.Queue(), repository=repo2)
        await restarted_engine.initialize(now=1600.0)

        assert restarted_engine.get_device_state("aa:bb:cc:dd:ee:10") == PresenceState.GRACE
        assert restarted_engine.get_device_state("aa:bb:cc:dd:ee:20") == PresenceState.AWAY
        assert [t.mac for t in restarted_engine.get_grace_targets()] == ["aa:bb:cc:dd:ee:10"]


async def test_reused_and_swapped_slugs_do_not_break_startup(tmp_path: Path) -> None:
    """Reassigning a slug to a new MAC respects SQLite's `devices.slug` UNIQUE constraint.

    Covers replacing a phone while keeping its slug (and Home Assistant entity) as well as
    swapping slugs between two existing configured devices.
    """
    old_phone = "aa:bb:cc:dd:ee:10"
    new_phone = "aa:bb:cc:dd:ee:11"
    cam = "aa:bb:cc:dd:ee:20"
    db_path = tmp_path / "slug_reuse.db"

    initial = AppConfig(
        devices=[
            DeviceConfig(mac=old_phone, slug="phone_primary", name="Phone", role="person"),
            DeviceConfig(mac=cam, slug="cam_living", name="Living Room Camera", role="iot"),
        ],
    )
    async with DeviceRepository(db_path) as repo:
        engine = StateEngine(initial, asyncio.Queue(), repository=repo)
        await engine.initialize(now=1000.0)
        await engine.process_event(
            NetworkEvent(timestamp=1000.0, mac=old_phone, ip="192.168.1.50", source="arp")
        )

    # Hardware replacement: the new MAC inherits `phone_primary` in `config.yaml`.
    replaced = AppConfig(
        devices=[
            DeviceConfig(mac=new_phone, slug="phone_primary", name="Phone", role="person"),
            DeviceConfig(mac=cam, slug="cam_living", name="Living Room Camera", role="iot"),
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

        # The retired phone (still hydrated in `GRACE`) must not publish `home` to the new topic.
        phone_payloads: list[str] = []
        while not bridge._outbound_queue.empty():
            envelope = bridge._outbound_queue.get_nowait()
            if envelope.topic == "netpresence/presence/phone_primary":
                phone_payloads.append(envelope.payload)
        assert phone_payloads == ["not_home"]

        # If the retired phone reappears, it is tracked as `untrusted` and excluded from probing.
        assert all(target.mac != old_phone for target in engine.get_grace_targets())
        transition = await engine.process_event(
            NetworkEvent(timestamp=1101.0, mac=old_phone, ip="192.168.1.50", source="arp")
        )
        assert transition is not None
        assert transition.role == "untrusted"

    # Two configured devices swap their slugs.
    swapped = AppConfig(
        devices=[
            DeviceConfig(mac=new_phone, slug="cam_living", name="Phone", role="person"),
            DeviceConfig(mac=cam, slug="phone_primary", name="Living Room Camera", role="iot"),
        ],
    )
    async with DeviceRepository(db_path) as repo:
        engine = StateEngine(swapped, asyncio.Queue(), repository=repo)
        await engine.initialize(now=1200.0)

        slugs = {record.mac: record.slug for record in await repo.list_devices()}
        assert slugs == {old_phone: None, new_phone: "cam_living", cam: "phone_primary"}


async def test_iot_offline_alert_only_for_iot_devices(tmp_path: Path) -> None:
    """Emit `IOT_OFFLINE` (`WARNING`) only when an `iot` device expires to `AWAY`."""
    phone, cam, server = "aa:bb:cc:dd:ee:10", "aa:bb:cc:dd:ee:20", "aa:bb:cc:dd:ee:30"
    config = AppConfig(
        devices=[
            DeviceConfig(mac=phone, slug="phone_primary", name="Phone", role="person"),
            DeviceConfig(mac=cam, slug="cam_living", name="Living Room Camera", role="iot"),
            DeviceConfig(mac=server, slug="home_server", name="Server", role="infra"),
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

        # Entering `GRACE` at t=1060 s does not alert; Home Assistant still sees every host online.
        await engine.evaluate_timeouts(1060.0)
        assert bridge.security_alert_active is False

        # Camera exhausts `iot_grace_period_sec` (90 s), moves to `AWAY`, and emits `IOT_OFFLINE`.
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

        # Phone and `infra` server expire their 240 s grace at t=1300 s with no additional alerts.
        await engine.evaluate_timeouts(1300.0)
        assert engine.get_device_state(phone) == PresenceState.AWAY
        assert engine.get_device_state(server) == PresenceState.AWAY
        alerts = [
            event["payload"]["alert_type"]
            for event in await repo.list_recent_events(limit=50)
            if event["event_type"] == "SECURITY_ALERT"
        ]
        assert alerts == ["IOT_OFFLINE"]

    # Disabled via configuration: no alert is emitted.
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
    """Count configured `gateway_mac` under `infra` and persist resolved OUI vendors to SQLite."""
    gateway, phone, stranger = "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:10", "b8:27:eb:12:34:56"
    config = AppConfig(
        network=NetworkConfig(gateway_ip="192.168.1.1", gateway_mac=gateway),
        devices=[DeviceConfig(mac=phone, slug="phone_primary", name="Phone", role="person")],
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
    """Verify `NEW_DEVICE` upserts once in SQLite and `run()` throttles timeout evaluations."""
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


async def test_unseen_configured_device_records_zero_timestamps_until_first_packet(
    tmp_path: Path,
) -> None:
    """Keep `first_seen` and `last_seen` at 0.0 on startup until a configured host speaks."""
    config = _build_test_config()
    async with DeviceRepository(tmp_path / "never_seen.db") as repo:
        engine = StateEngine(config, asyncio.Queue(), repository=repo)
        await engine.initialize(now=1000.0)

        before = await repo.get_device("aa:bb:cc:dd:ee:10")
        assert before is not None
        assert before.state == PresenceState.AWAY
        assert before.first_seen == 0.0
        assert before.last_seen == 0.0

        await engine.process_event(
            NetworkEvent(timestamp=1250.0, mac="aa:bb:cc:dd:ee:10", ip="192.168.1.50", source="arp")
        )
        after = await repo.get_device("aa:bb:cc:dd:ee:10")
        assert after is not None
        assert after.first_seen == 1250.0
        assert after.last_seen == 1250.0

        # Subsequent events advance `last_seen` while preserving the genuine `first_seen`.
        await engine.process_event(
            NetworkEvent(timestamp=1400.0, mac="aa:bb:cc:dd:ee:10", ip="192.168.1.50", source="arp")
        )
        later = await repo.get_device("aa:bb:cc:dd:ee:10")
        assert later is not None
        assert later.first_seen == 1250.0
        assert later.last_seen == 1400.0


async def test_state_engine_dual_stack_ipv6_fingerprints_and_dhcp_server_reply(
    tmp_path: Path,
) -> None:
    """Persist IPv6 + fingerprints, probe IPv6-only GRACE hosts, and ignore DHCP server replies."""
    config = _build_test_config()
    db_path = tmp_path / "dual_stack.db"

    async with DeviceRepository(db_path) as repo:
        engine = StateEngine(config, asyncio.Queue(), repository=repo)
        await engine.initialize(now=1000.0)

        # DHCP server reply never flips presence to HOME.
        assert (
            await engine.process_event(
                NetworkEvent(
                    timestamp=1005.0,
                    mac="aa:bb:cc:dd:ee:10",
                    ip="192.168.1.1",
                    source="dhcp",
                    is_dhcp_server_reply=True,
                    offered_ip="192.168.1.50",
                )
            )
            is None
        )
        assert engine.get_device_state("aa:bb:cc:dd:ee:10") == PresenceState.AWAY

        # IPv6-only NDP + mDNS fingerprint brings the device HOME and persists v2 metadata.
        transition = await engine.process_event(
            NetworkEvent(
                timestamp=1010.0,
                mac="aa:bb:cc:dd:ee:10",
                source="ndp",
                ipv6="2001:db8::10",
                ipv6_link_local="fe80::10",
            )
        )
        assert transition is not None
        assert transition.new_state == PresenceState.HOME

        await engine.process_event(
            NetworkEvent(
                timestamp=1015.0,
                mac="aa:bb:cc:dd:ee:10",
                source="mdns",
                device_model="Apple iPhone (iPhone15,2)",
                os_hint="iOS",
                mdns_services=("_airplay._tcp",),
            )
        )
        await engine.process_event(
            NetworkEvent(
                timestamp=1016.0,
                mac="aa:bb:cc:dd:ee:10",
                source="mdns",
                mdns_services=("_companion-link._tcp",),
            )
        )

        # After inactivity, the IPv6-only device enters GRACE and is exported with `fe80::10`.
        await engine.evaluate_timeouts(now=1080.0)
        assert engine.get_device_state("aa:bb:cc:dd:ee:10") == PresenceState.GRACE
        targets = engine.get_grace_targets()
        assert len(targets) == 1
        assert targets[0].ip is None
        assert targets[0].ipv6_link_local == "fe80::10"

        # Restart hydrates all five v2 columns cleanly from SQLite.
        restarted = StateEngine(config, asyncio.Queue(), repository=repo)
        await restarted.initialize(now=1085.0)
        record = await repo.get_device("aa:bb:cc:dd:ee:10")
        assert record is not None
        assert record.last_ipv6 == "2001:db8::10"
        assert record.ipv6_link_local == "fe80::10"
        assert record.device_model == "Apple iPhone (iPhone15,2)"
        assert record.os_hint == "iOS"
        assert record.mdns_services == ("_airplay._tcp", "_companion-link._tcp")
