"""Unit and async tests for L2/L3 security rules, IoT port drift, and Telegram delivery."""

import asyncio
import itertools
import json
import logging
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import httpx
import pytest

from netpresence.bridge.mqtt_client import MqttBridge
from netpresence.bridge.notifier import TelegramNotifier, _parse_retry_after
from netpresence.config import (
    AppConfig,
    DeviceConfig,
    MqttConfig,
    NetworkConfig,
    SecurityConfig,
    TelegramConfig,
)
from netpresence.core.security import SecurityMonitor, default_tcp_port_scanner
from netpresence.core.state_engine import StateEngine
from netpresence.main import configure_logging
from netpresence.models import (
    IotScanTarget,
    NetworkEvent,
    PresenceState,
    SecurityAlert,
    is_randomized_mac,
)
from netpresence.oui import lookup_vendor
from netpresence.storage.repository import DeviceRepository


def _build_security_config(*, telegram_enabled: bool = True) -> AppConfig:
    return AppConfig(
        network=NetworkConfig(
            gateway_ip="192.168.1.1",
            gateway_mac="aa:bb:cc:dd:ee:01",
        ),
        telegram=TelegramConfig(
            enabled=telegram_enabled,
            bot_token="123:TESTTOKEN" if telegram_enabled else "",
            chat_id="-100999" if telegram_enabled else "",
        ),
        security=SecurityConfig(
            detect_unknown_macs=True,
            port_drift_enabled=True,
            port_drift_interval_hours=24,
            monitored_iot_ports=(22, 23, 80, 443, 554, 6668, 8080),
        ),
        devices=[
            DeviceConfig(
                mac="aa:bb:cc:dd:ee:10",
                slug="phone_primary",
                name="Primary Phone",
                role="person",
            ),
            DeviceConfig(
                mac="aa:bb:cc:dd:ee:20",
                slug="cam_living",
                name="Living Room Camera",
                role="iot",
            ),
        ],
    )


def test_is_randomized_mac_bit_locally_administered() -> None:
    """Validate Locally Administered bit detection (`{2, 6, a, e}`) and invalid MAC rejection."""
    for randomized in (
        "02:11:22:33:44:55",
        "16-11-22-33-44-55",
        "CA:11:22:33:44:55",
        "fe:11:22:33:44:55",
    ):
        assert is_randomized_mac(randomized) is True

    for factory in (
        "00:11:22:33:44:55",
        "a4:bb:cc:dd:ee:ff",
        "b8:27:eb:01:02:03",
        "dc:a6:32:aa:bb:cc",
    ):
        assert is_randomized_mac(factory) is False

    with pytest.raises(ValueError, match="Invalid MAC"):
        is_randomized_mac("invalid-mac")


async def test_unknown_mac_emits_new_device_alert_once_and_persists_untrusted(
    tmp_path: Path,
) -> None:
    """Verify `untrusted` persistence, randomized-MAC flag, OUI vendor, and single `NEW_DEVICE`."""
    telegram_calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        telegram_calls.append(request)
        return httpx.Response(200, json={"ok": True})

    config = _build_security_config(telegram_enabled=True)
    mqtt_bridge = MqttBridge(MqttConfig(), devices=config.devices)
    db_path = tmp_path / "sec_new.db"

    async with (
        DeviceRepository(db_path) as repo,
        TelegramNotifier(config.telegram, transport=httpx.MockTransport(handler)) as notifier,
    ):
        monitor = SecurityMonitor(
            config,
            repository=repo,
            mqtt_bridge=mqtt_bridge,
            notifier=notifier,
        )
        await monitor.initialize()

        # Configured MACs never raise `NEW_DEVICE`.
        known_alerts = await monitor.inspect_event(
            NetworkEvent(timestamp=1000.0, mac="aa:bb:cc:dd:ee:10", ip="192.168.1.50", source="arp")
        )
        assert known_alerts == []

        # Unknown randomized MAC emits `NEW_DEVICE` (`WARNING`) with `is_randomized_mac=True`.
        guest_mac = "02:aa:bb:cc:dd:88"
        alerts = await monitor.inspect_event(
            NetworkEvent(
                timestamp=1005.0,
                mac=guest_mac,
                ip="192.168.1.88",
                source="dhcp",
                hostname="guest-phone",
            )
        )
        assert len(alerts) == 1
        assert alerts[0].event_type == "NEW_DEVICE"
        assert alerts[0].severity == "WARNING"
        assert alerts[0].details["is_randomized_mac"] is True
        assert alerts[0].details["hostname"] == "guest-phone"
        # Randomized MACs carry no IEEE manufacturer OUI.
        assert alerts[0].details["vendor"] is None
        # `NEW_DEVICE` is `WARNING` and absent from `notify_event_types`, so Telegram stays quiet.
        await notifier.flush()
        assert telegram_calls == []

        # Subsequent packets from the same unknown MAC do not repeat `NEW_DEVICE`.
        second = await monitor.inspect_event(
            NetworkEvent(timestamp=1010.0, mac=guest_mac, ip="192.168.1.88", source="arp")
        )
        assert second == []

        # Confirm `untrusted` role, `is_randomized` flag, and `events_log` entry in SQLite.
        record = await repo.get_device(guest_mac)
        assert record is not None
        assert record.role == "untrusted"
        assert record.is_randomized is True
        assert record.last_ip == "192.168.1.88"
        assert record.vendor is None

        # Factory MAC (Raspberry Pi OUI): resolved vendor appears in both alert and SQLite row.
        pi_alerts = await monitor.inspect_event(
            NetworkEvent(timestamp=1020.0, mac="b8:27:eb:12:34:56", ip="192.168.1.89", source="arp")
        )
        assert [alert.details["vendor"] for alert in pi_alerts] == ["Raspberry Pi Foundation"]
        pi_record = await repo.get_device("b8:27:eb:12:34:56")
        assert pi_record is not None
        assert pi_record.vendor == "Raspberry Pi Foundation"

        events = await repo.list_recent_events(limit=10)
        assert any(ev["event_type"] == "SECURITY_ALERT" for ev in events)

        # After restarting `SecurityMonitor`, MACs already in SQLite do not alert again.
        monitor_restarted = SecurityMonitor(config, repository=repo)
        await monitor_restarted.initialize()
        after_restart = await monitor_restarted.inspect_event(
            NetworkEvent(timestamp=2000.0, mac=guest_mac, ip="192.168.1.88", source="arp")
        )
        assert after_restart == []


async def test_gateway_arp_spoofing_emits_critical_alert_mqtt_and_telegram(
    tmp_path: Path,
) -> None:
    """Emit `CRITICAL` `IP_SPOOF` on gateway spoofing across MQTT and Telegram with cooldown."""
    sent_requests: list[tuple[str, dict[str, object]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent_requests.append((str(request.url), json.loads(request.content.decode("utf-8"))))
        return httpx.Response(200, json={"ok": True})

    config = _build_security_config(telegram_enabled=True)
    mqtt_bridge = MqttBridge(MqttConfig(), devices=config.devices)

    async with (
        DeviceRepository(tmp_path / "sec_spoof.db") as repo,
        TelegramNotifier(config.telegram, transport=httpx.MockTransport(handler)) as notifier,
    ):
        monitor = SecurityMonitor(
            config,
            repository=repo,
            mqtt_bridge=mqtt_bridge,
            notifier=notifier,
            alert_cooldown_sec=60.0,
        )
        await monitor.initialize()

        # Legitimate ARP from the pinned gateway MAC raises no alert.
        legit = await monitor.inspect_event(
            NetworkEvent(
                timestamp=1000.0,
                mac="aa:bb:cc:dd:ee:01",
                ip="192.168.1.1",
                source="arp",
                is_gratuitous_arp=True,
            )
        )
        assert legit == []

        # Another MAC claiming `gateway_ip` raises `CRITICAL` and queues Telegram delivery.
        attacker_mac = "de:ad:be:ef:00:01"
        spoof_alerts = await monitor.inspect_event(
            NetworkEvent(
                timestamp=1005.0,
                mac=attacker_mac,
                ip="192.168.1.1",
                source="arp",
                is_gratuitous_arp=True,
            )
        )
        spoof_types = [alert.event_type for alert in spoof_alerts]
        assert "IP_SPOOF" in spoof_types
        critical = next(a for a in spoof_alerts if a.event_type == "IP_SPOOF")
        assert critical.severity == "CRITICAL"
        assert critical.details["expected_mac"] == "aa:bb:cc:dd:ee:01"
        assert critical.details["spoofed_mac"] == attacker_mac
        assert critical.details["owner"] == "gateway"
        assert critical.details["reason"] == "static_ip"

        # Telegram delivery runs asynchronously; `flush()` drains the queue deterministically.
        await notifier.flush()
        assert len(sent_requests) == 1
        url, body = sent_requests[0]
        assert url == "https://api.telegram.org/bot123:TESTTOKEN/sendMessage"
        assert body["chat_id"] == "-100999"
        assert body["parse_mode"] == "HTML"
        assert "IP_SPOOF" in str(body["text"])

        # Repeated spoof packets inside the cooldown (10 s < 60 s) do not flood Telegram.
        flood = await monitor.inspect_event(
            NetworkEvent(timestamp=1015.0, mac=attacker_mac, ip="192.168.1.1", source="arp")
        )
        assert flood == []
        await notifier.flush()
        assert len(sent_requests) == 1

        # Once the cooldown expires (65 s >= 60 s), a fresh `CRITICAL` alert is delivered.
        after_cooldown = await monitor.inspect_event(
            NetworkEvent(timestamp=1070.0, mac=attacker_mac, ip="192.168.1.1", source="arp")
        )
        assert len(after_cooldown) == 1
        assert after_cooldown[0].event_type == "IP_SPOOF"
        await notifier.flush()
        assert len(sent_requests) == 2


_BROKER_MAC = "aa:bb:cc:dd:ee:30"
_BROKER_IP = "192.168.1.10"
_ATTACKER_MAC = "de:ad:be:ef:00:01"


def _arp(ts: float, mac: str, ip: str, *, frame_mac: str | None = None) -> NetworkEvent:
    return NetworkEvent(timestamp=ts, mac=mac, ip=ip, source="arp", frame_mac=frame_mac or mac)


def _spoof_monitor(*, arp_proxy_macs: tuple[str, ...] = ()) -> SecurityMonitor:
    """Build a monitor with gateway and static-IP broker, disabling `NEW_DEVICE` to isolate ARP."""
    return SecurityMonitor(
        AppConfig(
            network=NetworkConfig(gateway_ip="192.168.1.1", gateway_mac="aa:bb:cc:dd:ee:01"),
            security=SecurityConfig(detect_unknown_macs=False, arp_proxy_macs=arp_proxy_macs),
            devices=[
                DeviceConfig(
                    mac=_BROKER_MAC,
                    slug="mqtt_broker",
                    name="Broker",
                    role="infra",
                    static_ip=_BROKER_IP,
                ),
                DeviceConfig(mac="aa:bb:cc:dd:ee:10", slug="phone", name="Phone"),
            ],
        )
    )


async def test_static_ip_claims_are_critical_for_every_protected_device() -> None:
    """Raise `CRITICAL` whenever another MAC claims a static IP, regardless of owner silence."""
    monitor = _spoof_monitor()
    assert await monitor.inspect_event(_arp(1000.0, _BROKER_MAC, _BROKER_IP)) == []

    # A MitM attacker claims two victims' IPs from the same MAC back to back: cooldown on the
    # first IP must not mask the alert for the second IP.
    late = 1000.0 + 5 * 86_400.0
    emitted = [
        *await monitor.inspect_event(_arp(late, _ATTACKER_MAC, _BROKER_IP)),
        *await monitor.inspect_event(_arp(late + 1.0, _ATTACKER_MAC, "192.168.1.1")),
        *await monitor.inspect_event(_arp(late + 2.0, _ATTACKER_MAC, _BROKER_IP)),
    ]
    assert [(a.event_type, a.severity, a.ip, a.details["owner"]) for a in emitted] == [
        ("IP_SPOOF", "CRITICAL", _BROKER_IP, "mqtt_broker"),
        ("IP_SPOOF", "CRITICAL", "192.168.1.1", "gateway"),
    ]
    assert emitted[0].details["expected_mac"] == _BROKER_MAC
    assert emitted[0].details["spoofed_mac"] == _ATTACKER_MAC

    # Repeated spoofing never transfers ownership away from the declared static owner.
    again = await monitor.inspect_event(_arp(late + 600.0, _ATTACKER_MAC, _BROKER_IP))
    assert [a.details["expected_mac"] for a in again] == [_BROKER_MAC]
    assert await monitor.inspect_event(_arp(late + 601.0, _BROKER_MAC, _BROKER_IP)) == []


async def test_live_ip_conflict_alerts_but_dhcp_reassignment_does_not() -> None:
    """Raise `live_conflict` (`WARNING`) only if a dynamic owner was active within 60 seconds."""
    monitor = _spoof_monitor()
    phone, other, ip = "aa:bb:cc:dd:ee:10", "02:aa:bb:cc:dd:02", "192.168.1.50"
    assert await monitor.inspect_event(_arp(1000.0, phone, ip)) == []

    # DHCP REQUESTs merely ask for a lease (which the server may refuse), and mDNS never alters
    # peer ARP caches: neither protocol counts as claiming L2->L3 IP ownership.
    for source in ("dhcp", "mdns"):
        event = NetworkEvent(timestamp=1001.0, mac=other, ip=ip, source=source)
        assert await monitor.inspect_event(event) == []

    # mDNS traffic from the current owner refreshes its activity timestamp, so 59 s later a
    # competing ARP still raises `live_conflict`.
    await monitor.inspect_event(NetworkEvent(timestamp=1030.0, mac=phone, ip=ip, source="mdns"))
    conflict = await monitor.inspect_event(_arp(1089.0, other, ip))
    assert [(a.event_type, a.severity) for a in conflict] == [("IP_SPOOF", "WARNING")]
    assert conflict[0].details["reason"] == "live_conflict"
    assert conflict[0].details["owner"] == "phone"
    assert conflict[0].details["expected_mac"] == phone

    # After 60 s of silence from the prior owner, the IP transfers silently as a DHCP lease reuse.
    assert await monitor.inspect_event(_arp(1090.0, other, ip)) == []
    assert monitor._ip_owners[ip].mac == other


async def test_arp_mac_mismatch_alerts_once_per_sender_and_teaches_nothing() -> None:
    """Flag mismatched ARP frames per L2 sender without mutating the IP ownership table."""
    monitor = _spoof_monitor()
    phone, ip = "aa:bb:cc:dd:ee:10", "192.168.1.50"

    alerts = await monitor.inspect_event(_arp(1000.0, phone, ip, frame_mac=_ATTACKER_MAC))
    assert [(a.event_type, a.severity) for a in alerts] == [("ARP_MAC_MISMATCH", "WARNING")]
    assert alerts[0].details["arp_mac"] == phone
    assert alerts[0].details["frame_mac"] == _ATTACKER_MAC
    assert ip not in monitor._ip_owners

    # Cooldown tracks the L2 frame sender even when forged `hwsrc` addresses vary.
    other = _arp(1001.0, "02:aa:bb:cc:dd:02", "192.168.1.51", frame_mac=_ATTACKER_MAC)
    assert await monitor.inspect_event(other) == []

    # A forged frame never refreshes the legitimate owner's `last_seen` timestamp.
    await monitor.inspect_event(_arp(1010.0, phone, ip))
    await monitor.inspect_event(_arp(1060.0, phone, ip, frame_mac=_ATTACKER_MAC))
    assert monitor._ip_owners[ip].last_seen == 1010.0

    # Claiming a static IP inside a mismatched frame triggers both rules independently.
    both = await monitor.inspect_event(
        _arp(1200.0, "02:aa:bb:cc:dd:03", _BROKER_IP, frame_mac=_ATTACKER_MAC)
    )
    assert [a.event_type for a in both] == ["ARP_MAC_MISMATCH", "IP_SPOOF"]


async def test_arp_proxy_macs_silence_repeaters_without_hiding_their_clients() -> None:
    """Allow authorized repeaters to rewrite frames and proxy-ARP without hiding spoofed clients."""
    repeater = "9c:53:22:00:00:30"
    monitor = _spoof_monitor(arp_proxy_macs=(repeater.upper(),))
    phone, ip = "aa:bb:cc:dd:ee:10", "192.168.1.50"

    # Frame rewritten by the repeater: no mismatch alert, and the client's real MAC owns the IP.
    assert await monitor.inspect_event(_arp(1000.0, phone, ip, frame_mac=repeater)) == []
    assert monitor._ip_owners[ip].mac == phone

    # Repeater answering directly for a client or static host raises no alert and never takes over.
    assert await monitor.inspect_event(_arp(1005.0, repeater, ip)) == []
    assert await monitor.inspect_event(_arp(1006.0, repeater, _BROKER_IP)) == []
    assert monitor._ip_owners[ip].mac == phone

    # An attacker behind the repeater spoofing a protected static IP is still caught.
    spoof = await monitor.inspect_event(_arp(1010.0, _ATTACKER_MAC, _BROKER_IP, frame_mac=repeater))
    assert [a.event_type for a in spoof] == ["IP_SPOOF"]


async def test_host_address_is_protected_and_owner_table_stays_bounded() -> None:
    """Defend the local host's IP automatically and keep dynamic IP owner entries bounded."""
    monitor = _spoof_monitor()
    host_mac = "aa:bb:cc:00:00:05"
    binding: list[tuple[str, str] | None] = [("192.168.1.5", host_mac)]
    monitor.refresh_host_binding(1000.0)
    monitor.set_host_binding_provider(lambda: binding[0])

    # Even if another MAC was dynamically recorded first, the kernel-reported host binding wins.
    await monitor.inspect_event(_arp(999.0, _ATTACKER_MAC, "192.168.1.5"))
    monitor.refresh_host_binding(1000.0)
    alerts = await monitor.inspect_event(_arp(1001.0, _ATTACKER_MAC, "192.168.1.5"))
    assert [(a.severity, a.details["owner"]) for a in alerts] == [("WARNING", "sentinel")]

    # Explicit `static_ip` declarations in `config.yaml` still take precedence over host binding.
    binding[0] = (_BROKER_IP, host_mac)
    monitor.refresh_host_binding(1002.0)
    assert monitor._ip_owners[_BROKER_IP].mac == _BROKER_MAC

    # Down or unaddressed interface is a safe no-op.
    binding[0] = None
    monitor.refresh_host_binding(1003.0)

    # Off-subnet IPs are never learned, and expired dynamic owners are pruned.
    for index in range(2, 200):
        await monitor.inspect_event(_arp(1004.0, _ATTACKER_MAC, f"10.0.0.{index}"))
        await monitor.inspect_event(_arp(1004.0, _ATTACKER_MAC, f"192.168.1.{index}"))
    assert all(ip.startswith("192.168.1.") for ip in monitor._ip_owners)
    monitor.prune_stale_state(1065.0)
    assert set(monitor._ip_owners) == {"192.168.1.1", _BROKER_IP}


async def test_telegram_notifier_disabled_non_critical_and_retry_resilience() -> None:
    """Verify enabled/severity filters, retry on transient 502, and graceful failure on 503."""
    attempts = 0

    def flaky_handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(502, text="Bad Gateway")
        return httpx.Response(200, json={"ok": True})

    warning_alert = SecurityAlert(
        severity="WARNING",
        event_type="PORT_DRIFT",
        mac="aa:bb:cc:dd:ee:20",
        ip="192.168.1.60",
        details={"new_ports": [23]},
        timestamp=1_700_000_000.0,
    )
    critical_alert = SecurityAlert(
        severity="CRITICAL",
        event_type="IP_SPOOF",
        mac="de:ad:be:ef:00:01",
        ip="192.168.1.1",
        details={"expected_mac": "aa:bb:cc:dd:ee:01"},
        timestamp=1_700_000_001.0,
    )

    # Disabled notifier never performs any HTTP call.
    async with TelegramNotifier(
        TelegramConfig(enabled=False),
        transport=httpx.MockTransport(flaky_handler),
        retry_delay_sec=0.0,
    ) as disabled_notifier:
        await disabled_notifier.send_alert(critical_alert)
    assert attempts == 0

    # Enabled: `WARNING` is filtered out, while `CRITICAL` retries once after a transient 502.
    async with TelegramNotifier(
        TelegramConfig(enabled=True, bot_token="123:TOK", chat_id="999"),
        transport=httpx.MockTransport(flaky_handler),
        retry_delay_sec=0.0,
    ) as notifier:
        await notifier.send_alert(warning_alert)
        assert attempts == 0

        await notifier.send_alert(critical_alert)
        assert attempts == 2

    # Persistent outage returns `False` instead of raising out of `send_alert`.
    def always_down(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="Service Unavailable")

    async with TelegramNotifier(
        TelegramConfig(enabled=True, bot_token="123:TOK", chat_id="999"),
        transport=httpx.MockTransport(always_down),
        retry_delay_sec=0.0,
    ) as down_notifier:
        assert await down_notifier.send_alert(critical_alert) is False


async def test_iot_port_drift_baseline_and_detection(tmp_path: Path) -> None:
    """Validate initial port baselines (non-empty and empty), `PORT_DRIFT`, and 24 h cadence."""
    now = 10_000.0
    config = _build_security_config(telegram_enabled=False)
    db_path = tmp_path / "port_drift.db"

    open_by_ip: dict[str, set[int]] = {
        "192.168.1.60": {80, 554},
        "192.168.1.61": set(),
    }

    async def fake_scanner(ip: str, _ports: Sequence[int]) -> set[int]:
        return set(open_by_ip[ip])

    targets = [IotScanTarget(mac="aa:bb:cc:dd:ee:20", ip="192.168.1.60", slug="cam_living")]

    async with DeviceRepository(db_path) as repo:
        monitor = SecurityMonitor(
            config,
            repository=repo,
            port_scanner=fake_scanner,
            iot_targets_provider=lambda: targets,
            clock=lambda: now,
        )
        await monitor.initialize()

        # First audit seeds baselines silently: camera has ports 80/554 and plug has none (its
        # empty baseline is still recorded via the `port=0` sentinel row).
        assert await monitor.scan_due_iot_devices() == []
        assert await monitor.scan_iot_ports("192.168.1.61", "aa:bb:cc:dd:ee:21") is None

        # After 12 h the 24 h interval has not elapsed, so no re-scan runs.
        now += 12 * 3600.0
        open_by_ip["192.168.1.60"] = {23, 80, 554}
        assert await monitor.scan_due_iot_devices() == []

        # At 24 h, a fresh `SecurityMonitor` (emulating a restart) loads the baseline from SQLite
        # and flags newly opened port 23 (Telnet).
        now += 12 * 3600.0
        restarted = SecurityMonitor(
            config,
            repository=repo,
            port_scanner=fake_scanner,
            iot_targets_provider=lambda: targets,
            clock=lambda: now,
        )
        await restarted.initialize()
        drifts = await restarted.scan_due_iot_devices()
        assert len(drifts) == 1
        assert drifts[0].event_type == "PORT_DRIFT"
        assert drifts[0].severity == "WARNING"
        assert drifts[0].details["new_ports"] == [23]
        assert drifts[0].details["baseline_ports"] == [80, 554]

        # The plug that started with zero open ports later opens 8080: also detected as drift.
        open_by_ip["192.168.1.61"] = {8080}
        plug_drift = await restarted.scan_iot_ports("192.168.1.61", "aa:bb:cc:dd:ee:21")
        assert plug_drift is not None
        assert plug_drift.event_type == "PORT_DRIFT"
        assert plug_drift.details["new_ports"] == [8080]


def test_lookup_vendor_offline_oui_database() -> None:
    """Resolve OUI vendors offline via Scapy; return `None` for randomized or unknown OUIs."""
    assert lookup_vendor("B8-27-EB-01-02-03") == "Raspberry Pi Foundation"
    assert lookup_vendor("00:1a:11:00:00:01") == "Google, Inc."
    assert lookup_vendor("02:11:22:33:44:55") is None  # Locally administered (randomized)
    assert lookup_vendor("c0:ff:ee:00:00:01") is None  # Unregistered OUI


async def test_port_drift_skips_iot_devices_in_grace(tmp_path: Path) -> None:
    """Skip port-drift audits for `GRACE` IoT devices so sleeping hosts avoid empty baselines."""
    config = _build_security_config(telegram_enabled=False)
    scanned: list[str] = []

    async def fake_scanner(ip: str, _ports: Sequence[int]) -> set[int]:
        scanned.append(ip)
        return {80, 554}

    target = IotScanTarget(
        mac="aa:bb:cc:dd:ee:20",
        ip="192.168.1.60",
        slug="cam_living",
        state=PresenceState.GRACE,
    )
    targets = [target]

    async with DeviceRepository(tmp_path / "grace_scan.db") as repo:
        monitor = SecurityMonitor(
            config,
            repository=repo,
            port_scanner=fake_scanner,
            iot_targets_provider=lambda: targets,
            clock=lambda: 10_000.0,
        )
        await monitor.initialize()

        assert await monitor.scan_due_iot_devices() == []
        assert scanned == []
        has_baseline, _ports, _scanned_at = await repo.get_iot_port_baseline(target.mac)
        assert has_baseline is False

        # Once back in `HOME`, the audit runs and persists the real port baseline.
        targets[0] = IotScanTarget(mac=target.mac, ip=target.ip, slug=target.slug)
        assert await monitor.scan_due_iot_devices() == []
        assert scanned == ["192.168.1.60"]
        has_baseline, ports, _scanned_at = await repo.get_iot_port_baseline(target.mac)
        assert (has_baseline, ports) == (True, {80, 554})


async def test_default_tcp_port_scanner_local_ephemeral_server() -> None:
    """Exercise the real async TCP scanner against an ephemeral loopback listener on 127.0.0.1."""

    async def handle_client(
        _reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handle_client, host="127.0.0.1", port=0)
    try:
        sock = server.sockets[0]
        open_port = int(sock.getsockname()[1])

        # Bind and close a second ephemeral socket to obtain a predictably closed port.
        closed_server = await asyncio.start_server(handle_client, host="127.0.0.1", port=0)
        closed_port = int(closed_server.sockets[0].getsockname()[1])
        closed_server.close()
        await closed_server.wait_closed()

        found = await default_tcp_port_scanner(
            "127.0.0.1",
            (open_port, closed_port),
            connect_timeout_sec=0.5,
            inter_port_delay_sec=0.0,
        )
        assert found == {open_port}
    finally:
        server.close()
        await server.wait_closed()


async def test_arp_storm_detection() -> None:
    """Detect an ARP storm within the sliding window and honor per-MAC cooldown."""
    config = _build_security_config(telegram_enabled=False)
    monitor = SecurityMonitor(
        config,
        arp_storm_threshold=5,
        arp_storm_window_sec=10.0,
        alert_cooldown_sec=60.0,
    )

    alerts: list[SecurityAlert] = []
    for idx in range(6):
        alerts.extend(
            await monitor.inspect_event(
                NetworkEvent(
                    timestamp=1000.0 + idx,
                    mac="aa:bb:cc:dd:ee:10",
                    ip="192.168.1.50",
                    source="arp",
                )
            )
        )

    assert len(alerts) == 1
    assert alerts[0].event_type == "ARP_STORM"
    assert alerts[0].severity == "WARNING"
    assert alerts[0].details["packet_count"] == 5


def _critical_alert(timestamp: float = 1_700_000_000.0) -> SecurityAlert:
    return SecurityAlert(
        severity="CRITICAL",
        event_type="IP_SPOOF",
        mac="de:ad:be:ef:00:01",
        ip="192.168.1.1",
        details={"expected_mac": "aa:bb:cc:dd:ee:01"},
        timestamp=timestamp,
    )


def _drain_alert_messages(bridge: MqttBridge) -> list[tuple[str, str]]:
    """Drain the bridge's outbound queue and extract alert state and attribute summaries."""
    messages: list[tuple[str, str]] = []
    while not bridge._outbound_queue.empty():
        envelope = bridge._outbound_queue.get_nowait()
        if envelope.topic == bridge.security_alert_state_topic:
            messages.append(("state", envelope.payload))
        elif envelope.topic == bridge.security_alert_attrs_topic:
            attrs = json.loads(envelope.payload)
            messages.append(("attrs", str(attrs.get("event_type", "{}"))))
    return messages


async def test_security_alert_sensor_rearms_and_auto_clears_after_hold() -> None:
    """Reset the `problem` sensor after `alert_hold_sec` and pulse `OFF -> ON` on repeat alerts.

    Home Assistant triggers `to: "on"` automations only on state transitions, so any alert arriving
    while the sensor is already `ON` must publish `OFF` before publishing `ON`.
    """
    now = 1000.0
    config = AppConfig(
        security=SecurityConfig(alert_hold_sec=300, port_drift_enabled=False),
    )
    bridge = MqttBridge(MqttConfig())
    monitor = SecurityMonitor(
        config,
        mqtt_bridge=bridge,
        housekeeping_interval_sec=0.01,
        clock=lambda: now,
    )
    _drain_alert_messages(bridge)

    # First alert while sensor is `OFF`: publish attributes then `ON` directly.
    await monitor.inspect_event(
        NetworkEvent(timestamp=now, mac="02:aa:bb:cc:dd:01", ip="192.168.1.81", source="arp")
    )
    assert _drain_alert_messages(bridge) == [("attrs", "NEW_DEVICE"), ("state", "ON")]
    assert bridge.security_alert_active is True

    # Second alert while still `ON`: publish `OFF`, new attributes, then `ON` for a rising edge.
    now = 1100.0
    await monitor.inspect_event(
        NetworkEvent(timestamp=now, mac="02:aa:bb:cc:dd:02", ip="192.168.1.82", source="arp")
    )
    assert _drain_alert_messages(bridge) == [
        ("state", "OFF"),
        ("attrs", "NEW_DEVICE"),
        ("state", "ON"),
    ]

    # Hold window measures from the latest alert (1100 + 300 = 1400), not the first one.
    now = 1399.0
    assert await monitor.clear_expired_alert() is False
    assert _drain_alert_messages(bridge) == []

    now = 1400.0
    assert await monitor.clear_expired_alert() is True
    assert _drain_alert_messages(bridge) == [("attrs", "{}"), ("state", "OFF")]
    assert bridge.security_alert_active is False
    assert await monitor.clear_expired_alert() is False

    # Once back in `OFF`, a subsequent alert transitions straight to `ON` without pulsing `OFF`.
    now = 1500.0
    await monitor.inspect_event(
        NetworkEvent(timestamp=now, mac="02:aa:bb:cc:dd:03", ip="192.168.1.83", source="arp")
    )
    assert _drain_alert_messages(bridge) == [("attrs", "NEW_DEVICE"), ("state", "ON")]

    # `run()` automatically clears the expired sensor even when port-drift scanning is disabled.
    now = 1800.0
    stop_event = asyncio.Event()
    runner = asyncio.create_task(monitor.run(stop_event))
    cleared = [await asyncio.wait_for(bridge._outbound_queue.get(), timeout=1.0) for _ in range(2)]
    stop_event.set()
    await asyncio.wait_for(runner, timeout=1.0)
    assert [(env.topic, env.payload) for env in cleared] == [
        (bridge.security_alert_attrs_topic, "{}"),
        (bridge.security_alert_state_topic, "OFF"),
    ]
    assert bridge.security_alert_active is False


async def test_slow_telegram_does_not_block_event_processing() -> None:
    """Ensure slow or unreachable Telegram delivery never blocks `inspect_event` or `StateEngine`.

    Alerts are enqueued non-blockingly and dispatched asynchronously by `TelegramNotifier.run`.
    """
    release = asyncio.Event()
    sent: asyncio.Queue[dict[str, object]] = asyncio.Queue()

    async def gated_handler(request: httpx.Request) -> httpx.Response:
        await release.wait()
        sent.put_nowait(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    config = _build_security_config(telegram_enabled=True)
    async with TelegramNotifier(
        config.telegram,
        transport=httpx.MockTransport(gated_handler),
    ) as notifier:
        monitor = SecurityMonitor(config, notifier=notifier)
        engine = StateEngine(config, asyncio.Queue(), security_monitor=monitor)

        # Even while Telegram hangs indefinitely, event processing finishes immediately.
        transition = await asyncio.wait_for(
            engine.process_event(
                NetworkEvent(
                    timestamp=1000.0,
                    mac="de:ad:be:ef:00:01",
                    ip="192.168.1.1",
                    source="arp",
                )
            ),
            timeout=0.5,
        )
        assert transition is not None
        assert notifier.pending_count == 1
        assert sent.empty()

        # Background worker delivers the queued alert once Telegram responds.
        stop_event = asyncio.Event()
        worker = asyncio.create_task(notifier.run(stop_event))
        release.set()
        first = await asyncio.wait_for(sent.get(), timeout=1.0)
        assert "IP_SPOOF" in str(first["text"])

        # An alert queued right before shutdown is delivered during the final flush.
        assert notifier.enqueue_alert(_critical_alert(1_700_000_100.0)) is True
        stop_event.set()
        await asyncio.wait_for(worker, timeout=1.0)
        assert sent.qsize() == 1
        assert notifier.pending_count == 0

        # Non-opted `WARNING` alerts and disabled notifiers never enqueue messages.
        warning = SecurityAlert(
            severity="WARNING",
            event_type="NEW_DEVICE",
            mac="02:aa:bb:cc:dd:01",
            ip=None,
            details={},
            timestamp=1.0,
        )
        assert notifier.enqueue_alert(warning) is False
    async with TelegramNotifier(TelegramConfig(enabled=False)) as disabled:
        assert disabled.enqueue_alert(_critical_alert()) is False


async def test_telegram_shutdown_flush_is_bounded_when_api_hangs() -> None:
    """Abandon hanging Telegram delivery once `shutdown_flush_sec` expires on shutdown."""

    async def hanging_handler(_request: httpx.Request) -> httpx.Response:
        await asyncio.Event().wait()
        raise AssertionError("unreachable")

    async with TelegramNotifier(
        TelegramConfig(enabled=True, bot_token="123:TOK", chat_id="999"),
        transport=httpx.MockTransport(hanging_handler),
        shutdown_flush_sec=0.05,
    ) as notifier:
        assert notifier.enqueue_alert(_critical_alert()) is True
        stop_event = asyncio.Event()
        stop_event.set()
        await asyncio.wait_for(notifier.run(stop_event), timeout=1.0)


async def test_telegram_bot_token_never_reaches_logs(
    caplog: pytest.LogCaptureFixture,
    restore_http_loggers: None,
) -> None:
    """Ensure the bot token embedded in the Telegram API URL never leaks to logs."""
    configure_logging("DEBUG")
    caplog.set_level(logging.DEBUG)
    assert logging.getLogger("httpx").getEffectiveLevel() >= logging.WARNING

    token = "123456:SECRET-token_value"
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(401, json={"ok": False})
        # Transport error whose exception text includes the full URL with the bot token.
        raise httpx.ConnectError(f"connection failed for {request.url}", request=request)

    async with TelegramNotifier(
        TelegramConfig(enabled=True, bot_token=token, chat_id="-100999"),
        transport=httpx.MockTransport(handler),
        retry_delay_sec=0.0,
    ) as notifier:
        await notifier.send_alert(_critical_alert())

    assert calls == 2
    assert token not in caplog.text
    assert "HTTP 401 Unauthorized" in caplog.text
    assert "ConnectError" in caplog.text
    assert "bot***/sendMessage" in caplog.text


async def test_telegram_notify_event_types_sends_new_device_opt_in() -> None:
    """Deliver `NEW_DEVICE` (`WARNING`) to Telegram when listed in `notify_event_types`."""
    sent: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    base = _build_security_config(telegram_enabled=True)
    config = base.model_copy(
        update={
            "telegram": TelegramConfig(
                enabled=True,
                bot_token="123:TESTTOKEN",
                chat_id="-100999",
                notify_event_types=("NEW_DEVICE",),
            )
        }
    )
    transport = httpx.MockTransport(handler)
    async with TelegramNotifier(config.telegram, transport=transport) as notifier:
        monitor = SecurityMonitor(config, notifier=notifier)
        await monitor.initialize()

        alerts = await monitor.inspect_event(
            NetworkEvent(
                timestamp=1_700_000_200.0,
                mac="b8:27:eb:12:34:56",
                ip="192.168.1.77",
                source="dhcp",
                hostname="pi-hole",
            )
        )
        assert [(a.severity, a.event_type) for a in alerts] == [("WARNING", "NEW_DEVICE")]
        assert notifier.pending_count == 1
        await notifier.flush()

        assert len(sent) == 1
        text = str(sent[0]["text"])
        assert "[NetPresence Sentinel - WARNING]" in text
        assert "<b>Event:</b> <code>NEW_DEVICE</code>" in text
        assert "<b>Time:</b>" in text
        assert "<b>Details:</b>" in text
        assert "b8:27:eb:12:34:56" in text
        assert "Raspberry Pi Foundation" in text
        assert "pi-hole" in text

        # Other `WARNING` types stay excluded while `CRITICAL` alerts always enqueue.
        offline = SecurityAlert(
            severity="WARNING",
            event_type="IOT_OFFLINE",
            mac="aa:bb:cc:dd:ee:20",
            ip="192.168.1.60",
            details={},
            timestamp=1_700_000_300.0,
        )
        assert notifier.enqueue_alert(offline) is False
        assert notifier.enqueue_alert(_critical_alert()) is True


async def test_telegram_rate_limit_retry_after_and_fast_shutdown() -> None:
    """Pace bursts to Telegram's rate limit, honor HTTP 429 `retry_after`, and exit promptly."""
    loop = asyncio.get_running_loop()
    telegram_config = TelegramConfig(enabled=True, bot_token="123:TOK", chat_id="999")
    too_many = {
        "ok": False,
        "error_code": 429,
        "description": "Too Many Requests: retry after 1",
        "parameters": {"retry_after": 1},
    }

    assert _parse_retry_after(httpx.Response(429, json=too_many)) == 1.0
    assert _parse_retry_after(httpx.Response(429, headers={"Retry-After": "2"})) == 2.0
    assert _parse_retry_after(httpx.Response(429, text="Too Many Requests")) is None

    # Burst sends respect `min_send_interval_sec`.
    request_times: list[float] = []
    delivered: asyncio.Queue[None] = asyncio.Queue()

    def ok_handler(_request: httpx.Request) -> httpx.Response:
        request_times.append(loop.time())
        delivered.put_nowait(None)
        return httpx.Response(200, json={"ok": True})

    async with TelegramNotifier(
        telegram_config,
        transport=httpx.MockTransport(ok_handler),
        min_send_interval_sec=0.05,
    ) as notifier:
        for index in range(3):
            assert notifier.enqueue_alert(_critical_alert(1_700_000_000.0 + index))
        stop_event = asyncio.Event()
        worker = asyncio.create_task(notifier.run(stop_event))
        for _ in range(3):
            await asyncio.wait_for(delivered.get(), timeout=1.0)
        stop_event.set()
        await asyncio.wait_for(worker, timeout=1.0)
    gaps = [later - earlier for earlier, later in itertools.pairwise(request_times)]
    assert len(gaps) == 2
    assert min(gaps) >= 0.04

    # On HTTP 429, retry waits for Telegram's `retry_after` (capped at 0.05 s via
    # `max_retry_after_sec` to keep this test fast).
    request_times.clear()
    scripted = [httpx.Response(429, json=too_many)]

    def limited_handler(_request: httpx.Request) -> httpx.Response:
        request_times.append(loop.time())
        return scripted.pop(0) if scripted else httpx.Response(200, json={"ok": True})

    async with TelegramNotifier(
        telegram_config,
        transport=httpx.MockTransport(limited_handler),
        retry_delay_sec=0.0,
        max_retry_after_sec=0.05,
    ) as notifier:
        assert await notifier.send_alert(_critical_alert()) is True
    assert len(request_times) == 2
    assert request_times[1] - request_times[0] >= 0.04

    # A long `retry_after` wait is interrupted immediately when shutdown is requested.
    first_request = asyncio.Event()

    def throttled_handler(_request: httpx.Request) -> httpx.Response:
        first_request.set()
        return httpx.Response(429, json={**too_many, "parameters": {"retry_after": 30}})

    async with TelegramNotifier(
        telegram_config,
        transport=httpx.MockTransport(throttled_handler),
        max_retry_after_sec=30.0,
    ) as notifier:
        assert notifier.enqueue_alert(_critical_alert())
        stop_event = asyncio.Event()
        worker = asyncio.create_task(notifier.run(stop_event))
        await asyncio.wait_for(first_request.wait(), timeout=1.0)
        started = loop.time()
        stop_event.set()
        await asyncio.wait_for(worker, timeout=1.0)
        assert loop.time() - started < 0.5


async def test_forged_arp_frame_cannot_spoof_presence_or_evade_security(tmp_path: Path) -> None:
    """Ignore forged ARP frames for presence/IP while attributing security rules to `frame_mac`."""
    phone = "aa:bb:cc:dd:ee:10"
    repeater = "9c:53:22:00:00:30"
    attacker = "de:ad:be:ef:00:99"
    config = AppConfig(
        security=SecurityConfig(detect_unknown_macs=True, arp_proxy_macs=(repeater,)),
        devices=[
            DeviceConfig(mac=phone, slug="phone_primary", name="Phone", role="person"),
        ],
    )

    async with DeviceRepository(tmp_path / "forged.db") as repo:
        monitor = SecurityMonitor(
            config,
            repository=repo,
            arp_storm_threshold=4,
            arp_storm_window_sec=10.0,
        )
        await monitor.initialize()
        engine = StateEngine(config, asyncio.Queue(), repository=repo, security_monitor=monitor)
        await engine.initialize(now=1000.0)

        # Unknown attacker spoofs an absent phone's MAC: phone remains `AWAY` with no IP, while
        # `ARP_MAC_MISMATCH` and `NEW_DEVICE` attribute the intruder to `frame_mac` without IP.
        forged_away = NetworkEvent(
            timestamp=1010.0,
            mac=phone,
            ip="192.168.1.250",
            source="arp",
            frame_mac=attacker,
        )
        assert await engine.process_event(forged_away) is None
        assert engine.get_device_state(phone) == PresenceState.AWAY
        phone_rec = await repo.get_device(phone)
        assert phone_rec is not None
        assert phone_rec.last_ip is None

        attacker_rec = await repo.get_device(attacker)
        assert attacker_rec is not None
        assert attacker_rec.role == "untrusted"
        assert attacker_rec.last_ip is None

        # The phone genuinely arrives through an authorized repeater: transitions cleanly to `HOME`.
        via_repeater = NetworkEvent(
            timestamp=1020.0,
            mac=phone,
            ip="192.168.1.50",
            source="arp",
            frame_mac=repeater,
        )
        transition = await engine.process_event(via_repeater)
        assert transition is not None
        assert transition.new_state == PresenceState.HOME
        assert engine.get_device_state(phone) == PresenceState.HOME

        # A subsequent forged frame also fails to overwrite the `HOME` phone's `last_ip`.
        assert (
            await engine.process_event(
                NetworkEvent(
                    timestamp=1025.0,
                    mac=phone,
                    ip="192.168.1.251",
                    source="arp",
                    frame_mac=attacker,
                )
            )
            is None
        )
        phone_rec_after = await repo.get_device(phone)
        assert phone_rec_after is not None
        assert phone_rec_after.last_ip == "192.168.1.50"

        # Forged burst rotating distinct `hwsrc` MACs from `attacker` still triggers `ARP_STORM`
        # against `attacker` without creating phantom device entries in `StateEngine`.
        for idx in range(3):
            await engine.process_event(
                NetworkEvent(
                    timestamp=1026.0 + idx * 0.1,
                    mac=f"02:de:ad:be:ef:{idx:02x}",
                    ip=f"192.168.1.{200 + idx}",
                    source="arp",
                    frame_mac=attacker,
                )
            )
        assert set(engine._devices) == {phone}
        events = await repo.list_recent_events(limit=20)
        alert_pairs = [
            (ev["payload"]["alert_type"], ev["mac"])
            for ev in events
            if ev["event_type"] == "SECURITY_ALERT"
        ]
        assert ("NEW_DEVICE", attacker) in alert_pairs
        assert ("ARP_STORM", attacker) in alert_pairs


async def test_port_drift_scan_respects_concurrency_and_cancels_promptly_on_stop() -> None:
    """Cap concurrent IoT port scans via semaphore and cancel in-flight scans promptly on stop."""
    active = 0
    max_active = 0
    started_all = asyncio.Event()

    async def slow_scanner(_ip: str, _ports: Sequence[int]) -> set[int]:
        nonlocal active, max_active
        active += 1
        max_active = max(max_active, active)
        if active == 2:
            started_all.set()
        try:
            await asyncio.Event().wait()
        finally:
            active -= 1
        return set()

    targets = [
        IotScanTarget(
            mac=f"aa:bb:cc:dd:ee:{idx:02x}", ip=f"192.168.1.{60 + idx}", slug=f"iot_{idx}"
        )
        for idx in range(5)
    ]
    config = AppConfig(security=SecurityConfig(port_drift_enabled=True))
    monitor = SecurityMonitor(
        config,
        port_scanner=slow_scanner,
        iot_targets_provider=lambda: targets,
        port_scan_concurrency=2,
        housekeeping_interval_sec=0.05,
    )

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    runner = asyncio.create_task(monitor.run(stop_event))
    await asyncio.wait_for(started_all.wait(), timeout=1.0)
    assert max_active == 2

    stopped_at = loop.time()
    stop_event.set()
    await asyncio.wait_for(runner, timeout=1.0)
    assert loop.time() - stopped_at < 0.5
    assert active == 0


async def test_rogue_dhcp_v4_and_v6_detection_and_allowlists() -> None:
    """Detect unauthorized DHCPv4/v6 servers as `CRITICAL` while honoring configured allowlists."""
    config = AppConfig(
        network=NetworkConfig(
            gateway_ip="192.168.1.1",
            gateway_mac="aa:bb:cc:dd:ee:01",
        ),
        security=SecurityConfig(
            detect_unknown_macs=False,
            authorized_dhcp_servers=("192.168.1.2", "aa:bb:cc:dd:ee:02"),
        ),
    )
    monitor = SecurityMonitor(config)

    # Legitimate router reply by `gateway_mac` is silent.
    assert (
        await monitor.inspect_event(
            NetworkEvent(
                timestamp=100.0,
                mac="aa:bb:cc:dd:ee:01",
                ip="192.168.1.1",
                source="dhcp",
                frame_mac="aa:bb:cc:dd:ee:01",
                is_dhcp_server_reply=True,
                offered_ip="192.168.1.50",
            )
        )
        == []
    )
    # Explicitly authorized Pi-hole DHCP server (by IP and by MAC) is silent.
    assert (
        await monitor.inspect_event(
            NetworkEvent(
                timestamp=101.0,
                mac="aa:bb:cc:dd:ee:99",
                ip="192.168.1.2",
                source="dhcp",
                frame_mac="aa:bb:cc:dd:ee:99",
                is_dhcp_server_reply=True,
                offered_ip="192.168.1.51",
            )
        )
        == []
    )

    # Rogue DHCPv4 spoofing `gateway_ip` from an unauthorized MAC raises `CRITICAL` `ROGUE_DHCP`.
    rogue_v4 = await monitor.inspect_event(
        NetworkEvent(
            timestamp=102.0,
            mac="de:ad:be:ef:00:67",
            ip="192.168.1.1",
            source="dhcp",
            frame_mac="de:ad:be:ef:00:67",
            is_dhcp_server_reply=True,
            offered_ip="192.168.1.200",
        )
    )
    assert [(a.event_type, a.severity) for a in rogue_v4] == [("ROGUE_DHCP", "CRITICAL")]
    assert rogue_v4[0].details["offered_ip"] == "192.168.1.200"

    # Rogue DHCPv6 server reply raises `CRITICAL` `ROGUE_DHCP`.
    rogue_v6 = await monitor.inspect_event(
        NetworkEvent(
            timestamp=103.0,
            mac="de:ad:be:ef:00:68",
            source="dhcp6",
            frame_mac="de:ad:be:ef:00:68",
            ipv6_link_local="fe80::68",
            is_dhcp_server_reply=True,
            offered_ip="2001:db8::200",
        )
    )
    assert [(a.event_type, a.severity) for a in rogue_v6] == [("ROGUE_DHCP", "CRITICAL")]
    assert rogue_v6[0].details["protocol"] == "dhcp6"


async def test_rogue_ra_and_ipv6_ndp_spoofing_and_mismatch() -> None:
    """Detect `ROGUE_RA`, static/gateway `fe80::` IPv6 spoofing, live conflicts, and NDP forgery."""
    config = AppConfig(
        network=NetworkConfig(
            gateway_ip="192.168.1.1",
            gateway_mac="aa:bb:cc:dd:ee:01",
        ),
        security=SecurityConfig(
            detect_unknown_macs=False,
            authorized_ra_routers=("aa:bb:cc:dd:ee:03",),
        ),
        devices=[
            DeviceConfig(
                mac="aa:bb:cc:dd:ee:20",
                slug="cam_living",
                name="Cam",
                role="iot",
                static_ipv6="2001:db8::20",
            )
        ],
    )
    monitor = SecurityMonitor(config)
    monitor.set_host_bindings_provider(
        lambda: (("192.168.1.5", "2001:db8::5"), "aa:bb:cc:00:00:05")
    )
    monitor.refresh_host_binding(now=100.0)

    # Legitimate gateway RA locks its `fe80::1` link-local as static and raises no alert.
    assert (
        await monitor.inspect_event(
            NetworkEvent(
                timestamp=100.0,
                mac="aa:bb:cc:dd:ee:01",
                source="ndp",
                frame_mac="aa:bb:cc:dd:ee:01",
                ipv6_link_local="fe80::1",
                is_router_advertisement=True,
            )
        )
        == []
    )
    # Explicitly authorized secondary RA router is silent.
    assert (
        await monitor.inspect_event(
            NetworkEvent(
                timestamp=101.0,
                mac="aa:bb:cc:dd:ee:03",
                source="ndp",
                frame_mac="aa:bb:cc:dd:ee:03",
                ipv6_link_local="fe80::3",
                is_router_advertisement=True,
            )
        )
        == []
    )

    # Unauthorized Router Advertisement triggers `CRITICAL` `ROGUE_RA`.
    rogue_ra = await monitor.inspect_event(
        NetworkEvent(
            timestamp=102.0,
            mac="de:ad:be:ef:00:aa",
            source="ndp",
            frame_mac="de:ad:be:ef:00:aa",
            ipv6_link_local="fe80::aa",
            is_router_advertisement=True,
        )
    )
    assert [(a.event_type, a.severity) for a in rogue_ra] == [("ROGUE_RA", "CRITICAL")]

    # Spoofing gateway's locked `fe80::1` or device's `static_ipv6` triggers `CRITICAL` `IP_SPOOF`.
    gw_spoof = await monitor.inspect_event(
        NetworkEvent(
            timestamp=103.0,
            mac="de:ad:be:ef:00:bb",
            source="ndp",
            frame_mac="de:ad:be:ef:00:bb",
            ipv6_link_local="fe80::1",
        )
    )
    assert [(a.event_type, a.severity, a.ip) for a in gw_spoof] == [
        ("IP_SPOOF", "CRITICAL", "fe80::1")
    ]
    assert gw_spoof[0].details["protocol"] == "ndp"

    cam_spoof = await monitor.inspect_event(
        NetworkEvent(
            timestamp=104.0,
            mac="de:ad:be:ef:00:bb",
            source="ndp",
            frame_mac="de:ad:be:ef:00:bb",
            ipv6="2001:db8::20",
        )
    )
    assert [(a.event_type, a.severity, a.ip) for a in cam_spoof] == [
        ("IP_SPOOF", "CRITICAL", "2001:db8::20")
    ]

    # Spoofing Sentinel's own IPv6 registered via `host_bindings_provider` raises `live_conflict`.
    host_spoof = await monitor.inspect_event(
        NetworkEvent(
            timestamp=105.0,
            mac="de:ad:be:ef:00:cc",
            source="ndp",
            frame_mac="de:ad:be:ef:00:cc",
            ipv6="2001:db8::5",
        )
    )
    assert [(a.event_type, a.severity, a.details["reason"]) for a in host_spoof] == [
        ("IP_SPOOF", "WARNING", "live_conflict")
    ]

    # Forged NDP L2 mismatch emits `ARP_MAC_MISMATCH` with `protocol="ndp"`.
    ndp_mismatch = await monitor.inspect_event(
        NetworkEvent(
            timestamp=106.0,
            mac="aa:bb:cc:dd:ee:20",
            source="ndp",
            frame_mac="de:ad:be:ef:00:dd",
            ipv6="2001:db8::20",
        )
    )
    assert [(a.event_type, a.details["protocol"]) for a in ndp_mismatch] == [
        ("ARP_MAC_MISMATCH", "ndp")
    ]


async def test_strict_iot_expected_ports_and_allowed_domains_policies(tmp_path: Path) -> None:
    """Enforce strict `expected_ports` and `allowed_domains` as `CRITICAL` without auto-learning."""
    from netpresence.models import DnsQueryEntry

    cam_mac = "aa:bb:cc:dd:ee:20"
    plug_mac = "aa:bb:cc:dd:ee:21"
    config = AppConfig(
        devices=[
            DeviceConfig(
                mac=cam_mac,
                slug="cam_strict",
                name="Strict Camera",
                role="iot",
                expected_ports=(80, 554),
                allowed_domains=("pool.ntp.org", "*.vendor.example"),
            ),
            DeviceConfig(
                mac=plug_mac,
                slug="plug_zero",
                name="Zero-Port Plug",
                role="iot",
                expected_ports=(),
                allowed_domains=(),
            ),
        ],
    )
    now = 1000.0

    async def fake_scanner(ip: str, _ports: Sequence[int]) -> set[int]:
        return {80, 554, 23} if ip == "192.168.1.60" else {80}

    targets = [
        IotScanTarget(
            mac=cam_mac,
            ip="192.168.1.60",
            slug="cam_strict",
            state=PresenceState.HOME,
            ipv6="2001:db8::60",
        ),
        IotScanTarget(
            mac=plug_mac,
            ip="192.168.1.61",
            slug="plug_zero",
            state=PresenceState.HOME,
        ),
    ]

    async with DeviceRepository(tmp_path / "strict_iot.db") as repo:
        monitor = SecurityMonitor(
            config,
            repository=repo,
            port_scanner=fake_scanner,
            iot_targets_provider=lambda: targets,
            clock=lambda: now,
        )

        # First scan alerts `CRITICAL` immediately (no baseline learning) and never writes baseline.
        cam_alert = await monitor.scan_iot_ports("192.168.1.60", cam_mac)
        assert cam_alert is not None
        assert cam_alert.severity == "CRITICAL"
        assert cam_alert.event_type == "PORT_DRIFT"
        assert cam_alert.details["reason"] == "policy_violation"
        assert cam_alert.details["new_ports"] == [23]
        assert await repo.get_iot_port_baseline(cam_mac) == (False, set(), None)

        # Empty `expected_ports=()` rejects any open port as `CRITICAL`.
        plug_alert = await monitor.scan_iot_ports("192.168.1.61", plug_mac)
        assert plug_alert is not None
        assert plug_alert.severity == "CRITICAL"
        assert plug_alert.details["new_ports"] == [80]

        # Re-scanning after cooldown alerts again because strict ports are never auto-learned.
        now = 1100.0
        cam_again = await monitor.scan_iot_ports("192.168.1.60", cam_mac)
        assert cam_again is not None
        assert cam_again.severity == "CRITICAL"

        # Strict DNS `allowed_domains` enforces immediately (even at t=0) and correlates IPv6 too.
        allowed_queries = [
            DnsQueryEntry(timestamp=1101.0, client_ip="192.168.1.60", domain="pool.ntp.org"),
            DnsQueryEntry(timestamp=1102.0, client_ip="2001:db8::60", domain="api.vendor.example"),
        ]
        assert await monitor.inspect_dns_queries(allowed_queries) == []

        disallowed_queries = [
            DnsQueryEntry(timestamp=1103.0, client_ip="2001:db8::60", domain="evil-vendor.example"),
            DnsQueryEntry(timestamp=1104.0, client_ip="192.168.1.61", domain="anything.example"),
        ]
        dns_alerts = await monitor.inspect_dns_queries(disallowed_queries)
        assert len(dns_alerts) == 2
        assert all(a.severity == "CRITICAL" and a.event_type == "DNS_ANOMALY" for a in dns_alerts)
        assert all(a.details["reason"] == "policy_violation" for a in dns_alerts)
        assert await repo.get_iot_dns_baseline(cam_mac) == (None, set())

        # Re-querying after cooldown still triggers `CRITICAL` (never auto-learned).
        now = 1200.0
        repeat_alerts = await monitor.inspect_dns_queries(
            [
                DnsQueryEntry(
                    timestamp=1200.0, client_ip="192.168.1.60", domain="evil-vendor.example"
                )
            ]
        )
        assert len(repeat_alerts) == 1
        assert repeat_alerts[0].severity == "CRITICAL"


async def test_new_device_includes_passive_fingerprint_metadata() -> None:
    """Attach passive `device_model`, `os_hint`, and `mdns_services` to `NEW_DEVICE` alerts."""
    config = _build_security_config(telegram_enabled=False)
    monitor = SecurityMonitor(config)
    alerts = await monitor.inspect_event(
        NetworkEvent(
            timestamp=500.0,
            mac="02:aa:bb:cc:dd:99",
            ip="192.168.1.99",
            source="mdns",
            hostname="guest-iphone",
            device_model="Apple iPhone (iPhone15,2)",
            os_hint="iOS",
            mdns_services=("_airplay._tcp", "_companion-link._tcp"),
        )
    )
    assert len(alerts) == 1
    assert alerts[0].event_type == "NEW_DEVICE"
    assert alerts[0].details["device_model"] == "Apple iPhone (iPhone15,2)"
    assert alerts[0].details["os_hint"] == "iOS"
    assert alerts[0].details["mdns_services"] == ["_airplay._tcp", "_companion-link._tcp"]
