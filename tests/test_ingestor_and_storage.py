"""Unit and async tests for SQLite WAL persistence, `PacketSniffer`, and `ActiveProber`."""

import asyncio
import threading
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSRR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import ARP, Ether

from netpresence.config import NetworkConfig, PresenceConfig
from netpresence.ingestor import prober as prober_module
from netpresence.ingestor.prober import ActiveProber
from netpresence.ingestor.sniffer import (
    PacketSniffer,
    SnifferBackendProtocol,
    _resolve_interface_ip,
    _resolve_interface_mac,
    parse_packet,
)
from netpresence.models import GraceTarget, NetworkEvent, PresenceState
from netpresence.storage.repository import DeviceRepository


class FakeSnifferBackend:
    """Thread-capable test double for exercising `PacketSniffer` without raw sockets."""

    def __init__(
        self,
        on_packet: Callable[[Any], None],
        on_started: Callable[[], None],
        *,
        startup_error: Exception | None = None,
    ) -> None:
        self._on_packet = on_packet
        self._on_started = on_started
        self.running = False
        self.exception: Exception | None = startup_error
        self.stopped = False

    def start(self) -> None:
        if self.exception is not None:
            self._on_started()
            return
        self.running = True
        self._on_started()

    def emit_from_thread(self, packet: Any) -> None:
        """Invoke `on_packet` from a background thread, matching Scapy's `AsyncSniffer`."""
        thread = threading.Thread(target=self._on_packet, args=(packet,), daemon=True)
        thread.start()
        thread.join(timeout=1.0)

    def stop(self, join: bool = True) -> None:
        self.running = False
        self.stopped = True


async def test_repository_wal_mode_upsert_coalesce_and_events(tmp_path: Path) -> None:
    """Verify WAL mode, `COALESCE` metadata preservation in `upsert_device`, and `events_log`."""
    db_path = tmp_path / "nested" / "netpresence.db"
    async with DeviceRepository(db_path) as repo:
        assert await repo.get_journal_mode() == "wal"

        await repo.upsert_device(
            mac="AA-BB-CC-DD-EE-10",
            timestamp=1000.0,
            slug="phone_primary",
            name="Phone",
            role="person",
            last_ip="192.168.1.50",
            hostname="pixel-ale",
            state=PresenceState.HOME,
        )
        # Simulate a later ARP frame lacking hostname and configured role: SQL `COALESCE` and
        # `CASE` must preserve metadata learned earlier via DHCP or `config.yaml`.
        await repo.upsert_device(
            mac="aa:bb:cc:dd:ee:10",
            timestamp=1060.0,
            role="untrusted",
            last_ip=None,
            hostname=None,
            state=PresenceState.GRACE,
        )

        record = await repo.get_device("aa:bb:cc:dd:ee:10")
        assert record is not None
        assert record.slug == "phone_primary"
        assert record.role == "person"
        assert record.last_ip == "192.168.1.50"
        assert record.hostname == "pixel-ale"
        assert record.first_seen == 1000.0
        assert record.last_seen == 1060.0
        assert record.state == PresenceState.GRACE

        await repo.update_device_state(
            "aa:bb:cc:dd:ee:10",
            PresenceState.AWAY,
            last_seen=1300.0,
        )
        updated = await repo.get_device("aa:bb:cc:dd:ee:10")
        assert updated is not None
        assert updated.state == PresenceState.AWAY
        assert updated.last_seen == 1300.0

        await repo.log_event(
            timestamp=1300.0,
            mac="aa:bb:cc:dd:ee:10",
            event_type="STATE_CHANGE",
            payload={"previous_state": "GRACE", "new_state": "AWAY"},
        )
        events = await repo.list_recent_events(limit=10)
        assert len(events) == 1
        assert events[0]["event_type"] == "STATE_CHANGE"
        assert events[0]["payload"]["new_state"] == "AWAY"


async def test_repository_batch_commits_once_and_prunes_iot_baselines(tmp_path: Path) -> None:
    """Verify `batch()` atomicity, orphan/aged baseline pruning, and per-MAC baseline reset."""
    active_iot = "aa:bb:cc:dd:ee:20"
    retired_iot = "aa:bb:cc:dd:ee:21"
    db_path = tmp_path / "batch_prune.db"

    async with DeviceRepository(db_path) as repo:
        # An exception inside `batch()` rolls back the entire transaction atomically.
        with pytest.raises(RuntimeError, match="simulated failure"):
            async with repo.batch():
                await repo.upsert_device(mac=active_iot, timestamp=1000.0, role="iot")
                raise RuntimeError("simulated failure")
        assert await repo.get_device(active_iot) is None

        # Valid writes inside `batch()` commit together on exit.
        async with repo.batch():
            await repo.save_iot_port_baseline(active_iot, {80, 554}, 1000.0)
            await repo.save_iot_port_baseline(retired_iot, {22}, 1000.0)
            await repo.record_iot_dns_domains(active_iot, {"old.cdn.example"}, 1000.0)
            await repo.record_iot_dns_domains(active_iot, {"fresh.vendor.example"}, 5000.0)
            await repo.record_iot_dns_domains(retired_iot, {"retired.example"}, 5000.0)

        # Orphan baseline pruning removes `retired_iot` rows while preserving `active_iot`.
        assert await repo.prune_orphan_iot_baselines([active_iot]) == 4
        has_retired, _ports, _ts = await repo.get_iot_port_baseline(retired_iot)
        assert has_retired is False
        assert await repo.get_iot_dns_baseline(retired_iot) == (None, set())

        # Aged domain pruning removes `old.cdn.example` while preserving the `__baseline__` anchor.
        assert await repo.prune_iot_dns_baseline(older_than_ts=2000.0) == 1
        started_at, domains = await repo.get_iot_dns_baseline(active_iot)
        assert started_at == 1000.0
        assert domains == {"fresh.vendor.example"}

        # Explicit device reset clears both port and DNS baseline tables for that MAC.
        ports_removed, dns_removed = await repo.reset_iot_baselines(active_iot)
        assert ports_removed == 3
        assert dns_removed == 2
        assert await repo.get_iot_port_baseline(active_iot) == (False, set(), None)
        assert await repo.get_iot_dns_baseline(active_iot) == (None, set())


def test_parse_packet_arp_dhcp_mdns_and_filtering() -> None:
    """Validate parsing of wire-dissected Scapy ARP, Gratuitous ARP, DHCP, and mDNS frames."""
    # Gratuitous ARP (`psrc == pdst`): host announces its own IP upon joining or renumbering.
    garp_raw = Ether(
        bytes(
            Ether(src="AA:BB:CC:DD:EE:10", dst="ff:ff:ff:ff:ff:ff")
            / ARP(op=1, hwsrc="AA:BB:CC:DD:EE:10", psrc="192.168.1.50", pdst="192.168.1.50")
        )
    )
    garp_event = parse_packet(garp_raw, now=100.0)
    assert garp_event is not None
    assert garp_event.mac == "aa:bb:cc:dd:ee:10"
    assert garp_event.ip == "192.168.1.50"
    assert garp_event.source == "arp"
    assert garp_event.is_gratuitous_arp is True

    # ARP Probe (RFC 5227): host checks address availability using `psrc=0.0.0.0`. No IP is
    # assigned yet, but the MAC proves presence on the segment.
    probe_raw = Ether(
        bytes(
            Ether(src="aa:bb:cc:dd:ee:11", dst="ff:ff:ff:ff:ff:ff")
            / ARP(op=1, hwsrc="aa:bb:cc:dd:ee:11", psrc="0.0.0.0", pdst="192.168.1.60")
        )
    )
    probe_event = parse_packet(probe_raw, now=101.0)
    assert probe_event is not None
    assert probe_event.mac == "aa:bb:cc:dd:ee:11"
    assert probe_event.ip is None
    assert probe_event.is_gratuitous_arp is False

    # Client DHCP REQUEST: carries the requested IP (option 50) and client hostname (option 12).
    dhcp_req_raw = Ether(
        bytes(
            Ether(src="aa:bb:cc:dd:ee:12", dst="ff:ff:ff:ff:ff:ff")
            / IP(src="0.0.0.0", dst="255.255.255.255")
            / UDP(sport=68, dport=67)
            / BOOTP(op=1, chaddr=bytes.fromhex("aabbccddee12"))
            / DHCP(
                options=[
                    ("message-type", "request"),
                    ("requested_addr", "192.168.1.55"),
                    ("hostname", b"iphone-ale"),
                    "end",
                ]
            )
        )
    )
    dhcp_event = parse_packet(dhcp_req_raw, now=102.0)
    assert dhcp_event is not None
    assert dhcp_event.source == "dhcp"
    assert dhcp_event.mac == "aa:bb:cc:dd:ee:12"
    assert dhcp_event.ip == "192.168.1.55"
    assert dhcp_event.hostname == "iphone-ale"

    # Server DHCP reply (BOOTREPLY) is tagged with `is_dhcp_server_reply=True` so `SecurityMonitor`
    # can detect rogue DHCP servers while `StateEngine` ignores it for client presence.
    dhcp_reply_raw = Ether(
        bytes(
            Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:12")
            / IP(src="192.168.1.1", dst="192.168.1.55")
            / UDP(sport=67, dport=68)
            / BOOTP(op=2, yiaddr="192.168.1.55", chaddr=bytes.fromhex("aabbccddee12"))
            / DHCP(options=[("message-type", "ack"), "end"])
        )
    )
    reply_event = parse_packet(dhcp_reply_raw, now=103.0)
    assert reply_event is not None
    assert reply_event.source == "dhcp"
    assert reply_event.mac == "aa:bb:cc:dd:ee:01"
    assert reply_event.ip == "192.168.1.1"
    assert reply_event.is_dhcp_server_reply is True
    assert reply_event.offered_ip == "192.168.1.55"

    # mDNS response with an A record: `<host>.local` is stripped of its `.local` suffix.
    mdns_raw = Ether(
        bytes(
            Ether(src="aa:bb:cc:dd:ee:20", dst="01:00:5e:00:00:fb")
            / IP(src="192.168.1.60", dst="224.0.0.251")
            / UDP(sport=5353, dport=5353)
            / DNS(qr=1, an=DNSRR(rrname=b"cam-living.local.", type="A", rdata="192.168.1.60"))
        )
    )
    mdns_event = parse_packet(mdns_raw, now=104.0)
    assert mdns_event is not None
    assert mdns_event.source == "mdns"
    assert mdns_event.mac == "aa:bb:cc:dd:ee:20"
    assert mdns_event.ip == "192.168.1.60"
    assert mdns_event.hostname == "cam-living"

    # All-zero (or broadcast) source MAC does not identify any real device and is dropped.
    bad_arp = Ether(
        bytes(
            Ether(src="00:00:00:00:00:00", dst="ff:ff:ff:ff:ff:ff")
            / ARP(op=1, hwsrc="00:00:00:00:00:00", psrc="192.168.1.70", pdst="192.168.1.1")
        )
    )
    assert parse_packet(bad_arp, now=105.0) is None


def test_parse_packet_keeps_both_macs_of_an_arp_frame() -> None:
    """Preserve both ARP `hwsrc` and Ethernet source MAC, flagging mismatches accurately."""
    arp = ARP(op=2, hwsrc="AA:BB:CC:DD:EE:10", psrc="192.168.1.50", pdst="192.168.1.1")

    def parse(packet: Any) -> NetworkEvent:
        event = parse_packet(packet, now=100.0)
        assert event is not None
        return event

    coherent = parse(Ether(bytes(Ether(src="aa:bb:cc:dd:ee:10") / arp)))
    assert (coherent.mac, coherent.frame_mac) == ("aa:bb:cc:dd:ee:10", "aa:bb:cc:dd:ee:10")
    assert coherent.arp_mac_mismatch is False

    forged = parse(Ether(bytes(Ether(src="DE:AD:BE:EF:00:01") / arp)))
    assert (forged.mac, forged.frame_mac) == ("aa:bb:cc:dd:ee:10", "de:ad:be:ef:00:01")
    assert forged.arp_mac_mismatch is True

    # Without an outer Ethernet header there is no L2 source to compare against.
    bare = parse(arp)
    assert bare.frame_mac is None
    assert bare.arp_mac_mismatch is False


async def test_host_binding_reports_current_interface_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify `host_binding` queries the live IP per call and returns `None` when incomplete."""
    addresses: list[str | None] = ["192.168.1.5", "192.168.1.6", None]
    monkeypatch.setattr(
        "netpresence.ingestor.sniffer._resolve_interface_ip",
        lambda _interface: addresses.pop(0),
    )
    queue: asyncio.Queue[NetworkEvent] = asyncio.Queue()
    sniffer = PacketSniffer(NetworkConfig(), queue, interface_mac="AA-BB-CC-00-00-05")
    assert sniffer.host_binding() == ("192.168.1.5", "aa:bb:cc:00:00:05")
    assert sniffer.host_binding() == ("192.168.1.6", "aa:bb:cc:00:00:05")
    assert sniffer.host_binding() is None

    # Before capture resolves a MAC, `host_binding` short-circuits without querying the IP.
    assert PacketSniffer(NetworkConfig(), queue).host_binding() is None


async def test_packet_sniffer_threadsafe_handoff_and_startup_error() -> None:
    """Verify thread-safe queue handoff from Scapy and propagation of BPF permission failures."""
    queue: asyncio.Queue[NetworkEvent] = asyncio.Queue()
    backends: list[FakeSnifferBackend] = []

    def ok_factory(
        _cfg: NetworkConfig,
        on_packet: Callable[[Any], None],
        on_started: Callable[[], None],
    ) -> SnifferBackendProtocol:
        backend = FakeSnifferBackend(on_packet, on_started)
        backends.append(backend)
        return backend

    sniffer = PacketSniffer(NetworkConfig(), queue, sniffer_factory=ok_factory)
    await sniffer.start()

    pkt = Ether(src="aa:bb:cc:dd:ee:10", dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=1,
        hwsrc="aa:bb:cc:dd:ee:10",
        psrc="192.168.1.50",
        pdst="192.168.1.1",
    )
    backends[0].emit_from_thread(pkt)

    received = await asyncio.wait_for(queue.get(), timeout=1.0)
    assert received.mac == "aa:bb:cc:dd:ee:10"
    assert received.ip == "192.168.1.50"
    assert received.source == "arp"

    await sniffer.stop()
    assert backends[0].stopped is True

    def failing_factory(
        _cfg: NetworkConfig,
        on_packet: Callable[[Any], None],
        on_started: Callable[[], None],
    ) -> SnifferBackendProtocol:
        return FakeSnifferBackend(
            on_packet,
            on_started,
            startup_error=PermissionError("CAP_NET_RAW required"),
        )

    failing_sniffer = PacketSniffer(NetworkConfig(), queue, sniffer_factory=failing_factory)
    with pytest.raises(RuntimeError, match="CAP_NET_RAW"):
        await failing_sniffer.start()


async def test_packet_sniffer_fails_fast_when_startup_times_out_without_exception() -> None:
    """Fail fast and clean up when the capture backend stalls past `start_timeout_sec`."""
    queue: asyncio.Queue[NetworkEvent] = asyncio.Queue()

    class _HungBackend:
        def __init__(self) -> None:
            self.running = False
            self.exception: Exception | None = None
            self.stopped = False

        def start(self) -> None:
            # Emulate a capture thread that neither sets `started_event` nor records an exception.
            return None

        def stop(self, join: bool = True) -> None:
            self.stopped = True

    created: list[_HungBackend] = []

    def hung_factory(
        _cfg: NetworkConfig,
        _on_packet: Callable[[Any], None],
        _on_started: Callable[[], None],
    ) -> SnifferBackendProtocol:
        backend = _HungBackend()
        created.append(backend)
        return backend

    sniffer = PacketSniffer(
        NetworkConfig(),
        queue,
        sniffer_factory=hung_factory,
        start_timeout_sec=0.05,
    )
    with pytest.raises(RuntimeError, match="did not become active"):
        await sniffer.start()
    assert sniffer.is_capturing is False
    assert len(created) == 1


async def test_active_prober_interval_and_probe_event_emission() -> None:
    """Verify immediate initial `GRACE` probe, `probe_interval_sec` pacing, and `probe` events."""
    now = 1000.0
    queue: asyncio.Queue[NetworkEvent] = asyncio.Queue()
    probed_calls: list[tuple[str, str]] = []
    targets: list[GraceTarget] = [
        GraceTarget(mac="aa:bb:cc:dd:ee:10", ip="192.168.1.50", slug="phone_primary")
    ]
    respond = False

    async def fake_transport(ip: str, mac: str) -> bool:
        probed_calls.append((ip, mac))
        return respond

    prober = ActiveProber(
        NetworkConfig(),
        PresenceConfig(
            probe_interval_sec=20,
            default_grace_period_sec=240,
            iot_grace_period_sec=90,
        ),
        queue,
        targets_provider=lambda: targets,
        probe_transport=fake_transport,
        clock=lambda: now,
    )

    # A host newly entering `GRACE` is probed on the very first tick without waiting.
    assert await prober.probe_due_targets() == 1
    assert probed_calls == [("192.168.1.50", "aa:bb:cc:dd:ee:10")]
    assert queue.empty()

    # After 10 s the interval (20 s) has not elapsed, so no probe is sent.
    now = 1010.0
    assert await prober.probe_due_targets() == 0
    assert len(probed_calls) == 1

    # At 20 s a second probe fires; the phone replies and enqueues a `probe` event.
    now = 1020.0
    respond = True
    assert await prober.probe_due_targets() == 1
    assert len(probed_calls) == 2

    event = await asyncio.wait_for(queue.get(), timeout=1.0)
    assert event.source == "probe"
    assert event.mac == "aa:bb:cc:dd:ee:10"
    assert event.ip == "192.168.1.50"
    assert event.timestamp == 1020.0


async def test_packet_sniffer_ignores_own_interface_mac() -> None:
    """Drop frames emitted by the capture interface itself (host ARP, probes, and sweeps)."""
    queue: asyncio.Queue[NetworkEvent] = asyncio.Queue()
    backends: list[FakeSnifferBackend] = []

    def factory(
        _cfg: NetworkConfig,
        on_packet: Callable[[Any], None],
        on_started: Callable[[], None],
    ) -> SnifferBackendProtocol:
        backend = FakeSnifferBackend(on_packet, on_started)
        backends.append(backend)
        return backend

    sniffer = PacketSniffer(
        NetworkConfig(),
        queue,
        sniffer_factory=factory,
        interface_mac="AA-BB-CC-00-00-01",
    )
    await sniffer.start()

    own_request = Ether(src="aa:bb:cc:00:00:01", dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=1,
        hwsrc="aa:bb:cc:00:00:01",
        psrc="192.168.1.10",
        pdst="192.168.1.20",
    )
    neighbour_reply = Ether(src="aa:bb:cc:dd:ee:20", dst="aa:bb:cc:00:00:01") / ARP(
        op=2,
        hwsrc="aa:bb:cc:dd:ee:20",
        psrc="192.168.1.20",
        pdst="192.168.1.10",
    )
    forged_own_mac = Ether(src="de:ad:be:ef:00:99", dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=2,
        hwsrc="aa:bb:cc:00:00:01",
        psrc="192.168.1.1",
        pdst="192.168.1.1",
    )
    backends[0].emit_from_thread(own_request)
    backends[0].emit_from_thread(forged_own_mac)
    backends[0].emit_from_thread(neighbour_reply)

    # Queue delivery preserves order: our own frame is dropped, while a forged ARP claiming our
    # MAC from a different Ethernet source still reaches `SecurityMonitor`.
    first = await asyncio.wait_for(queue.get(), timeout=1.0)
    assert first.mac == "aa:bb:cc:00:00:01"
    assert first.frame_mac == "de:ad:be:ef:00:99"
    assert first.arp_mac_mismatch is True

    second = await asyncio.wait_for(queue.get(), timeout=1.0)
    assert second.mac == "aa:bb:cc:dd:ee:20"
    assert queue.empty()
    await sniffer.stop()

    # Nonexistent or MAC-less (loopback) interfaces resolve cleanly to `None`.
    assert _resolve_interface_mac("nonexistent0") is None
    assert _resolve_interface_mac("lo") is None
    assert _resolve_interface_ip("nonexistent0") is None
    assert _resolve_interface_ip("lo") is None


async def test_soft_sweep_batches_rate_limit_and_probe_events() -> None:
    """Verify soft sweep batching at `sweep_rate_pps`, inter-batch pacing, and `probe` events."""
    queue: asyncio.Queue[NetworkEvent] = asyncio.Queue()
    loop = asyncio.get_running_loop()
    batches: list[tuple[float, list[str]]] = []
    alive = {"192.168.50.2": "aa:bb:cc:dd:ee:52", "192.168.50.5": "02:11:22:33:44:55"}

    async def fake_sweep(ips: Sequence[str]) -> list[tuple[str, str]]:
        batches.append((loop.time(), list(ips)))
        return [(ip, alive[ip]) for ip in ips if ip in alive]

    prober = ActiveProber(
        NetworkConfig(subnet="192.168.50.0/29", gateway_ip="192.168.50.1"),
        PresenceConfig(sweep_rate_pps=4),
        queue,
        sweep_transport=fake_sweep,
        clock=lambda: 5000.0,
        sweep_batch_period_sec=0.05,
    )

    # A /29 holds 6 usable hosts; batch size 4 splits into [.1-.4] and [.5-.6], with 2 responders.
    assert await prober.sweep_subnet() == 2
    assert [batch for _started, batch in batches] == [
        ["192.168.50.1", "192.168.50.2", "192.168.50.3", "192.168.50.4"],
        ["192.168.50.5", "192.168.50.6"],
    ]
    # The second batch waits until the pacing period for the first batch elapses.
    assert batches[1][0] - batches[0][0] >= 0.04

    events = [queue.get_nowait() for _ in range(queue.qsize())]
    assert [(ev.ip, ev.mac, ev.source, ev.timestamp) for ev in events] == [
        ("192.168.50.2", "aa:bb:cc:dd:ee:52", "probe", 5000.0),
        ("192.168.50.5", "02:11:22:33:44:55", "probe", 5000.0),
    ]

    # Stop signal during a sweep halts immediately between batches rather than finishing the subnet.
    stop_event = asyncio.Event()
    stopped_batches: list[list[str]] = []

    async def stopping_sweep(ips: Sequence[str]) -> list[tuple[str, str]]:
        stopped_batches.append(list(ips))
        stop_event.set()
        return []

    stopping = ActiveProber(
        NetworkConfig(subnet="192.168.50.0/29", gateway_ip="192.168.50.1"),
        PresenceConfig(sweep_rate_pps=4),
        queue,
        sweep_transport=stopping_sweep,
        sweep_batch_period_sec=10.0,
    )
    assert await asyncio.wait_for(stopping.sweep_subnet(stop_event), timeout=1.0) == 0
    assert len(stopped_batches) == 1


async def test_active_prober_run_schedules_soft_sweep() -> None:
    """Verify `run()` sweeps at startup, respects `sweep_enabled`, and exits promptly on stop."""
    queue: asyncio.Queue[NetworkEvent] = asyncio.Queue()
    swept = asyncio.Event()
    calls = 0

    async def fake_sweep(_ips: Sequence[str]) -> list[tuple[str, str]]:
        nonlocal calls
        calls += 1
        swept.set()
        return []

    stop_event = asyncio.Event()
    prober = ActiveProber(
        NetworkConfig(subnet="192.168.50.0/30", gateway_ip="192.168.50.1"),
        PresenceConfig(),
        queue,
        sweep_transport=fake_sweep,
    )
    runner = asyncio.create_task(prober.run(stop_event))
    # First sweep runs immediately; the next one would wait `sweep_interval_sec` (600 s default).
    await asyncio.wait_for(swept.wait(), timeout=1.0)
    stop_event.set()
    await asyncio.wait_for(runner, timeout=1.0)
    assert calls == 1

    disabled = ActiveProber(
        NetworkConfig(subnet="192.168.50.0/30", gateway_ip="192.168.50.1"),
        PresenceConfig(sweep_enabled=False),
        queue,
        sweep_transport=fake_sweep,
    )
    stop_disabled = asyncio.Event()
    disabled_runner = asyncio.create_task(disabled.run(stop_disabled))
    await asyncio.sleep(0.05)
    stop_disabled.set()
    await asyncio.wait_for(disabled_runner, timeout=1.0)
    assert calls == 1


def test_arp_sweep_batch_parses_replies_and_survives_missing_interface(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify the default ARP sweep filters unexpected replies and survives missing interfaces."""
    captured: dict[str, Any] = {}

    def fake_srp(packets: list[Any], **kwargs: Any) -> tuple[list[tuple[Any, Any]], list[Any]]:
        captured["packets"] = packets
        captured["kwargs"] = kwargs
        answered = [
            (
                packets[0],
                Ether(src="aa:bb:cc:dd:ee:51")
                / ARP(op=2, hwsrc="AA:BB:CC:DD:EE:51", psrc="192.168.50.1"),
            ),
            # Unsolicited reply for an IP outside the requested batch: ignored.
            (
                packets[1],
                Ether(src="aa:bb:cc:dd:ee:99")
                / ARP(op=2, hwsrc="aa:bb:cc:dd:ee:99", psrc="10.0.0.9"),
            ),
            # Frame lacking an ARP layer: ignored.
            (packets[1], Ether(src="aa:bb:cc:dd:ee:52") / IP(src="192.168.50.2")),
        ]
        return answered, []

    monkeypatch.setattr(prober_module, "srp", fake_srp)
    replies = prober_module._arp_sweep_batch("wlan0", ["192.168.50.1", "192.168.50.2"], 0.1, 1.0)
    assert replies == [("192.168.50.1", "aa:bb:cc:dd:ee:51")]
    assert captured["kwargs"] == {"iface": "wlan0", "inter": 0.1, "timeout": 1.0, "verbose": False}
    assert [(pkt[Ether].dst, pkt[ARP].op, pkt[ARP].pdst) for pkt in captured["packets"]] == [
        ("ff:ff:ff:ff:ff:ff", 1, "192.168.50.1"),
        ("ff:ff:ff:ff:ff:ff", 1, "192.168.50.2"),
    ]

    # Scapy raises `ValueError` for a missing interface; both sweep and unicast probe must return
    # empty/false results rather than propagating the exception and crashing the daemon.
    monkeypatch.undo()
    assert prober_module._arp_sweep_batch("nonexistent0", ["192.168.50.1"], 0.0, 0.1) == []
    assert (
        prober_module._send_udp_and_arp_nudge("nonexistent0", "127.0.0.1", "aa:bb:cc:dd:ee:10")
        is False
    )


async def test_repository_migrates_v1_database_and_supports_v1_readonly(tmp_path: Path) -> None:
    """Migrate a pre-v2 SQLite database in place while keeping read-only v1 access working."""
    import aiosqlite

    from netpresence.storage.repository import SCHEMA_VERSION

    db_path = tmp_path / "legacy_v1.db"
    v1_schema = """
    CREATE TABLE devices (
        mac TEXT PRIMARY KEY,
        slug TEXT UNIQUE,
        name TEXT,
        role TEXT NOT NULL DEFAULT 'untrusted',
        vendor TEXT,
        last_ip TEXT,
        hostname TEXT,
        is_randomized INTEGER NOT NULL DEFAULT 0,
        first_seen REAL NOT NULL,
        last_seen REAL NOT NULL,
        state TEXT NOT NULL DEFAULT 'AWAY'
    );
    CREATE TABLE events_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp REAL NOT NULL,
        mac TEXT NOT NULL,
        event_type TEXT NOT NULL,
        payload_json TEXT NOT NULL
    );
    CREATE TABLE iot_port_baseline (
        mac TEXT NOT NULL,
        port INTEGER NOT NULL,
        first_seen REAL NOT NULL,
        last_seen REAL NOT NULL,
        PRIMARY KEY (mac, port)
    );
    CREATE TABLE iot_dns_baseline (
        mac TEXT NOT NULL,
        domain TEXT NOT NULL,
        first_seen REAL NOT NULL,
        last_seen REAL NOT NULL,
        hit_count INTEGER NOT NULL DEFAULT 1,
        PRIMARY KEY (mac, domain)
    );
    CREATE TABLE daemon_state (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
    """

    async with aiosqlite.connect(db_path) as raw_conn:
        await raw_conn.executescript(v1_schema)
        await raw_conn.execute(
            """
            INSERT INTO devices (
                mac, slug, name, role, vendor, last_ip, hostname,
                is_randomized, first_seen, last_seen, state
            )
            VALUES (
                'aa:bb:cc:dd:ee:10', 'phone', 'Phone', 'person', 'Apple',
                '192.168.1.50', 'iphone', 0, 1000.0, 1050.0, 'HOME'
            )
            """
        )
        await raw_conn.commit()

    # Read-only CLI inspection works on an unmigrated v1 database without touching the file.
    async with DeviceRepository(db_path, read_only=True) as ro_repo:
        assert await ro_repo.get_schema_version() == 0
        legacy_row = await ro_repo.get_device("aa:bb:cc:dd:ee:10")
        assert legacy_row is not None
        assert legacy_row.last_ip == "192.168.1.50"
        assert legacy_row.last_ipv6 is None
        assert legacy_row.ipv6_link_local is None
        assert legacy_row.device_model is None
        assert legacy_row.os_hint is None
        assert legacy_row.mdns_services == ()

    # Read-write connect migrates schema v1 -> v2 in place while preserving existing rows.
    async with DeviceRepository(db_path) as rw_repo:
        assert await rw_repo.get_schema_version() == SCHEMA_VERSION
        migrated = await rw_repo.get_device("aa:bb:cc:dd:ee:10")
        assert migrated is not None
        assert migrated.slug == "phone"
        assert migrated.first_seen == 1000.0

        await rw_repo.upsert_device(
            mac="aa:bb:cc:dd:ee:10",
            timestamp=1100.0,
            last_ipv6="2001:db8::50",
            ipv6_link_local="fe80::10",
            device_model="Apple iPhone (iPhone15,2)",
            os_hint="iOS",
            mdns_services=("_companion-link._tcp", "_airplay._tcp"),
            state=PresenceState.HOME,
        )
        # Subsequent metadata-free update preserves all five v2 columns via SQL `COALESCE`.
        await rw_repo.update_device_state(
            "aa:bb:cc:dd:ee:10",
            PresenceState.GRACE,
            last_seen=1200.0,
        )
        enriched = await rw_repo.get_device("aa:bb:cc:dd:ee:10")
        assert enriched is not None
        assert enriched.state == PresenceState.GRACE
        assert enriched.last_ipv6 == "2001:db8::50"
        assert enriched.ipv6_link_local == "fe80::10"
        assert enriched.device_model == "Apple iPhone (iPhone15,2)"
        assert enriched.os_hint == "iOS"
        assert enriched.mdns_services == ("_airplay._tcp", "_companion-link._tcp")

    # Re-opening an already-migrated database is idempotent.
    async with DeviceRepository(db_path) as reopened:
        assert await reopened.get_schema_version() == SCHEMA_VERSION
        devices = await reopened.list_devices()
        assert len(devices) == 1
        assert devices[0].device_model == "Apple iPhone (iPhone15,2)"


def test_parse_packet_ipv6_ndp_dhcp6_and_passive_fingerprints() -> None:
    """Parse ICMPv6 NDP/RA/DAD, DHCPv6 client/server, and passive mDNS/DHCPv4 fingerprints."""
    from scapy.layers.dhcp6 import (
        DHCP6_Advertise,
        DHCP6_Solicit,
        DHCP6OptClientFQDN,
        DHCP6OptIA_NA,
        DHCP6OptIAAddress,
    )
    from scapy.layers.inet6 import (
        ICMPv6ND_NA,
        ICMPv6ND_NS,
        ICMPv6ND_RA,
        ICMPv6NDOptDstLLAddr,
        ICMPv6NDOptSrcLLAddr,
        IPv6,
    )

    # DAD Neighbor Solicitation from `::` proves L2 MAC presence without polluting IPv6 addresses.
    dad_ns = Ether(
        bytes(
            Ether(src="aa:bb:cc:dd:ee:40", dst="33:33:ff:00:00:40")
            / IPv6(src="::", dst="ff02::1:ff00:40")
            / ICMPv6ND_NS(tgt="fe80::40")
        )
    )
    dad_event = parse_packet(dad_ns, now=200.0)
    assert dad_event is not None
    assert dad_event.source == "ndp"
    assert dad_event.mac == "aa:bb:cc:dd:ee:40"
    assert dad_event.ipv6 is None
    assert dad_event.ipv6_link_local is None
    assert dad_event.is_router_advertisement is False

    # Neighbor Advertisement with mismatched Target Link-Layer Address flags `l2_mac_mismatch`.
    forged_na = Ether(
        bytes(
            Ether(src="de:ad:be:ef:00:99", dst="33:33:00:00:00:01")
            / IPv6(src="fe80::99", dst="ff02::1")
            / ICMPv6ND_NA(tgt="2001:db8::20", R=0, S=0, O=1)
            / ICMPv6NDOptDstLLAddr(lladdr="aa:bb:cc:dd:ee:20")
        )
    )
    na_event = parse_packet(forged_na, now=201.0)
    assert na_event is not None
    assert na_event.source == "ndp"
    assert na_event.mac == "aa:bb:cc:dd:ee:20"
    assert na_event.frame_mac == "de:ad:be:ef:00:99"
    assert na_event.l2_mac_mismatch is True
    assert na_event.ipv6 == "2001:db8::20"
    assert na_event.ipv6_link_local == "fe80::99"

    # Router Advertisement sets `is_router_advertisement=True`.
    ra_pkt = Ether(
        bytes(
            Ether(src="aa:bb:cc:dd:ee:01", dst="33:33:00:00:00:01")
            / IPv6(src="fe80::1", dst="ff02::1")
            / ICMPv6ND_RA()
            / ICMPv6NDOptSrcLLAddr(lladdr="aa:bb:cc:dd:ee:01")
        )
    )
    ra_event = parse_packet(ra_pkt, now=202.0)
    assert ra_event is not None
    assert ra_event.source == "ndp"
    assert ra_event.is_router_advertisement is True
    assert ra_event.ipv6_link_local == "fe80::1"

    # DHCPv6 client Solicit extracts Client FQDN hostname and link-local IPv6.
    d6_sol = Ether(
        bytes(
            Ether(src="aa:bb:cc:dd:ee:30", dst="33:33:00:01:00:02")
            / IPv6(src="fe80::30", dst="ff02::1:2")
            / UDP(sport=546, dport=547)
            / DHCP6_Solicit()
            / DHCP6OptClientFQDN(fqdn="laptop6.local.")
        )
    )
    sol_event = parse_packet(d6_sol, now=203.0)
    assert sol_event is not None
    assert sol_event.source == "dhcp6"
    assert sol_event.mac == "aa:bb:cc:dd:ee:30"
    assert sol_event.hostname == "laptop6"
    assert sol_event.ipv6_link_local == "fe80::30"
    assert sol_event.is_dhcp_server_reply is False

    # DHCPv6 server Advertise sets `is_dhcp_server_reply=True` and `offered_ip`.
    d6_adv = Ether(
        bytes(
            Ether(src="de:ad:be:ef:00:66", dst="aa:bb:cc:dd:ee:30")
            / IPv6(src="fe80::66", dst="fe80::30")
            / UDP(sport=547, dport=546)
            / DHCP6_Advertise()
            / DHCP6OptIA_NA(ianaopts=[DHCP6OptIAAddress(addr="2001:db8::99")])
        )
    )
    adv_event = parse_packet(d6_adv, now=204.0)
    assert adv_event is not None
    assert adv_event.source == "dhcp6"
    assert adv_event.mac == "de:ad:be:ef:00:66"
    assert adv_event.is_dhcp_server_reply is True
    assert adv_event.offered_ip == "2001:db8::99"

    # mDNS over IPv6 extracts AAAA, hostname, PTR services, and TXT hardware model.
    mdns_v6 = Ether(
        bytes(
            Ether(src="aa:bb:cc:dd:ee:10", dst="33:33:00:00:00:fb")
            / IPv6(src="fe80::10", dst="ff02::fb")
            / UDP(sport=5353, dport=5353)
            / DNS(
                qr=1,
                an=[
                    DNSRR(
                        rrname=b"_airplay._tcp.local.",
                        type="PTR",
                        rdata=b"Living._airplay._tcp.local.",
                    ),
                    DNSRR(
                        rrname=b"Living._airplay._tcp.local.",
                        type="TXT",
                        rdata=[b"model=iPhone15,2"],
                    ),
                    DNSRR(rrname=b"iphone.local.", type="AAAA", rdata="2001:db8::10"),
                ],
            )
        )
    )
    mdns_event = parse_packet(mdns_v6, now=205.0)
    assert mdns_event is not None
    assert mdns_event.source == "mdns"
    assert mdns_event.hostname == "iphone"
    assert mdns_event.ipv6 == "2001:db8::10"
    assert mdns_event.ipv6_link_local == "fe80::10"
    assert mdns_event.device_model == "Apple iPhone (iPhone15,2)"
    assert mdns_event.os_hint == "iOS"
    assert mdns_event.mdns_services == ("_airplay._tcp",)

    # DHCPv4 client request extracts Option 60 / Option 55 OS fingerprint.
    dhcp_fp = Ether(
        bytes(
            Ether(src="aa:bb:cc:dd:ee:12", dst="ff:ff:ff:ff:ff:ff")
            / IP(src="0.0.0.0", dst="255.255.255.255")
            / UDP(sport=68, dport=67)
            / BOOTP(op=1, chaddr=bytes.fromhex("aabbccddee12"))
            / DHCP(
                options=[
                    ("message-type", "request"),
                    ("vendor_class_id", b"android-dhcp-14"),
                    ("param_req_list", [1, 3, 6, 15, 26, 28, 51, 58, 59]),
                    "end",
                ]
            )
        )
    )
    fp_event = parse_packet(dhcp_fp, now=206.0)
    assert fp_event is not None
    assert fp_event.os_hint == "Android 14"


async def test_active_prober_dual_stack_ipv6_fallback_and_ndp_nudge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fall back to unicast ICMPv6 NS when IPv4 is absent or unanswered, and verify NA MACs."""
    from scapy.layers.inet6 import ICMPv6ND_NA, ICMPv6NDOptDstLLAddr, IPv6

    queue: asyncio.Queue[NetworkEvent] = asyncio.Queue()
    v4_calls: list[tuple[str, str]] = []
    v6_calls: list[tuple[str, str]] = []

    async def fail_v4(ip: str, mac: str) -> bool:
        v4_calls.append((ip, mac))
        return False

    async def ok_v6(ipv6: str, mac: str) -> bool:
        v6_calls.append((ipv6, mac))
        return True

    targets = [
        GraceTarget(
            mac="aa:bb:cc:dd:ee:10",
            ip="192.168.1.50",
            slug="phone",
            ipv6_link_local="fe80::10",
        ),
        GraceTarget(
            mac="aa:bb:cc:dd:ee:11",
            ip=None,
            slug="v6_only",
            ipv6_link_local="fe80::11",
        ),
    ]
    prober = ActiveProber(
        NetworkConfig(ipv6_enabled=True),
        PresenceConfig(),
        queue,
        targets_provider=lambda: targets,
        probe_transport=fail_v4,
        probe_v6_transport=ok_v6,
        clock=lambda: 2000.0,
    )
    assert await prober.probe_due_targets() == 2
    assert v4_calls == [("192.168.1.50", "aa:bb:cc:dd:ee:10")]
    assert sorted(v6_calls) == [
        ("fe80::10", "aa:bb:cc:dd:ee:10"),
        ("fe80::11", "aa:bb:cc:dd:ee:11"),
    ]
    events = [queue.get_nowait() for _ in range(queue.qsize())]
    assert sorted((ev.mac, ev.ipv6_link_local) for ev in events) == [
        ("aa:bb:cc:dd:ee:10", "fe80::10"),
        ("aa:bb:cc:dd:ee:11", "fe80::11"),
    ]

    # Verify `_send_ndp_nudge` enforces MAC equality on NA replies and survives missing interfaces.
    good_na = (
        Ether(src="aa:bb:cc:dd:ee:10")
        / IPv6(src="fe80::10", dst="fe80::1")
        / ICMPv6ND_NA(tgt="fe80::10")
        / ICMPv6NDOptDstLLAddr(lladdr="aa:bb:cc:dd:ee:10")
    )
    wrong_na = (
        Ether(src="de:ad:be:ef:00:01")
        / IPv6(src="fe80::10", dst="fe80::1")
        / ICMPv6ND_NA(tgt="fe80::10")
        / ICMPv6NDOptDstLLAddr(lladdr="de:ad:be:ef:00:01")
    )
    monkeypatch.setattr(prober_module, "srp1", lambda *_a, **_k: good_na)
    assert prober_module._send_ndp_nudge("eth0", "fe80::10", "aa:bb:cc:dd:ee:10") is True
    monkeypatch.setattr(prober_module, "srp1", lambda *_a, **_k: wrong_na)
    assert prober_module._send_ndp_nudge("eth0", "fe80::10", "aa:bb:cc:dd:ee:10") is False
    monkeypatch.undo()
    assert prober_module._send_ndp_nudge("nonexistent0", "fe80::10", "aa:bb:cc:dd:ee:10") is False
