"""Active probing: dual-stack unicast nudges in `GRACE` and soft ARP subnet sweeps."""

import asyncio
import contextlib
import ipaddress
import logging
import socket
import time
from collections.abc import Awaitable, Callable, Sequence

from scapy.arch import get_if_hwaddr
from scapy.error import Scapy_Exception
from scapy.layers.inet6 import (
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    ICMPv6NDOptDstLLAddr,
    ICMPv6NDOptSrcLLAddr,
    IPv6,
)
from scapy.layers.l2 import ARP, Ether
from scapy.sendrecv import srp, srp1

from netpresence.config import NetworkConfig, PresenceConfig
from netpresence.models import GraceTarget, NetworkEvent, normalize_mac

logger = logging.getLogger(__name__)

# Pre-encoded mDNS query (DNS-SD PTR `_services._dns-sd._udp.local.`, class 0x8001 setting the QU
# unicast-response bit). Sent directly over unicast to sleeping hosts in `GRACE`: many mobile Wi-Fi
# stacks wake their radio only for unicast frames addressed to them. The device does not need to
# answer mDNS itself; presence is confirmed by the unicast ARP request sent immediately afterward.
_MDNS_WAKE_QUERY = bytes.fromhex(
    "000000000001000000000000095f7365727669636573075f646e732d7364045f756470056c6f63616c00000c8001"
)
_SWEEP_REPLY_TIMEOUT_SEC = 1.0

ProbeTransport = Callable[[str, str], Awaitable[bool]]
ProbeV6Transport = Callable[[str, str], Awaitable[bool]]
SweepTransport = Callable[[Sequence[str]], Awaitable[list[tuple[str, str]]]]
TargetsProvider = Callable[[], Sequence[GraceTarget]]


def _send_udp_and_arp_nudge(interface: str, ip: str, mac: str) -> bool:
    """Send a UDP:5353 nudge plus unicast ARP on a worker thread and verify the ARP reply."""
    with contextlib.suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(0.2)
        sock.sendto(_MDNS_WAKE_QUERY, (ip, 5353))

    frame = Ether(dst=mac) / ARP(op=1, pdst=ip)
    try:
        reply = srp1(frame, iface=interface, timeout=1, verbose=False)
    except (OSError, ValueError, Scapy_Exception) as exc:
        # Scapy raises `ValueError` if the interface vanishes (for example, an unplugged USB NIC).
        # Treating transport failures as non-responses keeps the daemon alive while the sniffer
        # supervisor waits for the link to recover.
        logger.debug("Unicast ARP probe failed for %s (%s): %s", ip, mac, exc)
        return False

    if reply is None or not reply.haslayer(ARP):
        return False

    try:
        reply_mac = normalize_mac(str(reply[ARP].hwsrc))
    except ValueError:
        return False

    # Require an exact MAC match: if the DHCP server reassigned `ip` to another host while the
    # tracked device was away, the new host's ARP reply must not falsely mark the old device home.
    return reply_mac == mac


def _send_ndp_nudge(interface: str, ipv6: str, mac: str) -> bool:
    """Send a unicast ICMPv6 Neighbor Solicitation to `ipv6` and verify the NA reply's MAC."""
    frame = Ether(dst=mac) / IPv6(dst=ipv6) / ICMPv6ND_NS(tgt=ipv6)
    try:
        src_mac = normalize_mac(str(get_if_hwaddr(interface)))
    except Exception:
        src_mac = None
    if src_mac is not None:
        frame = frame / ICMPv6NDOptSrcLLAddr(lladdr=src_mac)

    try:
        reply = srp1(frame, iface=interface, timeout=1, verbose=False)
    except (OSError, ValueError, Scapy_Exception) as exc:
        logger.debug("Unicast ICMPv6 NS probe failed for %s (%s): %s", ipv6, mac, exc)
        return False

    if reply is None or not reply.haslayer(ICMPv6ND_NA):
        return False

    raw_mac: object = None
    if reply.haslayer(ICMPv6NDOptDstLLAddr):
        raw_mac = reply[ICMPv6NDOptDstLLAddr].lladdr
    elif reply.haslayer(Ether):
        raw_mac = reply[Ether].src
    if raw_mac is None:
        return False

    try:
        reply_mac = normalize_mac(str(raw_mac))
    except ValueError:
        return False
    return reply_mac == mac


def _arp_sweep_batch(
    interface: str,
    ips: Sequence[str],
    inter_sec: float,
    timeout_sec: float,
) -> list[tuple[str, str]]:
    """Send broadcast ARP requests for a batch of IPs and return active `(ip, mac)` pairs."""
    requested = set(ips)
    packets = [Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, pdst=ip) for ip in ips]
    try:
        answered, _unanswered = srp(
            packets,
            iface=interface,
            inter=inter_sec,
            timeout=timeout_sec,
            verbose=False,
        )
    except (OSError, ValueError, Scapy_Exception) as exc:
        # Mirror unicast probe resilience: a missing interface (`ValueError`) or transient socket
        # denial yields an empty batch rather than tearing down the prober task.
        logger.debug("ARP sweep batch failed on %s: %s", interface, exc)
        return []

    replies: list[tuple[str, str]] = []
    for _sent, received in answered:
        if not received.haslayer(ARP):
            continue
        ip = str(received[ARP].psrc)
        if ip not in requested:
            continue
        try:
            mac = normalize_mac(str(received[ARP].hwsrc))
        except ValueError:
            continue
        replies.append((ip, mac))
    return replies


async def _wait_or_stop(stop_event: asyncio.Event | None, delay_sec: float) -> bool:
    """Sleep `delay_sec` seconds or until `stop_event` fires; return `True` if stopping."""
    if stop_event is None:
        await asyncio.sleep(delay_sec)
        return False
    try:
        await asyncio.wait_for(stop_event.wait(), timeout=delay_sec)
    except TimeoutError:
        return False
    return True


class ActiveProber:
    """Wakes Doze-sleeping Wi-Fi devices and discovers quiet LAN hosts via soft ARP sweeps.

    * `GRACE` probing: sends unicast nudges every `probe_interval_sec` to known hosts in `GRACE`
      over IPv4 (UDP/5353 + ARP) and, when IPv6 is enabled and a link-local address is known,
      falls back to unicast ICMPv6 Neighbor Solicitation.
    * Soft sweep: sends rate-limited ARP who-has probes across `network.subnet` every
      `sweep_interval_sec`, capped at `sweep_rate_pps` requests per second.

    Responses are pushed onto `event_queue` as `NetworkEvent(source="probe")`.
    """

    def __init__(
        self,
        config: NetworkConfig,
        presence_config: PresenceConfig,
        event_queue: asyncio.Queue[NetworkEvent],
        *,
        targets_provider: TargetsProvider | None = None,
        probe_transport: ProbeTransport | None = None,
        probe_v6_transport: ProbeV6Transport | None = None,
        sweep_transport: SweepTransport | None = None,
        clock: Callable[[], float] = time.time,
        monotonic_clock: Callable[[], float] | None = None,
        max_concurrency: int = 8,
        sweep_batch_period_sec: float = 1.0,
    ) -> None:
        self._config = config
        self._presence_config = presence_config
        self._event_queue = event_queue
        self._targets_provider = targets_provider
        self._probe_transport: ProbeTransport = probe_transport or self._default_probe_transport
        self._probe_v6_transport: ProbeV6Transport = (
            probe_v6_transport or self._default_probe_v6_transport
        )
        self._sweep_transport: SweepTransport = sweep_transport or self._default_sweep_transport
        self._clock = clock
        self._monotonic: Callable[[], float] = monotonic_clock or (
            time.monotonic if clock is time.time else clock
        )
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._last_probed_at: dict[str, float] = {}
        self._sweep_batch_period_sec = sweep_batch_period_sec
        self._sweep_hosts = [str(host) for host in ipaddress.IPv4Network(config.subnet).hosts()]

    def update_config(
        self,
        network_config: NetworkConfig,
        presence_config: PresenceConfig,
    ) -> None:
        """Apply updated probe intervals, sweep rates, and target subnet live."""
        self._config = network_config
        self._presence_config = presence_config
        self._sweep_hosts = [
            str(host) for host in ipaddress.IPv4Network(network_config.subnet).hosts()
        ]

    async def _default_probe_transport(self, ip: str, mac: str) -> bool:
        return await asyncio.to_thread(_send_udp_and_arp_nudge, self._config.interface, ip, mac)

    async def _default_probe_v6_transport(self, ipv6: str, mac: str) -> bool:
        return await asyncio.to_thread(_send_ndp_nudge, self._config.interface, ipv6, mac)

    async def _default_sweep_transport(self, ips: Sequence[str]) -> list[tuple[str, str]]:
        return await asyncio.to_thread(
            _arp_sweep_batch,
            self._config.interface,
            ips,
            1.0 / self._presence_config.sweep_rate_pps,
            _SWEEP_REPLY_TIMEOUT_SEC,
        )

    def _enqueue_probe_event(
        self,
        ip: str | None,
        mac: str,
        *,
        ipv6_link_local: str | None = None,
    ) -> bool:
        event = NetworkEvent(
            timestamp=self._clock(),
            mac=mac,
            ip=ip,
            source="probe",
            monotonic_ts=self._monotonic(),
            ipv6_link_local=ipv6_link_local,
        )
        try:
            self._event_queue.put_nowait(event)
        except asyncio.QueueFull:
            logger.warning("event_queue full; dropping probe reply from %s", event.mac)
            return False
        return True

    async def probe_device(
        self,
        ip: str | None,
        mac: str,
        *,
        ipv6_link_local: str | None = None,
    ) -> None:
        """Probe a single `GRACE` host via IPv4 UDP/ARP and/or IPv6 unicast NDP."""
        normalized_mac = normalize_mac(mac)
        if ip is not None:
            responded_v4 = await self._probe_transport(ip, normalized_mac)
            if responded_v4:
                if self._enqueue_probe_event(ip, normalized_mac, ipv6_link_local=ipv6_link_local):
                    logger.debug("Unicast ARP reply received from %s (%s)", normalized_mac, ip)
                return

        if self._config.ipv6_enabled and ipv6_link_local is not None:
            responded_v6 = await self._probe_v6_transport(ipv6_link_local, normalized_mac)
            if responded_v6 and self._enqueue_probe_event(
                None,
                normalized_mac,
                ipv6_link_local=ipv6_link_local,
            ):
                logger.debug(
                    "Unicast ICMPv6 NA reply received from %s (%s)",
                    normalized_mac,
                    ipv6_link_local,
                )

    async def probe_due_targets(self) -> int:
        """Probe all `GRACE` targets whose probe interval has elapsed."""
        if self._targets_provider is None:
            return 0

        targets = list(self._targets_provider())
        active_macs = {target.mac for target in targets}
        # Drop probe timestamps once a MAC leaves `GRACE` so a subsequent return to `GRACE` gets
        # probed immediately instead of waiting out the remainder of an earlier interval.
        for stale_mac in list(self._last_probed_at):
            if stale_mac not in active_macs:
                del self._last_probed_at[stale_mac]

        mono_now = self._monotonic()
        interval = self._presence_config.probe_interval_sec
        due_targets = [
            target
            for target in targets
            if (
                target.ip is not None
                or (self._config.ipv6_enabled and target.ipv6_link_local is not None)
            )
            and (
                target.mac not in self._last_probed_at
                or (mono_now - self._last_probed_at[target.mac]) >= interval
            )
        ]
        if not due_targets:
            return 0

        for target in due_targets:
            self._last_probed_at[target.mac] = mono_now

        # Bound simultaneous blocking thread-pool probes via semaphore.
        async def _bounded_probe(target: GraceTarget) -> None:
            async with self._semaphore:
                await self.probe_device(
                    target.ip,
                    target.mac,
                    ipv6_link_local=target.ipv6_link_local,
                )

        await asyncio.gather(*(_bounded_probe(target) for target in due_targets))
        return len(due_targets)

    async def sweep_subnet(self, stop_event: asyncio.Event | None = None) -> int:
        """Sweep `network.subnet` with ARP in batches capped at `sweep_rate_pps` per second.

        Returns the number of responding hosts and aborts cleanly between batches on `stop_event`.
        """
        batch_size = self._presence_config.sweep_rate_pps
        loop = asyncio.get_running_loop()
        responders = 0

        for start in range(0, len(self._sweep_hosts), batch_size):
            if stop_event is not None and stop_event.is_set():
                break
            batch_started = loop.time()
            batch = self._sweep_hosts[start : start + batch_size]
            for ip, mac in await self._sweep_transport(batch):
                if self._enqueue_probe_event(ip, mac):
                    responders += 1

            is_last_batch = start + batch_size >= len(self._sweep_hosts)
            # Subtract elapsed batch time on the monotonic loop clock so the sweep honors
            # `sweep_rate_pps` accurately without accumulating pacing drift.
            remaining = self._sweep_batch_period_sec - (loop.time() - batch_started)
            if not is_last_batch and remaining > 0 and await _wait_or_stop(stop_event, remaining):
                break

        logger.debug(
            "Soft sweep of %s completed: %d hosts responded",
            self._config.subnet,
            responders,
        )
        return responders

    async def _run_grace_probes(self, stop_event: asyncio.Event) -> None:
        tick_sec = min(1.0, self._presence_config.probe_interval_sec / 2.0)
        while not stop_event.is_set():
            await self.probe_due_targets()
            if await _wait_or_stop(stop_event, tick_sec):
                return

    async def _run_sweeps(self, stop_event: asyncio.Event) -> None:
        while not stop_event.is_set():
            await self.sweep_subnet(stop_event)
            if await _wait_or_stop(stop_event, self._presence_config.sweep_interval_sec):
                return

    async def run(self, stop_event: asyncio.Event) -> None:
        """Run both `GRACE` probing and periodic subnet sweeps until `stop_event` is set."""
        sweep_active = self._presence_config.sweep_enabled and bool(self._sweep_hosts)
        logger.info(
            "ActiveProber started (probe_interval=%ds, ipv6=%s, sweep=%s)",
            self._presence_config.probe_interval_sec,
            "on" if self._config.ipv6_enabled else "off",
            (
                f"{self._config.subnet} every {self._presence_config.sweep_interval_sec}s "
                f"at {self._presence_config.sweep_rate_pps} pps"
                if sweep_active
                else "disabled"
            ),
        )
        async with asyncio.TaskGroup() as task_group:
            task_group.create_task(self._run_grace_probes(stop_event))
            if sweep_active:
                task_group.create_task(self._run_sweeps(stop_event))
