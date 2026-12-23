"""Passive capture of ARP, DHCP, and mDNS frames via Scapy on a dedicated capture thread."""

import asyncio
import contextlib
import fcntl
import ipaddress
import logging
import socket
import struct
import threading
import time
from collections.abc import Callable
from typing import Any, Protocol

from scapy.arch import get_if_hwaddr
from scapy.error import Scapy_Exception
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSRR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.sendrecv import AsyncSniffer

from netpresence.config import NetworkConfig
from netpresence.models import NetworkEvent, normalize_mac

logger = logging.getLogger(__name__)

# Non-host L2 addresses: all-zero (common in ARP target placeholders) and Ethernet broadcast.
_IGNORED_MACS = frozenset({"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"})
# Linux `ioctl` request code returning an interface's IPv4 address, and maximum interface name
# length (`IFNAMSIZ` minus the trailing NUL terminator).
_SIOCGIFADDR = 0x8915
_IFNAME_MAX_BYTES = 15


class SnifferBackendProtocol(Protocol):
    """Minimal structural contract for the background packet capture backend."""

    running: bool
    exception: Exception | None

    def start(self) -> None: ...

    def stop(self, join: bool = True) -> Any: ...


SnifferFactory = Callable[
    [NetworkConfig, Callable[[Any], None], Callable[[], None]],
    SnifferBackendProtocol,
]


def _clean_mac(raw: object) -> str | None:
    if raw is None:
        return None
    try:
        mac = normalize_mac(str(raw))
    except ValueError:
        return None
    if mac in _IGNORED_MACS:
        return None
    return mac


def _resolve_interface_mac(interface: str) -> str | None:
    """Return the hardware MAC of `interface`, or `None` if missing or without a MAC."""
    try:
        raw = get_if_hwaddr(interface)
    except Exception:
        # Depending on kernel and interface type, Scapy may raise `OSError`, `ValueError`, or
        # Scapy-specific exceptions. Falling back to `None` simply disables self-traffic filtering.
        return None
    return _clean_mac(raw)


def _resolve_interface_ip(interface: str) -> str | None:
    """Query the kernel for `interface`'s current IPv4 address, or `None` if unassigned."""
    # Query the kernel directly on each call because Scapy caches its interface table at import
    # time and will not reflect subsequent DHCP address changes.
    request = struct.pack("256s", interface.encode()[:_IFNAME_MAX_BYTES])
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            reply = fcntl.ioctl(sock.fileno(), _SIOCGIFADDR, request)
        except OSError:
            return None
    # `struct ifreq`: 16-byte interface name followed by `sockaddr_in`, whose IPv4 sits at byte +4.
    return _clean_ip(socket.inet_ntoa(reply[20:24]))


def _clean_ip(raw: object) -> str | None:
    """Return a normalized unicast IPv4 host address, or `None` for non-host addresses.

    Filters out `0.0.0.0` (used in RFC 5227 ARP probes and DHCP DISCOVER), broadcast, multicast,
    and loopback addresses so `last_ip` is never polluted while still allowing MAC presence events.
    """
    if raw is None:
        return None
    text = str(raw).strip()
    if not text or text == "255.255.255.255":
        return None
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:
        return None
    if addr.is_unspecified or addr.is_multicast or addr.is_loopback:
        return None
    return str(addr)


def _mac_from_chaddr(raw: object) -> str | None:
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 6:
        return None
    formatted = ":".join(f"{byte:02x}" for byte in raw[:6])
    return _clean_mac(formatted)


def _clean_hostname(raw: object) -> str | None:
    if raw is None:
        return None
    text = raw.decode("utf-8", errors="ignore") if isinstance(raw, (bytes, bytearray)) else str(raw)
    cleaned = text.replace("\x00", "").strip().rstrip(".")
    return cleaned or None


def _iter_dns_records(section: Any) -> list[Any]:
    # Scapy exposes DNS answer records as a Python `list` on programmatically constructed packets,
    # whereas packets dissected from wire bytes form a linked chain via `DNSRR.payload`.
    if section is None:
        return []
    if isinstance(section, list):
        return [item for item in section if isinstance(item, DNSRR)]
    records: list[Any] = []
    record = section
    while isinstance(record, DNSRR):
        records.append(record)
        record = record.payload
    return records


def _extract_mdns_hostname(dns_layer: Any) -> str | None:
    if int(dns_layer.qr) != 1:
        return None
    for record in _iter_dns_records(dns_layer.an):
        # Only A records (type 1, IPv4) bind a `<host>.local` name to the responding host itself;
        # PTR, SRV, and TXT records advertise service instances rather than the host name.
        if int(record.type) == 1:
            rrname = _clean_hostname(record.rrname)
            if rrname and rrname.lower().endswith(".local"):
                host = rrname[:-6].strip(".")
                if host:
                    return host
    return None


def parse_packet(
    packet: Any,
    *,
    now: float | None = None,
    monotonic_now: float | None = None,
) -> NetworkEvent | None:
    """Convert a Scapy packet (ARP, DHCP, or mDNS) into an immutable `NetworkEvent`."""
    timestamp = time.time() if now is None else now

    if packet.haslayer(ARP):
        arp = packet[ARP]
        frame_mac = _clean_mac(packet[Ether].src) if packet.haslayer(Ether) else None
        # `hwsrc` is the logical host identity cached by peers on the LAN and survives repeaters
        # that rewrite outer Ethernet headers; `frame_mac` is preserved separately so
        # `SecurityMonitor` can cross-check both addresses.
        mac = _clean_mac(arp.hwsrc) if arp.hwsrc else frame_mac
        if mac is None:
            return None
        ip = _clean_ip(arp.psrc)
        # Gratuitous ARP (RFC 5227): the sender announces its own address by setting `psrc == pdst`.
        is_gratuitous = bool(ip is not None and str(arp.psrc) == str(arp.pdst))
        return NetworkEvent(
            timestamp=timestamp,
            mac=mac,
            ip=ip,
            source="arp",
            hostname=None,
            is_gratuitous_arp=is_gratuitous,
            frame_mac=frame_mac,
            monotonic_ts=monotonic_now,
        )

    if packet.haslayer(DHCP) and packet.haslayer(BOOTP):
        bootp = packet[BOOTP]
        # Accept only BOOTREQUEST (`op=1`), emitted directly by the client and therefore proving
        # live presence. BOOTREPLY (`op=2`) comes from the DHCP server and does not prove that the
        # target client is currently reachable.
        if int(bootp.op) != 1:
            return None

        mac = _clean_mac(packet[Ether].src) if packet.haslayer(Ether) else None
        if mac is None:
            mac = _mac_from_chaddr(bootp.chaddr)
        if mac is None:
            return None

        requested_ip: str | None = None
        hostname: str | None = None
        for option in packet[DHCP].options:
            if not isinstance(option, tuple) or len(option) < 2:
                continue
            key, val = option[0], option[1]
            if key == "requested_addr" and requested_ip is None:
                requested_ip = _clean_ip(val)
            elif key == "hostname" and hostname is None:
                hostname = _clean_hostname(val)

        # DHCP IP precedence: option 50 (`requested_addr`, initial lease request), then `ciaddr`
        # (lease renewal), and finally the IPv4 source header if present.
        ip = requested_ip or _clean_ip(bootp.ciaddr)
        if ip is None and packet.haslayer(IP):
            ip = _clean_ip(packet[IP].src)

        return NetworkEvent(
            timestamp=timestamp,
            mac=mac,
            ip=ip,
            source="dhcp",
            hostname=hostname,
            is_gratuitous_arp=False,
            monotonic_ts=monotonic_now,
        )

    if packet.haslayer(UDP):
        udp = packet[UDP]
        if int(udp.sport) == 5353 or int(udp.dport) == 5353:
            if not packet.haslayer(Ether):
                return None
            mac = _clean_mac(packet[Ether].src)
            if mac is None:
                return None
            ip = _clean_ip(packet[IP].src) if packet.haslayer(IP) else None
            hostname = _extract_mdns_hostname(packet[DNS]) if packet.haslayer(DNS) else None
            return NetworkEvent(
                timestamp=timestamp,
                mac=mac,
                ip=ip,
                source="mdns",
                hostname=hostname,
                is_gratuitous_arp=False,
                monotonic_ts=monotonic_now,
            )

    return None


def _default_sniffer_factory(
    config: NetworkConfig,
    on_packet: Callable[[Any], None],
    on_started: Callable[[], None],
) -> SnifferBackendProtocol:
    backend: SnifferBackendProtocol = AsyncSniffer(
        iface=config.interface,
        filter=config.bpf_filter,
        prn=on_packet,
        store=False,
        started_callback=on_started,
    )
    return backend


class PacketSniffer:
    """Passive packet producer forwarding captured frames into `event_queue` off the event loop.

    Frames originating from the capture interface's own MAC (host ARP traffic, `GRACE` probes, and
    soft subnet sweeps) are filtered out so Sentinel never reports itself as an unknown host or
    triggers `ARP_STORM` during sweeps.
    """

    def __init__(
        self,
        config: NetworkConfig,
        event_queue: asyncio.Queue[NetworkEvent],
        *,
        sniffer_factory: SnifferFactory | None = None,
        supervise_interval_sec: float = 2.0,
        reconnect_initial_sec: float = 1.0,
        reconnect_max_sec: float = 30.0,
        start_timeout_sec: float = 3.0,
        interface_mac: str | None = None,
    ) -> None:
        self._config = config
        self._fixed_interface_mac = _clean_mac(interface_mac) if interface_mac else None
        self._interface_mac: str | None = self._fixed_interface_mac
        self._event_queue = event_queue
        self._sniffer_factory: SnifferFactory = sniffer_factory or _default_sniffer_factory
        self._supervise_interval_sec = supervise_interval_sec
        self._reconnect_initial_sec = reconnect_initial_sec
        self._reconnect_max_sec = reconnect_max_sec
        self._start_timeout_sec = start_timeout_sec
        self._backend: SnifferBackendProtocol | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

    @property
    def is_capturing(self) -> bool:
        """Return whether the BPF capture thread is currently active (sampled by health checks)."""
        return self._backend is not None and self._backend.running

    def host_binding(self) -> tuple[str, str] | None:
        """Return the capture interface's current `(ip, mac)`, or `None` if either is unavailable.

        Because the host's own frames are filtered out before reaching `event_queue`, this accessor
        lets `SecurityMonitor` register and defend the Sentinel host's own IPv4 address.
        """
        if self._interface_mac is None:
            return None
        ip = _resolve_interface_ip(self._config.interface)
        return (ip, self._interface_mac) if ip is not None else None

    async def start(self) -> None:
        """Start passive BPF packet capture on a dedicated background thread."""
        if self._backend is not None and self._backend.running:
            return

        self._loop = asyncio.get_running_loop()
        if self._fixed_interface_mac is None:
            self._interface_mac = await asyncio.to_thread(
                _resolve_interface_mac,
                self._config.interface,
            )
        started_event = threading.Event()
        backend = self._sniffer_factory(self._config, self._on_packet, started_event.set)
        self._backend = backend
        backend.start()

        # `AsyncSniffer` opens the BPF socket on its worker thread and signals `started_event` only
        # on success. Without `CAP_NET_RAW` or on an invalid interface, the thread exits without
        # signaling and records the cause in `backend.exception`. If the wait times out without an
        # exception or `running` stays false, tear down and fail fast.
        started = await asyncio.to_thread(started_event.wait, self._start_timeout_sec)
        if backend.exception is not None:
            self._backend = None
            raise RuntimeError(
                f"Failed to start BPF capture on {self._config.interface}: {backend.exception}"
            ) from backend.exception
        if not started or not backend.running:
            await self.stop()
            raise RuntimeError(
                f"BPF capture on {self._config.interface} did not become active within "
                f"{self._start_timeout_sec:.1f}s"
            )

        logger.info(
            "Passive BPF capture started on interface %s (filter=%r, ignored own MAC=%s)",
            self._config.interface,
            self._config.bpf_filter,
            self._interface_mac,
        )

    def _on_packet(self, packet: Any) -> None:
        """Scapy thread callback that hands parsed events safely onto the asyncio event loop."""
        try:
            event = parse_packet(packet, monotonic_now=time.monotonic())
        except Exception:
            logger.debug("Failed to parse captured packet", exc_info=True)
            return

        # Ignore frames genuinely transmitted by this interface. Checking `frame_mac` in addition
        # to `event.mac` ensures a forged ARP from another host claiming our MAC in `hwsrc` still
        # reaches `SecurityMonitor` as an `ARP_MAC_MISMATCH`.
        if event is None or (
            event.mac == self._interface_mac and event.frame_mac in (None, self._interface_mac)
        ):
            return

        loop = self._loop
        if loop is not None and not loop.is_closed():
            # `asyncio.Queue` is not thread-safe; schedule insertion on the event loop thread and
            # suppress `RuntimeError` if a final packet arrives as the loop closes during shutdown.
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(self._enqueue_event, event)

    def _enqueue_event(self, event: NetworkEvent) -> None:
        try:
            self._event_queue.put_nowait(event)
        except asyncio.QueueFull:
            logger.warning("event_queue full; dropping event from %s", event.mac)

    def _stop_backend_sync(self) -> None:
        backend = self._backend
        if backend is None:
            return
        if backend.running:
            with contextlib.suppress(Scapy_Exception):
                backend.stop(join=True)

    async def stop(self) -> None:
        """Stop the background packet capture thread cleanly."""
        if self._backend is None:
            return
        await asyncio.to_thread(self._stop_backend_sync)
        self._backend = None
        logger.info("Passive BPF capture stopped")

    async def supervise(self, stop_event: asyncio.Event) -> None:
        """Watch the BPF capture thread and restart it with exponential backoff on link drops."""
        attempt = 0
        while not stop_event.is_set():
            if self._backend is None or not self._backend.running:
                delay = min(
                    self._reconnect_initial_sec * (2**attempt),
                    self._reconnect_max_sec,
                )
                logger.warning(
                    "BPF capture on %s is inactive; retrying in %.2fs",
                    self._config.interface,
                    delay,
                )
                await self.stop()
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=delay)
                except TimeoutError:
                    pass
                else:
                    return
                try:
                    await self.start()
                    attempt = 0
                    logger.info("BPF capture on %s restored", self._config.interface)
                except RuntimeError as exc:
                    attempt += 1
                    logger.warning("BPF capture retry failed: %s", exc)
                continue

            attempt = 0
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=self._supervise_interval_sec)
            except TimeoutError:
                continue
            return
