"""Passive capture of ARP, DHCPv4/v6, mDNS, and ICMPv6 NDP/RA frames via Scapy."""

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
from pathlib import Path
from typing import Any, Protocol

from scapy.arch import get_if_hwaddr
from scapy.error import Scapy_Exception
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dhcp6 import (
    DHCP6_Advertise,
    DHCP6_Confirm,
    DHCP6_InfoRequest,
    DHCP6_Rebind,
    DHCP6_Renew,
    DHCP6_Reply,
    DHCP6_Request,
    DHCP6_Solicit,
    DHCP6OptClientFQDN,
    DHCP6OptIA_NA,
    DHCP6OptIAAddress,
)
from scapy.layers.dns import DNS, DNSRR
from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import (
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    ICMPv6ND_RA,
    ICMPv6ND_RS,
    ICMPv6NDOptDstLLAddr,
    ICMPv6NDOptSrcLLAddr,
    IPv6,
)
from scapy.layers.l2 import ARP, Ether
from scapy.sendrecv import AsyncSniffer

from netpresence.config import NetworkConfig
from netpresence.fingerprinting import extract_dhcp_fingerprint, extract_mdns_fingerprint
from netpresence.models import NetworkEvent, normalize_mac

logger = logging.getLogger(__name__)

# Non-host L2 addresses: all-zero (common in ARP target placeholders) and Ethernet broadcast.
_IGNORED_MACS = frozenset({"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"})
# Linux `ioctl` request code returning an interface's IPv4 address, and maximum interface name
# length (`IFNAMSIZ` minus the trailing NUL terminator).
_SIOCGIFADDR = 0x8915
_IFNAME_MAX_BYTES = 15
_PROC_IF_INET6 = Path("/proc/net/if_inet6")

_DHCP6_CLIENT_LAYERS = (
    DHCP6_Solicit,
    DHCP6_Request,
    DHCP6_Confirm,
    DHCP6_Renew,
    DHCP6_Rebind,
    DHCP6_InfoRequest,
)
_DHCP6_SERVER_LAYERS = (DHCP6_Advertise, DHCP6_Reply)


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


def _resolve_interface_ipv6s(interface: str) -> tuple[str, ...]:
    """Read non-loopback IPv6 addresses assigned to `interface` from `/proc/net/if_inet6`."""
    try:
        content = _PROC_IF_INET6.read_text(encoding="utf-8")
    except OSError:
        return ()

    addresses: list[str] = []
    for line in content.splitlines():
        parts = line.split()
        if len(parts) < 6 or parts[5] != interface:
            continue
        hex_addr = parts[0]
        if len(hex_addr) != 32:
            continue
        try:
            addr = ipaddress.IPv6Address(bytes.fromhex(hex_addr))
        except ValueError:
            continue
        if addr.is_unspecified or addr.is_loopback or addr.is_multicast:
            continue
        addresses.append(str(addr))
    return tuple(dict.fromkeys(addresses))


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


def _clean_ipv6(raw: object) -> tuple[str | None, str | None]:
    """Classify an IPv6 address into `(global_or_ula, link_local)`, ignoring non-host scopes.

    Filters out `::` (DAD unspecified source), `::1` (loopback), and `ff00::/8` (multicast) so
    DAD probes still record L2 MAC presence without polluting persisted IPv6 fields.
    """
    if raw is None:
        return None, None
    text = str(raw).strip()
    if not text:
        return None, None
    try:
        addr = ipaddress.IPv6Address(text)
    except ValueError:
        return None, None
    if addr.is_unspecified or addr.is_loopback or addr.is_multicast:
        return None, None
    normalized = str(addr)
    if addr.is_link_local:
        return None, normalized
    return normalized, None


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


def _strip_local_suffix(name: str | None) -> str | None:
    if name is None:
        return None
    if name.lower().endswith(".local"):
        stripped = name[:-6].strip(".")
        return stripped or None
    return name


def _iter_dns_records(section: Any) -> list[Any]:
    # Scapy exposes DNS answer records as a Python `list` on programmatically constructed packets
    # and in newer wire dissectors, whereas older chains link records via `DNSRR.payload`.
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


def _extract_mdns_metadata(
    dns_layer: Any,
) -> tuple[str | None, str | None, str | None, str | None, str | None, tuple[str, ...]]:
    """Extract hostname, AAAA IPv6 hints, and passive fingerprint data from an mDNS response."""
    if int(dns_layer.qr) != 1:
        return None, None, None, None, None, ()

    hostname: str | None = None
    aaaa_global: str | None = None
    aaaa_ll: str | None = None
    service_names: list[bytes | str] = []
    txt_records: list[bytes | str] = []

    records = _iter_dns_records(dns_layer.an) + _iter_dns_records(dns_layer.ar)
    for record in records:
        rtype = int(record.type)
        # Only A (type 1) and AAAA (type 28) records bind `<host>.local` to the responding host;
        # PTR, SRV, and TXT records advertise service instances and fingerprint attributes.
        if rtype in (1, 28):
            if hostname is None:
                rrname = _clean_hostname(record.rrname)
                if rrname and rrname.lower().endswith(".local"):
                    hostname = _strip_local_suffix(rrname)
            if rtype == 28:
                rec_global, rec_ll = _clean_ipv6(record.rdata)
                if aaaa_global is None and rec_global is not None:
                    aaaa_global = rec_global
                if aaaa_ll is None and rec_ll is not None:
                    aaaa_ll = rec_ll
        elif rtype == 12:
            if isinstance(record.rrname, (bytes, str)):
                service_names.append(record.rrname)
            if isinstance(record.rdata, (bytes, str)):
                service_names.append(record.rdata)
        elif rtype == 33:
            if isinstance(record.rrname, (bytes, str)):
                service_names.append(record.rrname)
        elif rtype == 16:
            if isinstance(record.rrname, (bytes, str)):
                service_names.append(record.rrname)
            rdata = record.rdata
            if isinstance(rdata, list):
                txt_records.extend(item for item in rdata if isinstance(item, (bytes, str)))
            elif isinstance(rdata, (bytes, str)):
                txt_records.append(rdata)

    fingerprint = extract_mdns_fingerprint(service_names, txt_records)
    return (
        hostname,
        aaaa_global,
        aaaa_ll,
        fingerprint.device_model,
        fingerprint.os_hint,
        fingerprint.mdns_services,
    )


def _extract_dhcp6_ia_address(packet: Any) -> str | None:
    if packet.haslayer(DHCP6OptIAAddress):
        addr_global, addr_ll = _clean_ipv6(packet[DHCP6OptIAAddress].addr)
        return addr_global or addr_ll
    if packet.haslayer(DHCP6OptIA_NA):
        for opt in getattr(packet[DHCP6OptIA_NA], "ianaopts", ()):
            if isinstance(opt, DHCP6OptIAAddress):
                addr_global, addr_ll = _clean_ipv6(opt.addr)
                if addr_global or addr_ll:
                    return addr_global or addr_ll
    return None


def _parse_ndp_packet(
    packet: Any,
    *,
    timestamp: float,
    monotonic_now: float | None,
) -> NetworkEvent | None:
    is_na = bool(packet.haslayer(ICMPv6ND_NA))
    is_ns = bool(packet.haslayer(ICMPv6ND_NS))
    is_ra = bool(packet.haslayer(ICMPv6ND_RA))
    is_rs = bool(packet.haslayer(ICMPv6ND_RS))
    if not (is_na or is_ns or is_ra or is_rs):
        return None

    frame_mac = _clean_mac(packet[Ether].src) if packet.haslayer(Ether) else None
    opt_mac: str | None = None
    if is_na and packet.haslayer(ICMPv6NDOptDstLLAddr):
        opt_mac = _clean_mac(packet[ICMPv6NDOptDstLLAddr].lladdr)
    if opt_mac is None and packet.haslayer(ICMPv6NDOptSrcLLAddr):
        opt_mac = _clean_mac(packet[ICMPv6NDOptSrcLLAddr].lladdr)

    mac = opt_mac or frame_mac
    if mac is None:
        return None

    src_global, src_ll = _clean_ipv6(packet[IPv6].src)
    if is_na:
        # In Neighbor Advertisements, `tgt` is the IPv6 address claimed by the sender.
        tgt_global, tgt_ll = _clean_ipv6(packet[ICMPv6ND_NA].tgt)
        ipv6 = tgt_global or src_global
        ipv6_ll = tgt_ll or src_ll
    else:
        ipv6 = src_global
        ipv6_ll = src_ll

    return NetworkEvent(
        timestamp=timestamp,
        mac=mac,
        ip=None,
        source="ndp",
        hostname=None,
        is_gratuitous_arp=False,
        frame_mac=frame_mac,
        monotonic_ts=monotonic_now,
        ipv6=ipv6,
        ipv6_link_local=ipv6_ll,
        is_router_advertisement=is_ra,
    )


def _parse_dhcp6_packet(
    packet: Any,
    *,
    timestamp: float,
    monotonic_now: float | None,
) -> NetworkEvent | None:
    frame_mac = _clean_mac(packet[Ether].src) if packet.haslayer(Ether) else None
    if frame_mac is None:
        return None

    src_global, src_ll = _clean_ipv6(packet[IPv6].src)
    ia_addr = _extract_dhcp6_ia_address(packet)

    if any(packet.haslayer(layer) for layer in _DHCP6_SERVER_LAYERS):
        return NetworkEvent(
            timestamp=timestamp,
            mac=frame_mac,
            ip=None,
            source="dhcp6",
            frame_mac=frame_mac,
            monotonic_ts=monotonic_now,
            ipv6=src_global,
            ipv6_link_local=src_ll,
            is_dhcp_server_reply=True,
            offered_ip=ia_addr,
        )

    if any(packet.haslayer(layer) for layer in _DHCP6_CLIENT_LAYERS):
        ia_global, ia_ll = _clean_ipv6(ia_addr)
        hostname: str | None = None
        if packet.haslayer(DHCP6OptClientFQDN):
            hostname = _strip_local_suffix(_clean_hostname(packet[DHCP6OptClientFQDN].fqdn))
        return NetworkEvent(
            timestamp=timestamp,
            mac=frame_mac,
            ip=None,
            source="dhcp6",
            hostname=hostname,
            frame_mac=frame_mac,
            monotonic_ts=monotonic_now,
            ipv6=ia_global or src_global,
            ipv6_link_local=ia_ll or src_ll,
        )

    return None


def parse_packet(
    packet: Any,
    *,
    now: float | None = None,
    monotonic_now: float | None = None,
) -> NetworkEvent | None:
    """Convert a Scapy packet (ARP, DHCPv4/v6, mDNS, or ICMPv6 NDP/RA) into a `NetworkEvent`."""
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

    if packet.haslayer(IPv6):
        ndp_event = _parse_ndp_packet(packet, timestamp=timestamp, monotonic_now=monotonic_now)
        if ndp_event is not None:
            return ndp_event

    if packet.haslayer(DHCP) and packet.haslayer(BOOTP):
        bootp = packet[BOOTP]
        op = int(bootp.op)
        frame_mac = _clean_mac(packet[Ether].src) if packet.haslayer(Ether) else None

        if op == 2:
            # BOOTREPLY originates from a DHCP server. Emitting it with `is_dhcp_server_reply=True`
            # allows `SecurityMonitor` to flag unauthorized DHCP servers (`ROGUE_DHCP`) while
            # `StateEngine` ignores it for client presence.
            if frame_mac is None:
                return None
            server_ip = _clean_ip(packet[IP].src) if packet.haslayer(IP) else None
            if server_ip is None:
                for option in packet[DHCP].options:
                    if isinstance(option, tuple) and len(option) >= 2 and option[0] == "server_id":
                        server_ip = _clean_ip(option[1])
                        break
            offered_ip = _clean_ip(bootp.yiaddr)
            return NetworkEvent(
                timestamp=timestamp,
                mac=frame_mac,
                ip=server_ip,
                source="dhcp",
                frame_mac=frame_mac,
                monotonic_ts=monotonic_now,
                is_dhcp_server_reply=True,
                offered_ip=offered_ip,
            )

        if op != 1:
            return None

        mac = frame_mac or _mac_from_chaddr(bootp.chaddr)
        if mac is None:
            return None

        requested_ip: str | None = None
        hostname: str | None = None
        vendor_class: bytes | str | None = None
        param_req_list: list[int] | bytes | None = None
        for option in packet[DHCP].options:
            if not isinstance(option, tuple) or len(option) < 2:
                continue
            key, val = option[0], option[1]
            if key == "requested_addr" and requested_ip is None:
                requested_ip = _clean_ip(val)
            elif key == "hostname" and hostname is None:
                hostname = _clean_hostname(val)
            elif key == "vendor_class_id" and vendor_class is None:
                if isinstance(val, (bytes, str)):
                    vendor_class = val
            elif key == "param_req_list" and param_req_list is None:
                if isinstance(val, (bytes, bytearray)):
                    param_req_list = bytes(val)
                elif isinstance(val, list):
                    param_req_list = [int(item) for item in val if isinstance(item, int)]

        # DHCP IP precedence: option 50 (`requested_addr`, initial lease request), then `ciaddr`
        # (lease renewal), and finally the IPv4 source header if present.
        ip = requested_ip or _clean_ip(bootp.ciaddr)
        if ip is None and packet.haslayer(IP):
            ip = _clean_ip(packet[IP].src)

        fp = extract_dhcp_fingerprint(vendor_class=vendor_class, param_req_list=param_req_list)
        return NetworkEvent(
            timestamp=timestamp,
            mac=mac,
            ip=ip,
            source="dhcp",
            hostname=hostname,
            is_gratuitous_arp=False,
            frame_mac=frame_mac,
            monotonic_ts=monotonic_now,
            device_model=fp.device_model,
            os_hint=fp.os_hint,
        )

    if packet.haslayer(UDP):
        udp = packet[UDP]
        sport, dport = int(udp.sport), int(udp.dport)

        if packet.haslayer(IPv6) and (sport in (546, 547) or dport in (546, 547)):
            return _parse_dhcp6_packet(packet, timestamp=timestamp, monotonic_now=monotonic_now)

        if sport == 5353 or dport == 5353:
            if not packet.haslayer(Ether):
                return None
            mac = _clean_mac(packet[Ether].src)
            if mac is None:
                return None
            ip = _clean_ip(packet[IP].src) if packet.haslayer(IP) else None
            src_v6, src_ll = (
                _clean_ipv6(packet[IPv6].src) if packet.haslayer(IPv6) else (None, None)
            )
            if packet.haslayer(DNS):
                hostname, aaaa_v6, aaaa_ll, model, os_hint, services = _extract_mdns_metadata(
                    packet[DNS]
                )
            else:
                hostname, aaaa_v6, aaaa_ll, model, os_hint, services = (
                    None,
                    None,
                    None,
                    None,
                    None,
                    (),
                )
            return NetworkEvent(
                timestamp=timestamp,
                mac=mac,
                ip=ip,
                source="mdns",
                hostname=hostname,
                is_gratuitous_arp=False,
                frame_mac=mac,
                monotonic_ts=monotonic_now,
                ipv6=src_v6 or aaaa_v6,
                ipv6_link_local=src_ll or aaaa_ll,
                device_model=model,
                os_hint=os_hint,
                mdns_services=services,
            )

    return None


def _default_sniffer_factory(
    config: NetworkConfig,
    on_packet: Callable[[Any], None],
    on_started: Callable[[], None],
) -> SnifferBackendProtocol:
    backend: SnifferBackendProtocol = AsyncSniffer(
        iface=config.interface,
        filter=config.effective_bpf_filter,
        prn=on_packet,
        store=False,
        started_callback=on_started,
    )
    return backend


class PacketSniffer:
    """Passive packet producer forwarding captured frames into `event_queue` off the event loop.

    Frames originating from the capture interface's own MAC (host ARP/NDP traffic, `GRACE` probes,
    and soft subnet sweeps) are filtered out so Sentinel never reports itself as an unknown host or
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

    def host_bindings(self) -> tuple[tuple[str, ...], str] | None:
        """Return all active `(ips, mac)` bindings (IPv4 + IPv6) on the capture interface."""
        if self._interface_mac is None:
            return None
        ips: list[str] = []
        ipv4 = _resolve_interface_ip(self._config.interface)
        if ipv4 is not None:
            ips.append(ipv4)
        if self._config.ipv6_enabled:
            ips.extend(_resolve_interface_ipv6s(self._config.interface))
        if not ips:
            return None
        return (tuple(ips), self._interface_mac)

    async def start(self) -> None:
        """Start passive BPF packet capture on a dedicated background thread."""
        if self._backend is not None and self._backend.running:
            return

        if self._config.has_custom_ipv4_only_bpf:
            logger.warning(
                "network.ipv6_enabled=true, but custom network.bpf_filter (%r) omits 'icmp6'; "
                "IPv6 NDP/RA traffic will not be captured",
                self._config.effective_bpf_filter,
            )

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
            self._config.effective_bpf_filter,
            self._interface_mac,
        )

    def _on_packet(self, packet: Any) -> None:
        """Scapy thread callback that hands parsed events safely onto the asyncio event loop."""
        try:
            event = parse_packet(packet, monotonic_now=time.monotonic())
        except Exception:
            logger.debug("Failed to parse captured packet", exc_info=True)
            return

        if event is None:
            return
        if not self._config.ipv6_enabled and event.source in ("ndp", "dhcp6"):
            return

        # Ignore frames genuinely transmitted by this interface. Checking `frame_mac` in addition
        # to `event.mac` ensures a forged ARP or NDP frame from another host claiming our MAC
        # still reaches `SecurityMonitor` as an `ARP_MAC_MISMATCH`.
        if event.mac == self._interface_mac and event.frame_mac in (None, self._interface_mac):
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
