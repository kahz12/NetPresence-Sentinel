"""Onboarding discovery assistant generating paste-ready `devices:` YAML blocks."""

import asyncio
import contextlib
import ipaddress
import re
import socket
import time
from collections.abc import Awaitable, Callable, Collection, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from scapy.sendrecv import AsyncSniffer

from netpresence.config import AppConfig
from netpresence.fingerprinting import infer_suggested_role, merge_mdns_services
from netpresence.ingestor.prober import _MDNS_WAKE_QUERY, SweepTransport, _arp_sweep_batch
from netpresence.ingestor.sniffer import parse_packet
from netpresence.models import DeviceRecord, is_randomized_mac, normalize_mac
from netpresence.oui import lookup_vendor
from netpresence.storage.repository import DeviceRepository

_SLUG_CLEAN_RE = re.compile(r"[^a-z0-9]+")
_MDNS_MULTICAST_V4 = ("224.0.0.251", 5353)


@dataclass(slots=True)
class DiscoveredHost:
    """Unknown host candidate collected from SQLite or active LAN discovery."""

    mac: str
    ip: str | None = None
    ipv6: str | None = None
    vendor: str | None = None
    hostname: str | None = None
    device_model: str | None = None
    os_hint: str | None = None
    mdns_services: tuple[str, ...] = ()
    is_randomized: bool = False
    last_seen: float = 0.0


def _sanitize_slug_base(raw: str | None) -> str:
    if not raw:
        return ""
    cleaned = _SLUG_CLEAN_RE.sub("_", raw.lower()).strip("_")
    return cleaned[:24].strip("_")


def suggest_slug(host: DiscoveredHost, used_slugs: set[str]) -> str:
    """Derive a unique, config-valid `slug` (`^[a-z0-9_]+$`) for a discovered host."""
    base = (
        _sanitize_slug_base(host.hostname)
        or _sanitize_slug_base(host.device_model)
        or _sanitize_slug_base(host.vendor)
        or f"device_{host.mac.replace(':', '')[-4:]}"
    )
    if base not in used_slugs:
        used_slugs.add(base)
        return base
    suffix = 2
    while f"{base}_{suffix}" in used_slugs:
        suffix += 1
    candidate = f"{base}_{suffix}"
    used_slugs.add(candidate)
    return candidate


def _suggest_name(host: DiscoveredHost, slug: str) -> str:
    for candidate in (host.hostname, host.device_model):
        if candidate and candidate.strip():
            return candidate.strip().replace('"', "'")
    if host.vendor:
        return f"{host.vendor} ({host.mac[-5:]})"
    return slug.replace("_", " ").title()


def _format_utc(timestamp: float) -> str:
    if timestamp <= 0.0:
        return "now"
    return datetime.fromtimestamp(timestamp, tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def host_from_record(record: DeviceRecord) -> DiscoveredHost:
    """Convert a SQLite `DeviceRecord` into a `DiscoveredHost` candidate."""
    return DiscoveredHost(
        mac=record.mac,
        ip=record.last_ip,
        ipv6=record.last_ipv6 or record.ipv6_link_local,
        vendor=record.vendor or lookup_vendor(record.mac),
        hostname=record.hostname,
        device_model=record.device_model,
        os_hint=record.os_hint,
        mdns_services=record.mdns_services,
        is_randomized=record.is_randomized,
        last_seen=record.last_seen,
    )


def format_discover_yaml(
    hosts: Sequence[DiscoveredHost],
    *,
    existing_slugs: Collection[str] = (),
) -> str:
    """Render discovered unknown devices as paste-ready YAML for `config.yaml` under `devices:`."""
    if not hosts:
        return "# No unknown devices discovered yet."

    ordered = sorted(hosts, key=lambda item: (-item.last_seen, item.mac))
    used_slugs = set(existing_slugs)
    lines = [
        "# Paste desired entries under `devices:` in config.yaml",
        "devices:",
    ]

    for host in ordered:
        slug = suggest_slug(host, used_slugs)
        name = _suggest_name(host, slug)
        role = infer_suggested_role(
            is_randomized=host.is_randomized,
            os_hint=host.os_hint,
            device_model=host.device_model,
            mdns_services=host.mdns_services,
        )
        context_parts = [f"seen: {_format_utc(host.last_seen)}"]
        if host.ip:
            context_parts.append(f"IP: {host.ip}")
        if host.ipv6:
            context_parts.append(f"IPv6: {host.ipv6}")
        vendor_label = host.vendor or ("Randomized MAC" if host.is_randomized else "Unknown")
        context_parts.append(f"vendor: {vendor_label}")
        if host.device_model:
            context_parts.append(f"model: {host.device_model}")
        if host.os_hint:
            context_parts.append(f"OS: {host.os_hint}")
        if host.mdns_services:
            context_parts.append(f"mDNS: {', '.join(host.mdns_services[:4])}")
        lines.append(f"  # {', '.join(context_parts)}")
        lines.append(f'  - mac: "{host.mac}"')
        lines.append(f'    slug: "{slug}"')
        lines.append(f'    name: "{name}"')
        lines.append(f'    role: "{role}"')

    return "\n".join(lines)


async def collect_untrusted_from_db(config: AppConfig) -> list[DiscoveredHost]:
    """Read unknown (`untrusted`) devices from SQLite in read-only mode."""
    configured_macs = {device.mac for device in config.devices}
    if config.network.gateway_mac is not None:
        configured_macs.add(config.network.gateway_mac)

    async with DeviceRepository(config.storage.db_path, read_only=True) as repo:
        records = await repo.list_devices()

    return [
        host_from_record(rec)
        for rec in records
        if rec.role == "untrusted" and rec.mac not in configured_macs
    ]


def _default_mdns_probe(interface: str, listen_sec: float) -> list[tuple[str, dict[str, object]]]:
    """Emit one multicast DNS-SD browse query and capture mDNS responses for `listen_sec`."""
    captured: list[tuple[str, dict[str, object]]] = []

    def _on_packet(pkt: object) -> None:
        event = parse_packet(pkt)
        if event is None or event.source != "mdns":
            return
        captured.append(
            (
                event.mac,
                {
                    "ip": event.ip,
                    "ipv6": event.ipv6 or event.ipv6_link_local,
                    "hostname": event.hostname,
                    "device_model": event.device_model,
                    "os_hint": event.os_hint,
                    "mdns_services": event.mdns_services,
                },
            )
        )

    sniffer = AsyncSniffer(
        iface=interface,
        filter="udp and port 5353",
        prn=_on_packet,
        store=False,
    )
    try:
        sniffer.start()
        with contextlib.suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.5)
            sock.sendto(_MDNS_WAKE_QUERY, _MDNS_MULTICAST_V4)
        time.sleep(max(0.1, listen_sec))
    finally:
        if sniffer.running:
            with contextlib.suppress(Exception):
                sniffer.stop(join=True)
    return captured


MdnsProbeFn = Callable[
    [str, float],
    Sequence[tuple[str, dict[str, object]]] | Awaitable[Sequence[tuple[str, dict[str, object]]]],
]


async def active_discover_hosts(
    config: AppConfig,
    *,
    mdns_listen_sec: float = 3.0,
    sweep_transport: SweepTransport | None = None,
    mdns_probe: MdnsProbeFn | None = None,
) -> list[DiscoveredHost]:
    """Run an on-demand ARP subnet sweep + multicast mDNS query and merge with SQLite records."""
    configured_macs = {device.mac for device in config.devices}
    if config.network.gateway_mac is not None:
        configured_macs.add(config.network.gateway_mac)

    hosts_by_mac: dict[str, DiscoveredHost] = {}
    if config.storage.db_path.is_file():
        for host in await collect_untrusted_from_db(config):
            hosts_by_mac[host.mac] = host

    now = time.time()
    subnet_ips = [str(host) for host in ipaddress.IPv4Network(config.network.subnet).hosts()]
    batch_size = config.presence.sweep_rate_pps

    async def _run_sweep() -> list[tuple[str, str]]:
        found: list[tuple[str, str]] = []
        for start in range(0, len(subnet_ips), batch_size):
            batch = subnet_ips[start : start + batch_size]
            if sweep_transport is not None:
                replies = await sweep_transport(batch)
            else:
                replies = await asyncio.to_thread(
                    _arp_sweep_batch,
                    config.network.interface,
                    batch,
                    1.0 / max(1, batch_size),
                    1.0,
                )
            found.extend(replies)
        return found

    async def _run_mdns() -> list[tuple[str, dict[str, object]]]:
        if mdns_probe is not None:
            result = mdns_probe(config.network.interface, mdns_listen_sec)
            if isinstance(result, Awaitable):
                return list(await result)
            return list(result)
        return await asyncio.to_thread(
            _default_mdns_probe,
            config.network.interface,
            mdns_listen_sec,
        )

    sweep_replies, mdns_replies = await asyncio.gather(_run_sweep(), _run_mdns())

    for ip, raw_mac in sweep_replies:
        try:
            mac = normalize_mac(raw_mac)
        except ValueError:
            continue
        if mac in configured_macs:
            continue
        entry = hosts_by_mac.get(mac)
        if entry is None:
            hosts_by_mac[mac] = DiscoveredHost(
                mac=mac,
                ip=ip,
                vendor=lookup_vendor(mac),
                is_randomized=is_randomized_mac(mac),
                last_seen=now,
            )
        else:
            entry.ip = ip
            entry.last_seen = max(entry.last_seen, now)

    for raw_mac, meta in mdns_replies:
        try:
            mac = normalize_mac(raw_mac)
        except ValueError:
            continue
        if mac in configured_macs:
            continue
        entry = hosts_by_mac.get(mac)
        if entry is None:
            entry = DiscoveredHost(
                mac=mac,
                vendor=lookup_vendor(mac),
                is_randomized=is_randomized_mac(mac),
                last_seen=now,
            )
            hosts_by_mac[mac] = entry
        entry.last_seen = max(entry.last_seen, now)
        if isinstance(meta.get("ip"), str):
            entry.ip = str(meta["ip"])
        if isinstance(meta.get("ipv6"), str):
            entry.ipv6 = str(meta["ipv6"])
        if isinstance(meta.get("hostname"), str):
            entry.hostname = str(meta["hostname"])
        if isinstance(meta.get("device_model"), str):
            entry.device_model = str(meta["device_model"])
        if isinstance(meta.get("os_hint"), str):
            entry.os_hint = str(meta["os_hint"])
        raw_services = meta.get("mdns_services")
        if isinstance(raw_services, (list, tuple)):
            entry.mdns_services = merge_mdns_services(
                entry.mdns_services,
                [str(item) for item in raw_services],
            )

    return sorted(hosts_by_mac.values(), key=lambda item: (-item.last_seen, item.mac))
