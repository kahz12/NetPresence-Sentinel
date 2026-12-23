"""Layer 2/3 defensive security rules: unknown MACs, IPv4/IPv6 spoofing, rogue DHCP/RA, and IoT."""

import asyncio
import contextlib
import ipaddress
import logging
import math
import time
from collections import Counter, deque
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass

from netpresence.bridge.mqtt_client import MqttBridge
from netpresence.bridge.notifier import AlertNotifierProtocol
from netpresence.config import AppConfig
from netpresence.models import (
    DnsQueryEntry,
    IotScanTarget,
    NetworkEvent,
    PresenceState,
    SecurityAlert,
    StateTransition,
    is_randomized_mac,
    normalize_mac,
)
from netpresence.oui import lookup_vendor
from netpresence.storage.repository import DeviceRepository

logger = logging.getLogger(__name__)

_HEX_CHARS = frozenset("0123456789abcdef")
_MAX_DYNAMIC_IP_OWNERS = 4096

PortScanner = Callable[[str, Sequence[int]], Awaitable[set[int]]]
IotTargetsProvider = Callable[[], Sequence[IotScanTarget]]
HostBindingProvider = Callable[[], tuple[str, str] | None]
HostBindingsProvider = Callable[[], tuple[tuple[str, ...], str] | None]


@dataclass(slots=True)
class _IpOwner:
    """MAC currently associated with an IPv4 or IPv6 address (static in config or learned)."""

    mac: str
    last_seen: float = 0.0
    static: bool = False


def _shannon_entropy(text: str) -> float:
    length = len(text)
    if length == 0:
        return 0.0
    counts = Counter(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _is_tunnel_or_dga_label(label: str) -> bool:
    """Detect DNS labels characteristic of data-exfiltration tunnels or DGA domains.

    Thresholds are tuned to keep false positives low on legitimate cloud and CDN hostnames:
    - Labels longer than 50 octets approach the 63-octet RFC 1035 ceiling typical of encoded
      tunneling payloads.
    - Requiring length >= 24, no hyphens, and at least 20% digits excludes descriptive hostnames,
      hyphenated cloud instances (such as `ec2-...`), and short CloudFront prefixes.
    - Hex-only strings draw from a 16-symbol alphabet (4.0 bits/char theoretical max), so a
      Shannon entropy threshold of >= 3.5 applies; general alphanumeric labels require >= 4.0.
    """
    if len(label) > 50:
        return True
    if len(label) < 24 or "-" in label:
        return False
    digits = sum(char.isdigit() for char in label)
    if (digits / len(label)) < 0.2:
        return False
    entropy = _shannon_entropy(label)
    is_hex = all(char in _HEX_CHARS for char in label)
    return (is_hex and entropy >= 3.5) or entropy >= 4.0


def classify_suspicious_domain(domain: str, suspicious_suffixes: Sequence[str]) -> str | None:
    """Classify a DNS domain as suspicious by suffix, tunneling length, or DGA/tunnel entropy."""
    normalized = domain.strip().rstrip(".").lower()
    if not normalized:
        return None
    labels = normalized.split(".")
    if len(normalized) > 120 or any(len(label) > 50 for label in labels):
        return "dns_tunneling_length"

    for suffix in suspicious_suffixes:
        bare = suffix.lstrip(".")
        if normalized == bare or normalized.endswith(suffix):
            return "suspicious_suffix"

    # Exclude the TLD (`labels[-1]`) so entropy checks inspect only subdomains and registered names.
    for label in labels[:-1]:
        if _is_tunnel_or_dga_label(label):
            return "high_entropy_subdomain"

    return None


def _is_ignored_domain(domain: str, ignored_suffixes: Sequence[str]) -> bool:
    if "." not in domain:
        return True
    return any(
        domain == suffix.lstrip(".") or domain.endswith(suffix) for suffix in ignored_suffixes
    )


def _matches_allowed_domain(domain: str, allowed_patterns: Sequence[str]) -> bool:
    """Match a normalized DNS name against exact or `*.suffix.tld` allow-list entries."""
    normalized = domain.strip().rstrip(".").lower()
    for pattern in allowed_patterns:
        if pattern.startswith("*."):
            if normalized.endswith(pattern[1:]):
                return True
        elif normalized == pattern:
            return True
    return False


def _partition_dhcp_allowlist(
    entries: Sequence[str],
) -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    """Split `authorized_dhcp_servers` entries into `(macs, ipv4s, ipv6s)`."""
    macs: set[str] = set()
    ipv4s: set[str] = set()
    ipv6s: set[str] = set()
    for entry in entries:
        try:
            macs.add(normalize_mac(entry))
            continue
        except ValueError:
            pass
        addr = ipaddress.ip_address(entry)
        if isinstance(addr, ipaddress.IPv4Address):
            ipv4s.add(str(addr))
        else:
            ipv6s.add(str(addr))
    return frozenset(macs), frozenset(ipv4s), frozenset(ipv6s)


async def _check_tcp_port(ip: str, port: int, *, connect_timeout_sec: float) -> bool:
    """Attempt an asynchronous TCP handshake and close immediately when the port accepts."""
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port),
            timeout=connect_timeout_sec,
        )
    except (TimeoutError, OSError):
        return False

    writer.close()
    with contextlib.suppress(OSError):
        await writer.wait_closed()
    return True


async def default_tcp_port_scanner(
    ip: str,
    ports: Sequence[int],
    *,
    connect_timeout_sec: float = 1.0,
    inter_port_delay_sec: float = 0.05,
) -> set[int]:
    """Low-priority, rate-limited asynchronous TCP scanner for periodic IoT port-drift audits."""
    open_ports: set[int] = set()
    total = len(ports)
    for index, port in enumerate(ports):
        if await _check_tcp_port(ip, port, connect_timeout_sec=connect_timeout_sec):
            open_ports.add(port)
        if inter_port_delay_sec > 0 and index < total - 1:
            await asyncio.sleep(inter_port_delay_sec)
    return open_ports


class SecurityMonitor:
    """Evaluates network events, DNS logs, and periodic IoT port audits to emit `SecurityAlert`."""

    def __init__(
        self,
        config: AppConfig,
        *,
        repository: DeviceRepository | None = None,
        mqtt_bridge: MqttBridge | None = None,
        notifier: AlertNotifierProtocol | None = None,
        port_scanner: PortScanner | None = None,
        iot_targets_provider: IotTargetsProvider | None = None,
        host_binding_provider: HostBindingProvider | None = None,
        host_bindings_provider: HostBindingsProvider | None = None,
        alert_cooldown_sec: float = 60.0,
        ip_conflict_window_sec: float = 60.0,
        arp_storm_threshold: int = 100,
        arp_storm_window_sec: float = 10.0,
        scan_check_interval_sec: float = 60.0,
        housekeeping_interval_sec: float = 5.0,
        port_scan_concurrency: int = 4,
        clock: Callable[[], float] = time.time,
        monotonic_clock: Callable[[], float] | None = None,
    ) -> None:
        self._config = config
        self._repository = repository
        self._mqtt_bridge = mqtt_bridge
        self._notifier = notifier
        self._port_scanner: PortScanner = port_scanner or default_tcp_port_scanner
        self._iot_targets_provider = iot_targets_provider
        self._host_binding_provider = host_binding_provider
        self._host_bindings_provider = host_bindings_provider
        self._alert_cooldown_sec = alert_cooldown_sec
        self._ip_conflict_window_sec = ip_conflict_window_sec
        self._arp_storm_threshold = arp_storm_threshold
        self._arp_storm_window_sec = arp_storm_window_sec
        self._scan_check_interval_sec = scan_check_interval_sec
        self._housekeeping_interval_sec = housekeeping_interval_sec
        self._port_scan_semaphore = asyncio.Semaphore(max(1, port_scan_concurrency))
        self._clock = clock
        self._monotonic: Callable[[], float] = monotonic_clock or (
            time.monotonic if clock is time.time else clock
        )
        self._alert_raised_at: float | None = None

        self._known_macs: set[str] = {device.mac for device in config.devices}
        if config.network.gateway_mac is not None:
            self._known_macs.add(config.network.gateway_mac)

        # Dual-stack MAC ownership table (`IPv4` + `IPv6`). Declared static entries (gateway,
        # `devices[].static_ip`, `devices[].static_ipv6`, and the gateway's link-local IPv6) never
        # expire. Dynamically learned entries expire after `ip_conflict_window_sec` of silence so
        # legitimate DHCP lease reassignments and SLAAC address changes happen without noise.
        self._ip_owners: dict[str, _IpOwner] = {}
        self._owner_names: dict[str, str] = {}
        self._expected_ports: dict[str, frozenset[int]] = {}
        self._allowed_domains: dict[str, tuple[str, ...]] = {}
        self._subnet = ipaddress.IPv4Network(config.network.subnet)
        self._arp_proxy_macs: frozenset[str] = frozenset()
        self._explicit_dhcp_macs: frozenset[str] = frozenset()
        self._explicit_dhcp_ipv4s: frozenset[str] = frozenset()
        self._explicit_dhcp_ipv6s: frozenset[str] = frozenset()
        self._authorized_ra_routers: frozenset[str] = frozenset()
        self._apply_policy_config(config)

        self._last_alert_at: dict[tuple[str, str], float] = {}
        self._alert_counts: Counter[tuple[str, str]] = Counter()
        self._arp_timestamps: dict[str, deque[float]] = {}
        self._last_port_scan_at: dict[str, float] = {}
        # In-memory baseline mirrors used when `SecurityMonitor` runs without a `DeviceRepository`
        # (for instance in isolated unit tests), matching SQLite's cumulative semantics.
        self._memory_baselines: dict[str, set[int]] = {}
        self._memory_dns_baselines: dict[str, tuple[float, set[str]]] = {}

    def _apply_policy_config(self, config: AppConfig) -> None:
        """Rebuild static IPv4/IPv6 owners, DHCP/RA allow-lists, and strict IoT policy maps."""
        self._config = config
        self._subnet = ipaddress.IPv4Network(config.network.subnet)
        self._arp_proxy_macs = frozenset(config.security.arp_proxy_macs)
        (
            self._explicit_dhcp_macs,
            self._explicit_dhcp_ipv4s,
            self._explicit_dhcp_ipv6s,
        ) = _partition_dhcp_allowlist(config.security.authorized_dhcp_servers)

        ra_routers = set(config.security.authorized_ra_routers)
        if config.network.gateway_mac is not None:
            ra_routers.add(config.network.gateway_mac)
        self._authorized_ra_routers = frozenset(ra_routers)

        # Preserve dynamic entries while rebuilding all static ownership bindings from config.
        dynamic_owners = {
            addr: owner for addr, owner in self._ip_owners.items() if not owner.static
        }
        self._ip_owners = dynamic_owners
        self._owner_names = {device.mac: device.slug for device in config.devices}
        self._expected_ports = {}
        self._allowed_domains = {}

        for device in config.devices:
            self._known_macs.add(device.mac)
            if device.static_ip is not None:
                self._ip_owners[device.static_ip] = _IpOwner(mac=device.mac, static=True)
            if device.static_ipv6 is not None:
                self._ip_owners[device.static_ipv6] = _IpOwner(mac=device.mac, static=True)
            if device.expected_ports is not None:
                self._expected_ports[device.mac] = frozenset(device.expected_ports)
            if device.allowed_domains is not None:
                self._allowed_domains[device.mac] = device.allowed_domains

        if config.network.gateway_mac is not None:
            self._known_macs.add(config.network.gateway_mac)
            self._ip_owners[config.network.gateway_ip] = _IpOwner(
                mac=config.network.gateway_mac,
                static=True,
            )
            self._owner_names.setdefault(config.network.gateway_mac, "gateway")

    def reload_config(self, config: AppConfig) -> None:
        """Apply updated security policies and device bindings live without restarting."""
        self._apply_policy_config(config)
        self.refresh_host_binding()

    def set_iot_targets_provider(self, provider: IotTargetsProvider) -> None:
        """Attach the provider returning online IoT targets for scheduled port and DNS audits."""
        self._iot_targets_provider = provider

    def set_host_binding_provider(self, provider: HostBindingProvider) -> None:
        """Attach the provider returning this host's own `(ip, mac)`, which the sniffer filters."""
        self._host_binding_provider = provider

    def set_host_bindings_provider(self, provider: HostBindingsProvider) -> None:
        """Attach the provider returning all `(ips, mac)` bindings (IPv4 + IPv6) on this host."""
        self._host_bindings_provider = provider

    async def initialize(self) -> None:
        """Hydrate previously seen MACs, gateway link-local IPv6, and IoT port-scan timestamps."""
        if self._repository is None:
            return
        gateway_mac = self._config.network.gateway_mac
        records = await self._repository.list_devices()
        for record in records:
            self._known_macs.add(record.mac)
            if (
                gateway_mac is not None
                and record.mac == gateway_mac
                and record.ipv6_link_local is not None
                and record.ipv6_link_local not in self._ip_owners
            ):
                self._ip_owners[record.ipv6_link_local] = _IpOwner(
                    mac=gateway_mac,
                    static=True,
                )
        self._last_port_scan_at.update(await self._repository.list_iot_last_scans())

    def _resolve_event_mono(self, event: NetworkEvent) -> float:
        """Return the monotonic timestamp for `event` so in-memory windows stay immune to NTP.

        Live producers attach `event.monotonic_ts` from `time.monotonic()`. When callers inject
        synthetic events without it (such as unit tests with a virtual clock), fall back to the
        injected monotonic clock or `event.timestamp` to preserve deterministic timelines.
        """
        if event.monotonic_ts is not None:
            return event.monotonic_ts
        if self._monotonic is not time.monotonic:
            return self._monotonic()
        return event.timestamp

    def _resolve_dns_mono(self, entry: DnsQueryEntry) -> float:
        """Return the monotonic timestamp for a DNS query entry using the same fallback rules."""
        if entry.monotonic_ts is not None:
            return entry.monotonic_ts
        if self._monotonic is not time.monotonic:
            return self._monotonic()
        return entry.timestamp

    def _cooldown_ready(self, event_type: str, mac: str, now: float) -> bool:
        key = (event_type, mac)
        last = self._last_alert_at.get(key)
        if last is not None and (now - last) < self._alert_cooldown_sec:
            return False
        self._last_alert_at[key] = now
        return True

    def prune_stale_state(self, now: float) -> None:
        """Evict expired ARP windows, alert cooldowns, and dynamic IP owners to keep RAM bounded."""
        arp_cutoff = now - self._arp_storm_window_sec
        for mac in list(self._arp_timestamps):
            window = self._arp_timestamps[mac]
            while window and window[0] < arp_cutoff:
                window.popleft()
            if not window:
                del self._arp_timestamps[mac]

        alert_cutoff = now - self._alert_cooldown_sec
        for key in list(self._last_alert_at):
            if self._last_alert_at[key] < alert_cutoff:
                del self._last_alert_at[key]

        owner_cutoff = now - self._ip_conflict_window_sec
        for ip, owner in list(self._ip_owners.items()):
            if not owner.static and owner.last_seen < owner_cutoff:
                del self._ip_owners[ip]

    def refresh_host_binding(self, now: float | None = None) -> None:
        """Register the local host as active owner of its capture-interface IPv4/IPv6 addresses.

        Sentinel reads its own interface addresses directly from the kernel, so they supersede any
        dynamically learned owner for those IPs. Explicit static IPs in `config.yaml` still take
        precedence.
        """
        current = self._monotonic() if now is None else now
        ips: tuple[str, ...] = ()
        mac: str | None = None

        if self._host_bindings_provider is not None:
            multi = self._host_bindings_provider()
            if multi is not None:
                ips, mac = multi
        elif self._host_binding_provider is not None:
            single = self._host_binding_provider()
            if single is not None:
                ip, mac = single
                ips = (ip,)

        if mac is None or not ips:
            return
        self._owner_names.setdefault(mac, "sentinel")
        for ip in ips:
            owner = self._ip_owners.get(ip)
            if owner is None or not owner.static:
                self._ip_owners[ip] = _IpOwner(mac=mac, last_seen=current)

    def forget_macs(self, macs: Iterable[str]) -> None:
        """Remove evicted MACs from `_known_macs` so returning hosts emit `NEW_DEVICE` again."""
        self._known_macs.difference_update(macs)

    @property
    def alert_counts(self) -> dict[tuple[str, str], int]:
        """Cumulative count of emitted alerts keyed by `(event_type, severity)`."""
        return dict(self._alert_counts)

    async def clear_alert_now(self) -> None:
        """Immediately clear the Home Assistant security alert sensor."""
        self._alert_raised_at = None
        if self._mqtt_bridge is not None:
            await self._mqtt_bridge.clear_alert()
        logger.info("Security alert sensor cleared manually")

    async def reset_iot_device_baseline(self, mac: str) -> tuple[int, int]:
        """Reset port and DNS baselines in both SQLite and memory for `mac`."""
        normalized_mac = normalize_mac(mac)
        ports_removed = 0
        dns_removed = 0
        if self._repository is not None:
            ports_removed, dns_removed = await self._repository.reset_iot_baselines(normalized_mac)
        self._last_port_scan_at.pop(normalized_mac, None)
        self._memory_baselines.pop(normalized_mac, None)
        self._memory_dns_baselines.pop(normalized_mac, None)
        logger.info(
            "Reset IoT baselines for %s (%d port rows, %d DNS rows deleted)",
            normalized_mac,
            ports_removed,
            dns_removed,
        )
        return ports_removed, dns_removed

    async def _dispatch_alert(self, alert: SecurityAlert) -> None:
        self._alert_counts[(alert.event_type, alert.severity)] += 1
        if self._repository is not None:
            await self._repository.log_event(
                timestamp=alert.timestamp,
                mac=alert.mac,
                event_type="SECURITY_ALERT",
                payload={
                    "severity": alert.severity,
                    "alert_type": alert.event_type,
                    "ip": alert.ip,
                    "details": alert.details,
                },
            )
        if self._mqtt_bridge is not None:
            await self._mqtt_bridge.publish_alert(alert)
            self._alert_raised_at = self._monotonic()
        if self._notifier is not None:
            # `enqueue_alert` only queues: the notifier applies its own severity and
            # `notify_event_types` filters and delivers from a background task, so slow outbound
            # HTTP calls never stall presence processing.
            self._notifier.enqueue_alert(alert)

        logger.warning(
            "Security alert [%s] %s (mac=%s, ip=%s, details=%s)",
            alert.severity,
            alert.event_type,
            alert.mac,
            alert.ip,
            alert.details,
        )

    async def clear_expired_alert(self, now: float | None = None) -> bool:
        """Reset the Home Assistant problem sensor to `OFF` once `alert_hold_sec` has elapsed."""
        if self._alert_raised_at is None or self._mqtt_bridge is None:
            return False
        current = self._monotonic() if now is None else now
        if (current - self._alert_raised_at) < self._config.security.alert_hold_sec:
            return False
        await self._mqtt_bridge.clear_alert()
        self._alert_raised_at = None
        logger.info(
            "Security alert sensor reset to OFF after %ds with no new alerts",
            self._config.security.alert_hold_sec,
        )
        return True

    def _is_forged_frame(self, event: NetworkEvent) -> bool:
        return event.is_forged_arp(self._arp_proxy_macs)

    def _check_arp_mac_mismatch(
        self,
        event: NetworkEvent,
        *,
        event_mono: float,
    ) -> SecurityAlert | None:
        """Emit `ARP_MAC_MISMATCH` when ARP/NDP inner MAC disagrees with the Ethernet source."""
        if event.frame_mac is None or not self._is_forged_frame(event):
            return None
        # Cooldown is keyed on the L2 frame sender so an unlisted Wi-Fi repeater rewriting traffic
        # for many clients produces at most one alert per minute instead of one per client.
        if not self._cooldown_ready("ARP_MAC_MISMATCH", event.frame_mac, event_mono):
            return None
        return SecurityAlert(
            severity="WARNING",
            event_type="ARP_MAC_MISMATCH",
            mac=event.mac,
            ip=event.ip or event.ipv6 or event.ipv6_link_local,
            details={
                "protocol": event.source,
                "arp_mac": event.mac,
                "frame_mac": event.frame_mac,
                "frame_vendor": lookup_vendor(event.frame_mac),
                "is_gratuitous_arp": event.is_gratuitous_arp,
            },
            timestamp=event.timestamp,
        )

    def _check_rogue_ra(
        self,
        event: NetworkEvent,
        *,
        event_mono: float,
    ) -> SecurityAlert | None:
        """Emit `ROGUE_RA` (`CRITICAL`) for an unauthorized IPv6 Router Advertisement."""
        if not event.is_router_advertisement or not self._authorized_ra_routers:
            return None
        sender_mac = event.frame_mac or event.mac
        if sender_mac in self._authorized_ra_routers and event.mac in self._authorized_ra_routers:
            return None
        if not self._cooldown_ready("ROGUE_RA", sender_mac, event_mono):
            return None
        return SecurityAlert(
            severity="CRITICAL",
            event_type="ROGUE_RA",
            mac=sender_mac,
            ip=event.ipv6_link_local or event.ipv6,
            details={
                "router_mac": sender_mac,
                "advertised_mac": event.mac,
                "vendor": lookup_vendor(sender_mac),
                "ipv6_link_local": event.ipv6_link_local,
                "ipv6": event.ipv6,
            },
            timestamp=event.timestamp,
        )

    def _is_authorized_dhcp_server(
        self,
        *,
        source: str,
        server_mac: str,
        server_ip: str | None,
    ) -> bool:
        gateway_mac = self._config.network.gateway_mac
        if server_mac in self._explicit_dhcp_macs:
            return True
        if gateway_mac is not None and server_mac == gateway_mac:
            return True
        if source == "dhcp":
            if server_ip is not None and server_ip in self._explicit_dhcp_ipv4s:
                return True
            return gateway_mac is None and server_ip == self._config.network.gateway_ip
        if source == "dhcp6":
            if server_ip is not None and server_ip in self._explicit_dhcp_ipv6s:
                return True
            # Without `gateway_mac` or explicit MAC/IPv6 allow-list entries, Sentinel cannot tell
            # which DHCPv6 server is legitimate on the segment, so avoid false positives.
            return not (gateway_mac or self._explicit_dhcp_macs or self._explicit_dhcp_ipv6s)
        return True

    def _check_rogue_dhcp(
        self,
        event: NetworkEvent,
        *,
        event_mono: float,
    ) -> SecurityAlert | None:
        """Emit `ROGUE_DHCP` (`CRITICAL`) when an unauthorized DHCPv4/v6 server replies on LAN."""
        if not event.is_dhcp_server_reply:
            return None
        server_mac = event.frame_mac or event.mac
        server_ip = event.ip or event.ipv6_link_local or event.ipv6
        if self._is_authorized_dhcp_server(
            source=event.source,
            server_mac=server_mac,
            server_ip=server_ip,
        ):
            return None
        if not self._cooldown_ready("ROGUE_DHCP", server_mac, event_mono):
            return None
        return SecurityAlert(
            severity="CRITICAL",
            event_type="ROGUE_DHCP",
            mac=server_mac,
            ip=server_ip,
            details={
                "protocol": event.source,
                "server_mac": server_mac,
                "server_ip": server_ip,
                "offered_ip": event.offered_ip,
                "vendor": lookup_vendor(server_mac),
            },
            timestamp=event.timestamp,
        )

    def _check_single_ip_owner(
        self,
        *,
        addr: str,
        is_ipv6: bool,
        is_link_local: bool,
        event: NetworkEvent,
        event_mono: float,
        forged: bool,
    ) -> SecurityAlert | None:
        owner = self._ip_owners.get(addr)
        if owner is not None and owner.mac == event.mac:
            if not forged:
                owner.last_seen = max(owner.last_seen, event_mono)
            return None

        # Only ARP (for IPv4) and ICMPv6 NDP (for IPv6) assert L2->L3 address ownership on the
        # segment. DHCP requests merely ask for preferred leases that a server may still deny.
        required_source = "ndp" if is_ipv6 else "arp"
        if event.source != required_source or event.mac in self._arp_proxy_macs:
            return None

        gateway_mac = self._config.network.gateway_mac
        if (
            is_ipv6
            and is_link_local
            and not forged
            and gateway_mac is not None
            and event.mac == gateway_mac
            and owner is None
        ):
            # Lock the configured gateway's link-local IPv6 as static once observed so subsequent
            # spoofed Neighbor Advertisements for the gateway trigger `CRITICAL` `IP_SPOOF`.
            self._ip_owners[addr] = _IpOwner(mac=gateway_mac, last_seen=event_mono, static=True)
            return None

        if owner is None or (
            not owner.static and (event_mono - owner.last_seen) >= self._ip_conflict_window_sec
        ):
            if not forged:
                if is_ipv6:
                    if len(self._ip_owners) >= _MAX_DYNAMIC_IP_OWNERS:
                        self.prune_stale_state(event_mono)
                    if len(self._ip_owners) < _MAX_DYNAMIC_IP_OWNERS:
                        self._ip_owners[addr] = _IpOwner(mac=event.mac, last_seen=event_mono)
                elif ipaddress.IPv4Address(addr) in self._subnet:
                    self._ip_owners[addr] = _IpOwner(mac=event.mac, last_seen=event_mono)
            return None

        # Include the claimed IP in the cooldown key: a man-in-the-middle attacker claims both
        # victims' IPs from the same MAC, and both claims must raise alerts independently.
        if not self._cooldown_ready("IP_SPOOF", f"{event.mac}:{addr}", event_mono):
            return None
        details: dict[str, object] = {
            "owner": self._owner_names.get(owner.mac),
            "expected_mac": owner.mac,
            "spoofed_mac": event.mac,
            "reason": "static_ip" if owner.static else "live_conflict",
            "is_gratuitous_arp": event.is_gratuitous_arp,
        }
        if is_ipv6:
            details["protocol"] = "ndp"
        return SecurityAlert(
            severity="CRITICAL" if owner.static else "WARNING",
            event_type="IP_SPOOF",
            mac=event.mac,
            ip=addr,
            details=details,
            timestamp=event.timestamp,
        )

    def _check_ip_owners(
        self,
        event: NetworkEvent,
        *,
        event_mono: float,
    ) -> list[SecurityAlert]:
        """Check IPv4 and IPv6 ownership claims against static and active dynamic bindings."""
        forged = self._is_forged_frame(event)
        alerts: list[SecurityAlert] = []

        if event.ip is not None:
            alert = self._check_single_ip_owner(
                addr=event.ip,
                is_ipv6=False,
                is_link_local=False,
                event=event,
                event_mono=event_mono,
                forged=forged,
            )
            if alert is not None:
                alerts.append(alert)

        if event.ipv6 is not None:
            alert = self._check_single_ip_owner(
                addr=event.ipv6,
                is_ipv6=True,
                is_link_local=False,
                event=event,
                event_mono=event_mono,
                forged=forged,
            )
            if alert is not None:
                alerts.append(alert)

        if event.ipv6_link_local is not None:
            alert = self._check_single_ip_owner(
                addr=event.ipv6_link_local,
                is_ipv6=True,
                is_link_local=True,
                event=event,
                event_mono=event_mono,
                forged=forged,
            )
            if alert is not None:
                alerts.append(alert)

        return alerts

    async def inspect_event(
        self,
        event: NetworkEvent,
        *,
        persist_new_device: bool = True,
    ) -> list[SecurityAlert]:
        """Inspect a network event for unknown MACs, IPv4/IPv6 spoofing, rogue DHCP/RA, storms."""
        event_mono = self._resolve_event_mono(event)
        alerts: list[SecurityAlert] = []

        for check in (
            self._check_arp_mac_mismatch(event, event_mono=event_mono),
            self._check_rogue_ra(event, event_mono=event_mono),
            self._check_rogue_dhcp(event, event_mono=event_mono),
        ):
            if check is not None:
                alerts.append(check)

        alerts.extend(self._check_ip_owners(event, event_mono=event_mono))

        forged = self._is_forged_frame(event)
        # For forged ARP/NDP frames (`inner_mac != Ether.src` outside `arp_proxy_macs`), the true
        # L2 emitter on the wire is `frame_mac` and the claimed address cannot be trusted.
        # Evaluating `NEW_DEVICE` and `ARP_STORM` against `sender_mac` prevents bypassing either
        # rule by rotating fake inner hardware addresses.
        sender_mac = event.frame_mac if (forged and event.frame_mac is not None) else event.mac
        sender_ip = None if forged else (event.ip or event.ipv6 or event.ipv6_link_local)

        # Unknown devices: the first appearance of a MAC absent from both `config.yaml` and SQLite
        # records it as `untrusted` and raises `NEW_DEVICE` once (until evicted by `StateEngine`
        # after prolonged inactivity via `forget_macs`). `_known_macs` serves as an in-memory fast
        # path so steady-state packets never hit SQLite.
        if self._config.security.detect_unknown_macs and sender_mac not in self._known_macs:
            existing = (
                await self._repository.get_device(sender_mac)
                if self._repository is not None
                else None
            )
            self._known_macs.add(sender_mac)
            if existing is None:
                randomized = is_randomized_mac(sender_mac)
                vendor = lookup_vendor(sender_mac)
                if persist_new_device and self._repository is not None:
                    await self._repository.upsert_device(
                        mac=sender_mac,
                        timestamp=event.timestamp,
                        role="untrusted",
                        vendor=vendor,
                        last_ip=None if forged else event.ip,
                        hostname=None if forged else event.hostname,
                        is_randomized=randomized,
                        state=PresenceState.AWAY if forged else PresenceState.HOME,
                        last_ipv6=None if forged else event.ipv6,
                        ipv6_link_local=None if forged else event.ipv6_link_local,
                        device_model=None if forged else event.device_model,
                        os_hint=None if forged else event.os_hint,
                        mdns_services=None if forged else event.mdns_services,
                    )
                details: dict[str, object] = {
                    "is_randomized_mac": randomized,
                    "vendor": vendor,
                    "source": event.source,
                    "hostname": None if forged else event.hostname,
                }
                if not forged:
                    if event.device_model is not None:
                        details["device_model"] = event.device_model
                    if event.os_hint is not None:
                        details["os_hint"] = event.os_hint
                    if event.mdns_services:
                        details["mdns_services"] = list(event.mdns_services)
                if forged:
                    details["forged_arp_mac"] = event.mac
                alerts.append(
                    SecurityAlert(
                        severity="WARNING",
                        event_type="NEW_DEVICE",
                        mac=sender_mac,
                        ip=sender_ip,
                        details=details,
                        timestamp=event.timestamp,
                    )
                )

        # ARP_STORM: per-MAC sliding timestamp window. Exceeding the threshold typically points to
        # an aggressive LAN scan or a malfunctioning host. Only passively captured ARP counts;
        # `probe` events are replies solicited by our own prober.
        if event.source == "arp":
            # `run()` prunes this table every `housekeeping_interval_sec`; this cap also bounds
            # memory if a burst of distinct source MACs arrives between housekeeping ticks.
            if len(self._arp_timestamps) > 256:
                self.prune_stale_state(event_mono)
            window = self._arp_timestamps.setdefault(sender_mac, deque())
            window.append(event_mono)
            cutoff = event_mono - self._arp_storm_window_sec
            while window and window[0] < cutoff:
                window.popleft()
            if len(window) >= self._arp_storm_threshold and self._cooldown_ready(
                "ARP_STORM", sender_mac, event_mono
            ):
                alerts.append(
                    SecurityAlert(
                        severity="WARNING",
                        event_type="ARP_STORM",
                        mac=sender_mac,
                        ip=sender_ip,
                        details={
                            "packet_count": len(window),
                            "window_sec": self._arp_storm_window_sec,
                        },
                        timestamp=event.timestamp,
                    )
                )

        for alert in alerts:
            await self._dispatch_alert(alert)

        return alerts

    async def report_iot_offline(
        self,
        transition: StateTransition,
        *,
        last_seen: float,
        grace_period_sec: int,
    ) -> SecurityAlert | None:
        """Emit `IOT_OFFLINE` (`WARNING`) when an `iot` device exhausts grace and enters `AWAY`."""
        if (
            not self._config.security.iot_offline_alerts
            or transition.role != "iot"
            or transition.new_state != PresenceState.AWAY
        ):
            return None

        alert = SecurityAlert(
            severity="WARNING",
            event_type="IOT_OFFLINE",
            mac=transition.mac,
            ip=transition.last_ip,
            details={
                "slug": transition.slug,
                "last_seen": last_seen,
                "offline_after_sec": round(transition.timestamp - last_seen, 1),
                "grace_period_sec": grace_period_sec,
            },
            timestamp=transition.timestamp,
        )
        await self._dispatch_alert(alert)
        return alert

    async def scan_iot_ports(self, ip: str, mac: str) -> SecurityAlert | None:
        """Audit open TCP ports on an IoT device via strict `expected_ports` or learned baseline."""
        normalized_mac = normalize_mac(mac)
        now = self._clock()
        open_ports = await self._port_scanner(ip, self._config.security.monitored_iot_ports)
        self._last_port_scan_at[normalized_mac] = now

        # Strict per-device policy mode: compare directly against `devices[].expected_ports`
        # without learning or mutating the allowed set; emit `CRITICAL` on any unexpected port.
        if normalized_mac in self._expected_ports:
            expected = self._expected_ports[normalized_mac]
            unexpected = sorted(open_ports - expected)
            if not unexpected:
                return None
            if not self._cooldown_ready("PORT_DRIFT", normalized_mac, self._monotonic()):
                return None
            alert = SecurityAlert(
                severity="CRITICAL",
                event_type="PORT_DRIFT",
                mac=normalized_mac,
                ip=ip,
                details={
                    "reason": "policy_violation",
                    "new_ports": unexpected,
                    "open_ports": sorted(open_ports),
                    "expected_ports": sorted(expected),
                },
                timestamp=now,
            )
            await self._dispatch_alert(alert)
            return alert

        if self._repository is not None:
            has_baseline, baseline_ports, _last_scan = await self._repository.get_iot_port_baseline(
                normalized_mac
            )
            await self._repository.save_iot_port_baseline(normalized_mac, open_ports, now)
        else:
            has_baseline = normalized_mac in self._memory_baselines
            baseline_ports = set(self._memory_baselines.get(normalized_mac, set()))
            self._memory_baselines[normalized_mac] = baseline_ports | open_ports

        if not has_baseline:
            logger.info(
                "IoT port baseline created for %s (%s): %s",
                normalized_mac,
                ip,
                sorted(open_ports),
            )
            return None

        new_ports = sorted(open_ports - baseline_ports)
        if not new_ports:
            return None

        alert = SecurityAlert(
            severity="WARNING",
            event_type="PORT_DRIFT",
            mac=normalized_mac,
            ip=ip,
            details={
                "new_ports": new_ports,
                "open_ports": sorted(open_ports),
                "baseline_ports": sorted(baseline_ports),
            },
            timestamp=now,
        )
        await self._dispatch_alert(alert)
        return alert

    async def scan_due_iot_devices(
        self,
        *,
        stop_event: asyncio.Event | None = None,
    ) -> list[SecurityAlert]:
        """Audit online IoT devices whose port-drift interval has elapsed, with bounded workers."""
        if not self._config.security.port_drift_enabled or self._iot_targets_provider is None:
            return []

        now = self._clock()
        interval_sec = self._config.security.port_drift_interval_hours * 3600.0
        due_targets = [
            target
            for target in self._iot_targets_provider()
            # Restrict port audits to `HOME` devices: scanning a device in `GRACE` while it is
            # asleep could record an empty baseline and later produce false `PORT_DRIFT` alerts.
            if target.state == PresenceState.HOME
            and (
                (last_scan := self._last_port_scan_at.get(target.mac)) is None
                or (now - last_scan) >= interval_sec
            )
        ]
        if not due_targets:
            return []

        async def _scan_one(target: IotScanTarget) -> SecurityAlert | None:
            async with self._port_scan_semaphore:
                if stop_event is not None and stop_event.is_set():
                    return None
                return await self.scan_iot_ports(target.ip, target.mac)

        results = await asyncio.gather(*(_scan_one(target) for target in due_targets))
        return [alert for alert in results if alert is not None]

    async def inspect_dns_queries(self, queries: Sequence[DnsQueryEntry]) -> list[SecurityAlert]:
        """Correlate DNS queries with online IoT devices and raise alerts for anomalous domains."""
        if self._iot_targets_provider is None or not queries:
            return []

        ip_to_iot: dict[str, IotScanTarget] = {}
        for iot_target in self._iot_targets_provider():
            ip_to_iot[iot_target.ip] = iot_target
            if iot_target.ipv6 is not None:
                ip_to_iot[iot_target.ipv6] = iot_target
            if iot_target.ipv6_link_local is not None:
                ip_to_iot[iot_target.ipv6_link_local] = iot_target
        if not ip_to_iot:
            return []

        grouped: dict[str, tuple[IotScanTarget, list[DnsQueryEntry]]] = {}
        for entry in queries:
            target = ip_to_iot.get(entry.client_ip)
            if target is None:
                continue
            if _is_ignored_domain(entry.domain, self._config.dns.ignored_suffixes):
                continue
            if target.mac not in grouped:
                grouped[target.mac] = (target, [])
            grouped[target.mac][1].append(entry)

        if not grouped:
            return []

        alerts: list[SecurityAlert] = []
        learning_sec = self._config.dns.learning_period_hours * 3600.0
        suspicious_suffixes = self._config.dns.suspicious_suffixes

        for target, device_entries in grouped.values():
            # Intrinsically suspicious domains (tunnel length, risky suffix, or DGA entropy) raise
            # `CRITICAL` immediately (even during learning windows) and never enter baselines.
            benign_entries: list[DnsQueryEntry] = []
            for entry in device_entries:
                suspicious_reason = classify_suspicious_domain(entry.domain, suspicious_suffixes)
                if suspicious_reason is not None:
                    cooldown_key = f"{target.mac}:{entry.domain}"
                    if self._cooldown_ready(
                        "DNS_ANOMALY",
                        cooldown_key,
                        self._resolve_dns_mono(entry),
                    ):
                        alerts.append(
                            SecurityAlert(
                                severity="CRITICAL",
                                event_type="DNS_ANOMALY",
                                mac=target.mac,
                                ip=target.ip,
                                details={
                                    "slug": target.slug,
                                    "domain": entry.domain,
                                    "query_type": entry.query_type,
                                    "blocked_by_resolver": entry.blocked,
                                    "reason": suspicious_reason,
                                },
                                timestamp=entry.timestamp,
                            )
                        )
                    continue
                benign_entries.append(entry)

            if not benign_entries:
                continue

            # Strict per-device DNS allow-list mode: active immediately with zero learning period
            # and never auto-learns disallowed domains.
            if target.mac in self._allowed_domains:
                allowed = self._allowed_domains[target.mac]
                disallowed = [
                    entry
                    for entry in benign_entries
                    if not _matches_allowed_domain(entry.domain, allowed)
                ]
                if disallowed and self._cooldown_ready(
                    "DNS_ANOMALY_POLICY",
                    target.mac,
                    self._resolve_dns_mono(disallowed[-1]),
                ):
                    unique_domains = list(dict.fromkeys(item.domain for item in disallowed))
                    first = disallowed[0]
                    alerts.append(
                        SecurityAlert(
                            severity="CRITICAL",
                            event_type="DNS_ANOMALY",
                            mac=target.mac,
                            ip=target.ip,
                            details={
                                "slug": target.slug,
                                "domain": unique_domains[0],
                                "domains": unique_domains,
                                "query_type": first.query_type,
                                "blocked_by_resolver": any(item.blocked for item in disallowed),
                                "reason": "policy_violation",
                            },
                            timestamp=disallowed[-1].timestamp,
                        )
                    )
                continue

            if self._repository is not None:
                baseline_started_at, known_domains = await self._repository.get_iot_dns_baseline(
                    target.mac
                )
            else:
                mem_entry = self._memory_dns_baselines.get(target.mac)
                if mem_entry is None:
                    baseline_started_at, known_domains = None, set()
                else:
                    baseline_started_at, known_domains = mem_entry[0], set(mem_entry[1])

            domains_to_record: set[str] = set()
            new_domain_entries: list[DnsQueryEntry] = []
            earliest_ts = min(item.timestamp for item in benign_entries)
            latest_ts = max(item.timestamp for item in benign_entries)

            for entry in benign_entries:
                in_learning = (
                    baseline_started_at is None
                    or (entry.timestamp - baseline_started_at) < learning_sec
                )
                domains_to_record.add(entry.domain)
                if not in_learning and entry.domain not in known_domains:
                    known_domains.add(entry.domain)
                    new_domain_entries.append(entry)

            if new_domain_entries and self._cooldown_ready(
                "DNS_ANOMALY_NEW_DOMAIN",
                target.mac,
                self._resolve_dns_mono(new_domain_entries[-1]),
            ):
                first = new_domain_entries[0]
                alerts.append(
                    SecurityAlert(
                        severity="WARNING",
                        event_type="DNS_ANOMALY",
                        mac=target.mac,
                        ip=target.ip,
                        details={
                            "slug": target.slug,
                            "domain": first.domain,
                            "domains": [item.domain for item in new_domain_entries],
                            "query_type": first.query_type,
                            "blocked_by_resolver": any(item.blocked for item in new_domain_entries),
                            "reason": "new_domain",
                        },
                        timestamp=new_domain_entries[-1].timestamp,
                    )
                )

            if self._repository is not None:
                await self._repository.record_iot_dns_domains(
                    target.mac,
                    domains_to_record,
                    latest_ts,
                )
            else:
                started = baseline_started_at if baseline_started_at is not None else earliest_ts
                self._memory_dns_baselines[target.mac] = (
                    started,
                    known_domains | domains_to_record,
                )

        for alert in alerts:
            await self._dispatch_alert(alert)

        return alerts

    async def run(self, stop_event: asyncio.Event) -> None:
        """Run periodic housekeeping and scheduled IoT port-drift audits until `stop_event`."""
        port_drift_enabled = self._config.security.port_drift_enabled
        if port_drift_enabled:
            logger.info(
                "IoT port-drift scheduler started (interval=%dh)",
                self._config.security.port_drift_interval_hours,
            )
        else:
            logger.info("IoT port-drift scanning disabled by configuration")

        last_scan_check: float | None = None
        scan_task: asyncio.Task[list[SecurityAlert]] | None = None
        try:
            while not stop_event.is_set():
                mono_now = self._monotonic()
                self.prune_stale_state(mono_now)
                self.refresh_host_binding(mono_now)
                await self.clear_expired_alert(mono_now)
                if scan_task is not None and scan_task.done():
                    if not scan_task.cancelled() and (exc := scan_task.exception()) is not None:
                        logger.warning("IoT port-drift scan failed: %s", exc)
                    scan_task = None
                # Schedule checks against the monotonic clock so NTP steps never skip or double-run
                # audits. Run scans in a background task so housekeeping and shutdown stay prompt.
                if (
                    port_drift_enabled
                    and scan_task is None
                    and (
                        last_scan_check is None
                        or (mono_now - last_scan_check) >= self._scan_check_interval_sec
                    )
                ):
                    last_scan_check = mono_now
                    scan_task = asyncio.create_task(
                        self.scan_due_iot_devices(stop_event=stop_event)
                    )
                try:
                    await asyncio.wait_for(
                        stop_event.wait(),
                        timeout=self._housekeeping_interval_sec,
                    )
                except TimeoutError:
                    continue
                return
        finally:
            if scan_task is not None and not scan_task.done():
                scan_task.cancel()
            if scan_task is not None:
                await asyncio.gather(scan_task, return_exceptions=True)
