"""Immutable domain data contracts shared across NetPresence Sentinel."""

import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Literal

EventSource = Literal["arp", "dhcp", "mdns", "probe", "ndp", "dhcp6"]
# `ConfiguredDeviceRole` restricts the roles accepted in `config.yaml`. `DeviceRole` extends it
# with `untrusted`, which is assigned solely at runtime to unknown or retired MAC addresses.
ConfiguredDeviceRole = Literal["person", "iot", "infra"]
DeviceRole = Literal["person", "iot", "infra", "untrusted"]
AlertSeverity = Literal["INFO", "WARNING", "CRITICAL"]
DnsProvider = Literal["adguard", "pihole", "pihole_v5"]
WebhookProvider = Literal["ntfy", "discord", "slack", "generic"]
SecurityEventType = Literal[
    "NEW_DEVICE",
    "IP_SPOOF",
    "ARP_MAC_MISMATCH",
    "IOT_OFFLINE",
    "PORT_DRIFT",
    "ARP_STORM",
    "DNS_ANOMALY",
    "ROGUE_DHCP",
    "ROGUE_RA",
]

MAC_REGEX = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
# Second hex nibble of the first octet where bit 1 (Locally Administered, 0x02) is set and
# bit 0 (multicast, 0x01) is clear.
_LOCAL_ADMIN_HEX_NIBBLES = frozenset({"2", "6", "a", "e"})


def normalize_mac(mac: str) -> str:
    """Normalize a MAC address to canonical lowercase colon-separated `aa:bb:cc:dd:ee:ff`."""
    normalized = mac.strip().replace("-", ":").lower()
    if not MAC_REGEX.fullmatch(normalized):
        raise ValueError(f"Invalid MAC address: {mac!r}")
    return normalized


def is_randomized_mac(mac: str) -> bool:
    """Return whether `mac` is a locally administered (private/randomized) unicast address.

    Modern mobile and desktop OSes set the Locally Administered bit (0x02) and clear the multicast
    bit (0x01) on the first octet, leaving the second hex nibble in `{2, 6, a, e}`. These addresses
    have no IEEE-registered manufacturer and are typically stable per SSID but differ across
    networks.
    """
    normalized = normalize_mac(mac)
    return normalized[1] in _LOCAL_ADMIN_HEX_NIBBLES


class PresenceState(StrEnum):
    """Finite-state machine states representing a device's LAN presence.

    `HOME` denotes recent traffic; `GRACE` acts as a silent hysteresis buffer against mobile Wi-Fi
    power saving while active unicast probes run without flipping Home Assistant state; `AWAY`
    confirms absence once the grace window elapses with no response.
    """

    HOME = "HOME"
    GRACE = "GRACE"
    AWAY = "AWAY"


@dataclass(frozen=True, slots=True)
class NetworkEvent:
    """Immutable network observation produced by the sniffer or prober for `event_queue`.

    `mac` identifies the logical host. For ARP and ICMPv6 NDP packets it carries the hardware
    address declared inside the protocol payload (`hwsrc` or NDP Link-Layer Address option), while
    `frame_mac` preserves the outer Ethernet source address so security rules can compare L2
    headers against inner claims.
    """

    timestamp: float
    mac: str
    ip: str | None = None
    source: EventSource = "arp"
    hostname: str | None = None
    is_gratuitous_arp: bool = False
    frame_mac: str | None = None
    monotonic_ts: float | None = None
    ipv6: str | None = None
    ipv6_link_local: str | None = None
    is_dhcp_server_reply: bool = False
    offered_ip: str | None = None
    is_router_advertisement: bool = False
    device_model: str | None = None
    os_hint: str | None = None
    mdns_services: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        # `object.__setattr__` canonicalizes fields during construction of a frozen dataclass while
        # preserving immutability once handed across threads and asyncio coroutines.
        object.__setattr__(self, "mac", normalize_mac(self.mac))
        if self.frame_mac is not None:
            object.__setattr__(self, "frame_mac", normalize_mac(self.frame_mac))

    @property
    def arp_mac_mismatch(self) -> bool:
        """Return whether an ARP packet declares a different MAC than its Ethernet frame source.

        Standard network stacks write the same address in both places. Mismatches occur in crafted
        ARP packets and in certain Wi-Fi repeaters that rewrite only the Ethernet header.
        """
        return self.source == "arp" and self.frame_mac is not None and self.frame_mac != self.mac

    @property
    def l2_mac_mismatch(self) -> bool:
        """Return whether an ARP or NDP packet disagrees with its outer Ethernet source address."""
        return (
            self.source in ("arp", "ndp")
            and self.frame_mac is not None
            and self.frame_mac != self.mac
        )

    def is_forged_arp(self, arp_proxy_macs: frozenset[str] = frozenset()) -> bool:
        """Return whether an ARP/NDP frame has an L2 MAC mismatch from an unauthorized sender."""
        return self.l2_mac_mismatch and self.frame_mac not in arp_proxy_macs


@dataclass(frozen=True, slots=True)
class SecurityAlert:
    """Immutable security alert emitted by `SecurityMonitor`."""

    severity: AlertSeverity
    event_type: SecurityEventType
    mac: str
    ip: str | None
    details: dict[str, Any]
    timestamp: float

    def __post_init__(self) -> None:
        object.__setattr__(self, "mac", normalize_mac(self.mac))


@dataclass(frozen=True, slots=True)
class StateTransition:
    """Immutable presence state transition emitted by `StateEngine`."""

    mac: str
    slug: str
    role: DeviceRole
    previous_state: PresenceState
    new_state: PresenceState
    timestamp: float
    last_ip: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "mac", normalize_mac(self.mac))


@dataclass(frozen=True, slots=True)
class MetricsSummary:
    """Immutable online-device summary published to `metrics/summary`.

    Devices in both `HOME` and `GRACE` count as online so Home Assistant metrics stay stable across
    transient Wi-Fi power-saving cycles.
    """

    online_total: int = 0
    persons_home: int = 0
    iot_online: int = 0
    infra_online: int = 0
    untrusted_online: int = 0

    def to_dict(self) -> dict[str, int]:
        """Serialize the summary into a JSON-compatible dictionary."""
        return {
            "online_total": self.online_total,
            "persons_home": self.persons_home,
            "iot_online": self.iot_online,
            "infra_online": self.infra_online,
            "untrusted_online": self.untrusted_online,
        }


@dataclass(frozen=True, slots=True)
class DeviceRecord:
    """Immutable snapshot of a device row persisted in SQLite."""

    mac: str
    slug: str | None
    name: str | None
    role: DeviceRole
    vendor: str | None
    last_ip: str | None
    hostname: str | None
    is_randomized: bool
    first_seen: float
    last_seen: float
    state: PresenceState
    last_ipv6: str | None = None
    ipv6_link_local: str | None = None
    device_model: str | None = None
    os_hint: str | None = None
    mdns_services: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "mac", normalize_mac(self.mac))


@dataclass(frozen=True, slots=True)
class GraceTarget:
    """Known device currently in `GRACE` eligible for active unicast probing."""

    mac: str
    ip: str | None = None
    slug: str | None = None
    ipv6_link_local: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "mac", normalize_mac(self.mac))


@dataclass(frozen=True, slots=True)
class IotScanTarget:
    """Online IoT device (`HOME` or `GRACE`) with a known IPv4 address.

    Port-drift audits inspect only `HOME` devices to avoid building empty baselines while asleep;
    DNS correlation matches both `HOME` and `GRACE` across IPv4 and IPv6 addresses.
    """

    mac: str
    ip: str
    slug: str
    state: PresenceState = PresenceState.HOME
    ipv6: str | None = None
    ipv6_link_local: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "mac", normalize_mac(self.mac))


@dataclass(frozen=True, slots=True)
class DnsQueryEntry:
    """Immutable DNS query entry fetched from AdGuard Home or Pi-hole."""

    timestamp: float
    client_ip: str
    domain: str
    query_type: str = "A"
    blocked: bool = False
    monotonic_ts: float | None = None
