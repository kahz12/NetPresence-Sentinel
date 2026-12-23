"""Fail-fast Pydantic v2 configuration schemas and YAML loader for NetPresence Sentinel."""

import ipaddress
import re
import ssl
from pathlib import Path
from typing import Self
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from netpresence.models import (
    ConfiguredDeviceRole,
    DnsProvider,
    SecurityEventType,
    WebhookProvider,
    normalize_mac,
)

SLUG_REGEX = re.compile(r"^[a-z0-9_]+$")
_QUIET_HOURS_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)-([01]\d|2[0-3]):([0-5]\d)$")
# Legacy IPv4-only BPF filter retained as the default `bpf_filter` value so existing `config.yaml`
# files upgrade transparently to dual-stack capture when `network.ipv6_enabled` is true.
LEGACY_IPV4_BPF_FILTER = "arp or (udp and (port 67 or port 68 or port 5353))"
# Dual-stack kernel BPF filter restricting ICMPv6 strictly to Neighbor Discovery and Router
# Discovery types (133 RS, 134 RA, 135 NS, 136 NA) so regular IPv6 traffic stays in kernel space.
DUAL_STACK_BPF_FILTER = (
    "arp or (udp and (port 67 or port 68 or port 546 or port 547 or port 5353)) "
    "or (icmp6 and (ip6[40] == 133 or ip6[40] == 134 or ip6[40] == 135 or ip6[40] == 136))"
)
# Upper bound for soft ARP sweeps, matching a /22 subnet. At the default 10 requests/s rate,
# sweeping 1,024 hosts takes nearly two minutes; larger subnets would spend most of
# `sweep_interval_sec` emitting near-continuous broadcast traffic across the LAN.
MAX_SWEEP_HOSTS = 1024
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

# Shared Pydantic schema settings. `hide_input_in_errors` keeps `ValidationError` from echoing the
# rejected value (`input_value=...`), preventing passwords or tokens from leaking into journald or
# Docker logs if startup validation rejects a field.
_MODEL_CONFIG = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)


def _validate_non_empty_str(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} cannot be empty")
    return cleaned


def _validate_mqtt_prefix(value: str, field_name: str) -> str:
    # Strip outer slashes so joining subtopics never produces empty hierarchy levels (`//`), and
    # reject MQTT wildcards because these prefixes are used exclusively for publishing.
    cleaned = value.strip().strip("/")
    if not cleaned:
        raise ValueError(f"{field_name} cannot be empty")
    if "+" in cleaned or "#" in cleaned:
        raise ValueError(f"{field_name} cannot contain MQTT wildcards ('+' or '#')")
    return cleaned


def _validate_port_tuple(value: tuple[int, ...], field_name: str) -> tuple[int, ...]:
    for port in value:
        if not (1 <= port <= 65535):
            raise ValueError(f"Invalid port in {field_name}: {port}")
    return tuple(dict.fromkeys(value))


def _normalize_allowed_domain_pattern(raw: str) -> str:
    cleaned = raw.strip().lower().rstrip(".")
    if not cleaned:
        raise ValueError("allowed_domains entries cannot be empty")
    if any(char.isspace() or char in {"/", ":"} for char in cleaned):
        raise ValueError(f"Invalid domain pattern in allowed_domains: {raw!r}")
    if "*" in cleaned and (not cleaned.startswith("*.") or "*" in cleaned[2:] or len(cleaned) <= 2):
        raise ValueError(f"Invalid wildcard in allowed_domains ({raw!r}): use '*.example.com' form")
    return cleaned


def _normalize_mac_or_ip(raw: str, field_name: str) -> str:
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError(f"{field_name} entries cannot be empty")
    try:
        return normalize_mac(cleaned)
    except ValueError:
        pass
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        raise ValueError(
            f"Invalid entry in {field_name} ({raw!r}): expected a MAC, IPv4, or IPv6 address"
        ) from None


class DeviceConfig(BaseModel):
    """Definition of a known device declared in `config.yaml`."""

    model_config = _MODEL_CONFIG

    mac: str
    slug: str
    name: str = Field(min_length=1)
    role: ConfiguredDeviceRole = "person"
    grace_period_sec: int | None = Field(default=None, gt=0)
    static_ip: str | None = None
    static_ipv6: str | None = None
    expected_ports: tuple[int, ...] | None = None
    allowed_domains: tuple[str, ...] | None = None

    @field_validator("mac")
    @classmethod
    def _validate_mac(cls, value: str) -> str:
        return normalize_mac(value)

    @field_validator("static_ip")
    @classmethod
    def _validate_static_ip(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        return str(ipaddress.IPv4Address(value.strip()))

    @field_validator("static_ipv6")
    @classmethod
    def _validate_static_ipv6(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        return str(ipaddress.IPv6Address(value.strip()))

    @field_validator("expected_ports")
    @classmethod
    def _validate_expected_ports(cls, value: tuple[int, ...] | None) -> tuple[int, ...] | None:
        if value is None:
            return None
        return tuple(sorted(_validate_port_tuple(value, "expected_ports")))

    @field_validator("allowed_domains")
    @classmethod
    def _validate_allowed_domains(cls, value: tuple[str, ...] | None) -> tuple[str, ...] | None:
        if value is None:
            return None
        return tuple(dict.fromkeys(_normalize_allowed_domain_pattern(item) for item in value))

    @field_validator("slug")
    @classmethod
    def _validate_slug(cls, value: str) -> str:
        cleaned = value.strip()
        if not SLUG_REGEX.fullmatch(cleaned):
            raise ValueError(
                f"Invalid slug {value!r}: only lowercase letters, digits, and '_' are allowed"
            )
        return cleaned

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        return _validate_non_empty_str(value, "name")


class NetworkConfig(BaseModel):
    """Local network parameters and passive BPF packet capture settings."""

    model_config = _MODEL_CONFIG

    interface: str = Field(default="eth0", min_length=1)
    subnet: str = "192.168.1.0/24"
    gateway_ip: str = "192.168.1.1"
    gateway_mac: str | None = None
    ipv6_enabled: bool = True
    bpf_filter: str = Field(default=LEGACY_IPV4_BPF_FILTER, min_length=1)

    @property
    def effective_bpf_filter(self) -> str:
        """Return the kernel BPF filter applied by `PacketSniffer`, expanding defaults for IPv6."""
        if self.ipv6_enabled and self.bpf_filter == LEGACY_IPV4_BPF_FILTER:
            return DUAL_STACK_BPF_FILTER
        return self.bpf_filter

    @property
    def has_custom_ipv4_only_bpf(self) -> bool:
        """Return whether IPv6 is enabled alongside a custom BPF filter that omits `icmp6`."""
        return self.ipv6_enabled and "icmp6" not in self.effective_bpf_filter.lower()

    @field_validator("interface")
    @classmethod
    def _validate_interface(cls, value: str) -> str:
        return _validate_non_empty_str(value, "interface")

    @field_validator("subnet")
    @classmethod
    def _validate_subnet(cls, value: str) -> str:
        # `strict=False` normalizes host-bit inputs (for example `192.168.1.7/24`) down to their
        # canonical network address (`192.168.1.0/24`).
        return str(ipaddress.IPv4Network(value.strip(), strict=False))

    @field_validator("gateway_ip")
    @classmethod
    def _validate_gateway_ip(cls, value: str) -> str:
        return str(ipaddress.IPv4Address(value.strip()))

    @field_validator("gateway_mac")
    @classmethod
    def _validate_gateway_mac(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        return normalize_mac(cleaned)

    @field_validator("bpf_filter")
    @classmethod
    def _validate_bpf_filter(cls, value: str) -> str:
        return _validate_non_empty_str(value, "bpf_filter")

    @model_validator(mode="after")
    def _validate_gateway_in_subnet(self) -> Self:
        subnet = ipaddress.IPv4Network(self.subnet)
        if ipaddress.IPv4Address(self.gateway_ip) not in subnet:
            raise ValueError(
                f"network.gateway_ip {self.gateway_ip} is not within network.subnet {self.subnet}"
            )
        return self


class PresenceConfig(BaseModel):
    """Hysteresis timing thresholds and active probing settings for the presence FSM."""

    model_config = _MODEL_CONFIG

    inactivity_threshold_sec: int = Field(default=60, gt=0)
    probe_interval_sec: int = Field(default=20, gt=0)
    default_grace_period_sec: int = Field(default=240, gt=0)
    iot_grace_period_sec: int = Field(default=90, gt=0)
    sweep_enabled: bool = True
    sweep_interval_sec: int = Field(default=600, ge=60, le=86_400)
    sweep_rate_pps: int = Field(default=10, ge=1, le=100)

    @model_validator(mode="after")
    def _validate_probe_vs_grace(self) -> Self:
        # Ensure every device receives at least one active unicast probe cycle during GRACE before
        # transitioning to AWAY.
        if self.probe_interval_sec >= self.default_grace_period_sec:
            raise ValueError("probe_interval_sec must be less than default_grace_period_sec")
        if self.probe_interval_sec >= self.iot_grace_period_sec:
            raise ValueError("probe_interval_sec must be less than iot_grace_period_sec")
        return self


class StorageConfig(BaseModel):
    """Location and retention policy for the WAL-mode SQLite database."""

    model_config = _MODEL_CONFIG

    db_path: Path = Path("data/netpresence.db")
    retention_days: int = Field(default=30, gt=0)
    untrusted_retention_days: int = Field(default=7, gt=0)


class MqttConfig(BaseModel):
    """MQTT broker connection parameters and Home Assistant Auto-Discovery prefixes."""

    model_config = _MODEL_CONFIG

    host: str = Field(default="localhost", min_length=1)
    port: int = Field(default=1883, ge=1, le=65535)
    username: str | None = None
    password: str | None = None
    tls_enabled: bool = False
    ca_cert: Path | None = None
    tls_insecure: bool = False
    base_topic: str = "netpresence"
    discovery_prefix: str = "homeassistant"
    client_id: str = Field(default="netpresence-sentinel", min_length=1)
    keepalive_sec: int = Field(default=60, ge=5, le=3600)
    reconnect_initial_sec: float = Field(default=1.0, gt=0)
    reconnect_max_sec: float = Field(default=60.0, gt=0)
    commands_enabled: bool = True

    @field_validator("host")
    @classmethod
    def _validate_host(cls, value: str) -> str:
        return _validate_non_empty_str(value, "host")

    @field_validator("client_id")
    @classmethod
    def _validate_client_id(cls, value: str) -> str:
        return _validate_non_empty_str(value, "client_id")

    @field_validator("ca_cert", mode="before")
    @classmethod
    def _normalize_ca_cert(cls, value: object) -> object:
        # `Path("")` resolves to `Path(".")` (the current working directory), so blank YAML strings
        # must be normalized to `None` before Pydantic coerces them into `Path`.
        if isinstance(value, str):
            cleaned = value.strip()
            return cleaned or None
        return value

    @field_validator("base_topic")
    @classmethod
    def _validate_base_topic(cls, value: str) -> str:
        return _validate_mqtt_prefix(value, "base_topic")

    @field_validator("discovery_prefix")
    @classmethod
    def _validate_discovery_prefix(cls, value: str) -> str:
        return _validate_mqtt_prefix(value, "discovery_prefix")

    @model_validator(mode="after")
    def _validate_reconnect_bounds(self) -> Self:
        if self.reconnect_max_sec < self.reconnect_initial_sec:
            raise ValueError(
                "reconnect_max_sec must be greater than or equal to reconnect_initial_sec"
            )
        return self

    @model_validator(mode="after")
    def _validate_tls_settings(self) -> Self:
        # Parse the CA bundle at startup so missing files, unreadable permissions, or malformed PEM
        # content fail immediately rather than spinning in the MQTT reconnect loop. Using
        # `from None` prevents chained SSL/OS exceptions from quoting file contents into logs.
        if self.tls_enabled and self.ca_cert is not None:
            if not self.ca_cert.is_file():
                raise ValueError(f"mqtt.ca_cert does not exist or is not a file: {self.ca_cert}")
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.load_verify_locations(cafile=self.ca_cert)
            except ssl.SSLError as exc:
                raise ValueError(
                    f"mqtt.ca_cert does not contain a valid CA PEM certificate ({self.ca_cert}): "
                    f"{exc.reason or 'invalid format'}"
                ) from None
            except OSError as exc:
                raise ValueError(
                    f"Cannot read mqtt.ca_cert ({self.ca_cert}): {exc.strerror or exc}"
                ) from None
        return self


class TelegramConfig(BaseModel):
    """Out-of-band Telegram alert delivery settings.

    `CRITICAL` alerts are always delivered when enabled; `notify_event_types` opts additional event
    types into Telegram regardless of severity (for example `NEW_DEVICE`, which is `WARNING`).
    """

    model_config = _MODEL_CONFIG

    enabled: bool = False
    bot_token: str = ""
    chat_id: str = ""
    notify_event_types: tuple[SecurityEventType, ...] = ()

    @field_validator("chat_id", mode="before")
    @classmethod
    def _chat_id_as_text(cls, value: object) -> object:
        # Telegram's `getUpdates` returns numeric chat IDs and PyYAML parses unquoted numbers as
        # `int`. Exclude `bool` explicitly because `bool` subclasses `int` in Python.
        if isinstance(value, int) and not isinstance(value, bool):
            return str(value)
        return value

    @field_validator("notify_event_types")
    @classmethod
    def _dedupe_event_types(
        cls,
        value: tuple[SecurityEventType, ...],
    ) -> tuple[SecurityEventType, ...]:
        return tuple(dict.fromkeys(value))

    @model_validator(mode="after")
    def _validate_enabled_credentials(self) -> Self:
        if self.enabled:
            if not self.bot_token.strip():
                raise ValueError("telegram.bot_token is required when telegram.enabled=true")
            if not self.chat_id.strip():
                raise ValueError("telegram.chat_id is required when telegram.enabled=true")
        return self


class WebhookConfig(BaseModel):
    """Outbound HTTP webhook target for security alert delivery."""

    model_config = _MODEL_CONFIG

    name: str = Field(min_length=1)
    provider: WebhookProvider = "generic"
    url: str = Field(min_length=1)
    token: str = ""
    notify_event_types: tuple[SecurityEventType, ...] = ()

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        return _validate_non_empty_str(value, "name")

    @field_validator("url")
    @classmethod
    def _validate_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned.startswith(("http://", "https://")):
            raise ValueError("webhook.url must start with 'http://' or 'https://'")
        return cleaned

    @field_validator("notify_event_types")
    @classmethod
    def _dedupe_event_types(
        cls,
        value: tuple[SecurityEventType, ...],
    ) -> tuple[SecurityEventType, ...]:
        return tuple(dict.fromkeys(value))


class NotificationsConfig(BaseModel):
    """Notification routing, outbound webhooks, burst digest, and quiet-hours policies."""

    model_config = _MODEL_CONFIG

    quiet_hours: str | None = None
    timezone: str | None = None
    burst_digest_threshold: int = Field(default=3, ge=0, le=1000)
    burst_window_sec: float = Field(default=10.0, gt=0.0, le=300.0)
    webhooks: tuple[WebhookConfig, ...] = ()

    @field_validator("quiet_hours")
    @classmethod
    def _validate_quiet_hours(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        match = _QUIET_HOURS_RE.fullmatch(cleaned)
        if match is None:
            raise ValueError("notifications.quiet_hours must use 'HH:MM-HH:MM' 24-hour format")
        start = (int(match.group(1)), int(match.group(2)))
        end = (int(match.group(3)), int(match.group(4)))
        if start == end:
            raise ValueError("notifications.quiet_hours start and end times must differ")
        return cleaned

    @field_validator("timezone")
    @classmethod
    def _validate_timezone(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        try:
            ZoneInfo(cleaned)
        except ZoneInfoNotFoundError:
            raise ValueError(
                f"Unknown IANA timezone in notifications.timezone: {cleaned}"
            ) from None
        return cleaned

    @model_validator(mode="after")
    def _validate_unique_webhook_names(self) -> Self:
        seen: set[str] = set()
        for hook in self.webhooks:
            if hook.name in seen:
                raise ValueError(f"Duplicate webhook name in notifications.webhooks: {hook.name}")
            seen.add(hook.name)
        return self


class HttpConfig(BaseModel):
    """Optional local HTTP observability server, Prometheus metrics, and offline dashboard."""

    model_config = _MODEL_CONFIG

    enabled: bool = False
    host: str = Field(default="127.0.0.1", min_length=1)
    port: int = Field(default=8787, ge=1, le=65535)
    auth_token: str = ""

    @property
    def is_loopback(self) -> bool:
        """Return whether `host` binds strictly to a loopback address."""
        lowered = self.host.lower()
        if lowered in _LOOPBACK_HOSTS:
            return True
        try:
            return ipaddress.ip_address(lowered).is_loopback
        except ValueError:
            return False

    @field_validator("host")
    @classmethod
    def _validate_host(cls, value: str) -> str:
        return _validate_non_empty_str(value, "host")

    @model_validator(mode="after")
    def _require_token_outside_loopback(self) -> Self:
        # Refuse unauthenticated LAN exposure: binding outside loopback requires a bearer token so
        # operational inventory and mutation endpoints are never left open on the network.
        if self.enabled and not self.is_loopback and not self.auth_token.strip():
            raise ValueError(
                "http.auth_token is required when http.enabled=true and http.host is not loopback"
            )
        return self


class SecurityConfig(BaseModel):
    """Defensive LAN monitoring rules and IoT TCP port-drift audit parameters."""

    model_config = _MODEL_CONFIG

    detect_unknown_macs: bool = True
    port_drift_enabled: bool = True
    port_drift_interval_hours: int = Field(default=24, gt=0)
    iot_offline_alerts: bool = True
    alert_hold_sec: int = Field(default=300, ge=5, le=86_400)
    monitored_iot_ports: tuple[int, ...] = (22, 23, 80, 443, 554, 6668, 8080)
    arp_proxy_macs: tuple[str, ...] = ()
    authorized_dhcp_servers: tuple[str, ...] = ()
    authorized_ra_routers: tuple[str, ...] = ()

    @field_validator("arp_proxy_macs", "authorized_ra_routers")
    @classmethod
    def _normalize_mac_tuple(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(dict.fromkeys(normalize_mac(mac) for mac in value))

    @field_validator("authorized_dhcp_servers")
    @classmethod
    def _normalize_dhcp_servers(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(
            dict.fromkeys(
                _normalize_mac_or_ip(item, "security.authorized_dhcp_servers") for item in value
            )
        )

    @field_validator("monitored_iot_ports")
    @classmethod
    def _validate_ports(cls, value: tuple[int, ...]) -> tuple[int, ...]:
        return _validate_port_tuple(value, "monitored_iot_ports")


class DnsConfig(BaseModel):
    """Optional DNS correlation connector settings (AdGuard Home / Pi-hole)."""

    model_config = _MODEL_CONFIG

    enabled: bool = False
    provider: DnsProvider = "adguard"
    base_url: str = "http://192.168.1.2:3000"
    username: str | None = None
    password: str | None = None
    poll_interval_sec: int = Field(default=60, ge=5, le=3600)
    query_limit: int = Field(default=200, ge=10, le=2000)
    learning_period_hours: float = Field(default=24.0, ge=0.0)
    ignored_suffixes: tuple[str, ...] = (
        ".local",
        ".lan",
        ".home.arpa",
        ".in-addr.arpa",
        ".ip6.arpa",
    )
    suspicious_suffixes: tuple[str, ...] = (
        ".onion",
        ".bit",
        ".duckdns.org",
        ".ngrok-free.app",
        ".trycloudflare.com",
    )

    @field_validator("base_url")
    @classmethod
    def _validate_base_url(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        if not cleaned.startswith(("http://", "https://")):
            raise ValueError("dns.base_url must start with 'http://' or 'https://'")
        return cleaned

    @field_validator("ignored_suffixes", "suspicious_suffixes")
    @classmethod
    def _normalize_suffixes(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        normalized: list[str] = []
        for raw in value:
            cleaned = raw.strip().lower().rstrip(".")
            if not cleaned:
                continue
            normalized.append(cleaned if cleaned.startswith(".") else f".{cleaned}")
        return tuple(normalized)

    @model_validator(mode="after")
    def _validate_enabled_auth(self) -> Self:
        if self.enabled and self.username is not None and not self.username.strip():
            raise ValueError("dns.username cannot be empty when specified")
        return self


class AppConfig(BaseModel):
    """Validated root configuration model for NetPresence Sentinel."""

    model_config = _MODEL_CONFIG

    network: NetworkConfig = Field(default_factory=NetworkConfig)
    presence: PresenceConfig = Field(default_factory=PresenceConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    mqtt: MqttConfig = Field(default_factory=MqttConfig)
    telegram: TelegramConfig = Field(default_factory=TelegramConfig)
    notifications: NotificationsConfig = Field(default_factory=NotificationsConfig)
    http: HttpConfig = Field(default_factory=HttpConfig)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    dns: DnsConfig = Field(default_factory=DnsConfig)
    devices: list[DeviceConfig] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_unique_devices(self) -> Self:
        seen_macs: set[str] = set()
        seen_slugs: set[str] = set()
        for device in self.devices:
            if device.mac in seen_macs:
                raise ValueError(f"Duplicate MAC address in devices: {device.mac}")
            seen_macs.add(device.mac)
            if device.slug in seen_slugs:
                raise ValueError(f"Duplicate slug in devices: {device.slug}")
            seen_slugs.add(device.slug)
        return self

    @model_validator(mode="after")
    def _validate_static_ips(self) -> Self:
        # A mistyped `static_ip` would fail silently at runtime by leaving the device unprotected.
        # Require every static IP to lie inside `network.subnet` and belong to a single owner,
        # remaining consistent with `network.gateway_mac` when it matches the gateway address.
        subnet = ipaddress.IPv4Network(self.network.subnet)
        owners_v4: dict[str, str] = {}
        owners_v6: dict[str, str] = {}
        for device in self.devices:
            if device.static_ip is not None:
                if ipaddress.IPv4Address(device.static_ip) not in subnet:
                    raise ValueError(
                        f"static_ip {device.static_ip} for '{device.slug}' is not within "
                        f"network.subnet {self.network.subnet}"
                    )
                if device.static_ip in owners_v4:
                    raise ValueError(
                        f"static_ip {device.static_ip} is duplicated in "
                        f"'{owners_v4[device.static_ip]}' and '{device.slug}'"
                    )
                if (
                    device.static_ip == self.network.gateway_ip
                    and self.network.gateway_mac is not None
                    and device.mac != self.network.gateway_mac
                ):
                    raise ValueError(
                        f"static_ip {device.static_ip} for '{device.slug}' matches "
                        "network.gateway_ip, but its MAC does not match network.gateway_mac"
                    )
                owners_v4[device.static_ip] = device.slug
            if device.static_ipv6 is not None:
                if device.static_ipv6 in owners_v6:
                    raise ValueError(
                        f"static_ipv6 {device.static_ipv6} is duplicated in "
                        f"'{owners_v6[device.static_ipv6]}' and '{device.slug}'"
                    )
                owners_v6[device.static_ipv6] = device.slug
        return self

    @model_validator(mode="after")
    def _validate_device_grace_periods(self) -> Self:
        # Ensure per-device grace overrides also leave room for at least one active probe cycle.
        probe_interval = self.presence.probe_interval_sec
        for device in self.devices:
            if device.grace_period_sec is not None and device.grace_period_sec <= probe_interval:
                raise ValueError(
                    f"grace_period_sec for '{device.slug}' ({device.grace_period_sec}s) must be "
                    f"greater than presence.probe_interval_sec ({probe_interval}s)"
                )
        return self

    @model_validator(mode="after")
    def _validate_sweep_subnet_size(self) -> Self:
        if self.presence.sweep_enabled:
            hosts = ipaddress.IPv4Network(self.network.subnet).num_addresses - 2
            if hosts > MAX_SWEEP_HOSTS:
                raise ValueError(
                    f"network.subnet {self.network.subnet} has {hosts} hosts: soft sweep supports "
                    f"at most {MAX_SWEEP_HOSTS}. Use a smaller subnet or set "
                    "presence.sweep_enabled: false"
                )
        return self


def _describe_yaml_error(path: Path, exc: yaml.YAMLError) -> str:
    """Format a YAML syntax failure with line and column only, never quoting file contents.

    PyYAML's default exception string embeds a snippet of the offending line, which may contain a
    password or bot token. Extract only the parser reason and 0-indexed position marks instead.
    """
    if not isinstance(exc, yaml.MarkedYAMLError):
        return f"Invalid YAML in {path}"
    parts: list[str] = []
    if exc.context and exc.context_mark is not None:
        mark = exc.context_mark
        parts.append(f"{exc.context} (line {mark.line + 1}, column {mark.column + 1})")
    if exc.problem_mark is not None:
        mark = exc.problem_mark
        problem = exc.problem or "syntax error"
        parts.append(f"{problem} (line {mark.line + 1}, column {mark.column + 1})")
    return f"Invalid YAML in {path}: " + "; ".join(parts) if parts else f"Invalid YAML in {path}"


def load_config(path: Path) -> AppConfig:
    """Load and validate a YAML configuration file with fail-fast semantics."""
    if not path.is_file():
        raise FileNotFoundError(f"Configuration file not found: {path}")

    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        # `from None` suppresses the original PyYAML exception chain so raw line snippets that may
        # include secrets are never surfaced in tracebacks or service logs.
        raise ValueError(_describe_yaml_error(path, exc)) from None
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("Configuration YAML file must contain a mapping at the root")

    return AppConfig.model_validate(raw)
