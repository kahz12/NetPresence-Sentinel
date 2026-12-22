"""Esquemas Pydantic v2 de configuración fail-fast para NetPresence Sentinel."""

import ipaddress
import re
import ssl
from pathlib import Path
from typing import Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from netpresence.models import (
    ConfiguredDeviceRole,
    DnsProvider,
    SecurityEventType,
    normalize_mac,
)

SLUG_REGEX = re.compile(r"^[a-z0-9_]+$")
# Límite superior del barrido ARP, equivalente a una subred /22. A la tasa por defecto (10
# solicitudes/s) recorrerla lleva casi dos minutos; con subredes mayores el barrido ocuparía buena
# parte de `sweep_interval_sec` y mantendría un goteo casi continuo de broadcast en la LAN.
MAX_SWEEP_HOSTS = 1024

# Configuración común de los esquemas Pydantic. `hide_input_in_errors` impide que `ValidationError`
# cite el valor rechazado (`input_value=...`), evitando que contraseñas o tokens de config.yaml
# terminen expuestos en journald o docker logs cuando falla la validación al arrancar.
_MODEL_CONFIG = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)


def _validate_non_empty_str(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} no puede estar vacío")
    return cleaned


def _validate_mqtt_prefix(value: str, field_name: str) -> str:
    # Se recortan barras externas para evitar niveles vacíos (`//`) al construir subtópicos y se
    # rechazan comodines MQTT, ya que estos prefijos se usan para publicar mensajes.
    cleaned = value.strip().strip("/")
    if not cleaned:
        raise ValueError(f"{field_name} no puede estar vacío")
    if "+" in cleaned or "#" in cleaned:
        raise ValueError(f"{field_name} no puede contener comodines MQTT ('+' o '#')")
    return cleaned


class DeviceConfig(BaseModel):
    """Definición de un dispositivo conocido en config.yaml."""

    model_config = _MODEL_CONFIG

    mac: str
    slug: str
    name: str = Field(min_length=1)
    role: ConfiguredDeviceRole = "person"
    grace_period_sec: int | None = Field(default=None, gt=0)
    static_ip: str | None = None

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

    @field_validator("slug")
    @classmethod
    def _validate_slug(cls, value: str) -> str:
        cleaned = value.strip()
        if not SLUG_REGEX.fullmatch(cleaned):
            raise ValueError(f"Slug inválido {value!r}: solo se permiten minúsculas, dígitos y '_'")
        return cleaned

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        return _validate_non_empty_str(value, "name")


class NetworkConfig(BaseModel):
    """Parámetros de red local y captura pasiva BPF."""

    model_config = _MODEL_CONFIG

    interface: str = Field(default="eth0", min_length=1)
    subnet: str = "192.168.1.0/24"
    gateway_ip: str = "192.168.1.1"
    gateway_mac: str | None = None
    bpf_filter: str = Field(
        default="arp or (udp and (port 67 or port 68 or port 5353))",
        min_length=1,
    )

    @field_validator("interface")
    @classmethod
    def _validate_interface(cls, value: str) -> str:
        return _validate_non_empty_str(value, "interface")

    @field_validator("subnet")
    @classmethod
    def _validate_subnet(cls, value: str) -> str:
        # `strict=False` normaliza direcciones con bits de host activos (p. ej. 192.168.1.7/24)
        # a la dirección de red canónica (192.168.1.0/24).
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
                f"network.gateway_ip {self.gateway_ip} no pertenece a network.subnet {self.subnet}"
            )
        return self


class PresenceConfig(BaseModel):
    """Umbrales de histéresis y sondeo activo para la FSM de presencia."""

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
        # Garantiza al menos un ciclo de sondeo activo durante GRACE antes de declarar AWAY.
        if self.probe_interval_sec >= self.default_grace_period_sec:
            raise ValueError("probe_interval_sec debe ser menor que default_grace_period_sec")
        if self.probe_interval_sec >= self.iot_grace_period_sec:
            raise ValueError("probe_interval_sec debe ser menor que iot_grace_period_sec")
        return self


class StorageConfig(BaseModel):
    """Ubicación y política de retención de la base de datos SQLite en modo WAL."""

    model_config = _MODEL_CONFIG

    db_path: Path = Path("data/netpresence.db")
    retention_days: int = Field(default=30, gt=0)
    untrusted_retention_days: int = Field(default=7, gt=0)


class MqttConfig(BaseModel):
    """Conexión MQTT y prefijos de Home Assistant Auto-Discovery."""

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
        # `Path("")` equivale a `Path(".")` (el directorio actual), así que una cadena vacía en
        # YAML debe convertirse en `None` antes de que Pydantic la transforme en `Path`.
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
            raise ValueError("reconnect_max_sec debe ser mayor o igual que reconnect_initial_sec")
        return self

    @model_validator(mode="after")
    def _validate_tls_settings(self) -> Self:
        # Valida el PEM al arrancar para fallar de inmediato ante rutas ausentes, permisos de
        # lectura insuficientes o archivos corruptos en vez de entrar en bucle de reconexión.
        # `from None` impide que la cadena de excepciones cite contenido del archivo en los logs.
        if self.tls_enabled and self.ca_cert is not None:
            if not self.ca_cert.is_file():
                raise ValueError(f"mqtt.ca_cert no existe o no es un archivo: {self.ca_cert}")
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.load_verify_locations(cafile=self.ca_cert)
            except ssl.SSLError as exc:
                raise ValueError(
                    f"mqtt.ca_cert no contiene un certificado CA PEM válido ({self.ca_cert}): "
                    f"{exc.reason or 'formato inválido'}"
                ) from None
            except OSError as exc:
                raise ValueError(
                    f"No se puede leer mqtt.ca_cert ({self.ca_cert}): {exc.strerror or exc}"
                ) from None
        return self


class TelegramConfig(BaseModel):
    """Configuración del canal de alertas out-of-band vía Telegram.

    Las alertas `CRITICAL` se envían siempre; `notify_event_types` añade tipos de alerta que
    también se envían sea cual sea su severidad (p. ej. `NEW_DEVICE`, que es `WARNING`).
    """

    model_config = _MODEL_CONFIG

    enabled: bool = False
    bot_token: str = ""
    chat_id: str = ""
    notify_event_types: tuple[SecurityEventType, ...] = ()

    @field_validator("chat_id", mode="before")
    @classmethod
    def _chat_id_as_text(cls, value: object) -> object:
        # `getUpdates` devuelve el chat_id como número y PyYAML lo parsea como `int` si se omite
        # entrecomillarlo. Se excluye `bool` explícitamente porque hereda de `int` en Python.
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
                raise ValueError("telegram.bot_token es obligatorio cuando telegram.enabled=true")
            if not self.chat_id.strip():
                raise ValueError("telegram.chat_id es obligatorio cuando telegram.enabled=true")
        return self


class SecurityConfig(BaseModel):
    """Reglas de vigilancia defensiva y detección de deriva de puertos en IoT."""

    model_config = _MODEL_CONFIG

    detect_unknown_macs: bool = True
    port_drift_enabled: bool = True
    port_drift_interval_hours: int = Field(default=24, gt=0)
    iot_offline_alerts: bool = True
    alert_hold_sec: int = Field(default=300, ge=5, le=86_400)
    monitored_iot_ports: tuple[int, ...] = (22, 23, 80, 443, 554, 6668, 8080)
    arp_proxy_macs: tuple[str, ...] = ()

    @field_validator("arp_proxy_macs")
    @classmethod
    def _normalize_arp_proxy_macs(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(dict.fromkeys(normalize_mac(mac) for mac in value))

    @field_validator("monitored_iot_ports")
    @classmethod
    def _validate_ports(cls, value: tuple[int, ...]) -> tuple[int, ...]:
        for port in value:
            if not (1 <= port <= 65535):
                raise ValueError(f"Puerto inválido en monitored_iot_ports: {port}")
        return value


class DnsConfig(BaseModel):
    """Configuración del conector opcional de correlación DNS (AdGuard Home / Pi-hole)."""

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
            raise ValueError("dns.base_url debe iniciar con 'http://' o 'https://'")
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
            raise ValueError("dns.username no puede estar vacío si se especifica")
        return self


class AppConfig(BaseModel):
    """Configuración raíz validada de NetPresence Sentinel."""

    model_config = _MODEL_CONFIG

    network: NetworkConfig = Field(default_factory=NetworkConfig)
    presence: PresenceConfig = Field(default_factory=PresenceConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    mqtt: MqttConfig = Field(default_factory=MqttConfig)
    telegram: TelegramConfig = Field(default_factory=TelegramConfig)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    dns: DnsConfig = Field(default_factory=DnsConfig)
    devices: list[DeviceConfig] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_unique_devices(self) -> Self:
        seen_macs: set[str] = set()
        seen_slugs: set[str] = set()
        for device in self.devices:
            if device.mac in seen_macs:
                raise ValueError(f"Dirección MAC duplicada en devices: {device.mac}")
            seen_macs.add(device.mac)
            if device.slug in seen_slugs:
                raise ValueError(f"Slug duplicado en devices: {device.slug}")
            seen_slugs.add(device.slug)
        return self

    @model_validator(mode="after")
    def _validate_static_ips(self) -> Self:
        # Una IP fija mal escrita no produciría ningún síntoma: el dispositivo quedaría sin
        # protección en silencio. Por eso se exige que pertenezca a la subred y que cada IP tenga
        # un único dueño, incluido el gateway.
        subnet = ipaddress.IPv4Network(self.network.subnet)
        owners: dict[str, str] = {}
        for device in self.devices:
            if device.static_ip is None:
                continue
            if ipaddress.IPv4Address(device.static_ip) not in subnet:
                raise ValueError(
                    f"static_ip {device.static_ip} de '{device.slug}' no pertenece a "
                    f"network.subnet {self.network.subnet}"
                )
            if device.static_ip in owners:
                raise ValueError(
                    f"static_ip {device.static_ip} repetida en '{owners[device.static_ip]}' y "
                    f"'{device.slug}'"
                )
            if (
                device.static_ip == self.network.gateway_ip
                and self.network.gateway_mac is not None
                and device.mac != self.network.gateway_mac
            ):
                raise ValueError(
                    f"static_ip {device.static_ip} de '{device.slug}' es network.gateway_ip, pero "
                    "su MAC no coincide con network.gateway_mac"
                )
            owners[device.static_ip] = device.slug
        return self

    @model_validator(mode="after")
    def _validate_device_grace_periods(self) -> Self:
        # Garantiza al menos un ciclo de sondeo activo en GRACE también para overrides por equipo.
        probe_interval = self.presence.probe_interval_sec
        for device in self.devices:
            if device.grace_period_sec is not None and device.grace_period_sec <= probe_interval:
                raise ValueError(
                    f"grace_period_sec de '{device.slug}' ({device.grace_period_sec}s) debe ser "
                    f"mayor que presence.probe_interval_sec ({probe_interval}s)"
                )
        return self

    @model_validator(mode="after")
    def _validate_sweep_subnet_size(self) -> Self:
        if self.presence.sweep_enabled:
            hosts = ipaddress.IPv4Network(self.network.subnet).num_addresses - 2
            if hosts > MAX_SWEEP_HOSTS:
                raise ValueError(
                    f"network.subnet {self.network.subnet} tiene {hosts} hosts: el barrido suave "
                    f"admite como máximo {MAX_SWEEP_HOSTS}. Usa una subred más pequeña o "
                    "presence.sweep_enabled: false"
                )
        return self


def _describe_yaml_error(path: Path, exc: yaml.YAMLError) -> str:
    """Formatea un fallo de sintaxis YAML indicando solo línea y columna, sin citar el archivo.

    El mensaje estándar de PyYAML incluye un fragmento de la línea afectada. Aquí solo se usan el
    motivo sintáctico y las marcas de posición (que PyYAML indexa desde 0).
    """
    if not isinstance(exc, yaml.MarkedYAMLError):
        return f"YAML inválido en {path}"
    parts: list[str] = []
    if exc.context and exc.context_mark is not None:
        mark = exc.context_mark
        parts.append(f"{exc.context} (línea {mark.line + 1}, columna {mark.column + 1})")
    if exc.problem_mark is not None:
        mark = exc.problem_mark
        problem = exc.problem or "error de sintaxis"
        parts.append(f"{problem} (línea {mark.line + 1}, columna {mark.column + 1})")
    return f"YAML inválido en {path}: " + "; ".join(parts) if parts else f"YAML inválido en {path}"


def load_config(path: Path) -> AppConfig:
    """Carga y valida un archivo YAML de configuración de forma fail-fast."""
    if not path.is_file():
        raise FileNotFoundError(f"Archivo de configuración no encontrado: {path}")

    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        # `from None` suprime la cadena de excepciones: la excepción original de PyYAML cita el
        # fragmento textual de la línea inválida, que puede incluir una contraseña o token.
        raise ValueError(_describe_yaml_error(path, exc)) from None
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("El archivo YAML de configuración debe contener un mapeo en la raíz")

    return AppConfig.model_validate(raw)
