"""Contratos de datos inmutables del dominio de NetPresence Sentinel."""

import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Literal

EventSource = Literal["arp", "dhcp", "mdns", "probe"]
# `ConfiguredDeviceRole` restringe los roles admisibles en config.yaml. `DeviceRole` añade
# `untrusted`, asignado exclusivamente en tiempo de ejecución a MACs desconocidas o retiradas.
ConfiguredDeviceRole = Literal["person", "iot", "infra"]
DeviceRole = Literal["person", "iot", "infra", "untrusted"]
AlertSeverity = Literal["INFO", "WARNING", "CRITICAL"]
DnsProvider = Literal["adguard", "pihole", "pihole_v5"]
SecurityEventType = Literal[
    "NEW_DEVICE",
    "IP_SPOOF",
    "ARP_MAC_MISMATCH",
    "IOT_OFFLINE",
    "PORT_DRIFT",
    "ARP_STORM",
    "DNS_ANOMALY",
]

MAC_REGEX = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
_LOCAL_ADMIN_HEX_NIBBLES = frozenset({"2", "6", "a", "e"})


def normalize_mac(mac: str) -> str:
    """Normaliza una dirección MAC al formato canónico en minúsculas `aa:bb:cc:dd:ee:ff`."""
    normalized = mac.strip().replace("-", ":").lower()
    if not MAC_REGEX.fullmatch(normalized):
        raise ValueError(f"Dirección MAC inválida: {mac!r}")
    return normalized


def is_randomized_mac(mac: str) -> bool:
    """Indica si la MAC es aleatoria (privada), como las que usan Android, iOS y Windows.

    Estas MACs tienen activo el bit Locally Administered (0x02 del primer octeto) e inactivo el bit
    multicast (0x01), así que el segundo dígito hexadecimal es 2, 6, a o e. No tienen fabricante
    registrado y suelen ser estables por red Wi-Fi, pero distintas entre redes.
    """
    normalized = normalize_mac(mac)
    return normalized[1] in _LOCAL_ADMIN_HEX_NIBBLES


class PresenceState(StrEnum):
    """Estados de presencia de un dispositivo en la máquina de estados finitos.

    `HOME` indica actividad reciente; `GRACE` actúa como amortiguador silencioso ante el ahorro de
    energía Wi-Fi mientras se sondea por unicast sin cambiar el estado expuesto a Home Assistant;
    `AWAY` confirma la ausencia una vez agotada la ventana de gracia sin respuesta.
    """

    HOME = "HOME"
    GRACE = "GRACE"
    AWAY = "AWAY"


@dataclass(frozen=True, slots=True)
class NetworkEvent:
    """Evento de red inmutable emitido por el sniffer o el prober hacia event_queue.

    `mac` identifica al dispositivo. En ARP es la MAC que declara el propio mensaje (`hwsrc`), y
    `frame_mac` conserva la de origen de la trama Ethernet que lo transportó.
    """

    timestamp: float
    mac: str
    ip: str | None = None
    source: EventSource = "arp"
    hostname: str | None = None
    is_gratuitous_arp: bool = False
    frame_mac: str | None = None
    monotonic_ts: float | None = None

    def __post_init__(self) -> None:
        # En dataclasses congeladas (`frozen=True`), `object.__setattr__` permite canonicalizar
        # campos al construir la instancia sin perder inmutabilidad entre hilos y corrutinas.
        object.__setattr__(self, "mac", normalize_mac(self.mac))
        if self.frame_mac is not None:
            object.__setattr__(self, "frame_mac", normalize_mac(self.frame_mac))

    @property
    def arp_mac_mismatch(self) -> bool:
        """Indica si un ARP declara una MAC distinta de la que envió la trama.

        Una pila de red normal escribe la misma en ambos sitios. Difieren en paquetes construidos a
        mano y en algunos repetidores Wi-Fi que reescriben solo la cabecera Ethernet.
        """
        return self.source == "arp" and self.frame_mac is not None and self.frame_mac != self.mac

    def is_forged_arp(self, arp_proxy_macs: frozenset[str] = frozenset()) -> bool:
        """Indica si el ARP tiene MAC incoherente y su emisor L2 no es un proxy autorizado."""
        return self.arp_mac_mismatch and self.frame_mac not in arp_proxy_macs


@dataclass(frozen=True, slots=True)
class SecurityAlert:
    """Alerta de seguridad inmutable emitida por SecurityMonitor."""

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
    """Transición de estado emitida por StateEngine al cambiar la presencia."""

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
    """Resumen inmutable de métricas de presencia publicado en `metrics/summary`.

    Contabiliza como conectados tanto los dispositivos en `HOME` como en `GRACE` para evitar
    oscilaciones artificiales en Home Assistant durante ciclos transitorios de ahorro de energía.
    """

    online_total: int = 0
    persons_home: int = 0
    iot_online: int = 0
    infra_online: int = 0
    untrusted_online: int = 0

    def to_dict(self) -> dict[str, int]:
        """Convierte las métricas a un diccionario serializable como JSON."""
        return {
            "online_total": self.online_total,
            "persons_home": self.persons_home,
            "iot_online": self.iot_online,
            "infra_online": self.infra_online,
            "untrusted_online": self.untrusted_online,
        }


@dataclass(frozen=True, slots=True)
class DeviceRecord:
    """Instantánea inmutable de un dispositivo persistido en SQLite."""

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

    def __post_init__(self) -> None:
        object.__setattr__(self, "mac", normalize_mac(self.mac))


@dataclass(frozen=True, slots=True)
class GraceTarget:
    """Objetivo en ventana GRACE elegible para sondeo activo unicast."""

    mac: str
    ip: str
    slug: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "mac", normalize_mac(self.mac))


@dataclass(frozen=True, slots=True)
class IotScanTarget:
    """Dispositivo IoT en línea (HOME o GRACE) con IP conocida.

    El escaneo de port drift solo usa los que están en HOME; la correlación DNS usa ambos.
    """

    mac: str
    ip: str
    slug: str
    state: PresenceState = PresenceState.HOME

    def __post_init__(self) -> None:
        object.__setattr__(self, "mac", normalize_mac(self.mac))


@dataclass(frozen=True, slots=True)
class DnsQueryEntry:
    """Consulta DNS inmutable obtenida desde AdGuard Home o Pi-hole."""

    timestamp: float
    client_ip: str
    domain: str
    query_type: str = "A"
    blocked: bool = False
