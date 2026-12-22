"""Captura pasiva de paquetes ARP, DHCP y mDNS mediante Scapy en hilo dedicado."""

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

DEFAULT_BPF_FILTER = "arp or (udp and (port 67 or port 68 or port 5353))"
# Direcciones MAC que nunca identifican a un host real: nula (habitual en campos destino ARP) y
# broadcast L2.
_IGNORED_MACS = frozenset({"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"})
# Petición `ioctl` de Linux que devuelve la IPv4 de una interfaz y longitud útil de su nombre
# (`IFNAMSIZ` menos el terminador nulo).
_SIOCGIFADDR = 0x8915
_IFNAME_MAX_BYTES = 15


class SnifferBackendProtocol(Protocol):
    """Contrato estructural mínimo para el backend de captura en hilo dedicado."""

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
    """Obtiene la MAC de la interfaz de captura o `None` si no existe o no tiene MAC."""
    try:
        raw = get_if_hwaddr(interface)
    except Exception:
        # Según la plataforma y el tipo de interfaz, Scapy lanza OSError, ValueError o sus propias
        # excepciones. Sin MAC propia el sniffer simplemente no puede filtrar su propio tráfico.
        return None
    return _clean_mac(raw)


def _resolve_interface_ip(interface: str) -> str | None:
    """Obtiene la IPv4 actual de la interfaz o `None` si no existe o no tiene dirección."""
    # Se consulta al kernel en cada llamada porque la tabla de interfaces de Scapy se carga una sola
    # vez y no refleja un cambio de dirección posterior (p. ej. al renovar DHCP).
    request = struct.pack("256s", interface.encode()[:_IFNAME_MAX_BYTES])
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            reply = fcntl.ioctl(sock.fileno(), _SIOCGIFADDR, request)
        except OSError:
            return None
    # `struct ifreq`: 16 bytes de nombre y un `sockaddr_in` cuya dirección empieza en el byte 4.
    return _clean_ip(socket.inet_ntoa(reply[20:24]))


def _clean_ip(raw: object) -> str | None:
    """Devuelve la IPv4 unicast normalizada o `None` si no es una dirección de host válida.

    Descarta `0.0.0.0` (frecuente en ARP Probes RFC 5227 y DHCP DISCOVER), broadcast, multicast y
    loopback para no contaminar `last_ip` sin impedir que el evento acredite presencia por MAC.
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
    # Scapy expone los registros DNS como `list` en paquetes construidos en memoria y como cadena
    # enlazada de capas `DNSRR.payload` al diseccionar bytes capturados en red.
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
        # Solo los registros A (tipo 1, IPv4) asocian un nombre `<equipo>.local` a la dirección
        # del dispositivo que responde; PTR, SRV y TXT describen servicios, no el equipo.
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
    """Convierte un paquete Scapy (ARP, DHCP o mDNS) en un `NetworkEvent` inmutable."""
    timestamp = time.time() if now is None else now

    if packet.haslayer(ARP):
        arp = packet[ARP]
        frame_mac = _clean_mac(packet[Ether].src) if packet.haslayer(Ether) else None
        # La identidad del dispositivo es `hwsrc`: es lo que los demás equipos guardan en su caché
        # ARP y se conserva aunque un repetidor reescriba la trama. La MAC de la trama viaja aparte
        # para que SecurityMonitor pueda comparar ambas.
        mac = _clean_mac(arp.hwsrc) if arp.hwsrc else frame_mac
        if mac is None:
            return None
        ip = _clean_ip(arp.psrc)
        # Gratuitous ARP (RFC 5227): el remitente anuncia su propia IP fijando `psrc == pdst`.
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
        # Solo BOOTREQUEST (op=1): lo envía el propio cliente, así que demuestra que está en la
        # red. Un BOOTREPLY (op=2) lo envía el servidor DHCP; su MAC de origen es la del router y
        # no prueba que el cliente destinatario siga conectado.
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

        # Prioridad de dirección IP en DHCP: opción 50 (`requested_addr`, alta inicial), luego
        # `ciaddr` (renovaciones de concesión) y finalmente la IP de origen del paquete.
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
    """Productor pasivo que publica eventos de red en `event_queue` sin bloquear asyncio.

    Descarta los paquetes emitidos por la propia interfaz de captura (ARP del host, sondeos y
    barrido suave del prober): no aportan presencia de otros dispositivos y harían que el
    propio Sentinel apareciera como intruso o disparara ARP_STORM durante el barrido.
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
        """Indica si el hilo de captura BPF está activo (lo usa el heartbeat de salud)."""
        return self._backend is not None and self._backend.running

    def host_binding(self) -> tuple[str, str] | None:
        """Par `(ip, mac)` actual de la interfaz de captura, o `None` si le falta alguno.

        El propio host nunca aparece en `event_queue` porque su tráfico se descarta; este método
        permite a SecurityMonitor proteger también su dirección.
        """
        if self._interface_mac is None:
            return None
        ip = _resolve_interface_ip(self._config.interface)
        return (ip, self._interface_mac) if ip is not None else None

    async def start(self) -> None:
        """Inicia la captura pasiva con filtro BPF en un hilo dedicado."""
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

        # `AsyncSniffer` abre el socket BPF en su hilo secundario y activa `started_event` solo si
        # lo consigue. Sin `CAP_NET_RAW` o con una interfaz inexistente, el hilo termina sin
        # activarlo: la espera vence al cabo de `start_timeout_sec` y la causa queda en
        # `backend.exception`. Si vence sin excepción o `running` sigue falso, se limpia y falla.
        started = await asyncio.to_thread(started_event.wait, self._start_timeout_sec)
        if backend.exception is not None:
            self._backend = None
            raise RuntimeError(
                f"Error al iniciar captura BPF en {self._config.interface}: {backend.exception}"
            ) from backend.exception
        if not started or not backend.running:
            await self.stop()
            raise RuntimeError(
                f"La captura BPF en {self._config.interface} no quedó activa tras "
                f"{self._start_timeout_sec:.1f}s"
            )

        logger.info(
            "Captura pasiva BPF iniciada en interfaz %s (filtro=%r, MAC propia ignorada=%s)",
            self._config.interface,
            self._config.bpf_filter,
            self._interface_mac,
        )

    def _on_packet(self, packet: Any) -> None:
        """Callback ejecutado en el hilo de Scapy; encola de forma thread-safe en asyncio."""
        try:
            event = parse_packet(packet, monotonic_now=time.monotonic())
        except Exception:
            logger.debug("Error al parsear paquete capturado", exc_info=True)
            return

        if event is None or event.mac == self._interface_mac:
            return

        loop = self._loop
        if loop is not None and not loop.is_closed():
            # `asyncio.Queue` no es thread-safe; se delega el encolado al event loop y se ignora
            # `RuntimeError` si el bucle se cierra mientras llega una última trama en el apagado.
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(self._enqueue_event, event)

    def _enqueue_event(self, event: NetworkEvent) -> None:
        try:
            self._event_queue.put_nowait(event)
        except asyncio.QueueFull:
            logger.warning("event_queue llena; descartando evento de %s", event.mac)

    def _stop_backend_sync(self) -> None:
        backend = self._backend
        if backend is None:
            return
        if backend.running:
            with contextlib.suppress(Scapy_Exception):
                backend.stop(join=True)

    async def stop(self) -> None:
        """Detiene el hilo de captura de forma ordenada."""
        if self._backend is None:
            return
        await asyncio.to_thread(self._stop_backend_sync)
        self._backend = None
        logger.info("Captura pasiva BPF detenida")

    async def supervise(self, stop_event: asyncio.Event) -> None:
        """Vigila el hilo BPF y lo reinicia con backoff exponencial si cae la interfaz."""
        attempt = 0
        while not stop_event.is_set():
            if self._backend is None or not self._backend.running:
                delay = min(
                    self._reconnect_initial_sec * (2**attempt),
                    self._reconnect_max_sec,
                )
                logger.warning(
                    "Captura BPF en %s inactiva; reintentando en %.2fs",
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
                    logger.info("Captura BPF en %s restablecida", self._config.interface)
                except RuntimeError as exc:
                    attempt += 1
                    logger.warning("Reintento de captura BPF fallido: %s", exc)
                continue

            attempt = 0
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=self._supervise_interval_sec)
            except TimeoutError:
                continue
            return
