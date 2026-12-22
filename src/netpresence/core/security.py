"""Reglas defensivas Capa 2/3: MACs desconocidas, suplantación de IP, ARP anómalo y port drift."""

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
from netpresence.bridge.notifier import TelegramNotifier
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

DEFAULT_IOT_PORTS: tuple[int, ...] = (22, 23, 80, 443, 554, 6668, 8080)
_HEX_CHARS = frozenset("0123456789abcdef")

PortScanner = Callable[[str, Sequence[int]], Awaitable[set[int]]]
IotTargetsProvider = Callable[[], Sequence[IotScanTarget]]
HostBindingProvider = Callable[[], tuple[str, str] | None]


@dataclass(slots=True)
class _IpOwner:
    """MAC que usa una IP: declarada en config.yaml (`static`) o aprendida del tráfico ARP."""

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
    """Detecta etiquetas DNS características de túneles de exfiltración o dominios DGA.

    Heurística calibrada para minimizar falsos positivos en nombres legítimos de nube y CDN:
    - Más de 50 octetos se acerca al límite RFC 1035 (63 octetos) típico de payloads codificados.
    - Exigir longitud >= 24, ausencia de guiones y al menos 20 % de dígitos descarta nombres
      descriptivos largos, instancias `ec2-...` con guiones y prefijos breves de CloudFront.
    - En cadenas hexadecimales (alfabeto de 16 símbolos, máximo teórico 4.0 bits/carácter) basta
      una entropía de Shannon >= 3.5; para etiquetas alfanuméricas generales se exige >= 4.0.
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
    """Clasifica un dominio DNS como sospechoso (sufijo, longitud o entropía DGA/túnel)."""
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

    # Se excluye el TLD (`labels[-1]`) al evaluar entropía para inspeccionar solo subdominios.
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


async def _check_tcp_port(ip: str, port: int, *, connect_timeout_sec: float) -> bool:
    """Intenta abrir una conexión TCP asíncrona y cierra inmediatamente si responde."""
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
    """Escáner TCP asíncrono de baja prioridad y rate-limited para auditoría de port drift."""
    open_ports: set[int] = set()
    total = len(ports)
    for index, port in enumerate(ports):
        if await _check_tcp_port(ip, port, connect_timeout_sec=connect_timeout_sec):
            open_ports.add(port)
        if inter_port_delay_sec > 0 and index < total - 1:
            await asyncio.sleep(inter_port_delay_sec)
    return open_ports


class SecurityMonitor:
    """Evalúa eventos de red y auditorías periódicas de puertos para emitir SecurityAlert."""

    def __init__(
        self,
        config: AppConfig,
        *,
        repository: DeviceRepository | None = None,
        mqtt_bridge: MqttBridge | None = None,
        notifier: TelegramNotifier | None = None,
        port_scanner: PortScanner | None = None,
        iot_targets_provider: IotTargetsProvider | None = None,
        host_binding_provider: HostBindingProvider | None = None,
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

        # Dueño de cada IP. Las entradas fijas (gateway y `static_ip`) son permanentes. Las
        # aprendidas se limitan a `network.subnet`, lo que acota la tabla, y caducan tras
        # `ip_conflict_window_sec` sin actividad para admitir los cambios de dirección por DHCP.
        self._ip_owners: dict[str, _IpOwner] = {
            device.static_ip: _IpOwner(mac=device.mac, static=True)
            for device in config.devices
            if device.static_ip is not None
        }
        self._owner_names: dict[str, str] = {device.mac: device.slug for device in config.devices}
        if config.network.gateway_mac is not None:
            self._ip_owners[config.network.gateway_ip] = _IpOwner(
                mac=config.network.gateway_mac,
                static=True,
            )
            self._owner_names.setdefault(config.network.gateway_mac, "gateway")
        self._subnet = ipaddress.IPv4Network(config.network.subnet)
        self._arp_proxy_macs = frozenset(config.security.arp_proxy_macs)

        self._last_alert_at: dict[tuple[str, str], float] = {}
        self._arp_timestamps: dict[str, deque[float]] = {}
        self._last_port_scan_at: dict[str, float] = {}
        # Líneas base en memoria utilizadas cuando SecurityMonitor opera sin DeviceRepository
        # (p. ej. en pruebas aisladas), replicando la semántica acumulativa de SQLite.
        self._memory_baselines: dict[str, set[int]] = {}
        self._memory_dns_baselines: dict[str, tuple[float, set[str]]] = {}

    def set_iot_targets_provider(self, provider: IotTargetsProvider) -> None:
        """Asocia el proveedor de dispositivos IoT en línea para el escaneo programado."""
        self._iot_targets_provider = provider

    def set_host_binding_provider(self, provider: HostBindingProvider) -> None:
        """Asocia el proveedor de la IP y la MAC del propio host, que el sniffer no reporta."""
        self._host_binding_provider = provider

    async def initialize(self) -> None:
        """Hidrata MACs conocidas y timestamps de escaneos IoT previos desde SQLite."""
        if self._repository is None:
            return
        records = await self._repository.list_devices()
        for record in records:
            self._known_macs.add(record.mac)
        self._last_port_scan_at.update(await self._repository.list_iot_last_scans())

    def _resolve_event_mono(self, event: NetworkEvent) -> float:
        """Devuelve la marca monotónica del evento para ventanas en memoria inmunes a NTP.

        En ejecución real los productores informan `event.monotonic_ts` (`time.monotonic`). Cuando
        se inyectan eventos sin esa marca (p. ej. en pruebas con reloj virtual), se usa el reloj
        monotónico configurado o `event.timestamp` para mantener una línea temporal coherente.
        """
        if event.monotonic_ts is not None:
            return event.monotonic_ts
        if self._monotonic is not time.monotonic:
            return self._monotonic()
        return event.timestamp

    def _cooldown_ready(self, event_type: str, mac: str, now: float) -> bool:
        key = (event_type, mac)
        last = self._last_alert_at.get(key)
        if last is not None and (now - last) < self._alert_cooldown_sec:
            return False
        self._last_alert_at[key] = now
        return True

    def prune_stale_state(self, now: float) -> None:
        """Limpia ventanas, cooldowns y dueños de IP expirados para mantener RAM acotada 24/7."""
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

    def refresh_host_binding(self, now: float) -> None:
        """Registra al propio host como dueño activo de su IP actual.

        Sentinel conoce su dirección de primera mano, de modo que sustituye a cualquier dueño
        aprendido de la red. Solo prevalece una IP fija declarada en config.yaml.
        """
        binding = self._host_binding_provider() if self._host_binding_provider else None
        if binding is None:
            return
        ip, mac = binding
        self._owner_names.setdefault(mac, "sentinel")
        owner = self._ip_owners.get(ip)
        if owner is None or not owner.static:
            self._ip_owners[ip] = _IpOwner(mac=mac, last_seen=now)

    def forget_macs(self, macs: Iterable[str]) -> None:
        """Olvida MACs expulsadas por StateEngine: si reaparecen, vuelven a emitir NEW_DEVICE."""
        self._known_macs.difference_update(macs)

    async def _dispatch_alert(self, alert: SecurityAlert) -> None:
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
            # El notificador decide si va a Telegram (CRITICAL o telegram.notify_event_types).
            # Envío en segundo plano: un Telegram lento no debe congelar la FSM de presencia.
            self._notifier.enqueue_alert(alert)

        logger.warning(
            "Alerta de seguridad [%s] %s (mac=%s, ip=%s, details=%s)",
            alert.severity,
            alert.event_type,
            alert.mac,
            alert.ip,
            alert.details,
        )

    async def clear_expired_alert(self, now: float | None = None) -> bool:
        """Devuelve el sensor de problema a `OFF` si pasó `alert_hold_sec` sin alertas nuevas."""
        if self._alert_raised_at is None or self._mqtt_bridge is None:
            return False
        current = self._monotonic() if now is None else now
        if (current - self._alert_raised_at) < self._config.security.alert_hold_sec:
            return False
        await self._mqtt_bridge.clear_alert()
        self._alert_raised_at = None
        logger.info(
            "Sensor de alerta de seguridad restablecido a OFF tras %ds sin alertas nuevas",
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
        """Emite ARP_MAC_MISMATCH si la MAC declarada en el ARP no es la que envió la trama."""
        if event.frame_mac is None or not self._is_forged_frame(event):
            return None
        # El cooldown se aplica al emisor de la trama: un repetidor que aún no figura en
        # `arp_proxy_macs` da un aviso por minuto en total y no uno por cada cliente.
        if not self._cooldown_ready("ARP_MAC_MISMATCH", event.frame_mac, event_mono):
            return None
        return SecurityAlert(
            severity="WARNING",
            event_type="ARP_MAC_MISMATCH",
            mac=event.mac,
            ip=event.ip,
            details={
                "arp_mac": event.mac,
                "frame_mac": event.frame_mac,
                "frame_vendor": lookup_vendor(event.frame_mac),
                "is_gratuitous_arp": event.is_gratuitous_arp,
            },
            timestamp=event.timestamp,
        )

    def _check_ip_owner(
        self,
        event: NetworkEvent,
        *,
        event_mono: float,
    ) -> SecurityAlert | None:
        """Emite IP_SPOOF si un ARP reclama una IP que pertenece a otra MAC, y aprende dueños.

        Hay dos casos: una IP fija declarada en config.yaml, que nunca cambia de dueño (CRITICAL),
        y una IP aprendida cuyo dueño estaba activo hace menos de `ip_conflict_window_sec`
        (WARNING: es un conflicto de direcciones o una suplantación). Si el dueño aprendido lleva
        más tiempo callado, se asume una reasignación de DHCP y la IP cambia de manos en silencio.
        """
        if event.ip is None:
            return None
        owner = self._ip_owners.get(event.ip)
        forged = self._is_forged_frame(event)
        if owner is not None and owner.mac == event.mac:
            if not forged:
                owner.last_seen = max(owner.last_seen, event_mono)
            return None

        # Solo el ARP reclama una IP ante la red. Un DHCP REQUEST lleva la dirección que el cliente
        # solicita, a menudo la última que tuvo, y el servidor puede negársela.
        if event.source != "arp" or event.mac in self._arp_proxy_macs:
            return None

        if owner is None or (
            not owner.static and (event_mono - owner.last_seen) >= self._ip_conflict_window_sec
        ):
            if not forged and ipaddress.IPv4Address(event.ip) in self._subnet:
                self._ip_owners[event.ip] = _IpOwner(mac=event.mac, last_seen=event_mono)
            return None

        # La clave incluye la IP: un ataque de intermediario reclama con la misma MAC la dirección
        # de sus dos víctimas y ambas deben alertar.
        if not self._cooldown_ready("IP_SPOOF", f"{event.mac}:{event.ip}", event_mono):
            return None
        return SecurityAlert(
            severity="CRITICAL" if owner.static else "WARNING",
            event_type="IP_SPOOF",
            mac=event.mac,
            ip=event.ip,
            details={
                "owner": self._owner_names.get(owner.mac),
                "expected_mac": owner.mac,
                "spoofed_mac": event.mac,
                "reason": "static_ip" if owner.static else "live_conflict",
                "is_gratuitous_arp": event.is_gratuitous_arp,
            },
            timestamp=event.timestamp,
        )

    async def inspect_event(
        self,
        event: NetworkEvent,
        *,
        persist_new_device: bool = True,
    ) -> list[SecurityAlert]:
        """Inspecciona un evento de red para detectar intrusos, spoofing y tormentas ARP."""
        event_mono = self._resolve_event_mono(event)
        alerts: list[SecurityAlert] = [
            alert
            for alert in (
                self._check_arp_mac_mismatch(event, event_mono=event_mono),
                self._check_ip_owner(event, event_mono=event_mono),
            )
            if alert is not None
        ]

        forged = self._is_forged_frame(event)
        # En tramas ARP falsificadas (`hwsrc != Ether.src` fuera de `arp_proxy_macs`), la identidad
        # real en la red física es `frame_mac` y `psrc` no es fiable: evaluar NEW_DEVICE y ARP_STORM
        # sobre `sender_mac` impide evadir ambas reglas rotando `hwsrc` falsos.
        sender_mac = event.frame_mac if (forged and event.frame_mac is not None) else event.mac
        sender_ip = None if forged else event.ip

        # Dispositivos desconocidos: la primera vez que aparece una MAC que no está en config.yaml
        # ni en SQLite se registra como `untrusted` y se emite NEW_DEVICE una única vez, salvo que
        # StateEngine la expulse por antigüedad (`forget_macs`) y reaparezca. La caché
        # `_known_macs` evita consultar SQLite en cada paquete de dispositivos ya vistos.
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
                        last_ip=sender_ip,
                        hostname=None if forged else event.hostname,
                        is_randomized=randomized,
                        state=PresenceState.AWAY if forged else PresenceState.HOME,
                    )
                details: dict[str, object] = {
                    "is_randomized_mac": randomized,
                    "vendor": vendor,
                    "source": event.source,
                    "hostname": None if forged else event.hostname,
                }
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

        # ARP_STORM: ventana deslizante de marcas de tiempo por MAC. Superar el umbral dentro de la
        # ventana suele indicar un escaneo de la red o un equipo averiado. Solo cuenta el ARP
        # capturado: las respuestas al barrido suave son tráfico provocado por el propio demonio.
        if event.source == "arp":
            # `run` ya poda este mapa cada `housekeeping_interval_sec`; el umbral lo acota también
            # si entre dos pasadas aparece una ráfaga de MACs distintas (p. ej. un flood ARP).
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
        """Emite IOT_OFFLINE (WARNING) cuando un dispositivo `iot` agota su gracia y pasa a AWAY."""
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
        """Compara puertos abiertos de un dispositivo IoT frente a su línea base en SQLite."""
        normalized_mac = normalize_mac(mac)
        now = self._clock()
        open_ports = await self._port_scanner(ip, self._config.security.monitored_iot_ports)

        if self._repository is not None:
            has_baseline, baseline_ports, _last_scan = await self._repository.get_iot_port_baseline(
                normalized_mac
            )
            await self._repository.save_iot_port_baseline(normalized_mac, open_ports, now)
        else:
            has_baseline = normalized_mac in self._memory_baselines
            baseline_ports = set(self._memory_baselines.get(normalized_mac, set()))
            self._memory_baselines[normalized_mac] = baseline_ports | open_ports

        self._last_port_scan_at[normalized_mac] = now

        if not has_baseline:
            logger.info(
                "Línea base de puertos IoT creada para %s (%s): %s",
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
        """Escanea con concurrencia acotada los dispositivos IoT en línea cuyo intervalo venció."""
        if not self._config.security.port_drift_enabled or self._iot_targets_provider is None:
            return []

        now = self._clock()
        interval_sec = self._config.security.port_drift_interval_hours * 3600.0
        due_targets = [
            target
            for target in self._iot_targets_provider()
            # Solo dispositivos activos (HOME): uno en GRACE puede estar dormido y produciría una
            # línea base vacía que luego dispararía PORT_DRIFT falsos. Se escanea al volver.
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
        """Correlaciona logs DNS con dispositivos IoT activos y detecta dominios anómalos."""
        if self._iot_targets_provider is None or not queries:
            return []

        ip_to_iot = {target.ip: target for target in self._iot_targets_provider()}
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
            # Los dominios de cada dispositivo IoT se separan en dos grupos con trato distinto:
            # - Los dominios intrínsecamente sospechosos (túnel, sufijo de riesgo o DGA) emiten
            #   CRITICAL de inmediato incluso durante el aprendizaje y se excluyen de
            #   `benign_entries` para no contaminar nunca la línea base.
            # - Los dominios benignos alimentan la línea base durante `learning_period_hours`;
            #   pasada esa ventana, todos los dominios inéditos de un mismo lote se incorporan al
            #   conjunto conocido y se agrupan en un único WARNING (`new_domain`) protegido por
            #   cooldown por dispositivo, evitando ráfagas de rearmes MQTT ante CDNs rotativos.
            benign_entries: list[DnsQueryEntry] = []
            for entry in device_entries:
                suspicious_reason = classify_suspicious_domain(entry.domain, suspicious_suffixes)
                if suspicious_reason is not None:
                    cooldown_key = f"{target.mac}:{entry.domain}"
                    if self._cooldown_ready("DNS_ANOMALY", cooldown_key, entry.timestamp):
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
                new_domain_entries[-1].timestamp,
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
        """Ejecuta mantenimiento periódico y el escaneo diario de port drift hasta `stop_event`."""
        port_drift_enabled = self._config.security.port_drift_enabled
        if port_drift_enabled:
            logger.info(
                "Planificador de port drift IoT iniciado (intervalo=%dh)",
                self._config.security.port_drift_interval_hours,
            )
        else:
            logger.info("Escaneo de port drift IoT deshabilitado por configuración")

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
                        logger.warning("Error durante el escaneo de port drift IoT: %s", exc)
                    scan_task = None
                # Cadencia con reloj monotónico: un ajuste NTP no debe pausar ni duplicar escaneos.
                # Se ejecuta en segundo plano para no bloquear el housekeeping ni el apagado limpio.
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
