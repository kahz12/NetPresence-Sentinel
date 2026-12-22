"""Sondeo activo: nudges unicast (ARP + UDP/5353 mDNS) en GRACE y barrido ARP suave de la subred."""

import asyncio
import contextlib
import ipaddress
import logging
import socket
import time
from collections.abc import Awaitable, Callable, Sequence

from scapy.error import Scapy_Exception
from scapy.layers.l2 import ARP, Ether
from scapy.sendrecv import srp, srp1

from netpresence.config import NetworkConfig, PresenceConfig
from netpresence.models import GraceTarget, NetworkEvent, normalize_mac

logger = logging.getLogger(__name__)

# Consulta mDNS (DNS-SD PTR `_services._dns-sd._udp.local.`) precodificada; la clase 0x8001 activa
# el bit QU (respuesta unicast). Se envía por unicast al teléfono en GRACE: en reposo profundo
# muchos teléfonos solo despiertan la radio Wi-Fi al recibir tráfico dirigido a ellos. No hace
# falta que respondan a la consulta: la presencia la confirma el ARP unicast enviado a continuación.
_MDNS_WAKE_QUERY = bytes.fromhex(
    "000000000001000000000000095f7365727669636573075f646e732d7364045f756470056c6f63616c00000c8001"
)
_SWEEP_REPLY_TIMEOUT_SEC = 1.0

ProbeTransport = Callable[[str, str], Awaitable[bool]]
SweepTransport = Callable[[Sequence[str]], Awaitable[list[tuple[str, str]]]]
TargetsProvider = Callable[[], Sequence[GraceTarget]]


def _send_udp_and_arp_nudge(interface: str, ip: str, mac: str) -> bool:
    """Envía un paquete UDP:5353 + ARP unicast en hilo bloqueante y verifica respuesta ARP."""
    with contextlib.suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(0.2)
        sock.sendto(_MDNS_WAKE_QUERY, (ip, 5353))

    frame = Ether(dst=mac) / ARP(op=1, pdst=ip)
    try:
        reply = srp1(frame, iface=interface, timeout=1, verbose=False)
    except (OSError, ValueError, Scapy_Exception) as exc:
        # Scapy lanza `ValueError` si la interfaz desaparece (p. ej. un adaptador USB desconectado).
        # Tratar el fallo como ausencia de respuesta evita derribar el demonio mientras el
        # supervisor del sniffer espera a que la interfaz vuelva a estar operativa.
        logger.debug("Error en sondeo ARP unicast hacia %s (%s): %s", ip, mac, exc)
        return False

    if reply is None or not reply.haslayer(ARP):
        return False

    try:
        reply_mac = normalize_mac(str(reply[ARP].hwsrc))
    except ValueError:
        return False

    # Se exige coincidencia exacta con la MAC esperada: si el servidor DHCP reasignó `ip` a otro
    # equipo mientras el dispositivo vigilado estaba ausente, su respuesta ARP no debe reanimarlo.
    return reply_mac == mac


def _arp_sweep_batch(
    interface: str,
    ips: Sequence[str],
    inter_sec: float,
    timeout_sec: float,
) -> list[tuple[str, str]]:
    """Envía ARP who-has broadcast a un lote de IPs y devuelve los pares `(ip, mac)` activos."""
    requested = set(ips)
    packets = [Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, pdst=ip) for ip in ips]
    try:
        answered, _unanswered = srp(
            packets,
            iface=interface,
            inter=inter_sec,
            timeout=timeout_sec,
            verbose=False,
        )
    except (OSError, ValueError, Scapy_Exception) as exc:
        # Igual que en el sondeo unicast: una interfaz inexistente (ValueError) o sin permisos
        # deja el lote sin respuestas en lugar de propagar la excepción al bucle del prober.
        logger.debug("Error en barrido ARP sobre %s: %s", interface, exc)
        return []

    replies: list[tuple[str, str]] = []
    for _sent, received in answered:
        if not received.haslayer(ARP):
            continue
        ip = str(received[ARP].psrc)
        if ip not in requested:
            continue
        try:
            mac = normalize_mac(str(received[ARP].hwsrc))
        except ValueError:
            continue
        replies.append((ip, mac))
    return replies


async def _wait_or_stop(stop_event: asyncio.Event | None, delay_sec: float) -> bool:
    """Espera `delay_sec` segundos o hasta `stop_event`; retorna `True` si se pidió parar."""
    if stop_event is None:
        await asyncio.sleep(delay_sec)
        return False
    try:
        await asyncio.wait_for(stop_event.wait(), timeout=delay_sec)
    except TimeoutError:
        return False
    return True


class ActiveProber:
    """Despierta dispositivos Wi-Fi en Doze y descubre hosts silenciosos con un barrido suave.

    * GRACE: nudges unicast cada `probe_interval_sec` a los dispositivos conocidos en GRACE.
    * Barrido suave: cada `sweep_interval_sec`, ARP who-has a todos los hosts de
      `network.subnet` en lotes de `sweep_rate_pps` solicitudes por segundo como máximo.

    Las respuestas se encolan como `NetworkEvent(source="probe")` en `event_queue`.
    """

    def __init__(
        self,
        config: NetworkConfig,
        presence_config: PresenceConfig,
        event_queue: asyncio.Queue[NetworkEvent],
        *,
        targets_provider: TargetsProvider | None = None,
        probe_transport: ProbeTransport | None = None,
        sweep_transport: SweepTransport | None = None,
        clock: Callable[[], float] = time.time,
        monotonic_clock: Callable[[], float] | None = None,
        max_concurrency: int = 8,
        sweep_batch_period_sec: float = 1.0,
    ) -> None:
        self._config = config
        self._presence_config = presence_config
        self._event_queue = event_queue
        self._targets_provider = targets_provider
        self._probe_transport: ProbeTransport = probe_transport or self._default_probe_transport
        self._sweep_transport: SweepTransport = sweep_transport or self._default_sweep_transport
        self._clock = clock
        self._monotonic: Callable[[], float] = monotonic_clock or (
            time.monotonic if clock is time.time else clock
        )
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._last_probed_at: dict[str, float] = {}
        self._sweep_batch_period_sec = sweep_batch_period_sec
        self._sweep_hosts = [str(host) for host in ipaddress.IPv4Network(config.subnet).hosts()]

    async def _default_probe_transport(self, ip: str, mac: str) -> bool:
        return await asyncio.to_thread(_send_udp_and_arp_nudge, self._config.interface, ip, mac)

    async def _default_sweep_transport(self, ips: Sequence[str]) -> list[tuple[str, str]]:
        return await asyncio.to_thread(
            _arp_sweep_batch,
            self._config.interface,
            ips,
            1.0 / self._presence_config.sweep_rate_pps,
            _SWEEP_REPLY_TIMEOUT_SEC,
        )

    def _enqueue_probe_event(self, ip: str, mac: str) -> bool:
        event = NetworkEvent(
            timestamp=self._clock(),
            mac=mac,
            ip=ip,
            source="probe",
            monotonic_ts=self._monotonic(),
        )
        try:
            self._event_queue.put_nowait(event)
        except asyncio.QueueFull:
            logger.warning("event_queue llena; descartando respuesta probe de %s", event.mac)
            return False
        return True

    async def probe_device(self, ip: str, mac: str) -> None:
        """Envía UDP puerto 5353 + solicitud ARP unicast hacia un dispositivo en GRACE."""
        normalized_mac = normalize_mac(mac)
        responded = await self._probe_transport(ip, normalized_mac)
        if responded and self._enqueue_probe_event(ip, normalized_mac):
            logger.debug("Respuesta ARP unicast recibida de %s (%s)", normalized_mac, ip)

    async def probe_due_targets(self) -> int:
        """Sondea todos los dispositivos en GRACE cuyo intervalo de sondeo haya vencido."""
        if self._targets_provider is None:
            return 0

        targets = list(self._targets_provider())
        active_macs = {target.mac for target in targets}
        # Se descarta el historial de MACs que salieron de GRACE para que, si vuelven a entrar,
        # reciban su primer sondeo de inmediato sin esperar el remanente de un ciclo anterior.
        for stale_mac in list(self._last_probed_at):
            if stale_mac not in active_macs:
                del self._last_probed_at[stale_mac]

        mono_now = self._monotonic()
        interval = self._presence_config.probe_interval_sec
        due_targets = [
            target
            for target in targets
            if target.mac not in self._last_probed_at
            or (mono_now - self._last_probed_at[target.mac]) >= interval
        ]
        if not due_targets:
            return 0

        for target in due_targets:
            self._last_probed_at[target.mac] = mono_now

        # El semáforo acota los sondeos bloqueantes simultáneos lanzados en el pool de hilos.
        async def _bounded_probe(target: GraceTarget) -> None:
            async with self._semaphore:
                await self.probe_device(target.ip, target.mac)

        await asyncio.gather(*(_bounded_probe(target) for target in due_targets))
        return len(due_targets)

    async def sweep_subnet(self, stop_event: asyncio.Event | None = None) -> int:
        """Barre `network.subnet` con ARP en lotes de `sweep_rate_pps` por segundo como máximo.

        Retorna cuántos hosts respondieron. Se interrumpe entre lotes si llega `stop_event`.
        """
        batch_size = self._presence_config.sweep_rate_pps
        loop = asyncio.get_running_loop()
        responders = 0

        for start in range(0, len(self._sweep_hosts), batch_size):
            if stop_event is not None and stop_event.is_set():
                break
            batch_started = loop.time()
            batch = self._sweep_hosts[start : start + batch_size]
            for ip, mac in await self._sweep_transport(batch):
                if self._enqueue_probe_event(ip, mac):
                    responders += 1

            is_last_batch = start + batch_size >= len(self._sweep_hosts)
            # Se descuenta la duración real del lote sobre el reloj monotónico para respetar la tasa
            # máxima `sweep_rate_pps` sin acumular deriva entre iteraciones.
            remaining = self._sweep_batch_period_sec - (loop.time() - batch_started)
            if not is_last_batch and remaining > 0 and await _wait_or_stop(stop_event, remaining):
                break

        logger.debug(
            "Barrido suave de %s completado: %d hosts respondieron",
            self._config.subnet,
            responders,
        )
        return responders

    async def _run_grace_probes(self, stop_event: asyncio.Event) -> None:
        tick_sec = min(1.0, self._presence_config.probe_interval_sec / 2.0)
        while not stop_event.is_set():
            await self.probe_due_targets()
            if await _wait_or_stop(stop_event, tick_sec):
                return

    async def _run_sweeps(self, stop_event: asyncio.Event) -> None:
        while not stop_event.is_set():
            await self.sweep_subnet(stop_event)
            if await _wait_or_stop(stop_event, self._presence_config.sweep_interval_sec):
                return

    async def run(self, stop_event: asyncio.Event) -> None:
        """Ejecuta los nudges en GRACE y el barrido suave periódico hasta recibir `stop_event`."""
        sweep_active = self._presence_config.sweep_enabled and bool(self._sweep_hosts)
        logger.info(
            "ActiveProber iniciado (probe_interval=%ds, barrido=%s)",
            self._presence_config.probe_interval_sec,
            (
                f"{self._config.subnet} cada {self._presence_config.sweep_interval_sec}s "
                f"a {self._presence_config.sweep_rate_pps} pps"
                if sweep_active
                else "deshabilitado"
            ),
        )
        async with asyncio.TaskGroup() as task_group:
            task_group.create_task(self._run_grace_probes(stop_event))
            if sweep_active:
                task_group.create_task(self._run_sweeps(stop_event))
