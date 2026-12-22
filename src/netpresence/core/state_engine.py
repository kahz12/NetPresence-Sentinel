"""Máquina de estados finitos (HOME, GRACE y AWAY) con histéresis de presencia."""

import asyncio
import contextlib
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass

from netpresence.bridge.mqtt_client import MqttBridge
from netpresence.config import AppConfig, PresenceConfig
from netpresence.core.security import SecurityMonitor
from netpresence.models import (
    DeviceRole,
    GraceTarget,
    IotScanTarget,
    MetricsSummary,
    NetworkEvent,
    PresenceState,
    StateTransition,
    is_randomized_mac,
    normalize_mac,
)
from netpresence.oui import lookup_vendor
from netpresence.storage.repository import DeviceRepository

logger = logging.getLogger(__name__)

# Amortigua escrituras de `last_seen` en SQLite cuando un equipo activo genera tráfico continuo:
# transiciones y cambios de metadatos se persisten al instante; las marcas periódicas se vuelcan
# como máximo cada 30 s y cualquier remanente se guarda en `flush_checkpoints`.
_CHECKPOINT_INTERVAL_SEC = 30.0

_SECONDS_PER_DAY = 86_400.0
# Cadencia de la poda por retención en un demonio en marcha; `initialize` la ejecuta además en cada
# arranque, de modo que los reinicios frecuentes no la posponen.
_PRUNE_INTERVAL_SEC = _SECONDS_PER_DAY
# Tope de eventos drenados por iteración en `run` para que una ráfaga sostenida nunca bloquee el
# apagado limpio ni la evaluación periódica de timeouts.
_MAX_EVENT_BATCH = 256


def _resolve_grace_period(
    presence: PresenceConfig,
    role: DeviceRole,
    override: int | None,
) -> int:
    if override is not None:
        return override
    if role == "iot":
        return presence.iot_grace_period_sec
    return presence.default_grace_period_sec


@dataclass(slots=True)
class _TrackedDevice:
    """Estado mutable interno de un dispositivo seguido por StateEngine."""

    mac: str
    slug: str | None
    name: str | None
    role: DeviceRole
    grace_period_sec: int
    vendor: str | None = None
    last_ip: str | None = None
    hostname: str | None = None
    first_seen: float = 0.0
    last_seen: float = 0.0
    last_activity_mono: float = 0.0
    last_persisted_at: float = 0.0
    state: PresenceState = PresenceState.AWAY
    grace_entered_at: float | None = None

    @property
    def effective_slug(self) -> str:
        if self.slug is not None:
            return self.slug
        return f"untrusted_{self.mac.replace(':', '')}"


class StateEngine:
    """Consumidor de `event_queue` que gestiona el ciclo de vida de presencia en LAN."""

    def __init__(
        self,
        config: AppConfig,
        event_queue: asyncio.Queue[NetworkEvent],
        *,
        repository: DeviceRepository | None = None,
        mqtt_bridge: MqttBridge | None = None,
        security_monitor: SecurityMonitor | None = None,
        eval_interval_sec: float = 1.0,
        clock: Callable[[], float] = time.time,
        monotonic_clock: Callable[[], float] | None = None,
    ) -> None:
        self._config = config
        self._event_queue = event_queue
        self._repository = repository
        self._mqtt_bridge = mqtt_bridge
        self._security_monitor = security_monitor
        self._eval_interval_sec = eval_interval_sec
        self._clock = clock
        # Las duraciones operativas en memoria (inactividad, GRACE, cadencia de poda) usan reloj
        # monotónico para ser inmunes a saltos NTP tras cortes eléctricos en SBCs sin pila RTC.
        self._monotonic: Callable[[], float] = monotonic_clock or (
            time.monotonic if clock is time.time else clock
        )
        self._arp_proxy_macs = frozenset(config.security.arp_proxy_macs)
        self._last_pruned_at: float | None = None
        self._devices: dict[str, _TrackedDevice] = {}

        for device in config.devices:
            self._devices[device.mac] = _TrackedDevice(
                mac=device.mac,
                slug=device.slug,
                name=device.name,
                role=device.role,
                grace_period_sec=_resolve_grace_period(
                    config.presence,
                    device.role,
                    device.grace_period_sec,
                ),
                vendor=lookup_vendor(device.mac),
            )

    def _resolve_event_mono(self, event: NetworkEvent) -> float:
        """Devuelve la marca monotónica del evento para evaluar inactividad y GRACE sin deriva NTP.

        Los productores reales (`PacketSniffer` y `ActiveProber`) adjuntan `monotonic_ts` al emitir
        cada evento. Si llega un evento sin esa marca, se usa el reloj monotónico configurado o
        `event.timestamp` para preservar determinismo en llamadas directas con tiempo simulado.
        """
        if event.monotonic_ts is not None:
            return event.monotonic_ts
        if self._monotonic is not time.monotonic:
            return self._monotonic()
        return event.timestamp

    async def initialize(
        self,
        *,
        now: float | None = None,
        mono_now: float | None = None,
    ) -> None:
        """Hidrata el estado persistido desde SQLite y sincroniza el estado inicial en MQTT."""
        current_time = self._clock() if now is None else now
        if mono_now is not None:
            current_mono = mono_now
        elif now is not None and self._monotonic is time.monotonic:
            current_mono = now
        else:
            current_mono = self._monotonic()
        inactivity_sec = self._config.presence.inactivity_threshold_sec

        if self._repository is not None:
            async with self._repository.batch():
                # config.yaml es la fuente de verdad de los dispositivos de confianza: los retirados
                # (o reemplazados conservando el slug) pasan a `untrusted` antes de hidratar.
                demoted = await self._repository.demote_unconfigured_devices(
                    [device.mac for device in self._config.devices]
                )
                if demoted > 0:
                    logger.info(
                        "%d dispositivos ausentes de config.yaml degradados a untrusted",
                        demoted,
                    )
                pruned_baselines = await self._repository.prune_orphan_iot_baselines(
                    [device.mac for device in self._config.devices if device.role == "iot"]
                )
                if pruned_baselines > 0:
                    logger.info(
                        "Limpieza de líneas base IoT: %d filas huérfanas eliminadas",
                        pruned_baselines,
                    )
                records = await self._repository.list_devices()
                for record in records:
                    # Tras un reinicio o corte eléctrico, un equipo guardado en HOME cuya última
                    # actividad supera `inactivity_threshold_sec` no se marca AWAY de golpe: se
                    # restaura en GRACE con una ventana nueva para que Home Assistant mantenga su
                    # presencia mientras ActiveProber verifica por unicast si sigue en la red.
                    elapsed_wall = max(0.0, current_time - record.last_seen)
                    if record.state == PresenceState.HOME and elapsed_wall >= inactivity_sec:
                        restored_state = PresenceState.GRACE
                        grace_entered_at: float | None = current_mono
                        activity_mono = current_mono - elapsed_wall
                    elif record.state == PresenceState.GRACE:
                        restored_state = PresenceState.GRACE
                        grace_entered_at = current_mono
                        activity_mono = current_mono - elapsed_wall
                    else:
                        restored_state = record.state
                        grace_entered_at = None
                        activity_mono = current_mono - elapsed_wall

                    tracked = self._devices.get(record.mac)
                    if tracked is not None:
                        tracked.vendor = record.vendor or tracked.vendor
                        tracked.last_ip = record.last_ip
                        tracked.hostname = record.hostname
                        tracked.first_seen = record.first_seen
                        tracked.last_seen = record.last_seen
                        tracked.last_activity_mono = activity_mono
                        tracked.last_persisted_at = record.last_seen
                        tracked.state = restored_state
                        tracked.grace_entered_at = grace_entered_at
                    else:
                        self._devices[record.mac] = _TrackedDevice(
                            mac=record.mac,
                            slug=record.slug,
                            name=record.name,
                            role=record.role,
                            grace_period_sec=_resolve_grace_period(
                                self._config.presence,
                                record.role,
                                None,
                            ),
                            vendor=record.vendor or lookup_vendor(record.mac),
                            last_ip=record.last_ip,
                            hostname=record.hostname,
                            first_seen=record.first_seen,
                            last_seen=record.last_seen,
                            last_activity_mono=activity_mono,
                            last_persisted_at=record.last_seen,
                            state=restored_state,
                            grace_entered_at=grace_entered_at,
                        )

                # Sincroniza los dispositivos declarados en config.yaml para dar de alta entradas
                # nuevas y reflejar ediciones de nombre, slug o rol desde el arranque.
                for device_cfg in self._config.devices:
                    tracked = self._devices[device_cfg.mac]
                    ts = tracked.last_seen if tracked.last_seen > 0.0 else current_time
                    if tracked.first_seen == 0.0:
                        tracked.first_seen = current_time
                    await self._repository.upsert_device(
                        mac=tracked.mac,
                        timestamp=ts,
                        slug=tracked.slug,
                        name=tracked.name,
                        role=tracked.role,
                        vendor=tracked.vendor,
                        last_ip=tracked.last_ip,
                        hostname=tracked.hostname,
                        is_randomized=is_randomized_mac(tracked.mac),
                        state=tracked.state,
                    )
                    tracked.last_persisted_at = ts

                await self._prune_expired(current_time, mono_now=current_mono)

        if self._mqtt_bridge is not None:
            # Sintetiza las transiciones iniciales hacia MQTT: como `build_presence_envelope`
            # silencia las transiciones hacia y desde GRACE en operación normal, un equipo
            # restaurado en GRACE se publica como llegada a HOME para que un broker recién
            # iniciado reciba el estado efectivo sin esperar tráfico nuevo.
            for tracked in self._devices.values():
                if tracked.role == "untrusted":
                    continue
                if tracked.state in (PresenceState.HOME, PresenceState.GRACE):
                    await self._mqtt_bridge.publish_presence(
                        StateTransition(
                            mac=tracked.mac,
                            slug=tracked.effective_slug,
                            role=tracked.role,
                            previous_state=PresenceState.AWAY,
                            new_state=PresenceState.HOME,
                            timestamp=current_time,
                            last_ip=tracked.last_ip,
                        )
                    )
                else:
                    await self._mqtt_bridge.publish_presence(
                        StateTransition(
                            mac=tracked.mac,
                            slug=tracked.effective_slug,
                            role=tracked.role,
                            previous_state=PresenceState.GRACE,
                            new_state=PresenceState.AWAY,
                            timestamp=current_time,
                            last_ip=tracked.last_ip,
                        )
                    )
            await self._mqtt_bridge.publish_metrics(self.compute_metrics())

    def get_device_state(self, mac: str) -> PresenceState | None:
        """Retorna el estado FSM actual para una MAC o `None` si no está registrada."""
        tracked = self._devices.get(normalize_mac(mac))
        return tracked.state if tracked is not None else None

    def get_grace_targets(self) -> list[GraceTarget]:
        """Retorna dispositivos conocidos en GRACE con IP conocida para sondeo activo.

        Se excluyen los dispositivos `untrusted` para evitar enviar tráfico activo unicast hacia
        equipos ajenos o invitados de paso.
        """
        return [
            GraceTarget(mac=tracked.mac, ip=tracked.last_ip, slug=tracked.slug)
            for tracked in self._devices.values()
            if (
                tracked.state == PresenceState.GRACE
                and tracked.last_ip is not None
                and tracked.role != "untrusted"
            )
        ]

    def get_iot_scan_targets(self) -> list[IotScanTarget]:
        """Retorna IoT en línea (HOME/GRACE) con IP, para port drift y correlación DNS."""
        return [
            IotScanTarget(
                mac=tracked.mac,
                ip=tracked.last_ip,
                slug=tracked.slug,
                state=tracked.state,
            )
            for tracked in self._devices.values()
            if (
                tracked.role == "iot"
                and tracked.state in (PresenceState.HOME, PresenceState.GRACE)
                and tracked.last_ip is not None
                and tracked.slug is not None
            )
        ]

    def compute_metrics(self) -> MetricsSummary:
        """Calcula el conteo de dispositivos en línea (estados HOME y GRACE).

        El gateway configurado (`network.gateway_mac`) cuenta como `infra` aunque no figure en
        `devices`: es infraestructura conocida, no un dispositivo sin identificar.
        """
        gateway_mac = self._config.network.gateway_mac
        persons_home = 0
        iot_online = 0
        infra_online = 0
        untrusted_online = 0

        for tracked in self._devices.values():
            if tracked.state not in (PresenceState.HOME, PresenceState.GRACE):
                continue
            role = tracked.role
            if role == "untrusted" and tracked.mac == gateway_mac:
                role = "infra"
            if role == "person":
                persons_home += 1
            elif role == "iot":
                iot_online += 1
            elif role == "infra":
                infra_online += 1
            else:
                untrusted_online += 1

        return MetricsSummary(
            online_total=persons_home + iot_online + infra_online + untrusted_online,
            persons_home=persons_home,
            iot_online=iot_online,
            infra_online=infra_online,
            untrusted_online=untrusted_online,
        )

    async def process_event(self, event: NetworkEvent) -> StateTransition | None:
        """Procesa un NetworkEvent y retorna StateTransition si cambió el estado interno."""
        forged = event.is_forged_arp(self._arp_proxy_macs)
        batch_ctx = (
            self._repository.batch() if self._repository is not None else contextlib.nullcontext()
        )
        async with batch_ctx:
            if self._security_monitor is not None:
                # En tramas legítimas StateEngine persiste el dispositivo inmediatamente abajo;
                # delegar el upsert evita dos escrituras idénticas en SQLite por cada NEW_DEVICE.
                await self._security_monitor.inspect_event(event, persist_new_device=forged)

            # Una trama ARP cuya MAC declarada (`hwsrc`) no coincide con el emisor Ethernet (y no
            # proviene de un proxy autorizado) nunca acredita presencia ni sobrescribe `last_ip`.
            if forged:
                logger.debug(
                    "Trama ARP falsificada ignorada en presencia (hwsrc=%s, frame_mac=%s, ip=%s)",
                    event.mac,
                    event.frame_mac,
                    event.ip,
                )
                return None

            event_mono = self._resolve_event_mono(event)
            tracked = self._devices.get(event.mac)
            is_new = tracked is None

            if tracked is None:
                tracked = _TrackedDevice(
                    mac=event.mac,
                    slug=None,
                    name=None,
                    role="untrusted",
                    grace_period_sec=_resolve_grace_period(
                        self._config.presence,
                        "untrusted",
                        None,
                    ),
                    vendor=lookup_vendor(event.mac),
                    last_ip=event.ip,
                    hostname=event.hostname,
                    first_seen=event.timestamp,
                    last_seen=event.timestamp,
                    last_activity_mono=event_mono,
                    state=PresenceState.AWAY,
                )
                self._devices[event.mac] = tracked

            previous_state = tracked.state
            metadata_changed = False

            if tracked.first_seen == 0.0:
                tracked.first_seen = event.timestamp
            tracked.last_seen = max(tracked.last_seen, event.timestamp)
            tracked.last_activity_mono = max(tracked.last_activity_mono, event_mono)

            if event.ip is not None and event.ip != tracked.last_ip:
                tracked.last_ip = event.ip
                metadata_changed = True
            if event.hostname is not None and event.hostname != tracked.hostname:
                tracked.hostname = event.hostname
                metadata_changed = True

            tracked.state = PresenceState.HOME
            tracked.grace_entered_at = None

            should_persist = (
                is_new
                or previous_state != PresenceState.HOME
                or metadata_changed
                or (event.timestamp - tracked.last_persisted_at) >= _CHECKPOINT_INTERVAL_SEC
            )
            if should_persist and self._repository is not None:
                await self._repository.upsert_device(
                    mac=tracked.mac,
                    timestamp=tracked.last_seen,
                    slug=tracked.slug,
                    name=tracked.name,
                    role=tracked.role,
                    vendor=tracked.vendor,
                    last_ip=tracked.last_ip,
                    hostname=tracked.hostname,
                    is_randomized=is_randomized_mac(tracked.mac),
                    state=tracked.state,
                )
                tracked.last_persisted_at = tracked.last_seen

            if previous_state == PresenceState.HOME:
                return None

            transition = StateTransition(
                mac=tracked.mac,
                slug=tracked.effective_slug,
                role=tracked.role,
                previous_state=previous_state,
                new_state=PresenceState.HOME,
                timestamp=event.timestamp,
                last_ip=tracked.last_ip,
            )

            # Solo se registra `STATE_CHANGE` y se publica en MQTT al llegar desde AWAY. La
            # recuperación desde GRACE a HOME es histéresis interna frente a Doze: Home Assistant
            # nunca dejó de verlo presente, así que silenciarla evita ruido en SQLite y MQTT.
            if previous_state == PresenceState.AWAY and self._repository is not None:
                await self._repository.log_event(
                    timestamp=event.timestamp,
                    mac=tracked.mac,
                    event_type="STATE_CHANGE",
                    payload={
                        "slug": tracked.slug,
                        "role": tracked.role,
                        "previous_state": previous_state.value,
                        "new_state": PresenceState.HOME.value,
                        "source": event.source,
                        "ip": tracked.last_ip,
                    },
                )

        if previous_state == PresenceState.AWAY and self._mqtt_bridge is not None:
            await self._mqtt_bridge.publish_presence(transition)
            await self._mqtt_bridge.publish_metrics(self.compute_metrics())

        logger.info(
            "Transición %s (%s): %s -> HOME (source=%s, ip=%s)",
            tracked.effective_slug,
            tracked.mac,
            previous_state.value,
            event.source,
            tracked.last_ip,
        )
        return transition

    async def evaluate_timeouts(
        self,
        now: float,
        *,
        mono_now: float | None = None,
    ) -> list[StateTransition]:
        """Evalúa umbrales de inactividad (HOME a GRACE) y expiración de gracia (GRACE a AWAY)."""
        current_mono = now if mono_now is None else mono_now
        inactivity_sec = self._config.presence.inactivity_threshold_sec
        transitions: list[StateTransition] = []

        batch_ctx = (
            self._repository.batch() if self._repository is not None else contextlib.nullcontext()
        )
        async with batch_ctx:
            for tracked in self._devices.values():
                if (
                    tracked.state == PresenceState.HOME
                    and (current_mono - tracked.last_activity_mono) >= inactivity_sec
                ):
                    tracked.state = PresenceState.GRACE
                    tracked.grace_entered_at = current_mono
                    transition = StateTransition(
                        mac=tracked.mac,
                        slug=tracked.effective_slug,
                        role=tracked.role,
                        previous_state=PresenceState.HOME,
                        new_state=PresenceState.GRACE,
                        timestamp=now,
                        last_ip=tracked.last_ip,
                    )
                    transitions.append(transition)
                    if self._repository is not None:
                        await self._repository.update_device_state(
                            tracked.mac,
                            PresenceState.GRACE,
                            last_seen=tracked.last_seen,
                        )
                        tracked.last_persisted_at = tracked.last_seen
                    logger.debug(
                        "Transición silenciosa %s (%s): HOME -> GRACE",
                        tracked.effective_slug,
                        tracked.mac,
                    )
                elif (
                    tracked.state == PresenceState.GRACE
                    and tracked.grace_entered_at is not None
                    and (current_mono - tracked.grace_entered_at) >= tracked.grace_period_sec
                ):
                    tracked.state = PresenceState.AWAY
                    tracked.grace_entered_at = None
                    transition = StateTransition(
                        mac=tracked.mac,
                        slug=tracked.effective_slug,
                        role=tracked.role,
                        previous_state=PresenceState.GRACE,
                        new_state=PresenceState.AWAY,
                        timestamp=now,
                        last_ip=tracked.last_ip,
                    )
                    transitions.append(transition)
                    if self._repository is not None:
                        await self._repository.update_device_state(
                            tracked.mac,
                            PresenceState.AWAY,
                            last_seen=tracked.last_seen,
                        )
                        tracked.last_persisted_at = tracked.last_seen
                        await self._repository.log_event(
                            timestamp=now,
                            mac=tracked.mac,
                            event_type="STATE_CHANGE",
                            payload={
                                "slug": tracked.slug,
                                "role": tracked.role,
                                "previous_state": PresenceState.GRACE.value,
                                "new_state": PresenceState.AWAY.value,
                                "ip": tracked.last_ip,
                            },
                        )
                    if self._mqtt_bridge is not None:
                        await self._mqtt_bridge.publish_presence(transition)
                        await self._mqtt_bridge.publish_metrics(self.compute_metrics())
                    if self._security_monitor is not None:
                        await self._security_monitor.report_iot_offline(
                            transition,
                            last_seen=tracked.last_seen,
                            grace_period_sec=tracked.grace_period_sec,
                        )
                    logger.info(
                        "Transición %s (%s): GRACE -> AWAY",
                        tracked.effective_slug,
                        tracked.mac,
                    )

            if (
                self._last_pruned_at is None
                or (current_mono - self._last_pruned_at) >= _PRUNE_INTERVAL_SEC
            ):
                await self._prune_expired(now, mono_now=current_mono)

        return transitions

    async def _prune_expired(self, now: float, *, mono_now: float | None = None) -> None:
        """Aplica la retención de `events_log`, DNS IoT y `untrusted` (arranque y diaria)."""
        if self._repository is not None:
            cutoff = now - (self._config.storage.retention_days * _SECONDS_PER_DAY)
            pruned = await self._repository.prune_events(older_than_ts=cutoff)
            if pruned > 0:
                logger.info("Limpieza de events_log: %d registros expirados eliminados", pruned)
            pruned_dns = await self._repository.prune_iot_dns_baseline(older_than_ts=cutoff)
            if pruned_dns > 0:
                logger.info(
                    "Limpieza de iot_dns_baseline: %d dominios sin actividad eliminados",
                    pruned_dns,
                )
        evicted = await self._evict_stale_untrusted(now)
        if evicted:
            logger.info(
                "Limpieza de dispositivos: %d untrusted sin actividad en %d días eliminados",
                len(evicted),
                self._config.storage.untrusted_retention_days,
            )
        self._last_pruned_at = now if mono_now is None else mono_now

    async def _evict_stale_untrusted(self, now: float) -> list[str]:
        """Olvida los `untrusted` en AWAY sin actividad en `untrusted_retention_days`.

        Las MACs aleatorias de visitas y vecinos crecerían sin límite en un demonio 24/7. Nunca se
        expulsan los dispositivos de config.yaml ni el gateway, que se sigue como `untrusted`
        cuando no figura en `devices`. La lista se decide solo aquí y se aplica igual en SQLite,
        en memoria y en SecurityMonitor: si una copia conservara la MAC, NEW_DEVICE no se
        volvería a emitir al reaparecer.
        """
        cutoff = now - (self._config.storage.untrusted_retention_days * _SECONDS_PER_DAY)
        gateway_mac = self._config.network.gateway_mac
        stale = [
            tracked.mac
            for tracked in self._devices.values()
            if (
                tracked.role == "untrusted"
                and tracked.state == PresenceState.AWAY
                and tracked.last_seen < cutoff
                and tracked.mac != gateway_mac
            )
        ]
        if not stale:
            return []

        if self._repository is not None:
            await self._repository.delete_untrusted_devices(stale)
        for mac in stale:
            del self._devices[mac]
        if self._security_monitor is not None:
            self._security_monitor.forget_macs(stale)
        return stale

    async def flush_checkpoints(self) -> None:
        """Persiste en SQLite cualquier actualización reciente de `last_seen` pendiente."""
        if self._repository is None:
            return
        async with self._repository.batch():
            for tracked in self._devices.values():
                if tracked.last_seen > tracked.last_persisted_at:
                    await self._repository.update_device_state(
                        tracked.mac,
                        tracked.state,
                        last_seen=tracked.last_seen,
                        last_ip=tracked.last_ip,
                        hostname=tracked.hostname,
                    )
                    tracked.last_persisted_at = tracked.last_seen

    async def run(self, stop_event: asyncio.Event) -> None:
        """Bucle consumidor de eventos y evaluador de timeouts hasta recibir señal de parada."""
        logger.info(
            "StateEngine iniciado (inactivity=%ds, default_grace=%ds, iot_grace=%ds)",
            self._config.presence.inactivity_threshold_sec,
            self._config.presence.default_grace_period_sec,
            self._config.presence.iot_grace_period_sec,
        )
        stop_task = asyncio.create_task(stop_event.wait())
        last_eval_mono = self._monotonic()
        try:
            while not stop_event.is_set():
                wait_timeout = max(
                    0.0,
                    self._eval_interval_sec - (self._monotonic() - last_eval_mono),
                )
                get_task = asyncio.create_task(self._event_queue.get())
                done, _pending = await asyncio.wait(
                    {get_task, stop_task},
                    timeout=wait_timeout,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if not get_task.done():
                    get_task.cancel()
                    await asyncio.gather(get_task, return_exceptions=True)

                if get_task in done and not get_task.cancelled():
                    await self.process_event(get_task.result())
                    # Vacía un lote acotado antes de evaluar expiraciones para que paquetes ya
                    # recibidos no queden detrás de un timeout sin bloquear el apagado en ráfagas.
                    for _ in range(_MAX_EVENT_BATCH - 1):
                        if self._event_queue.empty() or stop_event.is_set():
                            break
                        await self.process_event(self._event_queue.get_nowait())

                if stop_event.is_set():
                    return

                now_mono = self._monotonic()
                if (now_mono - last_eval_mono) >= self._eval_interval_sec:
                    last_eval_mono = now_mono
                    await self.evaluate_timeouts(self._clock(), mono_now=now_mono)
        finally:
            stop_task.cancel()
            await asyncio.gather(stop_task, return_exceptions=True)
            await self.flush_checkpoints()
