"""Finite-state machine (`HOME`, `GRACE`, `AWAY`) implementing presence hysteresis."""

import asyncio
import contextlib
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from netpresence.bridge.mqtt_client import MqttBridge
from netpresence.config import AppConfig, PresenceConfig
from netpresence.core.security import SecurityMonitor
from netpresence.fingerprinting import merge_mdns_services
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

# Dampen SQLite `last_seen` write amplification for chatty devices: state transitions and metadata
# changes flush immediately, periodic timestamps checkpoint at most once every 30 s, and any
# remaining in-memory delta is flushed cleanly in `flush_checkpoints`.
_CHECKPOINT_INTERVAL_SEC = 30.0

_SECONDS_PER_DAY = 86_400.0
# Retention pruning cadence while running continuously; `initialize()` also prunes on every start
# so frequent restarts never defer cleanup indefinitely.
_PRUNE_INTERVAL_SEC = _SECONDS_PER_DAY
# Cap the number of queued events drained per loop iteration so sustained traffic bursts cannot
# starve timeout evaluation or graceful shutdown.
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
    """Mutable in-memory state for a single host tracked by `StateEngine`."""

    mac: str
    slug: str | None
    name: str | None
    role: DeviceRole
    grace_period_sec: int
    vendor: str | None = None
    last_ip: str | None = None
    hostname: str | None = None
    last_ipv6: str | None = None
    ipv6_link_local: str | None = None
    device_model: str | None = None
    os_hint: str | None = None
    mdns_services: tuple[str, ...] = ()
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
    """Consumes `event_queue` and drives the LAN presence lifecycle for every observed MAC."""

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
        # All in-memory durations (inactivity, grace window, prune cadence) use a monotonic clock
        # so NTP wall-clock jumps after power outages on SBCs without an RTC never skew timers.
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
        """Return the monotonic timestamp for `event` so inactivity and grace ignore NTP steps.

        Live producers (`PacketSniffer` and `ActiveProber`) stamp `monotonic_ts` on every event.
        When an event omits it, fall back to the injected monotonic clock or `event.timestamp` to
        keep direct invocations with simulated time deterministic.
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
        """Hydrate persisted state from SQLite and synchronize initial device states to MQTT."""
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
                # `config.yaml` is the source of truth for trusted devices: removed MACs (or old
                # hardware replaced under the same slug) are demoted to `untrusted` before loading.
                demoted = await self._repository.demote_unconfigured_devices(
                    [device.mac for device in self._config.devices]
                )
                if demoted > 0:
                    logger.info(
                        "Demoted %d devices removed from config.yaml to untrusted",
                        demoted,
                    )
                pruned_baselines = await self._repository.prune_orphan_iot_baselines(
                    [device.mac for device in self._config.devices if device.role == "iot"]
                )
                if pruned_baselines > 0:
                    logger.info(
                        "IoT baseline cleanup: removed %d orphan rows",
                        pruned_baselines,
                    )
                records = await self._repository.list_devices()
                for record in records:
                    # After a restart or power outage, a host persisted as `HOME` whose last
                    # packet is older than `inactivity_threshold_sec` is restored into `GRACE`
                    # with a fresh window instead of flipping straight to `AWAY`, keeping Home
                    # Assistant stable while `ActiveProber` verifies reachability via unicast.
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
                        tracked.last_ipv6 = record.last_ipv6
                        tracked.ipv6_link_local = record.ipv6_link_local
                        tracked.device_model = record.device_model
                        tracked.os_hint = record.os_hint
                        tracked.mdns_services = record.mdns_services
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
                            last_ipv6=record.last_ipv6,
                            ipv6_link_local=record.ipv6_link_local,
                            device_model=record.device_model,
                            os_hint=record.os_hint,
                            mdns_services=record.mdns_services,
                            first_seen=record.first_seen,
                            last_seen=record.last_seen,
                            last_activity_mono=activity_mono,
                            last_persisted_at=record.last_seen,
                            state=restored_state,
                            grace_entered_at=grace_entered_at,
                        )

                # Upsert every configured device so newly added entries are persisted and edits to
                # `name`, `slug`, or `role` take effect immediately on startup. Devices never seen
                # on the wire keep `first_seen = last_seen = 0.0` until a real packet arrives.
                for device_cfg in self._config.devices:
                    tracked = self._devices[device_cfg.mac]
                    ts = tracked.last_seen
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
                        last_ipv6=tracked.last_ipv6,
                        ipv6_link_local=tracked.ipv6_link_local,
                        device_model=tracked.device_model,
                        os_hint=tracked.os_hint,
                        mdns_services=tracked.mdns_services,
                    )
                    tracked.last_persisted_at = ts

                await self._prune_expired(current_time, mono_now=current_mono)

        if self._mqtt_bridge is not None:
            # Synthesize initial MQTT state publications: because `build_presence_envelope`
            # suppresses transitions into/out of `GRACE` during steady-state operation, a device
            # hydrated in `GRACE` is published as `AWAY -> HOME` so a freshly booted broker
            # immediately reflects its effective online state without waiting for new traffic.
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
                if tracked.slug is not None:
                    await self._mqtt_bridge.publish_device_attrs(
                        tracked.slug,
                        self._build_device_attrs(tracked),
                    )
            await self._mqtt_bridge.publish_metrics(self.compute_metrics())
            unknown_count, unknown_entries = self.get_online_unknown_devices()
            await self._mqtt_bridge.publish_unknown_devices(unknown_count, unknown_entries)

    def get_device_state(self, mac: str) -> PresenceState | None:
        """Return the current FSM state for `mac`, or `None` if untracked."""
        tracked = self._devices.get(normalize_mac(mac))
        return tracked.state if tracked is not None else None

    def get_grace_targets(self) -> list[GraceTarget]:
        """Return known devices in `GRACE` with an IPv4 or link-local IPv6 address to probe.

        `untrusted` devices are excluded so the daemon never sends active unicast wake packets to
        guest or neighboring hardware.
        """
        ipv6_enabled = self._config.network.ipv6_enabled
        return [
            GraceTarget(
                mac=tracked.mac,
                ip=tracked.last_ip,
                slug=tracked.slug,
                ipv6_link_local=tracked.ipv6_link_local,
            )
            for tracked in self._devices.values()
            if (
                tracked.state == PresenceState.GRACE
                and tracked.role != "untrusted"
                and (
                    tracked.last_ip is not None
                    or (ipv6_enabled and tracked.ipv6_link_local is not None)
                )
            )
        ]

    def get_iot_scan_targets(self) -> list[IotScanTarget]:
        """Return online (`HOME`/`GRACE`) IoT devices with known IPs for port and DNS audits."""
        return [
            IotScanTarget(
                mac=tracked.mac,
                ip=tracked.last_ip,
                slug=tracked.slug,
                state=tracked.state,
                ipv6=tracked.last_ipv6,
                ipv6_link_local=tracked.ipv6_link_local,
            )
            for tracked in self._devices.values()
            if (
                tracked.role == "iot"
                and tracked.state in (PresenceState.HOME, PresenceState.GRACE)
                and tracked.last_ip is not None
                and tracked.slug is not None
            )
        ]

    def _build_device_attrs(self, tracked: _TrackedDevice) -> dict[str, Any]:
        return {
            "mac": tracked.mac,
            "ip": tracked.last_ip,
            "ipv6": tracked.last_ipv6,
            "vendor": tracked.vendor,
            "hostname": tracked.hostname,
            "model": tracked.device_model,
            "os_hint": tracked.os_hint,
            "services": list(tracked.mdns_services),
        }

    def get_online_unknown_devices(self, *, limit: int = 10) -> tuple[int, list[dict[str, Any]]]:
        """Return `(total_count, recent_entries)` for online `untrusted` hosts."""
        gateway_mac = self._config.network.gateway_mac
        unknowns = [
            tracked
            for tracked in self._devices.values()
            if (
                tracked.role == "untrusted"
                and tracked.mac != gateway_mac
                and tracked.state in (PresenceState.HOME, PresenceState.GRACE)
            )
        ]
        unknowns.sort(key=lambda item: item.last_seen, reverse=True)
        entries = [
            {
                "mac": tracked.mac,
                "ip": tracked.last_ip,
                "ipv6": tracked.last_ipv6,
                "vendor": tracked.vendor,
                "model": tracked.device_model,
                "os_hint": tracked.os_hint,
                "hostname": tracked.hostname,
                "is_randomized": is_randomized_mac(tracked.mac),
            }
            for tracked in unknowns[:limit]
        ]
        return len(unknowns), entries

    def snapshot_devices(self) -> list[dict[str, Any]]:
        """Return a JSON-serializable snapshot of all tracked devices ordered by state and name."""
        gateway_mac = self._config.network.gateway_mac
        state_order = {PresenceState.HOME: 0, PresenceState.GRACE: 1, PresenceState.AWAY: 2}
        ordered = sorted(
            self._devices.values(),
            key=lambda item: (state_order[item.state], item.role, item.slug or item.mac),
        )
        return [
            {
                "mac": tracked.mac,
                "slug": tracked.slug,
                "name": tracked.name,
                "role": (
                    "infra"
                    if tracked.role == "untrusted" and tracked.mac == gateway_mac
                    else tracked.role
                ),
                "state": tracked.state.value,
                "ip": tracked.last_ip,
                "ipv6": tracked.last_ipv6,
                "ipv6_link_local": tracked.ipv6_link_local,
                "vendor": tracked.vendor,
                "hostname": tracked.hostname,
                "model": tracked.device_model,
                "os_hint": tracked.os_hint,
                "services": list(tracked.mdns_services),
                "is_randomized": is_randomized_mac(tracked.mac),
                "first_seen": tracked.first_seen,
                "last_seen": tracked.last_seen,
            }
            for tracked in ordered
        ]

    async def reload_config(self, new_config: AppConfig) -> None:
        """Apply updated `devices` and `presence` settings live while preserving active states."""
        self._config = new_config
        self._arp_proxy_macs = frozenset(new_config.security.arp_proxy_macs)
        configured_by_mac = {device.mac: device for device in new_config.devices}

        # Demote retired devices in memory while preserving their observed presence and metadata.
        for mac, tracked in self._devices.items():
            if mac not in configured_by_mac and tracked.role != "untrusted":
                tracked.slug = None
                tracked.name = None
                tracked.role = "untrusted"
                tracked.grace_period_sec = _resolve_grace_period(
                    new_config.presence,
                    "untrusted",
                    None,
                )

        for device_cfg in new_config.devices:
            tracked_opt = self._devices.get(device_cfg.mac)
            grace = _resolve_grace_period(
                new_config.presence,
                device_cfg.role,
                device_cfg.grace_period_sec,
            )
            if tracked_opt is not None:
                tracked_opt.slug = device_cfg.slug
                tracked_opt.name = device_cfg.name
                tracked_opt.role = device_cfg.role
                tracked_opt.grace_period_sec = grace
            else:
                self._devices[device_cfg.mac] = _TrackedDevice(
                    mac=device_cfg.mac,
                    slug=device_cfg.slug,
                    name=device_cfg.name,
                    role=device_cfg.role,
                    grace_period_sec=grace,
                    vendor=lookup_vendor(device_cfg.mac),
                )

        if self._repository is not None:
            async with self._repository.batch():
                await self._repository.demote_unconfigured_devices(list(configured_by_mac))
                await self._repository.prune_orphan_iot_baselines(
                    [dev.mac for dev in new_config.devices if dev.role == "iot"]
                )
                for device_cfg in new_config.devices:
                    tracked = self._devices[device_cfg.mac]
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
                        last_ipv6=tracked.last_ipv6,
                        ipv6_link_local=tracked.ipv6_link_local,
                        device_model=tracked.device_model,
                        os_hint=tracked.os_hint,
                        mdns_services=tracked.mdns_services,
                    )

        if self._mqtt_bridge is not None:
            now = self._clock()
            for device_cfg in new_config.devices:
                tracked = self._devices[device_cfg.mac]
                is_online = tracked.state in (PresenceState.HOME, PresenceState.GRACE)
                await self._mqtt_bridge.publish_presence(
                    StateTransition(
                        mac=tracked.mac,
                        slug=tracked.effective_slug,
                        role=tracked.role,
                        previous_state=PresenceState.AWAY if is_online else PresenceState.GRACE,
                        new_state=PresenceState.HOME if is_online else PresenceState.AWAY,
                        timestamp=now,
                        last_ip=tracked.last_ip,
                    )
                )
                if tracked.slug is not None:
                    await self._mqtt_bridge.publish_device_attrs(
                        tracked.slug,
                        self._build_device_attrs(tracked),
                    )
            await self._mqtt_bridge.publish_metrics(self.compute_metrics())
            unknown_count, unknown_entries = self.get_online_unknown_devices()
            await self._mqtt_bridge.publish_unknown_devices(unknown_count, unknown_entries)

    def compute_metrics(self) -> MetricsSummary:
        """Compute counts of online devices across `HOME` and `GRACE` states.

        The configured gateway (`network.gateway_mac`) is counted under `infra` even if omitted
        from `devices`, because it is known infrastructure rather than an unidentified host.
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
        """Process a `NetworkEvent` and return a `StateTransition` if internal state changed."""
        forged = event.is_forged_arp(self._arp_proxy_macs)
        skip_presence = forged or event.is_dhcp_server_reply
        batch_ctx = (
            self._repository.batch() if self._repository is not None else contextlib.nullcontext()
        )
        async with batch_ctx:
            if self._security_monitor is not None:
                # For legitimate client frames `StateEngine` upserts the device right below;
                # letting `SecurityMonitor` skip its redundant upsert avoids writing twice per
                # `NEW_DEVICE`. Forged frames and DHCP server replies bypass presence updates so
                # `SecurityMonitor` handles any persistence for newly seen senders.
                await self._security_monitor.inspect_event(
                    event,
                    persist_new_device=skip_presence,
                )

            # A forged ARP/NDP frame whose inner MAC disagrees with the Ethernet source (outside
            # authorized ARP proxies) must never mark the claimed MAC present or overwrite its IP.
            if forged:
                logger.debug(
                    "Ignored forged L2 frame for presence (source=%s, inner_mac=%s, frame_mac=%s)",
                    event.source,
                    event.mac,
                    event.frame_mac,
                )
                return None

            # DHCP server replies (BOOTREPLY / DHCPv6 Advertise & Reply) are inspected for rogue
            # DHCP servers above, but do not represent live client presence on the segment.
            if event.is_dhcp_server_reply:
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
                    last_ipv6=event.ipv6,
                    ipv6_link_local=event.ipv6_link_local,
                    device_model=event.device_model,
                    os_hint=event.os_hint,
                    mdns_services=event.mdns_services,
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
            if event.ipv6 is not None and event.ipv6 != tracked.last_ipv6:
                tracked.last_ipv6 = event.ipv6
                metadata_changed = True
            if (
                event.ipv6_link_local is not None
                and event.ipv6_link_local != tracked.ipv6_link_local
            ):
                tracked.ipv6_link_local = event.ipv6_link_local
                metadata_changed = True
            if event.device_model is not None and event.device_model != tracked.device_model:
                tracked.device_model = event.device_model
                metadata_changed = True
            if event.os_hint is not None and event.os_hint != tracked.os_hint:
                tracked.os_hint = event.os_hint
                metadata_changed = True
            if event.mdns_services:
                merged_services = merge_mdns_services(tracked.mdns_services, event.mdns_services)
                if merged_services != tracked.mdns_services:
                    tracked.mdns_services = merged_services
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
                    last_ipv6=tracked.last_ipv6,
                    ipv6_link_local=tracked.ipv6_link_local,
                    device_model=tracked.device_model,
                    os_hint=tracked.os_hint,
                    mdns_services=tracked.mdns_services,
                )
                tracked.last_persisted_at = tracked.last_seen

            if previous_state == PresenceState.HOME:
                if metadata_changed and self._mqtt_bridge is not None:
                    if tracked.role != "untrusted" and tracked.slug is not None:
                        await self._mqtt_bridge.publish_device_attrs(
                            tracked.slug,
                            self._build_device_attrs(tracked),
                        )
                    elif tracked.role == "untrusted":
                        unknown_count, unknown_entries = self.get_online_unknown_devices()
                        await self._mqtt_bridge.publish_unknown_devices(
                            unknown_count,
                            unknown_entries,
                        )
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

            # Log `STATE_CHANGE` and publish to MQTT only on `AWAY -> HOME`. Recovering from
            # `GRACE -> HOME` is internal Doze hysteresis: Home Assistant never saw the host leave,
            # so suppressing it avoids noisy SQLite rows and redundant MQTT traffic.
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
            if tracked.role != "untrusted" and tracked.slug is not None:
                await self._mqtt_bridge.publish_device_attrs(
                    tracked.slug,
                    self._build_device_attrs(tracked),
                )
            await self._mqtt_bridge.publish_metrics(self.compute_metrics())
            unknown_count, unknown_entries = self.get_online_unknown_devices()
            await self._mqtt_bridge.publish_unknown_devices(unknown_count, unknown_entries)

        logger.info(
            "Transition %s (%s): %s -> HOME (source=%s, ip=%s)",
            tracked.effective_slug,
            tracked.mac,
            previous_state.value,
            event.source,
            tracked.last_ip or tracked.last_ipv6 or tracked.ipv6_link_local,
        )
        return transition

    async def evaluate_timeouts(
        self,
        now: float,
        *,
        mono_now: float | None = None,
    ) -> list[StateTransition]:
        """Evaluate inactivity (`HOME -> GRACE`) and grace-window expiry (`GRACE -> AWAY`)."""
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
                        "Silent transition %s (%s): HOME -> GRACE",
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
                        if tracked.role != "untrusted" and tracked.slug is not None:
                            await self._mqtt_bridge.publish_device_attrs(
                                tracked.slug,
                                self._build_device_attrs(tracked),
                            )
                        await self._mqtt_bridge.publish_metrics(self.compute_metrics())
                        unknown_count, unknown_entries = self.get_online_unknown_devices()
                        await self._mqtt_bridge.publish_unknown_devices(
                            unknown_count,
                            unknown_entries,
                        )
                    if self._security_monitor is not None:
                        await self._security_monitor.report_iot_offline(
                            transition,
                            last_seen=tracked.last_seen,
                            grace_period_sec=tracked.grace_period_sec,
                        )
                    logger.info(
                        "Transition %s (%s): GRACE -> AWAY",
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
        """Enforce retention on `events_log`, IoT DNS baselines, and stale `untrusted` hosts."""
        if self._repository is not None:
            cutoff = now - (self._config.storage.retention_days * _SECONDS_PER_DAY)
            pruned = await self._repository.prune_events(older_than_ts=cutoff)
            if pruned > 0:
                logger.info("events_log cleanup: removed %d expired rows", pruned)
            pruned_dns = await self._repository.prune_iot_dns_baseline(older_than_ts=cutoff)
            if pruned_dns > 0:
                logger.info(
                    "iot_dns_baseline cleanup: removed %d inactive domains",
                    pruned_dns,
                )
        evicted = await self._evict_stale_untrusted(now)
        if evicted:
            logger.info(
                "Device cleanup: evicted %d untrusted MACs inactive for %d days",
                len(evicted),
                self._config.storage.untrusted_retention_days,
            )
        self._last_pruned_at = now if mono_now is None else mono_now

    async def _evict_stale_untrusted(self, now: float) -> list[str]:
        """Forget `AWAY` `untrusted` MACs inactive longer than `untrusted_retention_days`.

        Randomized MACs from guests and neighbors would otherwise grow without bound in a 24/7
        daemon. Configured devices and the gateway (tracked as `untrusted` when omitted from
        `devices`) are never evicted. The eviction list is computed once here and applied
        consistently across SQLite, `_devices`, and `SecurityMonitor` so all three views stay
        aligned and a returning MAC emits `NEW_DEVICE` again.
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
        """Persist any pending in-memory `last_seen` updates to SQLite on shutdown."""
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
                        last_ipv6=tracked.last_ipv6,
                        ipv6_link_local=tracked.ipv6_link_local,
                        device_model=tracked.device_model,
                        os_hint=tracked.os_hint,
                        mdns_services=tracked.mdns_services,
                    )
                    tracked.last_persisted_at = tracked.last_seen

    async def run(self, stop_event: asyncio.Event) -> None:
        """Consume network events and evaluate presence timeouts until `stop_event` is set."""
        logger.info(
            "StateEngine started (inactivity=%ds, default_grace=%ds, iot_grace=%ds)",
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
                    # Drain a bounded batch before evaluating expirations so already-queued packets
                    # are applied before timeouts fire without delaying shutdown during bursts.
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
