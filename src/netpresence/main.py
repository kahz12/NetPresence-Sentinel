"""Main asyncio orchestrator and CLI entry point for NetPresence Sentinel."""

import argparse
import asyncio
import contextlib
import json
import logging
import signal
import time
from collections import Counter
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path

import aiosqlite
import httpx
from pydantic import ValidationError

from netpresence import __version__
from netpresence.bridge.mqtt_client import ClientFactory, CommandAction, MqttBridge
from netpresence.bridge.notifier import NotificationHub
from netpresence.config import AppConfig, load_config
from netpresence.core.security import PortScanner, SecurityMonitor
from netpresence.core.state_engine import StateEngine
from netpresence.discover import (
    DiscoveredHost,
    active_discover_hosts,
    collect_untrusted_from_db,
    format_discover_yaml,
)
from netpresence.health import has_systemd_notify, run_heartbeat, sd_notify
from netpresence.http_server import HttpCallbacks, LocalHttpServer
from netpresence.ingestor.dns_collector import DnsLogCollector
from netpresence.ingestor.prober import ActiveProber, ProbeTransport, SweepTransport
from netpresence.ingestor.sniffer import PacketSniffer, SnifferFactory
from netpresence.models import NetworkEvent, PresenceState, normalize_mac
from netpresence.storage.repository import DeviceRepository

logger = logging.getLogger(__name__)

# `httpx` logs the full request URL at INFO level. Telegram's API path embeds the bot token and
# Pi-hole v5 embeds the API password in the query string, so both HTTP client loggers are clamped
# to WARNING or higher.
HTTP_CLIENT_LOGGERS: tuple[str, ...] = ("httpx", "httpcore")


def configure_logging(level: str) -> None:
    """Configure daemon logging while keeping HTTP client URLs out of logs."""
    logging.basicConfig(
        level=getattr(logging, level),
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    )
    for name in HTTP_CLIENT_LOGGERS:
        logging.getLogger(name).setLevel(logging.WARNING)


def build_arg_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="netpresence",
        description="NetPresence Sentinel: LAN presence detection and IoT security daemon.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("config.yaml"),
        help="Path to the YAML configuration file (default: config.yaml).",
    )
    parser.add_argument(
        "--log-level",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        default="INFO",
        help="Daemon logging level (default: INFO).",
    )
    parser.add_argument(
        "--heartbeat-file",
        type=Path,
        default=None,
        help=(
            "File refreshed while the daemon is healthy, used by Docker HEALTHCHECK "
            "(`python -m netpresence.health <file>`). Disabled by default."
        ),
    )
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument(
        "--check-config",
        action="store_true",
        help=(
            "Validate the configuration file, print a redacted summary, and exit "
            "(status 0 if valid, 1 otherwise). Captures no traffic."
        ),
    )
    actions.add_argument(
        "--status",
        action="store_true",
        help=(
            "Open the SQLite database in read-only mode and print the current state of "
            "tracked devices without interfering with a running daemon."
        ),
    )
    actions.add_argument(
        "--events",
        action="store_true",
        help=(
            "Read recent rows from `events_log` (state transitions and security alerts) in "
            "read-only mode. Use `--limit` to adjust row count."
        ),
    )
    actions.add_argument(
        "--reset-baseline",
        metavar="SLUG_OR_MAC",
        default=None,
        help=(
            "Delete port and DNS baselines for an IoT device (by `config.yaml` slug or MAC) "
            "so they are learned again from scratch."
        ),
    )
    actions.add_argument(
        "--discover",
        action="store_true",
        help=(
            "Generate a paste-ready `devices:` YAML block from unknown hosts in SQLite "
            "(combine with `--active` to run an on-demand ARP + mDNS scan first)."
        ),
    )
    parser.add_argument(
        "--active",
        action="store_true",
        help="Used with `--discover`: perform an active ARP sweep and mDNS browse before output.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=20,
        help="Maximum number of rows to display with `--events` (default: 20).",
    )
    return parser


def _format_utc(timestamp: float) -> str:
    if timestamp <= 0.0:
        return "never"
    return datetime.fromtimestamp(timestamp, tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


async def format_status_report(config: AppConfig) -> str:
    """Query `devices` in read-only mode and render a tabular LAN inventory summary."""
    async with DeviceRepository(config.storage.db_path, read_only=True) as repo:
        records = await repo.list_devices()

    if not records:
        return f"No devices recorded in {config.storage.db_path}"

    gateway_mac = config.network.gateway_mac

    def effective_role(role: str, mac: str) -> str:
        # Mirror `StateEngine.compute_metrics`: the configured gateway counts as known
        # infrastructure even when omitted from `devices`.
        return "infra" if (role == "untrusted" and mac == gateway_mac) else role

    state_order = {PresenceState.HOME: 0, PresenceState.GRACE: 1, PresenceState.AWAY: 2}
    ordered = sorted(
        records,
        key=lambda rec: (
            state_order[rec.state],
            effective_role(rec.role, rec.mac),
            rec.slug or rec.mac,
        ),
    )
    counts = Counter(rec.state for rec in ordered)
    untrusted_online = sum(
        1
        for rec in ordered
        if effective_role(rec.role, rec.mac) == "untrusted"
        and rec.state in (PresenceState.HOME, PresenceState.GRACE)
    )
    lines = [
        f"Device status ({config.storage.db_path}): "
        f"total={len(ordered)}, HOME={counts[PresenceState.HOME]}, "
        f"GRACE={counts[PresenceState.GRACE]}, AWAY={counts[PresenceState.AWAY]}, "
        f"untrusted_online={untrusted_online}"
    ]
    for rec in ordered:
        role_text = effective_role(rec.role, rec.mac)
        label = rec.slug or ("gateway" if rec.mac == gateway_mac else "-")
        ip_text = rec.last_ip or rec.last_ipv6 or rec.ipv6_link_local or "-"
        vendor_text = rec.vendor or ("Randomized MAC" if rec.is_randomized else "-")
        extras: list[str] = []
        fp_parts = [part for part in (rec.device_model, rec.os_hint) if part]
        if fp_parts:
            extras.append(f"[{' / '.join(fp_parts)}]")
        if rec.last_ip is not None and rec.last_ipv6 is not None:
            extras.append(f"v6={rec.last_ipv6}")
        extra_text = f" {' '.join(extras)}" if extras else ""
        lines.append(
            f"  [{rec.state.value:<5}] {role_text:<9} {label:<18} {rec.mac}  "
            f"{ip_text:<15} {vendor_text}{extra_text} (last seen: {_format_utc(rec.last_seen)})"
        )
    return "\n".join(lines)


async def format_events_report(config: AppConfig, *, limit: int = 20) -> str:
    """Read the most recent rows from `events_log` in read-only mode for terminal output."""
    if limit <= 0:
        raise ValueError("--limit must be greater than 0")
    async with DeviceRepository(config.storage.db_path, read_only=True) as repo:
        events = await repo.list_recent_events(limit=limit)

    if not events:
        return f"No events recorded in {config.storage.db_path}"

    lines = [f"Last {len(events)} events ({config.storage.db_path}):"]
    for event in events:
        ts_text = _format_utc(float(event["timestamp"]))
        payload = json.dumps(event["payload"], ensure_ascii=False, sort_keys=True)
        lines.append(f"  {ts_text} | {event['event_type']:<14} | {event['mac']} | {payload}")
    return "\n".join(lines)


async def reset_device_baseline(config: AppConfig, target: str) -> str:
    """Remove persisted port and DNS baselines for the given device slug or MAC."""
    cleaned = target.strip()
    by_slug = {device.slug: device.mac for device in config.devices}
    if cleaned in by_slug:
        mac = by_slug[cleaned]
        label = f"{cleaned} ({mac})"
    else:
        mac = normalize_mac(cleaned)
        label = mac

    if not config.storage.db_path.is_file():
        raise FileNotFoundError(f"Database not found: {config.storage.db_path}")

    async with DeviceRepository(config.storage.db_path) as repo:
        ports_removed, dns_removed = await repo.reset_iot_baselines(mac)
    return (
        f"Baselines reset for {label}: "
        f"{ports_removed} port rows and {dns_removed} DNS rows deleted."
    )


async def format_discover_report(config: AppConfig, *, active: bool = False) -> str:
    """Build the `devices:` YAML discovery snippet from SQLite or an active LAN scan."""
    if active:
        hosts = await active_discover_hosts(config)
    else:
        hosts = await collect_untrusted_from_db(config)
    return format_discover_yaml(
        hosts,
        existing_slugs=[device.slug for device in config.devices],
    )


def find_restart_required_changes(old: AppConfig, new: AppConfig) -> list[str]:
    """Return dotted names of transport/storage fields whose edits require a full restart."""
    checks: tuple[tuple[str, object, object], ...] = (
        ("network.interface", old.network.interface, new.network.interface),
        ("network.bpf_filter", old.network.effective_bpf_filter, new.network.effective_bpf_filter),
        ("network.ipv6_enabled", old.network.ipv6_enabled, new.network.ipv6_enabled),
        ("storage.db_path", old.storage.db_path, new.storage.db_path),
        ("mqtt.host", old.mqtt.host, new.mqtt.host),
        ("mqtt.port", old.mqtt.port, new.mqtt.port),
        ("mqtt.username", old.mqtt.username, new.mqtt.username),
        ("mqtt.password", old.mqtt.password, new.mqtt.password),
        ("mqtt.tls_enabled", old.mqtt.tls_enabled, new.mqtt.tls_enabled),
        ("mqtt.ca_cert", old.mqtt.ca_cert, new.mqtt.ca_cert),
        ("mqtt.tls_insecure", old.mqtt.tls_insecure, new.mqtt.tls_insecure),
        ("mqtt.base_topic", old.mqtt.base_topic, new.mqtt.base_topic),
        ("mqtt.discovery_prefix", old.mqtt.discovery_prefix, new.mqtt.discovery_prefix),
        ("mqtt.client_id", old.mqtt.client_id, new.mqtt.client_id),
        ("http.enabled", old.http.enabled, new.http.enabled),
        ("http.host", old.http.host, new.http.host),
        ("http.port", old.http.port, new.http.port),
        ("dns.enabled", old.dns.enabled, new.dns.enabled),
    )
    return [name for name, prev, curr in checks if prev != curr]


def describe_config(config: AppConfig, path: Path) -> str:
    """Render a human-readable summary of a validated configuration without secrets."""
    network = config.network
    gateway = (
        f"{network.gateway_ip} (gateway_mac {network.gateway_mac}: anti-ARP spoofing active)"
        if network.gateway_mac
        else f"{network.gateway_ip} (no gateway_mac: not protected as a static IP)"
    )
    static_ips = [device.slug for device in config.devices if device.static_ip is not None]
    static_text = ", ".join(static_ips) or "none in devices"
    proxies = len(config.security.arp_proxy_macs)
    roles = Counter(device.role for device in config.devices)
    roles_text = ", ".join(f"{role}={count}" for role, count in sorted(roles.items())) or "none"
    presence = config.presence
    sweep = (
        f"every {presence.sweep_interval_sec}s at {presence.sweep_rate_pps} pps"
        if presence.sweep_enabled
        else "disabled"
    )
    telegram = config.telegram
    if telegram.enabled:
        extra = ", ".join(telegram.notify_event_types)
        telegram_text = f"enabled (CRITICAL{' + ' + extra if extra else ''})"
    else:
        telegram_text = "disabled"
    dns = config.dns
    dns_text = f"{dns.provider} at {dns.base_url}" if dns.enabled else "disabled"
    mqtt = config.mqtt
    if mqtt.tls_enabled:
        tls_text = "TLS without hostname verification" if mqtt.tls_insecure else "TLS"
        if mqtt.ca_cert is not None:
            tls_text = f"{tls_text}, ca_cert={mqtt.ca_cert}"
    else:
        tls_text = "no TLS"
    ipv6_text = "enabled" if network.ipv6_enabled else "disabled"
    if network.has_custom_ipv4_only_bpf:
        ipv6_text = "enabled (warning: custom bpf_filter omits icmp6)"
    notif = config.notifications
    hooks_text = ", ".join(f"{h.name}({h.provider})" for h in notif.webhooks) or "none"
    quiet_text = notif.quiet_hours or "off"
    http_cfg = config.http
    http_text = (
        f"http://{http_cfg.host}:{http_cfg.port} "
        f"({'auth token set' if http_cfg.auth_token.strip() else 'no auth token'})"
        if http_cfg.enabled
        else "disabled"
    )
    return "\n".join(
        [
            f"Valid configuration: {path}",
            f"  Network: interface {network.interface}, subnet {network.subnet}, "
            f"gateway {gateway}, IPv6 {ipv6_text}",
            f"  MQTT: {mqtt.host}:{mqtt.port} ({tls_text}, base_topic={mqtt.base_topic}, "
            f"discovery_prefix={mqtt.discovery_prefix}, client_id={mqtt.client_id}, "
            f"commands={'on' if mqtt.commands_enabled else 'off'})",
            f"  Devices: {len(config.devices)} ({roles_text})",
            f"  Protected static IPs: {static_text} (authorized ARP proxies: {proxies})",
            f"  Soft sweep: {sweep}",
            f"  Telegram: {telegram_text}",
            f"  Notifications: webhooks={hooks_text}, quiet_hours={quiet_text}, "
            f"burst_digest={notif.burst_digest_threshold}/{notif.burst_window_sec:.0f}s",
            f"  HTTP server: {http_text}",
            f"  DNS correlation: {dns_text}",
            f"  Database: {config.storage.db_path} "
            f"(retention: history {config.storage.retention_days} days, "
            f"unknown devices {config.storage.untrusted_retention_days} days)",
        ]
    )


async def run_daemon(
    config_path: Path,
    *,
    stop_event: asyncio.Event | None = None,
    client_factory: ClientFactory | None = None,
    sniffer_factory: SnifferFactory | None = None,
    probe_transport: ProbeTransport | None = None,
    sweep_transport: SweepTransport | None = None,
    telegram_transport: httpx.AsyncBaseTransport | None = None,
    webhook_transport: httpx.AsyncBaseTransport | None = None,
    port_scanner: PortScanner | None = None,
    dns_transport: httpx.AsyncBaseTransport | None = None,
    heartbeat_file: Path | None = None,
    heartbeat_interval_sec: float = 15.0,
    on_http_started: Callable[[int], None] | None = None,
) -> None:
    """Initialize and orchestrate all asynchronous daemon components until signaled to stop.

    When `heartbeat_file` is provided, the file is touched every `heartbeat_interval_sec` while
    BPF capture remains healthy and removed on shutdown.
    """
    active_config = await asyncio.to_thread(load_config, config_path)
    config = active_config
    started_mono = time.monotonic()
    logger.info(
        "Starting NetPresence Sentinel v%s (iface=%s, broker=%s:%d%s, devices=%d)",
        __version__,
        config.network.interface,
        config.mqtt.host,
        config.mqtt.port,
        " TLS" if config.mqtt.tls_enabled else "",
        len(config.devices),
    )

    managed_stop = stop_event if stop_event is not None else asyncio.Event()
    registered_signals: list[signal.Signals] = []
    loop = asyncio.get_running_loop()

    if stop_event is None:
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, managed_stop.set)
                registered_signals.append(sig)
            except NotImplementedError:
                # Non-POSIX event loops or loops running off the main thread do not support POSIX
                # signal handlers.
                logger.debug("Signal %s is not supported on this event loop", sig.name)

    event_queue: asyncio.Queue[NetworkEvent] = asyncio.Queue(maxsize=4096)
    repository = DeviceRepository(config.storage.db_path)
    mqtt_bridge = MqttBridge(
        config.mqtt,
        devices=config.devices,
        client_factory=client_factory,
    )
    notifier = NotificationHub(
        config.telegram,
        config.notifications,
        telegram_transport=telegram_transport,
        webhook_transport=webhook_transport,
    )
    security_monitor = SecurityMonitor(
        config,
        repository=repository,
        mqtt_bridge=mqtt_bridge,
        notifier=notifier,
        port_scanner=port_scanner,
    )
    state_engine = StateEngine(
        config,
        event_queue,
        repository=repository,
        mqtt_bridge=mqtt_bridge,
        security_monitor=security_monitor,
    )
    security_monitor.set_iot_targets_provider(state_engine.get_iot_scan_targets)
    prober = ActiveProber(
        config.network,
        config.presence,
        event_queue,
        targets_provider=state_engine.get_grace_targets,
        probe_transport=probe_transport,
        sweep_transport=sweep_transport,
    )
    sweep_lock = asyncio.Lock()
    reload_lock = asyncio.Lock()
    reload_tasks: set[asyncio.Task[tuple[bool, str]]] = set()
    dns_collector: DnsLogCollector | None = None
    http_server: LocalHttpServer | None = None

    async def _run_sweep_action() -> int:
        if sweep_lock.locked():
            logger.info("Subnet sweep already running; ignoring duplicate request")
            return 0
        async with sweep_lock:
            return await prober.sweep_subnet(managed_stop)

    async def _reset_baseline_action(target: str) -> tuple[int, int]:
        cleaned = target.strip()
        by_slug = {dev.slug: dev.mac for dev in active_config.devices}
        mac = by_slug[cleaned] if cleaned in by_slug else normalize_mac(cleaned)
        return await security_monitor.reset_iot_device_baseline(mac)

    async def _reload_config_action() -> tuple[bool, str]:
        nonlocal active_config
        async with reload_lock:
            try:
                new_config = await asyncio.to_thread(load_config, config_path)
            except (OSError, ValueError, ValidationError) as exc:
                logger.error("Configuration reload rejected; keeping active config: %s", exc)
                return False, str(exc)

            restart_only = find_restart_required_changes(active_config, new_config)
            if restart_only:
                logger.warning(
                    "Configuration reload applied dynamic changes, but these fields require a "
                    "full restart: %s",
                    ", ".join(restart_only),
                )

            # Preserve active broker transport/topic settings on the live MQTT session while
            # allowing `commands_enabled` and `devices` changes to take effect immediately.
            live_mqtt_cfg = active_config.mqtt.model_copy(
                update={"commands_enabled": new_config.mqtt.commands_enabled}
            )
            security_monitor.reload_config(new_config)
            await state_engine.reload_config(new_config)
            prober.update_config(new_config.network, new_config.presence)
            notifier.update_config(new_config.telegram, new_config.notifications)
            if dns_collector is not None and new_config.dns.enabled:
                dns_collector.update_config(new_config.dns)
            if http_server is not None:
                http_server.update_auth_token(new_config.http.auth_token)
            await mqtt_bridge.update_configuration(live_mqtt_cfg, new_config.devices)
            active_config = new_config

            msg = f"Reloaded configuration ({len(new_config.devices)} devices)"
            if restart_only:
                msg = f"{msg}; restart required for: {', '.join(restart_only)}"
            logger.info("%s", msg)
            return True, msg

    def _schedule_sighup_reload() -> None:
        logger.info("Received SIGHUP; triggering hot configuration reload")
        task = loop.create_task(_reload_config_action())
        reload_tasks.add(task)
        task.add_done_callback(reload_tasks.discard)

    if hasattr(signal, "SIGHUP"):
        try:
            loop.add_signal_handler(signal.SIGHUP, _schedule_sighup_reload)
            registered_signals.append(signal.SIGHUP)
        except NotImplementedError:
            logger.debug("SIGHUP is not supported on this event loop")

    async def _handle_mqtt_command(action: CommandAction, target_slug: str | None) -> None:
        if action == "clear_alert":
            await security_monitor.clear_alert_now()
        elif action == "sweep":
            await _run_sweep_action()
        elif action == "reset_baseline" and target_slug is not None:
            match = next(
                (
                    dev
                    for dev in active_config.devices
                    if dev.slug == target_slug and dev.role == "iot"
                ),
                None,
            )
            if match is not None:
                await security_monitor.reset_iot_device_baseline(match.mac)
        elif action == "reload":
            await _reload_config_action()

    mqtt_bridge.set_command_handler(_handle_mqtt_command)
    sniffer = PacketSniffer(
        config.network,
        event_queue,
        sniffer_factory=sniffer_factory,
    )

    if config.http.enabled:

        def _get_health_snapshot() -> dict[str, object]:
            summary = state_engine.compute_metrics()
            return {
                "bpf_capturing": sniffer.is_capturing,
                "mqtt_connected": mqtt_bridge.is_connected,
                "uptime_sec": time.monotonic() - started_mono,
                "devices_online": summary.online_total,
                "metrics": summary.to_dict(),
                "alert_counts": security_monitor.alert_counts,
                "mqtt_dropped_total": mqtt_bridge.total_dropped,
                "security_alert_active": mqtt_bridge.security_alert_active,
            }

        def _get_status_snapshot() -> dict[str, object]:
            summary = state_engine.compute_metrics()
            return {
                "version": __version__,
                "uptime_sec": round(time.monotonic() - started_mono, 1),
                "bpf_capturing": sniffer.is_capturing,
                "mqtt_connected": mqtt_bridge.is_connected,
                "security_alert_active": mqtt_bridge.security_alert_active,
                "metrics": summary.to_dict(),
                "devices": state_engine.snapshot_devices(),
            }

        def _get_discover_snapshot() -> dict[str, object]:
            devices = state_engine.snapshot_devices()
            unknowns = [
                DiscoveredHost(
                    mac=str(d["mac"]),
                    ip=d["ip"] if isinstance(d["ip"], str) else None,
                    ipv6=(
                        d["ipv6"]
                        if isinstance(d["ipv6"], str)
                        else (
                            d["ipv6_link_local"] if isinstance(d["ipv6_link_local"], str) else None
                        )
                    ),
                    vendor=d["vendor"] if isinstance(d["vendor"], str) else None,
                    hostname=d["hostname"] if isinstance(d["hostname"], str) else None,
                    device_model=d["model"] if isinstance(d["model"], str) else None,
                    os_hint=d["os_hint"] if isinstance(d["os_hint"], str) else None,
                    mdns_services=tuple(d["services"]) if isinstance(d["services"], list) else (),
                    is_randomized=bool(d["is_randomized"]),
                    last_seen=float(d["last_seen"]),
                )
                for d in devices
                if d["role"] == "untrusted"
            ]
            yaml_snippet = format_discover_yaml(
                unknowns,
                existing_slugs=[dev.slug for dev in active_config.devices],
            )
            return {
                "count": len(unknowns),
                "devices": [d for d in devices if d["role"] == "untrusted"],
                "yaml": yaml_snippet,
            }

        http_server = LocalHttpServer(
            config.http,
            HttpCallbacks(
                get_health=_get_health_snapshot,
                get_status=_get_status_snapshot,
                get_events=lambda limit: repository.list_recent_events(limit=limit),
                get_discover=_get_discover_snapshot,
                on_clear_alert=security_monitor.clear_alert_now,
                on_sweep=_run_sweep_action,
                on_reload=_reload_config_action,
                on_reset_baseline=_reset_baseline_action,
            ),
        )

    try:
        # Deliberately sequential bootstrap before spawning the TaskGroup: verify SQLite access
        # and CAP_NET_RAW capture permissions up front, and hydrate known MACs and initial states
        # before live packet ingestion or MQTT publishing begins.
        await repository.connect()
        await security_monitor.initialize()
        await state_engine.initialize()
        await sniffer.start()
        security_monitor.set_host_binding_provider(sniffer.host_binding)
        security_monitor.set_host_bindings_provider(sniffer.host_bindings)
        # Seed the host's own IPv4/IPv6 addresses immediately so they are protected before
        # `StateEngine` processes its first captured packet rather than waiting for
        # `SecurityMonitor.run()`'s first tick.
        security_monitor.refresh_host_binding()
        # Under systemd (`Type=notify`), `READY=1` is sent only after SQLite and the BPF socket are
        # live; `run_heartbeat` then keeps the service watchdog fed with periodic `WATCHDOG=1`.
        systemd_notify = has_systemd_notify()
        if systemd_notify:
            sd_notify("READY=1")
        if config.dns.enabled:
            # Restore the persisted DNS cursor only if it falls within the most recent
            # `poll_interval_sec` window. After longer downtime, discard the saved cursor and
            # tie-breaker signatures so historical DNS rows are not correlated against newer DHCP
            # leases.
            saved_cursor_raw = await repository.get_daemon_state("dns_cursor_ts")
            saved_cursor = 0.0
            saved_seen: list[tuple[str, str, str]] = []
            if saved_cursor_raw is not None:
                with contextlib.suppress(ValueError, TypeError):
                    parsed = json.loads(saved_cursor_raw)
                    if isinstance(parsed, dict):
                        saved_cursor = float(parsed.get("ts", 0.0))
                        raw_seen = parsed.get("seen", [])
                        if isinstance(raw_seen, list):
                            saved_seen = [
                                (str(item[0]), str(item[1]), str(item[2]))
                                for item in raw_seen
                                if isinstance(item, list) and len(item) == 3
                            ]
                    elif isinstance(parsed, int | float):
                        saved_cursor = float(parsed)
            floor_cursor = max(0.0, time.time() - config.dns.poll_interval_sec)
            if saved_cursor >= floor_cursor:
                initial_cursor = saved_cursor
                initial_seen = saved_seen
            else:
                initial_cursor = floor_cursor
                initial_seen = []

            async def _persist_dns_cursor(cursor_ts: float) -> None:
                assert dns_collector is not None
                payload = json.dumps(
                    {
                        "ts": cursor_ts,
                        "seen": [list(sig) for sig in sorted(dns_collector.seen_at_cursor)],
                    }
                )
                await repository.set_daemon_state("dns_cursor_ts", payload)

            dns_collector = DnsLogCollector(
                config.dns,
                on_queries=security_monitor.inspect_dns_queries,
                transport=dns_transport,
                initial_cursor_ts=initial_cursor,
                initial_seen_at_cursor=initial_seen,
                on_cursor_advanced=_persist_dns_cursor,
            )

        if http_server is not None:
            await http_server.start()
            if on_http_started is not None and http_server.bound_port is not None:
                on_http_started(http_server.bound_port)

        async with asyncio.TaskGroup() as task_group:
            task_group.create_task(mqtt_bridge.connect_and_run(managed_stop))
            task_group.create_task(state_engine.run(managed_stop))
            task_group.create_task(prober.run(managed_stop))
            task_group.create_task(security_monitor.run(managed_stop))
            task_group.create_task(notifier.run(managed_stop))
            task_group.create_task(sniffer.supervise(managed_stop))
            if dns_collector is not None:
                task_group.create_task(dns_collector.run(managed_stop))
            if heartbeat_file is not None or systemd_notify:
                task_group.create_task(
                    run_heartbeat(
                        heartbeat_file,
                        managed_stop,
                        lambda: sniffer.is_capturing,
                        interval_sec=heartbeat_interval_sec,
                        notify_systemd=systemd_notify,
                    )
                )
    finally:
        if reload_tasks:
            await asyncio.gather(*list(reload_tasks), return_exceptions=True)
        if http_server is not None:
            await http_server.stop()
        await sniffer.stop()
        if dns_collector is not None:
            await dns_collector.close()
        await notifier.close()
        await repository.close()
        for sig in registered_signals:
            with contextlib.suppress(NotImplementedError):
                loop.remove_signal_handler(sig)
        logger.info("NetPresence Sentinel stopped cleanly")


def cli(argv: Sequence[str] | None = None) -> None:
    """Console script entry point for the `netpresence` command."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    configure_logging(args.log_level)

    try:
        if args.check_config:
            print(describe_config(load_config(args.config), args.config))
            return
        if args.status:
            print(asyncio.run(format_status_report(load_config(args.config))))
            return
        if args.events:
            print(asyncio.run(format_events_report(load_config(args.config), limit=args.limit)))
            return
        if args.reset_baseline is not None:
            print(asyncio.run(reset_device_baseline(load_config(args.config), args.reset_baseline)))
            return
        if args.discover:
            print(asyncio.run(format_discover_report(load_config(args.config), active=args.active)))
            return
        asyncio.run(run_daemon(args.config, heartbeat_file=args.heartbeat_file))
    except (OSError, aiosqlite.Error, ValueError, ValidationError, RuntimeError) as exc:
        logger.error("Fatal startup error: %s", exc)
        # `from None` omits internal tracebacks on expected configuration, permission, or SQLite
        # startup failures, leaving a single clean diagnostic line in service logs.
        raise SystemExit(1) from None
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    cli()
