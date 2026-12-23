"""Main asyncio orchestrator and CLI entry point for NetPresence Sentinel."""

import argparse
import asyncio
import contextlib
import json
import logging
import signal
import time
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

import aiosqlite
import httpx
from pydantic import ValidationError

from netpresence import __version__
from netpresence.bridge.mqtt_client import ClientFactory, MqttBridge
from netpresence.bridge.notifier import TelegramNotifier
from netpresence.config import AppConfig, load_config
from netpresence.core.security import PortScanner, SecurityMonitor
from netpresence.core.state_engine import StateEngine
from netpresence.health import has_systemd_notify, run_heartbeat, sd_notify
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
        ip_text = rec.last_ip or "-"
        vendor_text = rec.vendor or ("Randomized MAC" if rec.is_randomized else "-")
        lines.append(
            f"  [{rec.state.value:<5}] {role_text:<9} {label:<18} {rec.mac}  "
            f"{ip_text:<15} {vendor_text} (last seen: {_format_utc(rec.last_seen)})"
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
    return "\n".join(
        [
            f"Valid configuration: {path}",
            f"  Network: interface {network.interface}, subnet {network.subnet}, gateway {gateway}",
            f"  MQTT: {mqtt.host}:{mqtt.port} ({tls_text}, base_topic={mqtt.base_topic}, "
            f"discovery_prefix={mqtt.discovery_prefix}, client_id={mqtt.client_id})",
            f"  Devices: {len(config.devices)} ({roles_text})",
            f"  Protected static IPs: {static_text} (authorized ARP proxies: {proxies})",
            f"  Soft sweep: {sweep}",
            f"  Telegram: {telegram_text}",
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
    port_scanner: PortScanner | None = None,
    dns_transport: httpx.AsyncBaseTransport | None = None,
    heartbeat_file: Path | None = None,
    heartbeat_interval_sec: float = 15.0,
) -> None:
    """Initialize and orchestrate all asynchronous daemon components until signaled to stop.

    When `heartbeat_file` is provided, the file is touched every `heartbeat_interval_sec` while
    BPF capture remains healthy and removed on shutdown.
    """
    config = await asyncio.to_thread(load_config, config_path)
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
    notifier = TelegramNotifier(
        config.telegram,
        transport=telegram_transport,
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
    sniffer = PacketSniffer(
        config.network,
        event_queue,
        sniffer_factory=sniffer_factory,
    )
    dns_collector: DnsLogCollector | None = None

    try:
        # Deliberately sequential bootstrap before spawning the TaskGroup: verify SQLite access
        # and CAP_NET_RAW capture permissions up front, and hydrate known MACs and initial states
        # before live packet ingestion or MQTT publishing begins.
        await repository.connect()
        await security_monitor.initialize()
        await state_engine.initialize()
        await sniffer.start()
        security_monitor.set_host_binding_provider(sniffer.host_binding)
        # Seed the host's own IPv4 immediately so it is protected before `StateEngine` processes
        # its first captured packet rather than waiting for `SecurityMonitor.run()`'s first tick.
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
