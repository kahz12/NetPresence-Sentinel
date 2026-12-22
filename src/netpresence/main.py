"""Orquestador principal asyncio y punto de entrada CLI de NetPresence Sentinel."""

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

# httpx registra en INFO la URL completa de cada petición. La URL de la API de Telegram contiene
# el token del bot (y la de Pi-hole v5, su contraseña), así que se limitan a WARNING o superior.
HTTP_CLIENT_LOGGERS: tuple[str, ...] = ("httpx", "httpcore")


def configure_logging(level: str) -> None:
    """Configura el logging del demonio sin exponer credenciales de clientes HTTP."""
    logging.basicConfig(
        level=getattr(logging, level),
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    )
    for name in HTTP_CLIENT_LOGGERS:
        logging.getLogger(name).setLevel(logging.WARNING)


def build_arg_parser() -> argparse.ArgumentParser:
    """Construye el parser de argumentos de línea de comandos."""
    parser = argparse.ArgumentParser(
        prog="netpresence",
        description="NetPresence Sentinel: demonio de presencia LAN y seguridad IoT.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("config.yaml"),
        help="Ruta al archivo de configuración YAML (por defecto: config.yaml).",
    )
    parser.add_argument(
        "--log-level",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        default="INFO",
        help="Nivel de logging del demonio (por defecto: INFO).",
    )
    parser.add_argument(
        "--heartbeat-file",
        type=Path,
        default=None,
        help=(
            "Archivo que el demonio actualiza mientras está sano, para el HEALTHCHECK de "
            "Docker (`python -m netpresence.health <archivo>`). Por defecto, desactivado."
        ),
    )
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument(
        "--check-config",
        action="store_true",
        help=(
            "Valida el archivo de configuración, muestra un resumen sin secretos y termina "
            "(código 0 si es válido, 1 si no). No captura tráfico."
        ),
    )
    actions.add_argument(
        "--status",
        action="store_true",
        help=(
            "Consulta la base SQLite en solo lectura y muestra el estado actual de los "
            "dispositivos registrados sin interferir con el demonio."
        ),
    )
    actions.add_argument(
        "--events",
        action="store_true",
        help=(
            "Consulta los últimos registros de `events_log` (transiciones y alertas de seguridad) "
            "en solo lectura. Usa `--limit` para ajustar la cantidad."
        ),
    )
    actions.add_argument(
        "--reset-baseline",
        metavar="SLUG_O_MAC",
        default=None,
        help=(
            "Elimina las líneas base de puertos y DNS de un dispositivo IoT (por slug de "
            "config.yaml o MAC) para reaprenderlas desde cero."
        ),
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=20,
        help="Número máximo de filas a mostrar con `--events` (por defecto: 20).",
    )
    return parser


def _format_utc(timestamp: float) -> str:
    if timestamp <= 0.0:
        return "nunca"
    return datetime.fromtimestamp(timestamp, tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


async def format_status_report(config: AppConfig) -> str:
    """Lee `devices` en solo lectura y devuelve un resumen tabular del inventario en LAN."""
    async with DeviceRepository(config.storage.db_path, read_only=True) as repo:
        records = await repo.list_devices()

    if not records:
        return f"Sin dispositivos registrados en {config.storage.db_path}"

    state_order = {PresenceState.HOME: 0, PresenceState.GRACE: 1, PresenceState.AWAY: 2}
    ordered = sorted(
        records,
        key=lambda rec: (state_order[rec.state], rec.role, rec.slug or rec.mac),
    )
    counts = Counter(rec.state for rec in ordered)
    untrusted_online = sum(
        1
        for rec in ordered
        if rec.role == "untrusted" and rec.state in (PresenceState.HOME, PresenceState.GRACE)
    )
    lines = [
        f"Estado de dispositivos ({config.storage.db_path}): "
        f"total={len(ordered)}, HOME={counts[PresenceState.HOME]}, "
        f"GRACE={counts[PresenceState.GRACE]}, AWAY={counts[PresenceState.AWAY]}, "
        f"untrusted_online={untrusted_online}"
    ]
    for rec in ordered:
        label = rec.slug or "-"
        ip_text = rec.last_ip or "-"
        vendor_text = rec.vendor or ("MAC aleatoria" if rec.is_randomized else "-")
        lines.append(
            f"  [{rec.state.value:<5}] {rec.role:<9} {label:<18} {rec.mac}  "
            f"{ip_text:<15} {vendor_text} (última vez: {_format_utc(rec.last_seen)})"
        )
    return "\n".join(lines)


async def format_events_report(config: AppConfig, *, limit: int = 20) -> str:
    """Lee las últimas filas de `events_log` en solo lectura y las formatea para terminal."""
    if limit <= 0:
        raise ValueError("--limit debe ser mayor que 0")
    async with DeviceRepository(config.storage.db_path, read_only=True) as repo:
        events = await repo.list_recent_events(limit=limit)

    if not events:
        return f"Sin eventos registrados en {config.storage.db_path}"

    lines = [f"Últimos {len(events)} eventos ({config.storage.db_path}):"]
    for event in events:
        ts_text = _format_utc(float(event["timestamp"]))
        payload = json.dumps(event["payload"], ensure_ascii=False, sort_keys=True)
        lines.append(f"  {ts_text} | {event['event_type']:<14} | {event['mac']} | {payload}")
    return "\n".join(lines)


async def reset_device_baseline(config: AppConfig, target: str) -> str:
    """Elimina líneas base de puertos y DNS para el slug o MAC indicado en SQLite."""
    cleaned = target.strip()
    by_slug = {device.slug: device.mac for device in config.devices}
    if cleaned in by_slug:
        mac = by_slug[cleaned]
        label = f"{cleaned} ({mac})"
    else:
        mac = normalize_mac(cleaned)
        label = mac

    if not config.storage.db_path.is_file():
        raise FileNotFoundError(f"Base de datos no encontrada: {config.storage.db_path}")

    async with DeviceRepository(config.storage.db_path) as repo:
        ports_removed, dns_removed = await repo.reset_iot_baselines(mac)
    return (
        f"Líneas base reiniciadas para {label}: "
        f"{ports_removed} filas de puertos y {dns_removed} filas DNS eliminadas."
    )


def describe_config(config: AppConfig, path: Path) -> str:
    """Resumen legible (sin contraseñas ni tokens) de una configuración ya validada."""
    network = config.network
    gateway = (
        f"{network.gateway_ip} (gateway_mac {network.gateway_mac}: anti-ARP spoofing activo)"
        if network.gateway_mac
        else f"{network.gateway_ip} (sin gateway_mac: no se protege como IP fija)"
    )
    static_ips = [device.slug for device in config.devices if device.static_ip is not None]
    static_text = ", ".join(static_ips) or "ninguna en devices"
    proxies = len(config.security.arp_proxy_macs)
    roles = Counter(device.role for device in config.devices)
    roles_text = ", ".join(f"{role}={count}" for role, count in sorted(roles.items())) or "ninguno"
    presence = config.presence
    sweep = (
        f"cada {presence.sweep_interval_sec}s a {presence.sweep_rate_pps} pps"
        if presence.sweep_enabled
        else "desactivado"
    )
    telegram = config.telegram
    if telegram.enabled:
        extra = ", ".join(telegram.notify_event_types)
        telegram_text = f"activado (CRITICAL{' + ' + extra if extra else ''})"
    else:
        telegram_text = "desactivado"
    dns = config.dns
    dns_text = f"{dns.provider} en {dns.base_url}" if dns.enabled else "desactivada"
    mqtt = config.mqtt
    if mqtt.tls_enabled:
        tls_text = "TLS sin verificar hostname" if mqtt.tls_insecure else "TLS"
        if mqtt.ca_cert is not None:
            tls_text = f"{tls_text}, ca_cert={mqtt.ca_cert}"
    else:
        tls_text = "sin TLS"
    return "\n".join(
        [
            f"Configuración válida: {path}",
            f"  Red: interfaz {network.interface}, subred {network.subnet}, gateway {gateway}",
            f"  MQTT: {mqtt.host}:{mqtt.port} ({tls_text}, base_topic={mqtt.base_topic}, "
            f"discovery_prefix={mqtt.discovery_prefix}, client_id={mqtt.client_id})",
            f"  Dispositivos: {len(config.devices)} ({roles_text})",
            f"  IP fijas protegidas: {static_text} (proxies ARP autorizados: {proxies})",
            f"  Barrido suave: {sweep}",
            f"  Telegram: {telegram_text}",
            f"  Correlación DNS: {dns_text}",
            f"  Base de datos: {config.storage.db_path} "
            f"(retención: historial {config.storage.retention_days} días, "
            f"desconocidos {config.storage.untrusted_retention_days} días)",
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
    """Inicializa y orquesta los componentes asíncronos y el manejo de SIGINT/SIGTERM.

    Con `heartbeat_file`, el archivo se actualiza cada `heartbeat_interval_sec` mientras la
    captura BPF esté activa y se elimina al detenerse.
    """
    config = await asyncio.to_thread(load_config, config_path)
    logger.info(
        "Iniciando NetPresence Sentinel v%s (iface=%s, broker=%s:%d%s, dispositivos=%d)",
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
                # Los bucles fuera de POSIX o del hilo principal no soportan manejadores de señal.
                logger.debug("Señal %s no soportada en este loop", sig.name)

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
        # Secuencia de arranque deliberadamente secuencial antes de lanzar el TaskGroup: valida de
        # forma fail-fast la base SQLite y las capacidades CAP_NET_RAW del sniffer, e hidrata MACs
        # conocidas y estados iniciales antes de habilitar la captura pasiva y la publicación MQTT.
        await repository.connect()
        await security_monitor.initialize()
        await state_engine.initialize()
        await sniffer.start()
        security_monitor.set_host_binding_provider(sniffer.host_binding)
        # Bajo systemd (`Type=notify`), `READY=1` solo se emite tras validar SQLite y abrir el
        # socket BPF; a partir de aquí `run_heartbeat` mantiene el watchdog con `WATCHDOG=1`.
        systemd_notify = has_systemd_notify()
        if systemd_notify:
            sd_notify("READY=1")
        if config.dns.enabled:
            # Se restaura el cursor DNS persistido solo si cae dentro de la última ventana
            # `poll_interval_sec`. Si el demonio estuvo detenido más tiempo, se descartan el cursor
            # y las firmas previas para no cruzar consultas antiguas con concesiones DHCP nuevas.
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
        logger.info("NetPresence Sentinel detenido limpiamente")


def cli(argv: Sequence[str] | None = None) -> None:
    """Punto de entrada ejecutable para el comando `netpresence`."""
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
    except (FileNotFoundError, ValueError, ValidationError, RuntimeError) as exc:
        logger.error("Error fatal de inicio: %s", exc)
        # `from None` evita volcar trazas internas en fallos esperados de configuración o permisos,
        # dejando en los registros del servicio una única línea de diagnóstico limpia.
        raise SystemExit(1) from None
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    cli()
