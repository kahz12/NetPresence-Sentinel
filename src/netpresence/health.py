"""Heartbeat de salud para el `HEALTHCHECK` de Docker y watchdog `sd_notify` de systemd.

El demonio actualiza un archivo de heartbeat (p. ej. `/tmp/netpresence.heartbeat`) y, si detecta
`NOTIFY_SOCKET`, envía pulsos `WATCHDOG=1` a systemd cada `interval_sec` mientras el bucle asyncio
responde y la captura BPF permanece activa. `python -m netpresence.health <archivo>` termina con
código 1 si el archivo falta o supera `--max-age`.

Este módulo usa exclusivamente la biblioteca estándar: Docker lanza `python -m netpresence.health`
en un subproceso nuevo cada 30 s, de modo que evitar importaciones pesadas (como Scapy o Pydantic)
mantiene despreciable el consumo de CPU y tiempo de arranque de cada comprobación.
"""

import argparse
import asyncio
import contextlib
import os
import socket
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path

DEFAULT_HEARTBEAT_INTERVAL_SEC = 15.0
DEFAULT_MAX_AGE_SEC = 60.0


def has_systemd_notify() -> bool:
    """Indica si el proceso arrancó bajo systemd con `NOTIFY_SOCKET` disponible."""
    return bool(os.environ.get("NOTIFY_SOCKET"))


def sd_notify(message: str, *, socket_path: str | None = None) -> bool:
    """Envía una notificación `sd_notify` (`READY=1`, `WATCHDOG=1`, `STOPPING=1`) a systemd.

    Implementación directa sobre socket Unix datagrama sin dependencias externas para preservar la
    naturaleza stdlib-only de este módulo.
    """
    raw_path = os.environ.get("NOTIFY_SOCKET") if socket_path is None else socket_path
    if not raw_path:
        return False
    address: str | bytes = "\0" + raw_path[1:] if raw_path.startswith("@") else raw_path
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.sendto(message.encode("utf-8"), address)
    except OSError:
        return False
    return True


def write_heartbeat(path: Path) -> bool:
    """Crea o actualiza el archivo de heartbeat; retorna `False` si no se pudo escribir."""
    try:
        path.touch()
    except OSError:
        return False
    return True


def remove_heartbeat(path: Path) -> None:
    """Elimina el heartbeat para que un demonio detenido nunca parezca sano."""
    with contextlib.suppress(OSError):
        path.unlink(missing_ok=True)


async def run_heartbeat(
    path: Path | None,
    stop_event: asyncio.Event,
    is_healthy: Callable[[], bool],
    *,
    interval_sec: float = DEFAULT_HEARTBEAT_INTERVAL_SEC,
    notify_systemd: bool = False,
) -> None:
    """Actualiza el heartbeat y/o watchdog systemd mientras `is_healthy()` sea cierto."""
    try:
        while not stop_event.is_set():
            # Si `is_healthy()` es falso se omite la actualización en lugar de borrar el archivo al
            # instante: concede margen a `PacketSniffer.supervise` para recuperar cortes breves de
            # interfaz antes de superar `--max-age`, mientras que el apagado sí lo elimina abajo.
            if is_healthy():
                if path is not None:
                    write_heartbeat(path)
                if notify_systemd:
                    sd_notify("WATCHDOG=1")
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=interval_sec)
            except TimeoutError:
                continue
    finally:
        if path is not None:
            remove_heartbeat(path)
        if notify_systemd:
            sd_notify("STOPPING=1")


def heartbeat_age(path: Path, now: float | None = None) -> float | None:
    """Segundos desde la última actualización del heartbeat, o `None` si no existe."""
    try:
        modified_at = path.stat().st_mtime
    except OSError:
        return None
    return (time.time() if now is None else now) - modified_at


def main(argv: Sequence[str] | None = None) -> int:
    """Chequeo de salud: 0 si el heartbeat es reciente, 1 si falta o está vencido."""
    parser = argparse.ArgumentParser(
        prog="python -m netpresence.health",
        description="Verifica que el heartbeat del demonio NetPresence Sentinel sea reciente.",
    )
    parser.add_argument("heartbeat_file", type=Path, help="Archivo de heartbeat del demonio.")
    parser.add_argument(
        "--max-age",
        type=float,
        default=DEFAULT_MAX_AGE_SEC,
        help=f"Antigüedad máxima aceptada en segundos (por defecto: {DEFAULT_MAX_AGE_SEC:.0f}).",
    )
    args = parser.parse_args(argv)

    age = heartbeat_age(args.heartbeat_file)
    if age is None:
        print(f"UNHEALTHY: no existe el heartbeat {args.heartbeat_file}", file=sys.stderr)
        return 1
    if age > args.max_age:
        print(
            f"UNHEALTHY: último heartbeat hace {age:.0f}s (máximo {args.max_age:.0f}s)",
            file=sys.stderr,
        )
        return 1
    print(f"OK: último heartbeat hace {age:.0f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
