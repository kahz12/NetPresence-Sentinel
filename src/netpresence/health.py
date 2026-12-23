"""Health heartbeat for Docker `HEALTHCHECK` and systemd `sd_notify` watchdog integration.

While the asyncio event loop is responsive and BPF capture stays active, the daemon touches a
heartbeat file (for example `/tmp/netpresence.heartbeat`) and, when `NOTIFY_SOCKET` is present,
sends `WATCHDOG=1` datagrams to systemd every `interval_sec`. Running
`python -m netpresence.health <file>` exits with status 1 if the file is missing or older than
`--max-age`.

This module intentionally relies only on the Python standard library: Docker spawns
`python -m netpresence.health` in a fresh subprocess every 30 s, so avoiding heavy imports such as
Scapy or Pydantic keeps probe startup latency and CPU overhead negligible.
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
    """Return whether the process was launched by systemd with `NOTIFY_SOCKET` set."""
    return bool(os.environ.get("NOTIFY_SOCKET"))


def sd_notify(message: str, *, socket_path: str | None = None) -> bool:
    """Send an `sd_notify` datagram (`READY=1`, `WATCHDOG=1`, `STOPPING=1`) to systemd.

    Implemented directly over an `AF_UNIX` datagram socket so this module remains dependency-free.
    Abstract-namespace sockets prefixed with `@` are translated to a leading NUL byte as required
    by Linux.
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
    """Create or refresh the heartbeat file; return `False` if the write fails."""
    try:
        path.touch()
    except OSError:
        return False
    return True


def remove_heartbeat(path: Path) -> None:
    """Remove the heartbeat file so a stopped daemon is never reported as healthy."""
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
    """Refresh the heartbeat file and/or systemd watchdog while `is_healthy()` holds."""
    try:
        while not stop_event.is_set():
            # When `is_healthy()` is false we skip refreshing instead of unlinking immediately:
            # this gives `PacketSniffer.supervise` headroom to recover from transient interface
            # drops before `--max-age` expires, while clean shutdown removes the file in `finally`.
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
    """Return seconds elapsed since the heartbeat file was last touched, or `None` if absent."""
    try:
        modified_at = path.stat().st_mtime
    except OSError:
        return None
    return (time.time() if now is None else now) - modified_at


def main(argv: Sequence[str] | None = None) -> int:
    """Health check CLI: return 0 when the heartbeat is fresh, 1 when missing or stale."""
    parser = argparse.ArgumentParser(
        prog="python -m netpresence.health",
        description="Verify that the NetPresence Sentinel daemon heartbeat is fresh.",
    )
    parser.add_argument("heartbeat_file", type=Path, help="Path to the daemon heartbeat file.")
    parser.add_argument(
        "--max-age",
        type=float,
        default=DEFAULT_MAX_AGE_SEC,
        help=f"Maximum accepted heartbeat age in seconds (default: {DEFAULT_MAX_AGE_SEC:.0f}).",
    )
    args = parser.parse_args(argv)

    age = heartbeat_age(args.heartbeat_file)
    if age is None:
        print(f"UNHEALTHY: heartbeat file does not exist: {args.heartbeat_file}", file=sys.stderr)
        return 1
    if age > args.max_age:
        print(
            f"UNHEALTHY: last heartbeat was {age:.0f}s ago (max {args.max_age:.0f}s)",
            file=sys.stderr,
        )
        return 1
    print(f"OK: last heartbeat was {age:.0f}s ago")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
