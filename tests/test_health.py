"""Tests for the Docker `HEALTHCHECK` heartbeat and systemd `sd_notify` watchdog."""

import asyncio
import os
import socket
import time
from pathlib import Path

import pytest

from netpresence.health import has_systemd_notify, heartbeat_age, main, run_heartbeat, sd_notify


async def test_heartbeat_follows_daemon_health_and_is_removed_on_stop(tmp_path: Path) -> None:
    """Verify the heartbeat advances only while healthy and is unlinked on clean shutdown."""
    path = tmp_path / "netpresence.heartbeat"
    healthy = False
    checks: asyncio.Queue[None] = asyncio.Queue()

    def is_healthy() -> bool:
        checks.put_nowait(None)
        return healthy

    def set_healthy(value: bool) -> None:
        nonlocal healthy
        healthy = value
        # Drain notifications from prior polls so `wait_checks` synchronizes on the updated state.
        while not checks.empty():
            checks.get_nowait()

    async def wait_checks(count: int) -> None:
        # `run_heartbeat` writes the file synchronously right after calling `is_healthy()`, with
        # no intervening await points, so synchronizing on `checks` makes assertions deterministic.
        for _ in range(count):
            await asyncio.wait_for(checks.get(), timeout=1.0)

    stop_event = asyncio.Event()
    task = asyncio.create_task(run_heartbeat(path, stop_event, is_healthy, interval_sec=0.01))

    # Capture unhealthy from startup: the heartbeat file is never created.
    await wait_checks(3)
    assert not path.exists()

    # Capture becomes healthy: the heartbeat file appears.
    set_healthy(True)
    await wait_checks(1)
    assert path.exists()

    # Capture drops again: rewind `st_mtime` and verify it stops advancing.
    set_healthy(False)
    os.utime(path, (1000.0, 1000.0))
    await wait_checks(3)
    assert path.stat().st_mtime == 1000.0

    stop_event.set()
    await asyncio.wait_for(task, timeout=1.0)
    assert not path.exists()


def test_health_check_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Verify `python -m netpresence.health` returns 0 for fresh heartbeats and 1 otherwise."""
    path = tmp_path / "netpresence.heartbeat"

    assert heartbeat_age(path) is None
    assert main([str(path)]) == 1
    assert "heartbeat file does not exist" in capsys.readouterr().err

    path.touch()
    assert main([str(path), "--max-age", "60"]) == 0
    assert capsys.readouterr().out.startswith("OK:")

    stale = time.time() - 120.0
    os.utime(path, (stale, stale))
    age = heartbeat_age(path)
    assert age is not None and 119.0 <= age <= 125.0
    assert main([str(path), "--max-age", "60"]) == 1
    assert "UNHEALTHY: last heartbeat was" in capsys.readouterr().err
    assert main([str(path), "--max-age", "300"]) == 0


async def test_sd_notify_watchdog_and_stopping_over_unix_socket(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify `READY=1`, `WATCHDOG=1`, and `STOPPING=1` delivery over `NOTIFY_SOCKET`."""
    monkeypatch.delenv("NOTIFY_SOCKET", raising=False)
    assert has_systemd_notify() is False
    assert sd_notify("READY=1") is False

    sock_path = tmp_path / "notify.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server:
        server.bind(str(sock_path))
        server.settimeout(1.0)
        monkeypatch.setenv("NOTIFY_SOCKET", str(sock_path))
        assert has_systemd_notify() is True
        assert sd_notify("READY=1") is True
        assert server.recv(64) == b"READY=1"

        stop_event = asyncio.Event()
        task = asyncio.create_task(
            run_heartbeat(
                None,
                stop_event,
                lambda: True,
                interval_sec=0.01,
                notify_systemd=True,
            )
        )
        first = await asyncio.to_thread(server.recv, 64)
        assert first == b"WATCHDOG=1"

        stop_event.set()
        await asyncio.wait_for(task, timeout=1.0)
        received: list[bytes] = []
        server.settimeout(0.05)
        while True:
            try:
                received.append(server.recv(64))
            except TimeoutError:
                break
        assert b"STOPPING=1" in received
