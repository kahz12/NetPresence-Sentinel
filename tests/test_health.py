"""Pruebas del heartbeat de salud usado por el HEALTHCHECK de Docker."""

import asyncio
import os
import time
from pathlib import Path

import pytest

from netpresence.health import heartbeat_age, main, run_heartbeat


async def test_heartbeat_follows_daemon_health_and_is_removed_on_stop(tmp_path: Path) -> None:
    """El heartbeat solo avanza mientras el demonio está sano y desaparece al detenerse."""
    path = tmp_path / "netpresence.heartbeat"
    healthy = False
    checks: asyncio.Queue[None] = asyncio.Queue()

    def is_healthy() -> bool:
        checks.put_nowait(None)
        return healthy

    def set_healthy(value: bool) -> None:
        nonlocal healthy
        healthy = value
        # Vacía las notificaciones de consultas previas para sincronizar sobre el nuevo estado.
        while not checks.empty():
            checks.get_nowait()

    async def wait_checks(count: int) -> None:
        # `run_heartbeat` escribe el archivo inmediatamente tras consultar `is_healthy()`, sin
        # puntos de suspensión intermedios, por lo que esperar `checks` hace la prueba determinista.
        for _ in range(count):
            await asyncio.wait_for(checks.get(), timeout=1.0)

    stop_event = asyncio.Event()
    task = asyncio.create_task(run_heartbeat(path, stop_event, is_healthy, interval_sec=0.01))

    # Captura BPF caída desde el arranque: nunca se escribe el heartbeat.
    await wait_checks(3)
    assert not path.exists()

    # Captura activa: el archivo aparece.
    set_healthy(True)
    await wait_checks(1)
    assert path.exists()

    # Captura caída de nuevo: se fija un `st_mtime` antiguo y se comprueba que deja de avanzar.
    set_healthy(False)
    os.utime(path, (1000.0, 1000.0))
    await wait_checks(3)
    assert path.stat().st_mtime == 1000.0

    stop_event.set()
    await asyncio.wait_for(task, timeout=1.0)
    assert not path.exists()


def test_health_check_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """`python -m netpresence.health` da 0 con heartbeat reciente y 1 si falta o está vencido."""
    path = tmp_path / "netpresence.heartbeat"

    assert heartbeat_age(path) is None
    assert main([str(path)]) == 1
    assert "no existe el heartbeat" in capsys.readouterr().err

    path.touch()
    assert main([str(path), "--max-age", "60"]) == 0
    assert capsys.readouterr().out.startswith("OK:")

    stale = time.time() - 120.0
    os.utime(path, (stale, stale))
    age = heartbeat_age(path)
    assert age is not None and 119.0 <= age <= 125.0
    assert main([str(path), "--max-age", "60"]) == 1
    assert "UNHEALTHY: último heartbeat hace" in capsys.readouterr().err
    assert main([str(path), "--max-age", "300"]) == 0
