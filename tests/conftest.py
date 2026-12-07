"""Fixtures compartidas de la suite de pruebas."""

import logging
from collections.abc import Iterator

import pytest

from netpresence.main import HTTP_CLIENT_LOGGERS


@pytest.fixture
def restore_http_loggers() -> Iterator[None]:
    """Restaura los niveles de `httpx` y `httpcore` tras ejecutar `configure_logging`.

    `configure_logging` muta el estado global del módulo `logging` para impedir que los clientes
    HTTP registren URLs con credenciales; esta fixture aísla ese cambio por prueba.
    """
    saved = {name: logging.getLogger(name).level for name in HTTP_CLIENT_LOGGERS}
    yield
    for name, level in saved.items():
        logging.getLogger(name).setLevel(level)
