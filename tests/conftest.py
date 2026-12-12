"""Fixtures compartidas de la suite de pruebas."""

import logging
import subprocess
from collections.abc import Iterator
from pathlib import Path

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


@pytest.fixture(scope="session")
def tls_cert_files(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    """Genera certificados ECDSA P-256 efímeros para pruebas TLS sin versionar claves PEM.

    Mantener la generación en tiempo de ejecución (una única vez por sesión de pytest) evita
    incluir encabezados de clave privada en el repositorio y reproduce el flujo real de una CA
    privada con extensión `subjectAltName` (`DNS:mosquitto.lan, IP:127.0.0.1`) más una segunda CA
    ajena para validar el rechazo ante suplantación.
    """
    cert_dir = tmp_path_factory.mktemp("tls_certs")
    ca_key = cert_dir / "ca.key"
    ca_crt = cert_dir / "ca.crt"
    srv_key = cert_dir / "server.key"
    srv_csr = cert_dir / "server.csr"
    srv_ext = cert_dir / "server.ext"
    srv_crt = cert_dir / "server.crt"
    other_key = cert_dir / "other_ca.key"
    other_crt = cert_dir / "other_ca.crt"

    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-new",
            "-nodes",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_crt),
            "-days",
            "2",
            "-subj",
            "/CN=NetPresenceTestCA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True,
        capture_output=True,
    )

    subprocess.run(
        [
            "openssl",
            "req",
            "-new",
            "-nodes",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            str(srv_key),
            "-out",
            str(srv_csr),
            "-subj",
            "/CN=mosquitto.lan",
        ],
        check=True,
        capture_output=True,
    )
    srv_ext.write_text("subjectAltName=DNS:mosquitto.lan,IP:127.0.0.1\n", encoding="utf-8")
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(srv_csr),
            "-CA",
            str(ca_crt),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(srv_crt),
            "-days",
            "2",
            "-extfile",
            str(srv_ext),
        ],
        check=True,
        capture_output=True,
    )

    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-new",
            "-nodes",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            str(other_key),
            "-out",
            str(other_crt),
            "-days",
            "2",
            "-subj",
            "/CN=UntrustedTestCA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True,
        capture_output=True,
    )

    return {
        "ca": ca_crt,
        "server_cert": srv_crt,
        "server_key": srv_key,
        "other_ca": other_crt,
    }
