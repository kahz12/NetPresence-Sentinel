"""Utilidades para impedir que credenciales (tokens, contraseñas) lleguen a los logs."""

from collections.abc import Iterable
from urllib.parse import quote, quote_plus

import httpx

REDACTED = "***"


def redact_secrets(text: str, secrets: Iterable[str | None]) -> str:
    """Reemplaza cada secreto, literal o codificado para URL, por `***`."""
    variants: set[str] = set()
    for secret in secrets:
        if not secret:
            continue
        # Cubre credenciales insertadas tanto en segmentos de ruta (`quote`) como en parámetros de
        # consulta (`quote_plus` y `safe=""`), donde `/` y espacios se codifican de forma distinta.
        variants.update({secret, quote(secret), quote(secret, safe=""), quote_plus(secret)})

    redacted = text
    # Sustituir de mayor a menor longitud impide dejar fragmentos parciales cuando una variante
    # contiene a otra (por ejemplo, una forma codificada más larga que el literal).
    for variant in sorted(variants, key=len, reverse=True):
        redacted = redacted.replace(variant, REDACTED)
    return redacted


def describe_http_error(exc: BaseException, secrets: Iterable[str | None] = ()) -> str:
    """Resume un fallo HTTP sin exponer la URL de la petición, que puede incluir credenciales."""
    if isinstance(exc, httpx.HTTPStatusError):
        # La representación por defecto de `httpx.HTTPStatusError` cita la URL completa (incluidos
        # el token en Telegram y `auth=` en Pi-hole v5); aquí solo se conserva código y motivo.
        response = exc.response
        return f"HTTP {response.status_code} {response.reason_phrase}".strip()
    return redact_secrets(f"{type(exc).__name__}: {exc}", secrets)
