"""Helpers that keep credentials (bot tokens, API passwords) out of logs and exceptions."""

from collections.abc import Iterable
from urllib.parse import quote, quote_plus

import httpx

REDACTED = "***"


def redact_secrets(text: str, secrets: Iterable[str | None]) -> str:
    """Replace every literal or URL-encoded form of each secret with `***`."""
    variants: set[str] = set()
    for secret in secrets:
        if not secret:
            continue
        # Credentials can appear in both path segments (`quote`) and query parameters (`quote_plus`
        # and `safe=""`), where `/` and whitespace encode differently depending on the URL part.
        variants.update({secret, quote(secret), quote(secret, safe=""), quote_plus(secret)})

    redacted = text
    # Replacing longest-first prevents leaving partial fragments behind when an encoded variant
    # contains or overlaps with the raw secret string.
    for variant in sorted(variants, key=len, reverse=True):
        redacted = redacted.replace(variant, REDACTED)
    return redacted


def describe_http_error(exc: BaseException, secrets: Iterable[str | None] = ()) -> str:
    """Summarize an HTTP failure without exposing the request URL, which may embed credentials."""
    if isinstance(exc, httpx.HTTPStatusError):
        # `httpx.HTTPStatusError.__str__` includes the full request URL (which carries the bot
        # token for Telegram and `auth=` for Pi-hole v5), so we format only status code and phrase.
        response = exc.response
        return f"HTTP {response.status_code} {response.reason_phrase}".strip()
    return redact_secrets(f"{type(exc).__name__}: {exc}", secrets)
