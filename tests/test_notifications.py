"""Unit and async tests for `NotificationHub`, webhooks, quiet hours, and burst digests."""

import asyncio
import hashlib
import hmac
import json
import logging
from datetime import UTC, datetime

import httpx
import pytest

from netpresence.bridge.notifier import (
    NotificationHub,
    build_webhook_request,
    format_telegram_alert,
    is_in_quiet_hours,
)
from netpresence.config import NotificationsConfig, TelegramConfig, WebhookConfig
from netpresence.models import SecurityAlert


def _ts_utc(hour: int, minute: int = 0) -> float:
    return datetime(2026, 6, 15, hour, minute, tzinfo=UTC).timestamp()


def _sample_alert(
    *,
    severity: str = "WARNING",
    event_type: str = "NEW_DEVICE",
    mac: str = "02:aa:bb:cc:dd:01",
    ip: str | None = "192.168.1.90",
    timestamp: float = 1_700_000_000.0,
) -> SecurityAlert:
    return SecurityAlert(
        severity=severity,  # type: ignore[arg-type]
        event_type=event_type,  # type: ignore[arg-type]
        mac=mac,
        ip=ip,
        details={"vendor": "Apple", "device_model": "Apple iPhone (iPhone15,2)", "os_hint": "iOS"},
        timestamp=timestamp,
    )


def test_is_in_quiet_hours_daytime_and_overnight_windows() -> None:
    """Evaluate daytime and midnight-crossing quiet windows accurately in an IANA timezone."""
    assert is_in_quiet_hours(None, timezone_name="UTC", now=_ts_utc(2, 0)) is False

    # Overnight window `23:00-07:00` in UTC.
    assert is_in_quiet_hours("23:00-07:00", timezone_name="UTC", now=_ts_utc(23, 0)) is True
    assert is_in_quiet_hours("23:00-07:00", timezone_name="UTC", now=_ts_utc(3, 30)) is True
    assert is_in_quiet_hours("23:00-07:00", timezone_name="UTC", now=_ts_utc(6, 59)) is True
    assert is_in_quiet_hours("23:00-07:00", timezone_name="UTC", now=_ts_utc(7, 0)) is False
    assert is_in_quiet_hours("23:00-07:00", timezone_name="UTC", now=_ts_utc(12, 0)) is False

    # Same-day window `09:00-17:00` in UTC.
    assert is_in_quiet_hours("09:00-17:00", timezone_name="UTC", now=_ts_utc(9, 0)) is True
    assert is_in_quiet_hours("09:00-17:00", timezone_name="UTC", now=_ts_utc(16, 59)) is True
    assert is_in_quiet_hours("09:00-17:00", timezone_name="UTC", now=_ts_utc(17, 0)) is False
    assert is_in_quiet_hours("09:00-17:00", timezone_name="UTC", now=_ts_utc(8, 59)) is False


def test_build_webhook_request_for_all_providers() -> None:
    """Validate native headers, bodies, and HMAC signatures across all four webhook providers."""
    critical = _sample_alert(severity="CRITICAL", event_type="ROGUE_DHCP")

    # ntfy takes a plain-text body and carries title, priority, and tags in HTTP headers.
    ntfy_hook = WebhookConfig(
        name="ops_ntfy",
        provider="ntfy",
        url="https://ntfy.sh/private-topic",
        token="tk_ntfy",
    )
    headers, json_body, raw = build_webhook_request(ntfy_hook, critical)
    assert json_body is None
    assert raw is not None and b"ROGUE_DHCP" in raw
    assert headers["Priority"] == "urgent"
    assert headers["Tags"] == "rotating_light"
    assert headers["Authorization"] == "Bearer tk_ntfy"
    assert "ROGUE_DHCP" in headers["Title"]

    # Discord renders alerts as embeds, with severity conveyed by the embed color.
    discord_hook = WebhookConfig(
        name="ops_discord",
        provider="discord",
        url="https://discord.com/api/webhooks/1/secret",
    )
    headers, json_body, raw = build_webhook_request(discord_hook, critical)
    assert raw is None
    assert json_body is not None
    embed = json_body["embeds"][0]
    assert embed["color"] == 0xE74C3C
    assert "ROGUE_DHCP" in embed["title"]

    # Slack receives Block Kit blocks plus a top-level `text` summary.
    slack_hook = WebhookConfig(
        name="ops_slack",
        provider="slack",
        url="https://hooks.slack.com/services/T0/B0/SECRET",
    )
    headers, json_body, raw = build_webhook_request(slack_hook, critical)
    assert raw is None
    assert json_body is not None
    assert "ROGUE_DHCP" in json_body["text"]
    assert json_body["blocks"][0]["type"] == "header"

    # The generic provider signs the exact raw body with HMAC-SHA256 so receivers can verify
    # integrity, and also sends the token as a Bearer credential.
    generic_hook = WebhookConfig(
        name="ops_generic",
        provider="generic",
        url="https://example.internal/hook",
        token="hmac-secret",
    )
    headers, json_body, raw = build_webhook_request(generic_hook, critical)
    assert json_body is None
    assert raw is not None
    parsed = json.loads(raw.decode("utf-8"))
    assert parsed["event_type"] == "ROGUE_DHCP"
    expected_sig = hmac.new(b"hmac-secret", raw, hashlib.sha256).hexdigest()
    assert headers["X-NetPresence-Signature"] == f"sha256={expected_sig}"
    assert headers["Authorization"] == "Bearer hmac-secret"


async def test_notification_hub_quiet_hours_silences_warning_but_passes_critical() -> None:
    """Suppress `WARNING` during `quiet_hours` while delivering `CRITICAL` immediately."""
    telegram_reqs: list[httpx.Request] = []
    webhook_reqs: list[httpx.Request] = []

    tg_cfg = TelegramConfig(
        enabled=True,
        bot_token="123:TGSECRET",
        chat_id="-1001",
        notify_event_types=("NEW_DEVICE",),
    )
    notif_cfg = NotificationsConfig(
        quiet_hours="23:00-07:00",
        timezone="UTC",
        webhooks=(
            WebhookConfig(
                name="ops_ntfy",
                provider="ntfy",
                url="https://ntfy.sh/secret-topic",
                notify_event_types=("NEW_DEVICE",),
            ),
        ),
    )

    def _tg_handler(req: httpx.Request) -> httpx.Response:
        telegram_reqs.append(req)
        return httpx.Response(200, json={"ok": True})

    def _wh_handler(req: httpx.Request) -> httpx.Response:
        webhook_reqs.append(req)
        return httpx.Response(200)

    # 02:00 UTC is inside `23:00-07:00`.
    async with NotificationHub(
        tg_cfg,
        notif_cfg,
        telegram_transport=httpx.MockTransport(_tg_handler),
        webhook_transport=httpx.MockTransport(_wh_handler),
        clock=lambda: _ts_utc(2, 0),
        min_send_interval_sec=0.0,
    ) as hub:
        assert (
            hub.enqueue_alert(_sample_alert(severity="WARNING", event_type="NEW_DEVICE")) is False
        )
        assert hub.enqueue_alert(_sample_alert(severity="CRITICAL", event_type="IP_SPOOF")) is True
        await hub.flush()

    assert len(telegram_reqs) == 1
    assert len(webhook_reqs) == 1
    assert b"IP_SPOOF" in telegram_reqs[0].content
    assert b"IP_SPOOF" in webhook_reqs[0].content


async def test_notification_hub_burst_digest_coalesces_new_device_flood() -> None:
    """Coalesce `NEW_DEVICE` alerts exceeding `burst_digest_threshold` into one digest message."""
    telegram_bodies: list[dict[str, object]] = []
    webhook_bodies: list[bytes] = []

    tg_cfg = TelegramConfig(
        enabled=True,
        bot_token="123:TGSECRET",
        chat_id="-1001",
        notify_event_types=("NEW_DEVICE",),
    )
    notif_cfg = NotificationsConfig(
        burst_digest_threshold=2,
        burst_window_sec=0.05,
        webhooks=(
            WebhookConfig(
                name="ops_ntfy",
                provider="ntfy",
                url="https://ntfy.sh/secret-topic",
                notify_event_types=("NEW_DEVICE",),
            ),
        ),
    )

    def _tg_digest_handler(req: httpx.Request) -> httpx.Response:
        telegram_bodies.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    def _wh_digest_handler(req: httpx.Request) -> httpx.Response:
        webhook_bodies.append(req.content)
        return httpx.Response(200)

    async with NotificationHub(
        tg_cfg,
        notif_cfg,
        telegram_transport=httpx.MockTransport(_tg_digest_handler),
        webhook_transport=httpx.MockTransport(_wh_digest_handler),
        min_send_interval_sec=0.0,
    ) as hub:
        # First 2 alerts pass immediately; alerts 3, 4, 5 coalesce into a single digest.
        for idx in range(1, 6):
            assert hub.enqueue_alert(
                _sample_alert(mac=f"02:aa:bb:cc:dd:{idx:02x}", ip=f"192.168.1.{50 + idx}")
            )
        await asyncio.sleep(0.1)
        await hub.flush()

    # 2 individual alerts + 1 consolidated burst digest = 3 total messages per channel.
    assert len(telegram_bodies) == 3
    assert len(webhook_bodies) == 3
    digest_tg_text = str(telegram_bodies[-1]["text"])
    assert "burst digest: 3 devices" in digest_tg_text
    assert "02:aa:bb:cc:dd:03" in digest_tg_text
    assert "02:aa:bb:cc:dd:05" in digest_tg_text

    digest_hook_text = webhook_bodies[-1].decode("utf-8")
    assert "burst digest (3 new devices)" in digest_hook_text
    assert "02:aa:bb:cc:dd:04" in digest_hook_text

    # Digest formatting also renders safely through `format_telegram_alert`.
    digest_html = format_telegram_alert(
        SecurityAlert(
            severity="WARNING",
            event_type="NEW_DEVICE",
            mac="02:aa:bb:cc:dd:03",
            ip="192.168.1.53",
            details={
                "digest": True,
                "devices": [{"mac": "02:aa:bb:cc:dd:03", "ip": "192.168.1.53", "vendor": "Apple"}],
            },
            timestamp=1_700_000_000.0,
        )
    )
    assert "burst digest: 1 devices" in digest_html


async def test_webhook_delivery_retries_and_redacts_url_and_token_secrets(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Retry transient webhook failures and never leak secret URL paths or tokens into logs."""
    attempts = 0
    secret_path = "SUPER_SECRET_DISCORD_TOKEN_999"
    secret_bearer = "BEARER_SECRET_888"

    def failing_handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise httpx.ConnectError(f"Failed connecting to {request.url} with {secret_bearer}")
        return httpx.Response(500, request=request)

    hook = WebhookConfig(
        name="ops_discord",
        provider="discord",
        url=f"https://discord.com/api/webhooks/12345/{secret_path}",
        token=secret_bearer,
    )
    async with NotificationHub(
        TelegramConfig(enabled=False),
        NotificationsConfig(webhooks=(hook,)),
        webhook_transport=httpx.MockTransport(failing_handler),
        retry_delay_sec=0.01,
    ) as hub:
        with caplog.at_level(logging.WARNING, logger="netpresence.bridge.notifier"):
            ok = await hub.send_webhook(
                hook, _sample_alert(severity="CRITICAL", event_type="ROGUE_RA")
            )
        assert ok is False

    assert attempts == 2
    combined_logs = "\n".join(record.getMessage() for record in caplog.records)
    assert secret_path not in combined_logs
    assert secret_bearer not in combined_logs
    assert "ops_discord" in combined_logs
