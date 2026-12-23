"""Unit tests for the Pydantic v2 configuration schema, YAML loader, and CLI subcommands."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from netpresence.config import (
    DUAL_STACK_BPF_FILTER,
    LEGACY_IPV4_BPF_FILTER,
    AppConfig,
    DeviceConfig,
    HttpConfig,
    MqttConfig,
    NetworkConfig,
    NotificationsConfig,
    PresenceConfig,
    SecurityConfig,
    StorageConfig,
    TelegramConfig,
    WebhookConfig,
    load_config,
)


def test_app_config_defaults_and_device() -> None:
    """Verify default values on `AppConfig` and basic `DeviceConfig` instantiation."""
    device = DeviceConfig(
        mac="aa:bb:cc:dd:ee:10",
        slug="phone_primary",
        name="Primary Phone",
        role="person",
        grace_period_sec=300,
    )
    config = AppConfig(devices=[device])

    assert config.presence.inactivity_threshold_sec == 60
    assert config.presence.default_grace_period_sec == 240
    assert config.mqtt.base_topic == "netpresence"
    assert config.devices == [device]


def test_load_config_example_yaml() -> None:
    """Verify that the tracked `config.example.yaml` template passes full schema validation."""
    example_path = Path(__file__).resolve().parent.parent / "config.example.yaml"
    config = load_config(example_path)

    assert config.network.interface == "eth0"
    assert config.network.gateway_mac == "aa:bb:cc:dd:ee:01"
    assert config.mqtt.host == "192.168.1.10"
    assert len(config.devices) == 3
    assert [device.role for device in config.devices] == ["person", "iot", "infra"]


def test_load_config_missing_empty_and_invalid_root(tmp_path: Path) -> None:
    """Reject missing files and non-mapping roots immediately, while allowing empty YAML."""
    with pytest.raises(FileNotFoundError):
        load_config(tmp_path / "missing.yaml")

    empty_file = tmp_path / "empty.yaml"
    empty_file.write_text("", encoding="utf-8")
    empty_config = load_config(empty_file)
    assert empty_config == AppConfig()

    invalid_root = tmp_path / "list.yaml"
    invalid_root.write_text("- item1\n- item2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="mapping"):
        load_config(invalid_root)


def test_device_mac_normalization_and_validation() -> None:
    """Validate canonical MAC normalization and rejection of malformed addresses."""
    device = DeviceConfig(
        mac=" AA-BB-CC-DD-EE-10 ",
        slug="laptop_work",
        name="Laptop",
        role="person",
    )
    assert device.mac == "aa:bb:cc:dd:ee:10"

    net = NetworkConfig(gateway_mac="AA:BB:CC:DD:EE:FF")
    assert net.gateway_mac == "aa:bb:cc:dd:ee:ff"
    assert NetworkConfig(gateway_mac="   ").gateway_mac is None

    with pytest.raises(ValidationError):
        DeviceConfig(mac="not-a-mac", slug="bad", name="Bad", role="person")


def test_duplicate_mac_or_slug_rejected() -> None:
    """Reject duplicate MACs or slugs across `devices`, even across differing MAC formats."""
    dev1 = DeviceConfig(mac="AA:BB:CC:DD:EE:10", slug="dev_one", name="One", role="person")
    dev_dup_mac = DeviceConfig(mac="aa-bb-cc-dd-ee-10", slug="dev_two", name="Two", role="iot")
    dev_dup_slug = DeviceConfig(mac="aa:bb:cc:dd:ee:11", slug="dev_one", name="Three", role="iot")

    with pytest.raises(ValidationError, match="Duplicate MAC"):
        AppConfig(devices=[dev1, dev_dup_mac])

    with pytest.raises(ValidationError, match="Duplicate slug"):
        AppConfig(devices=[dev1, dev_dup_slug])


def test_fail_fast_validation_rules() -> None:
    """Validate fail-fast constraints on slugs, MQTT prefixes, Telegram, presence, and ports."""
    with pytest.raises(ValidationError):
        DeviceConfig(mac="aa:bb:cc:dd:ee:10", slug="Bad/Slug", name="X")

    with pytest.raises(ValidationError):
        MqttConfig(base_topic="netpresence/#")

    with pytest.raises(ValidationError):
        MqttConfig(discovery_prefix="homeassistant/+")

    with pytest.raises(ValidationError):
        MqttConfig(reconnect_initial_sec=10.0, reconnect_max_sec=5.0)

    with pytest.raises(ValidationError):
        TelegramConfig(enabled=True, bot_token="", chat_id="123")

    with pytest.raises(ValidationError):
        PresenceConfig(probe_interval_sec=100, iot_grace_period_sec=90)

    with pytest.raises(ValidationError):
        SecurityConfig(monitored_iot_ports=(22, 70000))

    with pytest.raises(ValidationError):
        SecurityConfig(alert_hold_sec=0)

    with pytest.raises(ValidationError):
        StorageConfig(untrusted_retention_days=0)


def test_static_ip_and_arp_proxy_macs_validation() -> None:
    """Require `static_ip` to be inside the subnet, unique, and consistent with the gateway."""

    def build(*devices: tuple[str, str, str], gateway_mac: str | None = None) -> AppConfig:
        return AppConfig(
            network=NetworkConfig(subnet="192.168.1.0/24", gateway_mac=gateway_mac),
            devices=[
                DeviceConfig(mac=mac, slug=slug, name=slug, static_ip=ip)
                for mac, slug, ip in devices
            ],
        )

    broker = ("aa:bb:cc:dd:ee:30", "broker", " 192.168.1.10 ")
    router = ("aa:bb:cc:dd:ee:01", "router", "192.168.1.1")
    assert [d.static_ip for d in build(broker, router).devices] == ["192.168.1.10", "192.168.1.1"]
    assert build(router, gateway_mac="aa:bb:cc:dd:ee:01").devices[0].static_ip == "192.168.1.1"
    blank = DeviceConfig(mac="aa:bb:cc:dd:ee:30", slug="broker", name="Broker", static_ip=" ")
    assert blank.static_ip is None

    with pytest.raises(ValidationError):
        build(("aa:bb:cc:dd:ee:30", "broker", "192.168.1.300"))
    with pytest.raises(ValidationError, match=r"is not within network\.subnet"):
        build(("aa:bb:cc:dd:ee:30", "broker", "192.168.11.10"))
    with pytest.raises(ValidationError, match="duplicated in 'broker' and 'hass'"):
        build(broker, ("aa:bb:cc:dd:ee:31", "hass", "192.168.1.10"))
    with pytest.raises(ValidationError, match=r"does not match network\.gateway_mac"):
        build(router, gateway_mac="aa:bb:cc:dd:ee:99")

    proxies = SecurityConfig(arp_proxy_macs=("9C-53-22-00-00-30", "9c:53:22:00:00:30"))
    assert proxies.arp_proxy_macs == ("9c:53:22:00:00:30",)
    with pytest.raises(ValidationError):
        SecurityConfig(arp_proxy_macs=("repeater",))


def test_soft_sweep_subnet_size_limit() -> None:
    """Reject subnets exceeding 1,024 hosts while soft sweep is enabled."""
    assert (
        AppConfig(
            network=NetworkConfig(subnet="10.0.0.0/22", gateway_ip="10.0.0.1")
        ).presence.sweep_enabled
        is True
    )

    with pytest.raises(ValidationError, match="soft sweep"):
        AppConfig(network=NetworkConfig(subnet="10.0.0.0/16", gateway_ip="10.0.0.1"))

    relaxed = AppConfig(
        network=NetworkConfig(subnet="10.0.0.0/16", gateway_ip="10.0.0.1"),
        presence=PresenceConfig(sweep_enabled=False),
    )
    assert relaxed.presence.sweep_enabled is False

    with pytest.raises(ValidationError):
        PresenceConfig(sweep_rate_pps=0)
    with pytest.raises(ValidationError):
        PresenceConfig(sweep_interval_sec=10)


def test_gateway_in_subnet_and_device_grace_period_validation() -> None:
    """Require `gateway_ip` inside `subnet` and per-device grace periods above `probe_interval`."""
    with pytest.raises(ValidationError, match=r"network\.gateway_ip.*is not within"):
        NetworkConfig(subnet="10.0.0.0/24", gateway_ip="192.168.1.1")

    with pytest.raises(ValidationError, match="grace_period_sec for 'phone'"):
        AppConfig(
            presence=PresenceConfig(probe_interval_sec=20),
            devices=[
                DeviceConfig(
                    mac="aa:bb:cc:dd:ee:10",
                    slug="phone",
                    name="Phone",
                    grace_period_sec=20,
                )
            ],
        )

    valid = AppConfig(
        network=NetworkConfig(subnet="10.0.0.0/24", gateway_ip="10.0.0.1"),
        presence=PresenceConfig(probe_interval_sec=20),
        devices=[
            DeviceConfig(
                mac="aa:bb:cc:dd:ee:10",
                slug="phone",
                name="Phone",
                grace_period_sec=21,
            )
        ],
    )
    assert valid.devices[0].grace_period_sec == 21


def test_telegram_notify_event_types_validation() -> None:
    """Accept only valid alert event types in `notify_event_types` and deduplicate entries."""
    assert TelegramConfig().notify_event_types == ()

    parsed = AppConfig.model_validate(
        {"telegram": {"notify_event_types": ["NEW_DEVICE", "IOT_OFFLINE", "NEW_DEVICE"]}}
    )
    assert parsed.telegram.notify_event_types == ("NEW_DEVICE", "IOT_OFFLINE")

    with pytest.raises(ValidationError, match="notify_event_types"):
        TelegramConfig.model_validate({"notify_event_types": ["NEW_DEVCE"]})


@pytest.mark.usefixtures("restore_http_loggers")
def test_check_config_cli_summary_and_exit_codes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify `netpresence --check-config` prints a redacted summary and returns 0 or 1."""
    from netpresence.main import cli

    valid = tmp_path / "config.yaml"
    valid.write_text(
        "\n".join(
            [
                "network:",
                "  interface: wlan0",
                "  subnet: 192.168.1.0/24",
                "  gateway_ip: 192.168.1.1",
                "  gateway_mac: 'AA-BB-CC-DD-EE-01'",
                "mqtt:",
                "  host: 192.168.1.10",
                "  username: ha",
                "  password: 'SUPERSECRET'",
                "telegram:",
                "  enabled: true",
                "  bot_token: '123:SECRETTOKEN'",
                "  chat_id: '42'",
                "  notify_event_types: [NEW_DEVICE]",
                "devices:",
                "  - {mac: 'aa:bb:cc:dd:ee:10', slug: phone, name: Phone, role: person}",
                "  - {mac: 'aa:bb:cc:dd:ee:20', slug: cam, name: Cam, role: iot,",
                "     static_ip: 192.168.1.60}",
            ]
        ),
        encoding="utf-8",
    )
    cli(["--config", str(valid), "--check-config"])
    out = capsys.readouterr().out
    assert out.startswith(f"Valid configuration: {valid}")
    assert "gateway_mac aa:bb:cc:dd:ee:01: anti-ARP spoofing active" in out
    assert "MQTT: 192.168.1.10:1883 (no TLS," in out
    assert "Devices: 2 (iot=1, person=1)" in out
    assert "Protected static IPs: cam (authorized ARP proxies: 0)" in out
    assert "Telegram: enabled (CRITICAL + NEW_DEVICE)" in out
    assert "(retention: history 30 days, unknown devices 7 days)" in out
    assert "SUPERSECRET" not in out
    assert "SECRETTOKEN" not in out

    invalid = tmp_path / "invalid.yaml"
    invalid.write_text("presence:\n  probe_interval_sec: 500\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc_info:
        cli(["--config", str(invalid), "--check-config"])
    assert exc_info.value.code == 1

    with pytest.raises(SystemExit) as exc_info:
        cli(["--config", str(tmp_path / "missing.yaml"), "--check-config"])
    assert exc_info.value.code == 1


def test_telegram_chat_id_accepts_unquoted_yaml_integers(tmp_path: Path) -> None:
    """Accept unquoted integer `chat_id` values (including negative IDs) while rejecting bools."""
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "telegram:\n  enabled: true\n  bot_token: '123:abc'\n  chat_id: -1001234567890\n",
        encoding="utf-8",
    )
    assert load_config(config_path).telegram.chat_id == "-1001234567890"
    # Inject raw `int` and `bool` values (matching PyYAML's output before Pydantic coercion) to
    # exercise the `mode="before"` validator: `int` coerces to `str`, while `bool` is rejected.
    assert TelegramConfig(chat_id=42).chat_id == "42"  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        TelegramConfig(chat_id=True)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("content", "secret"),
    [
        # Unquoted numeric password: PyYAML parses it as `int`, causing a Pydantic type failure.
        ("mqtt:\n  password: 987654321\n", "987654321"),
        # Bot token inside an incomplete section: validation output must not echo the token.
        (
            "telegram:\n  bot_token: '123456789:SECRETTOKENSECRETTOKENSECRETTOKEN'\n"
            "  enabled: true\n",
            "SECRETTOKEN",
        ),
        # YAML syntax error on the same line as a password (unclosed double quote).
        ('mqtt:\n  password: "SECRET123\n  port: 1883\n', "SECRET123"),
    ],
    ids=["numeric-password", "telegram-section", "malformed-yaml"],
)
def test_config_errors_never_quote_secrets(tmp_path: Path, content: str, secret: str) -> None:
    """Ensure configuration load failures never quote raw secret literals into logs."""
    config_path = tmp_path / "config.yaml"
    config_path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError) as exc_info:
        load_config(config_path)
    message = str(exc_info.value)
    assert secret not in message
    assert "123456789" not in message
    assert exc_info.value.__cause__ is None or secret not in str(exc_info.value.__cause__)


def test_mqtt_tls_defaults_and_ca_cert_normalization(
    tls_cert_files: dict[str, Path],
) -> None:
    """Verify MQTT TLS defaults and whitespace/empty-string normalization on `ca_cert`."""
    default_cfg = MqttConfig()
    assert default_cfg.tls_enabled is False
    assert default_cfg.ca_cert is None
    assert default_cfg.tls_insecure is False

    assert MqttConfig.model_validate({"ca_cert": ""}).ca_cert is None
    assert MqttConfig.model_validate({"ca_cert": "   "}).ca_cert is None

    # When TLS is disabled, `ca_cert` is not required to exist on disk.
    inactive = MqttConfig.model_validate(
        {"tls_enabled": False, "ca_cert": "  /nonexistent/ca.crt  ", "tls_insecure": True}
    )
    assert inactive.ca_cert == Path("/nonexistent/ca.crt")
    assert inactive.tls_insecure is True

    ca_file = tls_cert_files["ca"]
    active = MqttConfig.model_validate(
        {"tls_enabled": True, "port": 8883, "ca_cert": f"  {ca_file}  "}
    )
    assert active.tls_enabled is True
    assert active.ca_cert == ca_file
    assert active.tls_insecure is False


def test_mqtt_tls_ca_cert_fail_fast_validation_and_secret_redaction(tmp_path: Path) -> None:
    """Reject missing, directory, or malformed `ca_cert` files without echoing file contents."""
    missing = tmp_path / "missing-ca.crt"
    with pytest.raises(ValidationError, match=r"mqtt\.ca_cert does not exist"):
        MqttConfig(tls_enabled=True, ca_cert=missing)

    with pytest.raises(ValidationError, match=r"mqtt\.ca_cert does not exist or is not a file"):
        MqttConfig(tls_enabled=True, ca_cert=tmp_path)

    bad_pem = tmp_path / "bad-ca.crt"
    bad_pem.write_text("SECRET_PRIVATE_KEY_DO_NOT_EXPOSE", encoding="utf-8")
    with pytest.raises(ValidationError, match="valid CA PEM certificate") as exc_info:
        MqttConfig(tls_enabled=True, ca_cert=bad_pem)
    assert "SECRET_PRIVATE_KEY_DO_NOT_EXPOSE" not in str(exc_info.value)


@pytest.mark.usefixtures("restore_http_loggers")
def test_check_config_reports_mqtt_tls_modes(
    tmp_path: Path,
    tls_cert_files: dict[str, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify `--check-config` reports TLS state, `ca_cert`, and disabled hostname checks."""
    from netpresence.main import cli

    ca_file = tls_cert_files["ca"]

    tls_cfg = tmp_path / "tls.yaml"
    tls_cfg.write_text(
        "\n".join(
            [
                "mqtt:",
                "  host: 192.168.1.10",
                "  port: 8883",
                "  tls_enabled: true",
                f"  ca_cert: '{ca_file.as_posix()}'",
            ]
        ),
        encoding="utf-8",
    )
    cli(["--config", str(tls_cfg), "--check-config"])
    out_tls = capsys.readouterr().out
    assert f"MQTT: 192.168.1.10:8883 (TLS, ca_cert={ca_file}," in out_tls

    insecure_cfg = tmp_path / "tls_insecure.yaml"
    insecure_cfg.write_text(
        "\n".join(
            [
                "mqtt:",
                "  host: 192.168.1.10",
                "  port: 8883",
                "  tls_enabled: true",
                "  tls_insecure: true",
                f"  ca_cert: '{ca_file.as_posix()}'",
            ]
        ),
        encoding="utf-8",
    )
    cli(["--config", str(insecure_cfg), "--check-config"])
    out_insecure = capsys.readouterr().out
    assert (
        f"MQTT: 192.168.1.10:8883 (TLS without hostname verification, ca_cert={ca_file},"
        in out_insecure
    )


@pytest.mark.usefixtures("restore_http_loggers")
def test_cli_status_events_and_reset_baseline(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify `--status`, `--events`, and `--reset-baseline` inspect/modify SQLite cleanly."""
    import asyncio

    from netpresence.main import cli
    from netpresence.models import PresenceState
    from netpresence.storage.repository import DeviceRepository

    db_path = tmp_path / "sentinel.db"
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(
        "\n".join(
            [
                "storage:",
                f"  db_path: '{db_path.as_posix()}'",
                "devices:",
                "  - mac: 'aa:bb:cc:dd:ee:20'",
                "    slug: 'cam_living'",
                "    name: 'Living Room Camera'",
                "    role: 'iot'",
            ]
        ),
        encoding="utf-8",
    )

    # Before the database exists, `--status` fails cleanly without creating an empty file.
    with pytest.raises(SystemExit) as exc_info:
        cli(["--config", str(cfg_path), "--status"])
    assert exc_info.value.code == 1
    assert not db_path.exists()

    async def seed() -> None:
        async with DeviceRepository(db_path) as repo:
            await repo.upsert_device(
                mac="aa:bb:cc:dd:ee:20",
                timestamp=1_700_000_000.0,
                slug="cam_living",
                name="Living Room Camera",
                role="iot",
                vendor="Espressif",
                last_ip="192.168.1.60",
                state=PresenceState.HOME,
            )
            await repo.log_event(
                timestamp=1_700_000_001.0,
                mac="aa:bb:cc:dd:ee:20",
                event_type="STATE_CHANGE",
                payload={"new_state": "HOME"},
            )
            await repo.log_event(
                timestamp=1_700_000_002.0,
                mac="aa:bb:cc:dd:ee:20",
                event_type="SECURITY_ALERT",
                payload={"alert_type": "PORT_DRIFT", "new_ports": [23]},
            )
            await repo.save_iot_port_baseline("aa:bb:cc:dd:ee:20", {80, 554}, 1_700_000_000.0)
            await repo.record_iot_dns_domains("aa:bb:cc:dd:ee:20", {"ntp.org"}, 1_700_000_000.0)

    asyncio.run(seed())

    cli(["--config", str(cfg_path), "--status"])
    status_out = capsys.readouterr().out
    assert "total=1, HOME=1, GRACE=0, AWAY=0" in status_out
    assert "cam_living" in status_out
    assert "192.168.1.60" in status_out

    cli(["--config", str(cfg_path), "--events", "--limit", "1"])
    events_out = capsys.readouterr().out
    assert "Last 1 events" in events_out
    assert "PORT_DRIFT" in events_out
    assert "STATE_CHANGE" not in events_out

    cli(["--config", str(cfg_path), "--reset-baseline", "cam_living"])
    reset_out = capsys.readouterr().out
    assert "cam_living (aa:bb:cc:dd:ee:20)" in reset_out
    assert "3 port rows and 2 DNS rows deleted" in reset_out

    async def verify_empty() -> tuple[bool, tuple[float | None, set[str]]]:
        async with DeviceRepository(db_path, read_only=True) as repo:
            has_ports, _ports, _ts = await repo.get_iot_port_baseline("aa:bb:cc:dd:ee:20")
            dns = await repo.get_iot_dns_baseline("aa:bb:cc:dd:ee:20")
            return has_ports, dns

    has_ports, dns_baseline = asyncio.run(verify_empty())
    assert has_ports is False
    assert dns_baseline == (None, set())


@pytest.mark.usefixtures("restore_http_loggers")
def test_cli_status_classifies_gateway_and_never_seen_devices_and_handles_corrupt_db(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify `--status` aligns gateway role with metrics, prints `never`, and fails cleanly."""
    import asyncio

    from netpresence.main import cli
    from netpresence.models import PresenceState
    from netpresence.storage.repository import DeviceRepository

    db_path = tmp_path / "status_edge.db"
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(
        "\n".join(
            [
                "network:",
                "  gateway_ip: '192.168.1.1'",
                "  gateway_mac: 'aa:bb:cc:dd:ee:01'",
                "storage:",
                f"  db_path: '{db_path.as_posix()}'",
                "devices:",
                "  - mac: 'aa:bb:cc:dd:ee:10'",
                "    slug: 'phone_primary'",
                "    name: 'Primary Phone'",
                "    role: 'person'",
            ]
        ),
        encoding="utf-8",
    )

    async def seed() -> None:
        async with DeviceRepository(db_path) as repo:
            await repo.upsert_device(
                mac="aa:bb:cc:dd:ee:01",
                timestamp=1_700_000_000.0,
                role="untrusted",
                last_ip="192.168.1.1",
                state=PresenceState.HOME,
            )
            await repo.upsert_device(
                mac="aa:bb:cc:dd:ee:10",
                timestamp=0.0,
                slug="phone_primary",
                name="Primary Phone",
                role="person",
                state=PresenceState.AWAY,
            )

    asyncio.run(seed())

    cli(["--config", str(cfg_path), "--status"])
    out = capsys.readouterr().out
    assert "untrusted_online=0" in out
    assert "[HOME ] infra     gateway" in out
    assert "(last seen: never)" in out

    # Corrupted SQLite file exits cleanly with code 1 instead of dumping a traceback.
    corrupt_db = tmp_path / "corrupt.db"
    corrupt_db.write_bytes(b"not a valid sqlite database header")
    corrupt_cfg = tmp_path / "corrupt.yaml"
    corrupt_cfg.write_text(f"storage:\n  db_path: '{corrupt_db.as_posix()}'\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc_info:
        cli(["--config", str(corrupt_cfg), "--status"])
    assert exc_info.value.code == 1


def test_network_ipv6_effective_bpf_and_custom_filter_warning() -> None:
    """Auto-upgrade default legacy BPF for IPv6 while respecting custom user BPF overrides."""
    default_net = NetworkConfig()
    assert default_net.ipv6_enabled is True
    assert default_net.effective_bpf_filter == DUAL_STACK_BPF_FILTER
    assert default_net.has_custom_ipv4_only_bpf is False

    ipv4_only = NetworkConfig(ipv6_enabled=False)
    assert ipv4_only.effective_bpf_filter == LEGACY_IPV4_BPF_FILTER
    assert ipv4_only.has_custom_ipv4_only_bpf is False

    custom_v4 = NetworkConfig(ipv6_enabled=True, bpf_filter="arp or port 67")
    assert custom_v4.effective_bpf_filter == "arp or port 67"
    assert custom_v4.has_custom_ipv4_only_bpf is True

    custom_dual = NetworkConfig(ipv6_enabled=True, bpf_filter="arp or icmp6")
    assert custom_dual.has_custom_ipv4_only_bpf is False


def test_device_ipv6_strict_ports_and_allowed_domains_validation() -> None:
    """Validate canonical `static_ipv6`, duplicate IPv6 rejection, `expected_ports`, and domains."""
    cam = DeviceConfig(
        mac="aa:bb:cc:dd:ee:20",
        slug="cam_yard",
        name="Yard Camera",
        role="iot",
        static_ipv6="2001:0DB8:0000:0000::0060",
        expected_ports=(554, 80, 554),
        allowed_domains=("NTP.ORG.", "*.Vendor-Cloud.Example"),
    )
    assert cam.static_ipv6 == "2001:db8::60"
    assert cam.expected_ports == (80, 554)
    assert cam.allowed_domains == ("ntp.org", "*.vendor-cloud.example")

    # Empty tuples remain valid so users can express "zero open ports" or "no DNS allowed".
    strict_empty = DeviceConfig(
        mac="aa:bb:cc:dd:ee:21",
        slug="plug_local",
        name="Local Plug",
        role="iot",
        expected_ports=(),
        allowed_domains=(),
        static_ipv6="   ",
    )
    assert strict_empty.static_ipv6 is None
    assert strict_empty.expected_ports == ()
    assert strict_empty.allowed_domains == ()

    # Duplicate `static_ipv6` is rejected even when formatted differently.
    dup = DeviceConfig(
        mac="aa:bb:cc:dd:ee:22",
        slug="cam_other",
        name="Other Cam",
        role="iot",
        static_ipv6="2001:db8::60",
    )
    with pytest.raises(ValidationError, match="static_ipv6 2001:db8::60 is duplicated"):
        AppConfig(devices=[cam, dup])

    with pytest.raises(ValidationError):
        DeviceConfig(mac="aa:bb:cc:dd:ee:20", slug="bad", name="Bad", static_ipv6="not-ipv6")

    with pytest.raises(ValidationError, match="expected_ports"):
        DeviceConfig(mac="aa:bb:cc:dd:ee:20", slug="bad", name="Bad", expected_ports=(0, 80))

    for bad_domain in ("", "*", "*.", "*foo.com", "foo.*.com", "bad/path.com"):
        with pytest.raises(ValidationError):
            DeviceConfig(
                mac="aa:bb:cc:dd:ee:20",
                slug="bad",
                name="Bad",
                allowed_domains=(bad_domain,),
            )


def test_security_authorized_dhcp_and_ra_validation() -> None:
    """Validate MAC/IPv4/IPv6 normalization on `authorized_dhcp_servers` and RA router MACs."""
    sec = SecurityConfig(
        authorized_dhcp_servers=(
            "AA-BB-CC-DD-EE-01",
            "192.168.1.1",
            "fe80::0001",
            "aa:bb:cc:dd:ee:01",
        ),
        authorized_ra_routers=("AA-BB-CC-DD-EE-01", "aa:bb:cc:dd:ee:01"),
    )
    assert sec.authorized_dhcp_servers == ("aa:bb:cc:dd:ee:01", "192.168.1.1", "fe80::1")
    assert sec.authorized_ra_routers == ("aa:bb:cc:dd:ee:01",)

    with pytest.raises(ValidationError, match="authorized_dhcp_servers"):
        SecurityConfig(authorized_dhcp_servers=("router.local",))

    with pytest.raises(ValidationError):
        SecurityConfig(authorized_ra_routers=("192.168.1.1",))


def test_notifications_webhooks_and_http_fail_fast_validation() -> None:
    """Validate quiet hours, IANA timezones, unique webhook names, and HTTP bearer token policy."""
    notifs = NotificationsConfig(
        quiet_hours="23:00-07:00",
        timezone="UTC",
        burst_digest_threshold=5,
        burst_window_sec=15.0,
        webhooks=(
            WebhookConfig(
                name="ops_ntfy",
                provider="ntfy",
                url="https://ntfy.sh/sentinel-secret-topic",
                token="tk_secret",
                notify_event_types=("NEW_DEVICE", "ROGUE_DHCP", "NEW_DEVICE"),
            ),
            WebhookConfig(
                name="ops_discord",
                provider="discord",
                url="https://discord.com/api/webhooks/1/SECRET_DISCORD_TOKEN",
            ),
        ),
    )
    assert notifs.quiet_hours == "23:00-07:00"
    assert notifs.webhooks[0].notify_event_types == ("NEW_DEVICE", "ROGUE_DHCP")

    for bad_window in ("25:00-07:00", "23:00-23:00", "9:00-10:00", "always"):
        with pytest.raises(ValidationError, match="quiet_hours"):
            NotificationsConfig(quiet_hours=bad_window)

    with pytest.raises(ValidationError, match="Unknown IANA timezone"):
        NotificationsConfig(timezone="Mars/Olympus_Mons")

    with pytest.raises(ValidationError, match="Duplicate webhook name"):
        NotificationsConfig(
            webhooks=(
                WebhookConfig(name="dup", url="https://example.com/1"),
                WebhookConfig(name="dup", url="https://example.com/2"),
            )
        )

    with pytest.raises(ValidationError, match=r"webhook\.url") as exc_info:
        WebhookConfig(name="bad", url="ftp://secret.example/token123")
    assert "token123" not in str(exc_info.value)

    # Loopback HTTP server does not require a token; non-loopback fails fast without one.
    local_http = HttpConfig(enabled=True, host="127.0.0.1", port=8787)
    assert local_http.is_loopback is True
    assert HttpConfig(enabled=True, host="::1").is_loopback is True
    assert HttpConfig(enabled=True, host="localhost").is_loopback is True
    assert HttpConfig(enabled=False, host="0.0.0.0").is_loopback is False

    with pytest.raises(ValidationError, match=r"http\.auth_token is required"):
        HttpConfig(enabled=True, host="0.0.0.0")

    lan_http = HttpConfig(enabled=True, host="0.0.0.0", auth_token="bearer-secret")
    assert lan_http.is_loopback is False


@pytest.mark.usefixtures("restore_http_loggers")
def test_check_config_redacts_webhook_and_http_secrets_and_reports_new_sections(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify `--check-config` summarizes IPv6, webhooks, and HTTP without leaking secrets."""
    from netpresence.main import cli

    cfg = tmp_path / "v2.yaml"
    cfg.write_text(
        "\n".join(
            [
                "network:",
                "  ipv6_enabled: true",
                "  bpf_filter: 'arp or port 67'",
                "mqtt:",
                "  commands_enabled: false",
                "notifications:",
                "  quiet_hours: '23:00-07:00'",
                "  timezone: 'UTC'",
                "  webhooks:",
                "    - name: 'ops_ntfy'",
                "      provider: 'ntfy'",
                "      url: 'https://ntfy.sh/TOP_SECRET_WEBHOOK_PATH'",
                "      token: 'TOP_SECRET_BEARER'",
                "http:",
                "  enabled: true",
                "  host: '0.0.0.0'",
                "  port: 8787",
                "  auth_token: 'TOP_SECRET_HTTP_TOKEN'",
            ]
        ),
        encoding="utf-8",
    )
    cli(["--config", str(cfg), "--check-config"])
    out = capsys.readouterr().out
    assert "IPv6 enabled (warning: custom bpf_filter omits icmp6)" in out
    assert "commands=off" in out
    assert "webhooks=ops_ntfy(ntfy)" in out
    assert "quiet_hours=23:00-07:00" in out
    assert "HTTP server: http://0.0.0.0:8787 (auth token set)" in out
    assert "TOP_SECRET_WEBHOOK_PATH" not in out
    assert "TOP_SECRET_BEARER" not in out
    assert "TOP_SECRET_HTTP_TOKEN" not in out


@pytest.mark.usefixtures("restore_http_loggers")
def test_cli_status_displays_passive_fingerprint_and_ipv6(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Render passive model/OS hints and IPv6 addresses in `netpresence --status` output."""
    import asyncio

    from netpresence.main import cli
    from netpresence.models import PresenceState
    from netpresence.storage.repository import DeviceRepository

    db_path = tmp_path / "fp_status.db"
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(f"storage:\n  db_path: '{db_path.as_posix()}'\n", encoding="utf-8")

    async def seed() -> None:
        async with DeviceRepository(db_path) as repo:
            await repo.upsert_device(
                mac="02:aa:bb:cc:dd:99",
                timestamp=1_700_000_000.0,
                role="untrusted",
                last_ip="192.168.1.99",
                last_ipv6="2001:db8::99",
                device_model="Apple iPhone (iPhone15,2)",
                os_hint="iOS",
                is_randomized=True,
                state=PresenceState.HOME,
            )

    asyncio.run(seed())
    cli(["--config", str(cfg_path), "--status"])
    out = capsys.readouterr().out
    assert "[Apple iPhone (iPhone15,2) / iOS]" in out
    assert "v6=2001:db8::99" in out
