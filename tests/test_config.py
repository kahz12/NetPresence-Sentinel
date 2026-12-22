"""Pruebas unitarias para el esquema de configuración Pydantic v2 y carga YAML."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from netpresence.config import (
    AppConfig,
    DeviceConfig,
    MqttConfig,
    NetworkConfig,
    PresenceConfig,
    SecurityConfig,
    StorageConfig,
    TelegramConfig,
    load_config,
)


def test_app_config_defaults_and_device() -> None:
    """Verifica la instanciación básica del esquema AppConfig y DeviceConfig."""
    device = DeviceConfig(
        mac="aa:bb:cc:dd:ee:10",
        slug="phone_primary",
        name="Teléfono Principal",
        role="person",
        grace_period_sec=300,
    )
    config = AppConfig(devices=[device])

    assert config.presence.inactivity_threshold_sec == 60
    assert config.presence.default_grace_period_sec == 240
    assert config.mqtt.base_topic == "netpresence"
    assert config.devices == [device]


def test_load_config_example_yaml() -> None:
    """Comprueba que la plantilla config.example.yaml supere íntegra la validación del esquema."""
    example_path = Path(__file__).resolve().parent.parent / "config.example.yaml"
    config = load_config(example_path)

    assert config.network.interface == "eth0"
    assert config.network.gateway_mac == "aa:bb:cc:dd:ee:01"
    assert config.mqtt.host == "192.168.1.10"
    assert len(config.devices) == 3
    assert [device.role for device in config.devices] == ["person", "iot", "infra"]


def test_load_config_missing_empty_and_invalid_root(tmp_path: Path) -> None:
    """Verifica el rechazo inmediato ante ruta ausente o raíz no asociativa, y YAML vacío."""
    with pytest.raises(FileNotFoundError):
        load_config(tmp_path / "missing.yaml")

    empty_file = tmp_path / "empty.yaml"
    empty_file.write_text("", encoding="utf-8")
    empty_config = load_config(empty_file)
    assert empty_config == AppConfig()

    invalid_root = tmp_path / "list.yaml"
    invalid_root.write_text("- item1\n- item2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="mapeo"):
        load_config(invalid_root)


def test_device_mac_normalization_and_validation() -> None:
    """Valida la normalización de direcciones MAC y el rechazo de formatos inválidos."""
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
    """Rechaza dispositivos con MAC o slug duplicado (incluso en distinto formato)."""
    dev1 = DeviceConfig(mac="AA:BB:CC:DD:EE:10", slug="dev_one", name="Uno", role="person")
    dev_dup_mac = DeviceConfig(mac="aa-bb-cc-dd-ee-10", slug="dev_two", name="Dos", role="iot")
    dev_dup_slug = DeviceConfig(mac="aa:bb:cc:dd:ee:11", slug="dev_one", name="Tres", role="iot")

    with pytest.raises(ValidationError, match="MAC duplicada"):
        AppConfig(devices=[dev1, dev_dup_mac])

    with pytest.raises(ValidationError, match="Slug duplicado"):
        AppConfig(devices=[dev1, dev_dup_slug])


def test_fail_fast_validation_rules() -> None:
    """Valida reglas fail-fast de slugs, tópicos MQTT, Telegram, presencia y puertos."""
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
    """`static_ip` exige una IP de la subred, sin repetir y coherente con el gateway."""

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
    with pytest.raises(ValidationError, match=r"no pertenece a network\.subnet"):
        build(("aa:bb:cc:dd:ee:30", "broker", "192.168.11.10"))
    with pytest.raises(ValidationError, match="repetida en 'broker' y 'hass'"):
        build(broker, ("aa:bb:cc:dd:ee:31", "hass", "192.168.1.10"))
    with pytest.raises(ValidationError, match=r"no coincide con network\.gateway_mac"):
        build(router, gateway_mac="aa:bb:cc:dd:ee:99")

    proxies = SecurityConfig(arp_proxy_macs=("9C-53-22-00-00-30", "9c:53:22:00:00:30"))
    assert proxies.arp_proxy_macs == ("9c:53:22:00:00:30",)
    with pytest.raises(ValidationError):
        SecurityConfig(arp_proxy_macs=("repetidor",))


def test_soft_sweep_subnet_size_limit() -> None:
    """El barrido suave rechaza subredes de más de 1024 hosts salvo que se desactive."""
    assert (
        AppConfig(
            network=NetworkConfig(subnet="10.0.0.0/22", gateway_ip="10.0.0.1")
        ).presence.sweep_enabled
        is True
    )

    with pytest.raises(ValidationError, match="barrido suave"):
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
    """`gateway_ip` debe pertenecer a `subnet` y cada `grace_period_sec` superar el sondeo."""
    with pytest.raises(ValidationError, match=r"network\.gateway_ip.*no pertenece"):
        NetworkConfig(subnet="10.0.0.0/24", gateway_ip="192.168.1.1")

    with pytest.raises(ValidationError, match="grace_period_sec de 'phone'"):
        AppConfig(
            presence=PresenceConfig(probe_interval_sec=20),
            devices=[
                DeviceConfig(
                    mac="aa:bb:cc:dd:ee:10",
                    slug="phone",
                    name="Teléfono",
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
                name="Teléfono",
                grace_period_sec=21,
            )
        ],
    )
    assert valid.devices[0].grace_period_sec == 21


def test_telegram_notify_event_types_validation() -> None:
    """`notify_event_types` acepta solo tipos de alerta reales y elimina duplicados."""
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
    """`netpresence --check-config` valida sin capturar, resume sin secretos y da 0 o 1."""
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
                "  password: 'SUPERSECRETO'",
                "telegram:",
                "  enabled: true",
                "  bot_token: '123:TOKENSECRETO'",
                "  chat_id: '42'",
                "  notify_event_types: [NEW_DEVICE]",
                "devices:",
                "  - {mac: 'aa:bb:cc:dd:ee:10', slug: phone, name: Tel, role: person}",
                "  - {mac: 'aa:bb:cc:dd:ee:20', slug: cam, name: Cam, role: iot,",
                "     static_ip: 192.168.1.60}",
            ]
        ),
        encoding="utf-8",
    )
    cli(["--config", str(valid), "--check-config"])
    out = capsys.readouterr().out
    assert out.startswith(f"Configuración válida: {valid}")
    assert "gateway_mac aa:bb:cc:dd:ee:01: anti-ARP spoofing activo" in out
    assert "MQTT: 192.168.1.10:1883 (sin TLS," in out
    assert "Dispositivos: 2 (iot=1, person=1)" in out
    assert "IP fijas protegidas: cam (proxies ARP autorizados: 0)" in out
    assert "Telegram: activado (CRITICAL + NEW_DEVICE)" in out
    assert "(retención: historial 30 días, desconocidos 7 días)" in out
    assert "SUPERSECRETO" not in out
    assert "TOKENSECRETO" not in out

    invalid = tmp_path / "invalid.yaml"
    invalid.write_text("presence:\n  probe_interval_sec: 500\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc_info:
        cli(["--config", str(invalid), "--check-config"])
    assert exc_info.value.code == 1

    with pytest.raises(SystemExit) as exc_info:
        cli(["--config", str(tmp_path / "missing.yaml"), "--check-config"])
    assert exc_info.value.code == 1


def test_telegram_chat_id_accepts_unquoted_yaml_integers(tmp_path: Path) -> None:
    """Un `chat_id` sin comillas (entero en YAML, también negativo en grupos) es válido."""
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "telegram:\n  enabled: true\n  bot_token: '123:abc'\n  chat_id: -1001234567890\n",
        encoding="utf-8",
    )
    assert load_config(config_path).telegram.chat_id == "-1001234567890"
    # Se inyectan tipos `int` y `bool` crudos (como los entrega PyYAML antes de Pydantic) para
    # ejercitar el validador `mode="before"`: `int` se convierte a texto y `bool` se rechaza.
    assert TelegramConfig(chat_id=42).chat_id == "42"  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        TelegramConfig(chat_id=True)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("content", "secret"),
    [
        # Contraseña compuesta solo por dígitos sin comillas: PyYAML la lee como `int` y falla.
        ("mqtt:\n  password: 987654321\n", "987654321"),
        # Token presente en una sección incompleta: el fallo de validación no debe citar el token.
        (
            "telegram:\n  bot_token: '123456789:TOKENSECRETOTOKENSECRETOTOKENSECRE'\n"
            "  enabled: true\n",
            "TOKENSECRETO",
        ),
        # Sintaxis YAML inválida en la misma línea que la contraseña (comilla sin cerrar).
        ('mqtt:\n  password: "SECRETO123\n  port: 1883\n', "SECRETO123"),
    ],
    ids=["password-numerica", "seccion-telegram", "yaml-mal-formado"],
)
def test_config_errors_never_quote_secrets(tmp_path: Path, content: str, secret: str) -> None:
    """Las excepciones de carga nunca citan literales del archivo que acabarían en los logs."""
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
    """Verifica valores por defecto TLS y normalización de espacios/vacíos en `ca_cert`."""
    default_cfg = MqttConfig()
    assert default_cfg.tls_enabled is False
    assert default_cfg.ca_cert is None
    assert default_cfg.tls_insecure is False

    assert MqttConfig.model_validate({"ca_cert": ""}).ca_cert is None
    assert MqttConfig.model_validate({"ca_cert": "   "}).ca_cert is None

    # Con TLS desactivado no se exige que la ruta de `ca_cert` exista en disco.
    inactive = MqttConfig.model_validate(
        {"tls_enabled": False, "ca_cert": "  /no/existe/ca.crt  ", "tls_insecure": True}
    )
    assert inactive.ca_cert == Path("/no/existe/ca.crt")
    assert inactive.tls_insecure is True

    ca_file = tls_cert_files["ca"]
    active = MqttConfig.model_validate(
        {"tls_enabled": True, "port": 8883, "ca_cert": f"  {ca_file}  "}
    )
    assert active.tls_enabled is True
    assert active.ca_cert == ca_file
    assert active.tls_insecure is False


def test_mqtt_tls_ca_cert_fail_fast_validation_and_secret_redaction(tmp_path: Path) -> None:
    """Rechaza `ca_cert` ausente, directorio o PEM inválido sin citar el contenido del archivo."""
    missing = tmp_path / "missing-ca.crt"
    with pytest.raises(ValidationError, match=r"mqtt\.ca_cert no existe"):
        MqttConfig(tls_enabled=True, ca_cert=missing)

    with pytest.raises(ValidationError, match=r"mqtt\.ca_cert no existe o no es un archivo"):
        MqttConfig(tls_enabled=True, ca_cert=tmp_path)

    bad_pem = tmp_path / "bad-ca.crt"
    bad_pem.write_text("CLAVE_PRIVADA_SECRETA_NO_EXPONER", encoding="utf-8")
    with pytest.raises(ValidationError, match="certificado CA PEM válido") as exc_info:
        MqttConfig(tls_enabled=True, ca_cert=bad_pem)
    assert "CLAVE_PRIVADA_SECRETA_NO_EXPONER" not in str(exc_info.value)


@pytest.mark.usefixtures("restore_http_loggers")
def test_check_config_reports_mqtt_tls_modes(
    tmp_path: Path,
    tls_cert_files: dict[str, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`--check-config` muestra si MQTT usa TLS, su `ca_cert` y si desactiva hostname check."""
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
        f"MQTT: 192.168.1.10:8883 (TLS sin verificar hostname, ca_cert={ca_file}," in out_insecure
    )


@pytest.mark.usefixtures("restore_http_loggers")
def test_cli_status_events_and_reset_baseline(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`--status`, `--events` y `--reset-baseline` operan sobre SQLite sin capturar tráfico."""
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
                "    name: 'Cámara Sala'",
                "    role: 'iot'",
            ]
        ),
        encoding="utf-8",
    )

    # Sin base de datos creada todavía, `--status` falla limpiamente y no crea archivo vacío.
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
                name="Cámara Sala",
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
    assert "Últimos 1 eventos" in events_out
    assert "PORT_DRIFT" in events_out
    assert "STATE_CHANGE" not in events_out

    cli(["--config", str(cfg_path), "--reset-baseline", "cam_living"])
    reset_out = capsys.readouterr().out
    assert "cam_living (aa:bb:cc:dd:ee:20)" in reset_out
    assert "3 filas de puertos y 2 filas DNS eliminadas" in reset_out

    async def verify_empty() -> tuple[bool, tuple[float | None, set[str]]]:
        async with DeviceRepository(db_path, read_only=True) as repo:
            has_ports, _ports, _ts = await repo.get_iot_port_baseline("aa:bb:cc:dd:ee:20")
            dns = await repo.get_iot_dns_baseline("aa:bb:cc:dd:ee:20")
            return has_ports, dns

    has_ports, dns_baseline = asyncio.run(verify_empty())
    assert has_ports is False
    assert dns_baseline == (None, set())
