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


def test_soft_sweep_subnet_size_limit() -> None:
    """El barrido suave rechaza subredes de más de 1024 hosts salvo que se desactive."""
    assert AppConfig(network=NetworkConfig(subnet="10.0.0.0/22")).presence.sweep_enabled is True

    with pytest.raises(ValidationError, match="barrido suave"):
        AppConfig(network=NetworkConfig(subnet="10.0.0.0/16"))

    relaxed = AppConfig(
        network=NetworkConfig(subnet="10.0.0.0/16"),
        presence=PresenceConfig(sweep_enabled=False),
    )
    assert relaxed.presence.sweep_enabled is False

    with pytest.raises(ValidationError):
        PresenceConfig(sweep_rate_pps=0)
    with pytest.raises(ValidationError):
        PresenceConfig(sweep_interval_sec=10)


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
                "  - {mac: 'aa:bb:cc:dd:ee:20', slug: cam, name: Cam, role: iot}",
            ]
        ),
        encoding="utf-8",
    )
    cli(["--config", str(valid), "--check-config"])
    out = capsys.readouterr().out
    assert out.startswith(f"Configuración válida: {valid}")
    assert "gateway_mac aa:bb:cc:dd:ee:01: anti-ARP spoofing activo" in out
    assert "Dispositivos: 2 (iot=1, person=1)" in out
    assert "Telegram: activado (CRITICAL + NEW_DEVICE)" in out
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
