"""Pruebas unitarias y asíncronas para reglas de seguridad L2/L3, port drift y Telegram."""

import asyncio
import itertools
import json
import logging
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import httpx
import pytest

from netpresence.bridge.mqtt_client import MqttBridge
from netpresence.bridge.notifier import TelegramNotifier, _parse_retry_after
from netpresence.config import (
    AppConfig,
    DeviceConfig,
    MqttConfig,
    NetworkConfig,
    SecurityConfig,
    TelegramConfig,
)
from netpresence.core.security import SecurityMonitor, default_tcp_port_scanner
from netpresence.core.state_engine import StateEngine
from netpresence.main import configure_logging
from netpresence.models import (
    IotScanTarget,
    NetworkEvent,
    PresenceState,
    SecurityAlert,
    is_randomized_mac,
)
from netpresence.oui import lookup_vendor
from netpresence.storage.repository import DeviceRepository


def _build_security_config(*, telegram_enabled: bool = True) -> AppConfig:
    return AppConfig(
        network=NetworkConfig(
            gateway_ip="192.168.1.1",
            gateway_mac="aa:bb:cc:dd:ee:01",
        ),
        telegram=TelegramConfig(
            enabled=telegram_enabled,
            bot_token="123:TESTTOKEN" if telegram_enabled else "",
            chat_id="-100999" if telegram_enabled else "",
        ),
        security=SecurityConfig(
            detect_unknown_macs=True,
            port_drift_enabled=True,
            port_drift_interval_hours=24,
            monitored_iot_ports=(22, 23, 80, 443, 554, 6668, 8080),
        ),
        devices=[
            DeviceConfig(
                mac="aa:bb:cc:dd:ee:10",
                slug="phone_primary",
                name="Teléfono Principal",
                role="person",
            ),
            DeviceConfig(
                mac="aa:bb:cc:dd:ee:20",
                slug="cam_living",
                name="Cámara Sala",
                role="iot",
            ),
        ],
    )


def test_is_randomized_mac_bit_locally_administered() -> None:
    """Valida detección del bit Locally Administered ({2, 6, a, e}) y rechazo de inválidas."""
    for randomized in (
        "02:11:22:33:44:55",
        "16-11-22-33-44-55",
        "CA:11:22:33:44:55",
        "fe:11:22:33:44:55",
    ):
        assert is_randomized_mac(randomized) is True

    for factory in (
        "00:11:22:33:44:55",
        "a4:bb:cc:dd:ee:ff",
        "b8:27:eb:01:02:03",
        "dc:a6:32:aa:bb:cc",
    ):
        assert is_randomized_mac(factory) is False

    with pytest.raises(ValueError, match="inválida"):
        is_randomized_mac("invalid-mac")


async def test_unknown_mac_emits_new_device_alert_once_and_persists_untrusted(
    tmp_path: Path,
) -> None:
    """Valida registro untrusted, is_randomized_mac, alerta única NEW_DEVICE y persistencia."""
    telegram_calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        telegram_calls.append(request)
        return httpx.Response(200, json={"ok": True})

    config = _build_security_config(telegram_enabled=True)
    mqtt_bridge = MqttBridge(MqttConfig(), devices=config.devices)
    db_path = tmp_path / "sec_new.db"

    async with (
        DeviceRepository(db_path) as repo,
        TelegramNotifier(config.telegram, transport=httpx.MockTransport(handler)) as notifier,
    ):
        monitor = SecurityMonitor(
            config,
            repository=repo,
            mqtt_bridge=mqtt_bridge,
            notifier=notifier,
        )
        await monitor.initialize()

        # MAC configurada conocida no dispara NEW_DEVICE.
        known_alerts = await monitor.inspect_event(
            NetworkEvent(timestamp=1000.0, mac="aa:bb:cc:dd:ee:10", ip="192.168.1.50", source="arp")
        )
        assert known_alerts == []

        # MAC aleatoria desconocida dispara NEW_DEVICE WARNING con is_randomized_mac=True.
        guest_mac = "02:aa:bb:cc:dd:88"
        alerts = await monitor.inspect_event(
            NetworkEvent(
                timestamp=1005.0,
                mac=guest_mac,
                ip="192.168.1.88",
                source="dhcp",
                hostname="guest-phone",
            )
        )
        assert len(alerts) == 1
        assert alerts[0].event_type == "NEW_DEVICE"
        assert alerts[0].severity == "WARNING"
        assert alerts[0].details["is_randomized_mac"] is True
        assert alerts[0].details["hostname"] == "guest-phone"
        # Una MAC aleatoria no tiene OUI de fabricante.
        assert alerts[0].details["vendor"] is None
        # NEW_DEVICE es WARNING y esta configuración no tiene `notify_event_types`: no va a
        # Telegram.
        await notifier.flush()
        assert telegram_calls == []

        # Segundo paquete del mismo intruso no duplica la alerta.
        second = await monitor.inspect_event(
            NetworkEvent(timestamp=1010.0, mac=guest_mac, ip="192.168.1.88", source="arp")
        )
        assert second == []

        # Verifica persistencia en SQLite del rol `untrusted`, la marca `is_randomized` y el
        # registro de la alerta en `events_log`.
        record = await repo.get_device(guest_mac)
        assert record is not None
        assert record.role == "untrusted"
        assert record.is_randomized is True
        assert record.last_ip == "192.168.1.88"
        assert record.vendor is None

        # MAC de fabricante (OUI de Raspberry Pi): la alerta y SQLite incluyen el fabricante.
        pi_alerts = await monitor.inspect_event(
            NetworkEvent(timestamp=1020.0, mac="b8:27:eb:12:34:56", ip="192.168.1.89", source="arp")
        )
        assert [alert.details["vendor"] for alert in pi_alerts] == ["Raspberry Pi Foundation"]
        pi_record = await repo.get_device("b8:27:eb:12:34:56")
        assert pi_record is not None
        assert pi_record.vendor == "Raspberry Pi Foundation"

        events = await repo.list_recent_events(limit=10)
        assert any(ev["event_type"] == "SECURITY_ALERT" for ev in events)

        # Tras reinicio de SecurityMonitor, la MAC ya existe en SQLite y no vuelve a alertar.
        monitor_restarted = SecurityMonitor(config, repository=repo)
        await monitor_restarted.initialize()
        after_restart = await monitor_restarted.inspect_event(
            NetworkEvent(timestamp=2000.0, mac=guest_mac, ip="192.168.1.88", source="arp")
        )
        assert after_restart == []


async def test_gateway_arp_spoofing_emits_critical_alert_mqtt_and_telegram(
    tmp_path: Path,
) -> None:
    """El gateway es una IP fija más: CRITICAL en MQTT y Telegram, con cooldown anti-flood."""
    sent_requests: list[tuple[str, dict[str, object]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent_requests.append((str(request.url), json.loads(request.content.decode("utf-8"))))
        return httpx.Response(200, json={"ok": True})

    config = _build_security_config(telegram_enabled=True)
    mqtt_bridge = MqttBridge(MqttConfig(), devices=config.devices)

    async with (
        DeviceRepository(tmp_path / "sec_spoof.db") as repo,
        TelegramNotifier(config.telegram, transport=httpx.MockTransport(handler)) as notifier,
    ):
        monitor = SecurityMonitor(
            config,
            repository=repo,
            mqtt_bridge=mqtt_bridge,
            notifier=notifier,
            alert_cooldown_sec=60.0,
        )
        await monitor.initialize()

        # Paquete ARP legítimo del gateway no dispara alerta.
        legit = await monitor.inspect_event(
            NetworkEvent(
                timestamp=1000.0,
                mac="aa:bb:cc:dd:ee:01",
                ip="192.168.1.1",
                source="arp",
                is_gratuitous_arp=True,
            )
        )
        assert legit == []

        # Un atacante anuncia `gateway_ip` con una MAC distinta: dispara CRITICAL y se encola de
        # inmediato hacia Telegram.
        attacker_mac = "de:ad:be:ef:00:01"
        spoof_alerts = await monitor.inspect_event(
            NetworkEvent(
                timestamp=1005.0,
                mac=attacker_mac,
                ip="192.168.1.1",
                source="arp",
                is_gratuitous_arp=True,
            )
        )
        spoof_types = [alert.event_type for alert in spoof_alerts]
        assert "IP_SPOOF" in spoof_types
        critical = next(a for a in spoof_alerts if a.event_type == "IP_SPOOF")
        assert critical.severity == "CRITICAL"
        assert critical.details["expected_mac"] == "aa:bb:cc:dd:ee:01"
        assert critical.details["spoofed_mac"] == attacker_mac
        assert critical.details["owner"] == "gateway"
        assert critical.details["reason"] == "static_ip"

        # Telegram se envía en segundo plano; `flush` vacía la cola de forma determinista.
        await notifier.flush()
        assert len(sent_requests) == 1
        url, body = sent_requests[0]
        assert url == "https://api.telegram.org/bot123:TESTTOKEN/sendMessage"
        assert body["chat_id"] == "-100999"
        assert body["parse_mode"] == "HTML"
        assert "IP_SPOOF" in str(body["text"])

        # Ráfaga dentro del cooldown (10s < 60s) no inunda Telegram.
        flood = await monitor.inspect_event(
            NetworkEvent(timestamp=1015.0, mac=attacker_mac, ip="192.168.1.1", source="arp")
        )
        assert flood == []
        await notifier.flush()
        assert len(sent_requests) == 1

        # Pasado el cooldown (65s >= 60s) vuelve a emitir alerta CRITICAL.
        after_cooldown = await monitor.inspect_event(
            NetworkEvent(timestamp=1070.0, mac=attacker_mac, ip="192.168.1.1", source="arp")
        )
        assert len(after_cooldown) == 1
        assert after_cooldown[0].event_type == "IP_SPOOF"
        await notifier.flush()
        assert len(sent_requests) == 2


_BROKER_MAC = "aa:bb:cc:dd:ee:30"
_BROKER_IP = "192.168.1.10"
_ATTACKER_MAC = "de:ad:be:ef:00:01"


def _arp(ts: float, mac: str, ip: str, *, frame_mac: str | None = None) -> NetworkEvent:
    return NetworkEvent(timestamp=ts, mac=mac, ip=ip, source="arp", frame_mac=frame_mac or mac)


def _spoof_monitor(*, arp_proxy_macs: tuple[str, ...] = ()) -> SecurityMonitor:
    """Monitor con gateway y broker de IP fija; sin NEW_DEVICE para aislar las reglas ARP."""
    return SecurityMonitor(
        AppConfig(
            network=NetworkConfig(gateway_ip="192.168.1.1", gateway_mac="aa:bb:cc:dd:ee:01"),
            security=SecurityConfig(detect_unknown_macs=False, arp_proxy_macs=arp_proxy_macs),
            devices=[
                DeviceConfig(
                    mac=_BROKER_MAC,
                    slug="mqtt_broker",
                    name="Broker",
                    role="infra",
                    static_ip=_BROKER_IP,
                ),
                DeviceConfig(mac="aa:bb:cc:dd:ee:10", slug="phone", name="Teléfono"),
            ],
        )
    )


async def test_static_ip_claims_are_critical_for_every_protected_device() -> None:
    """Una IP fija reclamada por otra MAC alerta siempre, aunque su dueño lleve días callado."""
    monitor = _spoof_monitor()
    assert await monitor.inspect_event(_arp(1000.0, _BROKER_MAC, _BROKER_IP)) == []

    # Un intermediario reclama con la misma MAC la IP de sus dos víctimas, casi a la vez: el
    # cooldown de la primera alerta no debe ocultar la segunda.
    late = 1000.0 + 5 * 86_400.0
    emitted = [
        *await monitor.inspect_event(_arp(late, _ATTACKER_MAC, _BROKER_IP)),
        *await monitor.inspect_event(_arp(late + 1.0, _ATTACKER_MAC, "192.168.1.1")),
        *await monitor.inspect_event(_arp(late + 2.0, _ATTACKER_MAC, _BROKER_IP)),
    ]
    assert [(a.event_type, a.severity, a.ip, a.details["owner"]) for a in emitted] == [
        ("IP_SPOOF", "CRITICAL", _BROKER_IP, "mqtt_broker"),
        ("IP_SPOOF", "CRITICAL", "192.168.1.1", "gateway"),
    ]
    assert emitted[0].details["expected_mac"] == _BROKER_MAC
    assert emitted[0].details["spoofed_mac"] == _ATTACKER_MAC

    # La insistencia del atacante nunca lo convierte en dueño.
    again = await monitor.inspect_event(_arp(late + 600.0, _ATTACKER_MAC, _BROKER_IP))
    assert [a.details["expected_mac"] for a in again] == [_BROKER_MAC]
    assert await monitor.inspect_event(_arp(late + 601.0, _BROKER_MAC, _BROKER_IP)) == []


async def test_live_ip_conflict_alerts_but_dhcp_reassignment_does_not() -> None:
    """Una IP aprendida alerta solo si su dueño estaba activo hace menos de un minuto."""
    monitor = _spoof_monitor()
    phone, other, ip = "aa:bb:cc:dd:ee:10", "02:aa:bb:cc:dd:02", "192.168.1.50"
    assert await monitor.inspect_event(_arp(1000.0, phone, ip)) == []

    # Un DHCP REQUEST con la IP de otro equipo es una petición que el servidor puede negar, y mDNS
    # no modifica la caché ARP de nadie: ninguno de los dos reclama la dirección.
    for source in ("dhcp", "mdns"):
        event = NetworkEvent(timestamp=1001.0, mac=other, ip=ip, source=source)
        assert await monitor.inspect_event(event) == []

    # El tráfico mDNS del dueño renueva su actividad: a los 59 s de él sigue siendo un choque.
    await monitor.inspect_event(NetworkEvent(timestamp=1030.0, mac=phone, ip=ip, source="mdns"))
    conflict = await monitor.inspect_event(_arp(1089.0, other, ip))
    assert [(a.event_type, a.severity) for a in conflict] == [("IP_SPOOF", "WARNING")]
    assert conflict[0].details["reason"] == "live_conflict"
    assert conflict[0].details["owner"] == "phone"
    assert conflict[0].details["expected_mac"] == phone

    # Cumplidos los 60 s sin rastro del dueño, la IP cambia de manos en silencio.
    assert await monitor.inspect_event(_arp(1090.0, other, ip)) == []
    assert monitor._ip_owners[ip].mac == other


async def test_arp_mac_mismatch_alerts_once_per_sender_and_teaches_nothing() -> None:
    """Un ARP cuya MAC no coincide con la de la trama alerta y no altera la tabla de dueños."""
    monitor = _spoof_monitor()
    phone, ip = "aa:bb:cc:dd:ee:10", "192.168.1.50"

    alerts = await monitor.inspect_event(_arp(1000.0, phone, ip, frame_mac=_ATTACKER_MAC))
    assert [(a.event_type, a.severity) for a in alerts] == [("ARP_MAC_MISMATCH", "WARNING")]
    assert alerts[0].details["arp_mac"] == phone
    assert alerts[0].details["frame_mac"] == _ATTACKER_MAC
    assert ip not in monitor._ip_owners

    # El cooldown sigue al emisor de la trama aunque cambie la MAC declarada.
    other = _arp(1001.0, "02:aa:bb:cc:dd:02", "192.168.1.51", frame_mac=_ATTACKER_MAC)
    assert await monitor.inspect_event(other) == []

    # Una trama falsificada no mantiene vivo al dueño real: pasado su minuto, la IP queda libre.
    await monitor.inspect_event(_arp(1010.0, phone, ip))
    await monitor.inspect_event(_arp(1060.0, phone, ip, frame_mac=_ATTACKER_MAC))
    assert monitor._ip_owners[ip].last_seen == 1010.0

    # Una IP fija reclamada con una trama incoherente dispara las dos reglas.
    both = await monitor.inspect_event(
        _arp(1200.0, "02:aa:bb:cc:dd:03", _BROKER_IP, frame_mac=_ATTACKER_MAC)
    )
    assert [a.event_type for a in both] == ["ARP_MAC_MISMATCH", "IP_SPOOF"]


async def test_arp_proxy_macs_silence_repeaters_without_hiding_their_clients() -> None:
    """Un repetidor autorizado puede reescribir tramas y responder por IPs ajenas."""
    repeater = "9c:53:22:00:00:30"
    monitor = _spoof_monitor(arp_proxy_macs=(repeater.upper(),))
    phone, ip = "aa:bb:cc:dd:ee:10", "192.168.1.50"

    # Trama reescrita por el repetidor: sin alerta, y el cliente se aprende con su propia MAC.
    assert await monitor.inspect_event(_arp(1000.0, phone, ip, frame_mac=repeater)) == []
    assert monitor._ip_owners[ip].mac == phone

    # El repetidor responde por el cliente y por el broker: ni alerta ni se queda con la IP.
    assert await monitor.inspect_event(_arp(1005.0, repeater, ip)) == []
    assert await monitor.inspect_event(_arp(1006.0, repeater, _BROKER_IP)) == []
    assert monitor._ip_owners[ip].mac == phone

    # Un atacante que llega a través del repetidor sigue detectándose.
    spoof = await monitor.inspect_event(_arp(1010.0, _ATTACKER_MAC, _BROKER_IP, frame_mac=repeater))
    assert [a.event_type for a in spoof] == ["IP_SPOOF"]


async def test_host_address_is_protected_and_owner_table_stays_bounded() -> None:
    """El propio host se defiende sin declararlo, y las IP aprendidas no se acumulan."""
    monitor = _spoof_monitor()
    host_mac = "aa:bb:cc:00:00:05"
    binding: list[tuple[str, str] | None] = [("192.168.1.5", host_mac)]
    monitor.refresh_host_binding(1000.0)
    monitor.set_host_binding_provider(lambda: binding[0])

    # Aunque otro equipo ocupara antes esa IP en la tabla, el host recupera su dirección.
    await monitor.inspect_event(_arp(999.0, _ATTACKER_MAC, "192.168.1.5"))
    monitor.refresh_host_binding(1000.0)
    alerts = await monitor.inspect_event(_arp(1001.0, _ATTACKER_MAC, "192.168.1.5"))
    assert [(a.severity, a.details["owner"]) for a in alerts] == [("WARNING", "sentinel")]

    # Una IP fija declarada en config.yaml prevalece sobre la dirección detectada.
    binding[0] = (_BROKER_IP, host_mac)
    monitor.refresh_host_binding(1002.0)
    assert monitor._ip_owners[_BROKER_IP].mac == _BROKER_MAC

    # Interfaz caída o sin dirección: no hay nada que registrar.
    binding[0] = None
    monitor.refresh_host_binding(1003.0)

    # Las direcciones ajenas a la subred no se aprenden y las aprendidas caducan.
    for index in range(2, 200):
        await monitor.inspect_event(_arp(1004.0, _ATTACKER_MAC, f"10.0.0.{index}"))
        await monitor.inspect_event(_arp(1004.0, _ATTACKER_MAC, f"192.168.1.{index}"))
    assert all(ip.startswith("192.168.1.") for ip in monitor._ip_owners)
    monitor.prune_stale_state(1065.0)
    assert set(monitor._ip_owners) == {"192.168.1.1", _BROKER_IP}


async def test_telegram_notifier_disabled_non_critical_and_retry_resilience() -> None:
    """Valida filtros de severidad/enabled, reintento ante 502 y resiliencia ante caída HTTP."""
    attempts = 0

    def flaky_handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(502, text="Bad Gateway")
        return httpx.Response(200, json={"ok": True})

    warning_alert = SecurityAlert(
        severity="WARNING",
        event_type="PORT_DRIFT",
        mac="aa:bb:cc:dd:ee:20",
        ip="192.168.1.60",
        details={"new_ports": [23]},
        timestamp=1_700_000_000.0,
    )
    critical_alert = SecurityAlert(
        severity="CRITICAL",
        event_type="IP_SPOOF",
        mac="de:ad:be:ef:00:01",
        ip="192.168.1.1",
        details={"expected_mac": "aa:bb:cc:dd:ee:01"},
        timestamp=1_700_000_001.0,
    )

    # Con Telegram deshabilitado no se hace ninguna petición HTTP.
    async with TelegramNotifier(
        TelegramConfig(enabled=False),
        transport=httpx.MockTransport(flaky_handler),
        retry_delay_sec=0.0,
    ) as disabled_notifier:
        await disabled_notifier.send_alert(critical_alert)
    assert attempts == 0

    # Habilitado: un WARNING se ignora y un CRITICAL se reintenta tras un 502 transitorio.
    async with TelegramNotifier(
        TelegramConfig(enabled=True, bot_token="123:TOK", chat_id="999"),
        transport=httpx.MockTransport(flaky_handler),
        retry_delay_sec=0.0,
    ) as notifier:
        await notifier.send_alert(warning_alert)
        assert attempts == 0

        await notifier.send_alert(critical_alert)
        assert attempts == 2

    # Si Telegram sigue fallando, `send_alert` devuelve False en lugar de propagar la excepción.
    def always_down(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="Service Unavailable")

    async with TelegramNotifier(
        TelegramConfig(enabled=True, bot_token="123:TOK", chat_id="999"),
        transport=httpx.MockTransport(always_down),
        retry_delay_sec=0.0,
    ) as down_notifier:
        assert await down_notifier.send_alert(critical_alert) is False


async def test_iot_port_drift_baseline_and_detection(tmp_path: Path) -> None:
    """Valida línea base inicial (con y sin puertos abiertos), alerta PORT_DRIFT y cadencia 24h."""
    now = 10_000.0
    config = _build_security_config(telegram_enabled=False)
    db_path = tmp_path / "port_drift.db"

    open_by_ip: dict[str, set[int]] = {
        "192.168.1.60": {80, 554},
        "192.168.1.61": set(),
    }

    async def fake_scanner(ip: str, _ports: Sequence[int]) -> set[int]:
        return set(open_by_ip[ip])

    targets = [IotScanTarget(mac="aa:bb:cc:dd:ee:20", ip="192.168.1.60", slug="cam_living")]

    async with DeviceRepository(db_path) as repo:
        monitor = SecurityMonitor(
            config,
            repository=repo,
            port_scanner=fake_scanner,
            iot_targets_provider=lambda: targets,
            clock=lambda: now,
        )
        await monitor.initialize()

        # El primer escaneo crea la línea base sin alertar: la cámara tiene 80 y 554 abiertos y
        # el enchufe ninguno (su línea base vacía también cuenta).
        assert await monitor.scan_due_iot_devices() == []
        assert await monitor.scan_iot_ports("192.168.1.61", "aa:bb:cc:dd:ee:21") is None

        # A las 12 h no se repite el escaneo: port_drift_interval_hours es 24.
        now += 12 * 3600.0
        open_by_ip["192.168.1.60"] = {23, 80, 554}
        assert await monitor.scan_due_iot_devices() == []

        # A las 24 h, con un SecurityMonitor nuevo (como tras reiniciar el demonio), la línea base
        # se lee de SQLite y se detecta el puerto nuevo 23 (Telnet).
        now += 12 * 3600.0
        restarted = SecurityMonitor(
            config,
            repository=repo,
            port_scanner=fake_scanner,
            iot_targets_provider=lambda: targets,
            clock=lambda: now,
        )
        await restarted.initialize()
        drifts = await restarted.scan_due_iot_devices()
        assert len(drifts) == 1
        assert drifts[0].event_type == "PORT_DRIFT"
        assert drifts[0].severity == "WARNING"
        assert drifts[0].details["new_ports"] == [23]
        assert drifts[0].details["baseline_ports"] == [80, 554]

        # El enchufe, sin puertos en el primer escaneo, abre el 8080: también es deriva.
        open_by_ip["192.168.1.61"] = {8080}
        plug_drift = await restarted.scan_iot_ports("192.168.1.61", "aa:bb:cc:dd:ee:21")
        assert plug_drift is not None
        assert plug_drift.event_type == "PORT_DRIFT"
        assert plug_drift.details["new_ports"] == [8080]


def test_lookup_vendor_offline_oui_database() -> None:
    """Resuelve el fabricante con la base OUI de Scapy; MACs aleatorias o sin OUI dan None."""
    assert lookup_vendor("B8-27-EB-01-02-03") == "Raspberry Pi Foundation"
    assert lookup_vendor("00:1a:11:00:00:01") == "Google, Inc."
    assert lookup_vendor("02:11:22:33:44:55") is None  # Locally Administered (aleatoria)
    assert lookup_vendor("c0:ff:ee:00:00:01") is None  # OUI no registrado


async def test_port_drift_skips_iot_devices_in_grace(tmp_path: Path) -> None:
    """Un IoT en GRACE (posiblemente dormido) no se escanea: evitaría una línea base vacía."""
    config = _build_security_config(telegram_enabled=False)
    scanned: list[str] = []

    async def fake_scanner(ip: str, _ports: Sequence[int]) -> set[int]:
        scanned.append(ip)
        return {80, 554}

    target = IotScanTarget(
        mac="aa:bb:cc:dd:ee:20",
        ip="192.168.1.60",
        slug="cam_living",
        state=PresenceState.GRACE,
    )
    targets = [target]

    async with DeviceRepository(tmp_path / "grace_scan.db") as repo:
        monitor = SecurityMonitor(
            config,
            repository=repo,
            port_scanner=fake_scanner,
            iot_targets_provider=lambda: targets,
            clock=lambda: 10_000.0,
        )
        await monitor.initialize()

        assert await monitor.scan_due_iot_devices() == []
        assert scanned == []
        has_baseline, _ports, _scanned_at = await repo.get_iot_port_baseline(target.mac)
        assert has_baseline is False

        # Al volver a HOME se escanea y se guarda la línea base real.
        targets[0] = IotScanTarget(mac=target.mac, ip=target.ip, slug=target.slug)
        assert await monitor.scan_due_iot_devices() == []
        assert scanned == ["192.168.1.60"]
        has_baseline, ports, _scanned_at = await repo.get_iot_port_baseline(target.mac)
        assert (has_baseline, ports) == (True, {80, 554})


async def test_default_tcp_port_scanner_local_ephemeral_server() -> None:
    """Valida el escáner TCP asíncrono real contra un servidor efímero en 127.0.0.1."""

    async def handle_client(
        _reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handle_client, host="127.0.0.1", port=0)
    try:
        sock = server.sockets[0]
        open_port = int(sock.getsockname()[1])

        # Abre y cierra otro socket efímero para obtener un puerto cerrado predecible.
        closed_server = await asyncio.start_server(handle_client, host="127.0.0.1", port=0)
        closed_port = int(closed_server.sockets[0].getsockname()[1])
        closed_server.close()
        await closed_server.wait_closed()

        found = await default_tcp_port_scanner(
            "127.0.0.1",
            (open_port, closed_port),
            connect_timeout_sec=0.5,
            inter_port_delay_sec=0.0,
        )
        assert found == {open_port}
    finally:
        server.close()
        await server.wait_closed()


async def test_arp_storm_detection() -> None:
    """Valida detección de tormenta ARP dentro de la ventana deslizante con cooldown."""
    config = _build_security_config(telegram_enabled=False)
    monitor = SecurityMonitor(
        config,
        arp_storm_threshold=5,
        arp_storm_window_sec=10.0,
        alert_cooldown_sec=60.0,
    )

    alerts: list[SecurityAlert] = []
    for idx in range(6):
        alerts.extend(
            await monitor.inspect_event(
                NetworkEvent(
                    timestamp=1000.0 + idx,
                    mac="aa:bb:cc:dd:ee:10",
                    ip="192.168.1.50",
                    source="arp",
                )
            )
        )

    assert len(alerts) == 1
    assert alerts[0].event_type == "ARP_STORM"
    assert alerts[0].severity == "WARNING"
    assert alerts[0].details["packet_count"] == 5


def _critical_alert(timestamp: float = 1_700_000_000.0) -> SecurityAlert:
    return SecurityAlert(
        severity="CRITICAL",
        event_type="IP_SPOOF",
        mac="de:ad:be:ef:00:01",
        ip="192.168.1.1",
        details={"expected_mac": "aa:bb:cc:dd:ee:01"},
        timestamp=timestamp,
    )


def _drain_alert_messages(bridge: MqttBridge) -> list[tuple[str, str]]:
    """Vacía la cola saliente del bridge y resume los mensajes del sensor de alerta."""
    messages: list[tuple[str, str]] = []
    while not bridge._outbound_queue.empty():
        envelope = bridge._outbound_queue.get_nowait()
        if envelope.topic == bridge.security_alert_state_topic:
            messages.append(("state", envelope.payload))
        elif envelope.topic == bridge.security_alert_attrs_topic:
            attrs = json.loads(envelope.payload)
            messages.append(("attrs", str(attrs.get("event_type", "{}"))))
    return messages


async def test_security_alert_sensor_rearms_and_auto_clears_after_hold() -> None:
    """El sensor `problem` vuelve a OFF tras alert_hold_sec y cada alerta nueva genera un flanco.

    Home Assistant solo dispara automatizaciones `to: "on"` en un cambio de estado, así que una
    alerta que llega con el sensor ya en ON tiene que publicar OFF y luego ON.
    """
    now = 1000.0
    config = AppConfig(
        security=SecurityConfig(alert_hold_sec=300, port_drift_enabled=False),
    )
    bridge = MqttBridge(MqttConfig())
    monitor = SecurityMonitor(
        config,
        mqtt_bridge=bridge,
        housekeeping_interval_sec=0.01,
        clock=lambda: now,
    )
    _drain_alert_messages(bridge)

    # Primera alerta con el sensor en OFF: se publican los atributos y ON, sin OFF previo.
    await monitor.inspect_event(
        NetworkEvent(timestamp=now, mac="02:aa:bb:cc:dd:01", ip="192.168.1.81", source="arp")
    )
    assert _drain_alert_messages(bridge) == [("attrs", "NEW_DEVICE"), ("state", "ON")]
    assert bridge.security_alert_active is True

    # Segunda alerta con el sensor aún en ON: OFF y después ON, para que haya un flanco nuevo.
    now = 1100.0
    await monitor.inspect_event(
        NetworkEvent(timestamp=now, mac="02:aa:bb:cc:dd:02", ip="192.168.1.82", source="arp")
    )
    assert _drain_alert_messages(bridge) == [
        ("state", "OFF"),
        ("attrs", "NEW_DEVICE"),
        ("state", "ON"),
    ]

    # La retención cuenta desde la última alerta (1100 + 300 = 1400), no desde la primera.
    now = 1399.0
    assert await monitor.clear_expired_alert() is False
    assert _drain_alert_messages(bridge) == []

    now = 1400.0
    assert await monitor.clear_expired_alert() is True
    assert _drain_alert_messages(bridge) == [("attrs", "{}"), ("state", "OFF")]
    assert bridge.security_alert_active is False
    assert await monitor.clear_expired_alert() is False

    # Con el sensor ya en OFF, una alerta nueva vuelve a ON sin publicar OFF antes.
    now = 1500.0
    await monitor.inspect_event(
        NetworkEvent(timestamp=now, mac="02:aa:bb:cc:dd:03", ip="192.168.1.83", source="arp")
    )
    assert _drain_alert_messages(bridge) == [("attrs", "NEW_DEVICE"), ("state", "ON")]

    # El bucle `run` restablece el sensor por sí solo, también con port drift deshabilitado.
    now = 1800.0
    stop_event = asyncio.Event()
    runner = asyncio.create_task(monitor.run(stop_event))
    cleared = [await asyncio.wait_for(bridge._outbound_queue.get(), timeout=1.0) for _ in range(2)]
    stop_event.set()
    await asyncio.wait_for(runner, timeout=1.0)
    assert [(env.topic, env.payload) for env in cleared] == [
        (bridge.security_alert_attrs_topic, "{}"),
        (bridge.security_alert_state_topic, "OFF"),
    ]
    assert bridge.security_alert_active is False


async def test_slow_telegram_does_not_block_event_processing() -> None:
    """Un Telegram lento o caído no bloquea `inspect_event` ni, por tanto, la FSM de presencia.

    Las alertas se encolan y las envía `TelegramNotifier.run` en segundo plano.
    """
    release = asyncio.Event()
    sent: asyncio.Queue[dict[str, object]] = asyncio.Queue()

    async def gated_handler(request: httpx.Request) -> httpx.Response:
        await release.wait()
        sent.put_nowait(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    config = _build_security_config(telegram_enabled=True)
    async with TelegramNotifier(
        config.telegram,
        transport=httpx.MockTransport(gated_handler),
    ) as notifier:
        monitor = SecurityMonitor(config, notifier=notifier)
        engine = StateEngine(config, asyncio.Queue(), security_monitor=monitor)

        # Con Telegram bloqueado indefinidamente, el spoofing se procesa de inmediato.
        transition = await asyncio.wait_for(
            engine.process_event(
                NetworkEvent(
                    timestamp=1000.0,
                    mac="de:ad:be:ef:00:01",
                    ip="192.168.1.1",
                    source="arp",
                )
            ),
            timeout=0.5,
        )
        assert transition is not None
        assert notifier.pending_count == 1
        assert sent.empty()

        # El worker en segundo plano entrega la alerta cuando Telegram responde.
        stop_event = asyncio.Event()
        worker = asyncio.create_task(notifier.run(stop_event))
        release.set()
        first = await asyncio.wait_for(sent.get(), timeout=1.0)
        assert "IP_SPOOF" in str(first["text"])

        # Una alerta encolada justo antes del apagado se envía en el vaciado final.
        assert notifier.enqueue_alert(_critical_alert(1_700_000_100.0)) is True
        stop_event.set()
        await asyncio.wait_for(worker, timeout=1.0)
        assert sent.qsize() == 1
        assert notifier.pending_count == 0

        # WARNING o Telegram deshabilitado nunca se encolan.
        warning = SecurityAlert(
            severity="WARNING",
            event_type="NEW_DEVICE",
            mac="02:aa:bb:cc:dd:01",
            ip=None,
            details={},
            timestamp=1.0,
        )
        assert notifier.enqueue_alert(warning) is False
    async with TelegramNotifier(TelegramConfig(enabled=False)) as disabled:
        assert disabled.enqueue_alert(_critical_alert()) is False


async def test_telegram_shutdown_flush_is_bounded_when_api_hangs() -> None:
    """Si Telegram no responde, el apagado abandona el envío al agotar `shutdown_flush_sec`."""

    async def hanging_handler(_request: httpx.Request) -> httpx.Response:
        await asyncio.Event().wait()
        raise AssertionError("inalcanzable")

    async with TelegramNotifier(
        TelegramConfig(enabled=True, bot_token="123:TOK", chat_id="999"),
        transport=httpx.MockTransport(hanging_handler),
        shutdown_flush_sec=0.05,
    ) as notifier:
        assert notifier.enqueue_alert(_critical_alert()) is True
        stop_event = asyncio.Event()
        stop_event.set()
        await asyncio.wait_for(notifier.run(stop_event), timeout=1.0)


async def test_telegram_bot_token_never_reaches_logs(
    caplog: pytest.LogCaptureFixture,
    restore_http_loggers: None,
) -> None:
    """El token del bot forma parte de la URL de la API: ni httpx ni el notificador la registran."""
    configure_logging("DEBUG")
    caplog.set_level(logging.DEBUG)
    assert logging.getLogger("httpx").getEffectiveLevel() >= logging.WARNING

    token = "123456:SECRET-token_value"
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(401, json={"ok": False})
        # Fallo de conexión cuya excepción incluye la URL completa con el token del bot.
        raise httpx.ConnectError(f"connection failed for {request.url}", request=request)

    async with TelegramNotifier(
        TelegramConfig(enabled=True, bot_token=token, chat_id="-100999"),
        transport=httpx.MockTransport(handler),
        retry_delay_sec=0.0,
    ) as notifier:
        await notifier.send_alert(_critical_alert())

    assert calls == 2
    assert token not in caplog.text
    assert "HTTP 401 Unauthorized" in caplog.text
    assert "ConnectError" in caplog.text
    assert "bot***/sendMessage" in caplog.text


async def test_telegram_notify_event_types_sends_new_device_opt_in() -> None:
    """NEW_DEVICE (WARNING) llega a Telegram solo si figura en `telegram.notify_event_types`."""
    sent: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    base = _build_security_config(telegram_enabled=True)
    config = base.model_copy(
        update={
            "telegram": TelegramConfig(
                enabled=True,
                bot_token="123:TESTTOKEN",
                chat_id="-100999",
                notify_event_types=("NEW_DEVICE",),
            )
        }
    )
    transport = httpx.MockTransport(handler)
    async with TelegramNotifier(config.telegram, transport=transport) as notifier:
        monitor = SecurityMonitor(config, notifier=notifier)
        await monitor.initialize()

        alerts = await monitor.inspect_event(
            NetworkEvent(
                timestamp=1_700_000_200.0,
                mac="b8:27:eb:12:34:56",
                ip="192.168.1.77",
                source="dhcp",
                hostname="pi-hole",
            )
        )
        assert [(a.severity, a.event_type) for a in alerts] == [("WARNING", "NEW_DEVICE")]
        assert notifier.pending_count == 1
        await notifier.flush()

        assert len(sent) == 1
        text = str(sent[0]["text"])
        assert "[NetPresence Sentinel - WARNING]" in text
        assert "NEW_DEVICE" in text
        assert "b8:27:eb:12:34:56" in text
        assert "Raspberry Pi Foundation" in text
        assert "pi-hole" in text

        # Otros WARNING siguen fuera de Telegram y los CRITICAL entran siempre.
        offline = SecurityAlert(
            severity="WARNING",
            event_type="IOT_OFFLINE",
            mac="aa:bb:cc:dd:ee:20",
            ip="192.168.1.60",
            details={},
            timestamp=1_700_000_300.0,
        )
        assert notifier.enqueue_alert(offline) is False
        assert notifier.enqueue_alert(_critical_alert()) is True


async def test_telegram_rate_limit_retry_after_and_fast_shutdown() -> None:
    """Ráfagas a ritmo de Telegram, espera `retry_after` en HTTP 429 y apagado sin esperar."""
    loop = asyncio.get_running_loop()
    telegram_config = TelegramConfig(enabled=True, bot_token="123:TOK", chat_id="999")
    too_many = {
        "ok": False,
        "error_code": 429,
        "description": "Too Many Requests: retry after 1",
        "parameters": {"retry_after": 1},
    }

    assert _parse_retry_after(httpx.Response(429, json=too_many)) == 1.0
    assert _parse_retry_after(httpx.Response(429, headers={"Retry-After": "2"})) == 2.0
    assert _parse_retry_after(httpx.Response(429, text="Too Many Requests")) is None

    # En una ráfaga sale como máximo un mensaje por `min_send_interval_sec`.
    request_times: list[float] = []
    delivered: asyncio.Queue[None] = asyncio.Queue()

    def ok_handler(_request: httpx.Request) -> httpx.Response:
        request_times.append(loop.time())
        delivered.put_nowait(None)
        return httpx.Response(200, json={"ok": True})

    async with TelegramNotifier(
        telegram_config,
        transport=httpx.MockTransport(ok_handler),
        min_send_interval_sec=0.05,
    ) as notifier:
        for index in range(3):
            assert notifier.enqueue_alert(_critical_alert(1_700_000_000.0 + index))
        stop_event = asyncio.Event()
        worker = asyncio.create_task(notifier.run(stop_event))
        for _ in range(3):
            await asyncio.wait_for(delivered.get(), timeout=1.0)
        stop_event.set()
        await asyncio.wait_for(worker, timeout=1.0)
    gaps = [later - earlier for earlier, later in itertools.pairwise(request_times)]
    assert len(gaps) == 2
    assert min(gaps) >= 0.04

    # Ante un HTTP 429, el reintento espera el `retry_after` de Telegram (aquí acotado a 0.05 s
    # con `max_retry_after_sec` para que la prueba sea rápida).
    request_times.clear()
    scripted = [httpx.Response(429, json=too_many)]

    def limited_handler(_request: httpx.Request) -> httpx.Response:
        request_times.append(loop.time())
        return scripted.pop(0) if scripted else httpx.Response(200, json={"ok": True})

    async with TelegramNotifier(
        telegram_config,
        transport=httpx.MockTransport(limited_handler),
        retry_delay_sec=0.0,
        max_retry_after_sec=0.05,
    ) as notifier:
        assert await notifier.send_alert(_critical_alert()) is True
    assert len(request_times) == 2
    assert request_times[1] - request_times[0] >= 0.04

    # Un `retry_after` largo no retrasa el apagado: la espera se interrumpe con la parada.
    first_request = asyncio.Event()

    def throttled_handler(_request: httpx.Request) -> httpx.Response:
        first_request.set()
        return httpx.Response(429, json={**too_many, "parameters": {"retry_after": 30}})

    async with TelegramNotifier(
        telegram_config,
        transport=httpx.MockTransport(throttled_handler),
        max_retry_after_sec=30.0,
    ) as notifier:
        assert notifier.enqueue_alert(_critical_alert())
        stop_event = asyncio.Event()
        worker = asyncio.create_task(notifier.run(stop_event))
        await asyncio.wait_for(first_request.wait(), timeout=1.0)
        started = loop.time()
        stop_event.set()
        await asyncio.wait_for(worker, timeout=1.0)
        assert loop.time() - started < 0.5


async def test_forged_arp_frame_cannot_spoof_presence_or_evade_security(tmp_path: Path) -> None:
    """Un ARP falsificado no altera presencia ni IP, y NEW_DEVICE/ARP_STORM siguen a frame_mac."""
    phone = "aa:bb:cc:dd:ee:10"
    repeater = "9c:53:22:00:00:30"
    attacker = "de:ad:be:ef:00:99"
    config = AppConfig(
        security=SecurityConfig(detect_unknown_macs=True, arp_proxy_macs=(repeater,)),
        devices=[
            DeviceConfig(mac=phone, slug="phone_primary", name="Teléfono", role="person"),
        ],
    )

    async with DeviceRepository(tmp_path / "forged.db") as repo:
        monitor = SecurityMonitor(
            config,
            repository=repo,
            arp_storm_threshold=4,
            arp_storm_window_sec=10.0,
        )
        await monitor.initialize()
        engine = StateEngine(config, asyncio.Queue(), repository=repo, security_monitor=monitor)
        await engine.initialize(now=1000.0)

        # Atacante desconocido suplanta la MAC del teléfono ausente: el teléfono sigue AWAY, pero
        # se emiten ARP_MAC_MISMATCH y NEW_DEVICE atribuyendo el intruso a `frame_mac` sin IP.
        forged_away = NetworkEvent(
            timestamp=1010.0,
            mac=phone,
            ip="192.168.1.250",
            source="arp",
            frame_mac=attacker,
        )
        assert await engine.process_event(forged_away) is None
        assert engine.get_device_state(phone) == PresenceState.AWAY
        phone_rec = await repo.get_device(phone)
        assert phone_rec is not None
        assert phone_rec.last_ip is None

        attacker_rec = await repo.get_device(attacker)
        assert attacker_rec is not None
        assert attacker_rec.role == "untrusted"
        assert attacker_rec.last_ip is None

        # El teléfono llega de verdad a través de un repetidor autorizado: sí pasa a HOME.
        via_repeater = NetworkEvent(
            timestamp=1020.0,
            mac=phone,
            ip="192.168.1.50",
            source="arp",
            frame_mac=repeater,
        )
        transition = await engine.process_event(via_repeater)
        assert transition is not None
        assert transition.new_state == PresenceState.HOME
        assert engine.get_device_state(phone) == PresenceState.HOME

        # Una trama falsificada posterior tampoco sobrescribe `last_ip` del teléfono en HOME.
        assert (
            await engine.process_event(
                NetworkEvent(
                    timestamp=1025.0,
                    mac=phone,
                    ip="192.168.1.251",
                    source="arp",
                    frame_mac=attacker,
                )
            )
            is None
        )
        phone_rec_after = await repo.get_device(phone)
        assert phone_rec_after is not None
        assert phone_rec_after.last_ip == "192.168.1.50"

        # Ráfaga falsificada rotando `hwsrc` distintos desde `attacker`: sigue disparando
        # ARP_STORM sobre `attacker` sin crear dispositivos ficticios en StateEngine.
        for idx in range(3):
            await engine.process_event(
                NetworkEvent(
                    timestamp=1026.0 + idx * 0.1,
                    mac=f"02:de:ad:be:ef:{idx:02x}",
                    ip=f"192.168.1.{200 + idx}",
                    source="arp",
                    frame_mac=attacker,
                )
            )
        assert set(engine._devices) == {phone}
        events = await repo.list_recent_events(limit=20)
        alert_pairs = [
            (ev["payload"]["alert_type"], ev["mac"])
            for ev in events
            if ev["event_type"] == "SECURITY_ALERT"
        ]
        assert ("NEW_DEVICE", attacker) in alert_pairs
        assert ("ARP_STORM", attacker) in alert_pairs


async def test_port_drift_scan_respects_concurrency_and_cancels_promptly_on_stop() -> None:
    """El escaneo de puertos IoT limita concurrencia y se cancela de inmediato al detenerse."""
    active = 0
    max_active = 0
    started_all = asyncio.Event()

    async def slow_scanner(_ip: str, _ports: Sequence[int]) -> set[int]:
        nonlocal active, max_active
        active += 1
        max_active = max(max_active, active)
        if active == 2:
            started_all.set()
        try:
            await asyncio.Event().wait()
        finally:
            active -= 1
        return set()

    targets = [
        IotScanTarget(
            mac=f"aa:bb:cc:dd:ee:{idx:02x}", ip=f"192.168.1.{60 + idx}", slug=f"iot_{idx}"
        )
        for idx in range(5)
    ]
    config = AppConfig(security=SecurityConfig(port_drift_enabled=True))
    monitor = SecurityMonitor(
        config,
        port_scanner=slow_scanner,
        iot_targets_provider=lambda: targets,
        port_scan_concurrency=2,
        housekeeping_interval_sec=0.05,
    )

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    runner = asyncio.create_task(monitor.run(stop_event))
    await asyncio.wait_for(started_all.wait(), timeout=1.0)
    assert max_active == 2

    stopped_at = loop.time()
    stop_event.set()
    await asyncio.wait_for(runner, timeout=1.0)
    assert loop.time() - stopped_at < 0.5
    assert active == 0
