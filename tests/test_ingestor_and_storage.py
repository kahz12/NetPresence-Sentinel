"""Pruebas unitarias y asíncronas para SQLite WAL, PacketSniffer y ActiveProber."""

import asyncio
import threading
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSRR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import ARP, Ether

from netpresence.config import NetworkConfig, PresenceConfig
from netpresence.ingestor import prober as prober_module
from netpresence.ingestor.prober import ActiveProber
from netpresence.ingestor.sniffer import (
    PacketSniffer,
    SnifferBackendProtocol,
    _resolve_interface_ip,
    _resolve_interface_mac,
    parse_packet,
)
from netpresence.models import GraceTarget, NetworkEvent, PresenceState
from netpresence.storage.repository import DeviceRepository


class FakeSnifferBackend:
    """Backend simulado en hilo para probar PacketSniffer sin sockets raw."""

    def __init__(
        self,
        on_packet: Callable[[Any], None],
        on_started: Callable[[], None],
        *,
        startup_error: Exception | None = None,
    ) -> None:
        self._on_packet = on_packet
        self._on_started = on_started
        self.running = False
        self.exception: Exception | None = startup_error
        self.stopped = False

    def start(self) -> None:
        if self.exception is not None:
            self._on_started()
            return
        self.running = True
        self._on_started()

    def emit_from_thread(self, packet: Any) -> None:
        """Dispara `on_packet` desde un hilo separado como haría Scapy AsyncSniffer."""
        thread = threading.Thread(target=self._on_packet, args=(packet,), daemon=True)
        thread.start()
        thread.join(timeout=1.0)

    def stop(self, join: bool = True) -> None:
        self.running = False
        self.stopped = True


async def test_repository_wal_mode_upsert_coalesce_and_events(tmp_path: Path) -> None:
    """Valida modo WAL, preservación COALESCE en upsert_device y registro en events_log."""
    db_path = tmp_path / "nested" / "netpresence.db"
    async with DeviceRepository(db_path) as repo:
        assert await repo.get_journal_mode() == "wal"

        await repo.upsert_device(
            mac="AA-BB-CC-DD-EE-10",
            timestamp=1000.0,
            slug="phone_primary",
            name="Teléfono",
            role="person",
            last_ip="192.168.1.50",
            hostname="pixel-ale",
            state=PresenceState.HOME,
        )
        # Simula una trama ARP posterior que llega sin hostname ni rol conocido: `COALESCE` y
        # `CASE` en SQL deben preservar los metadatos aprendidos antes por DHCP o config.yaml.
        await repo.upsert_device(
            mac="aa:bb:cc:dd:ee:10",
            timestamp=1060.0,
            role="untrusted",
            last_ip=None,
            hostname=None,
            state=PresenceState.GRACE,
        )

        record = await repo.get_device("aa:bb:cc:dd:ee:10")
        assert record is not None
        assert record.slug == "phone_primary"
        assert record.role == "person"
        assert record.last_ip == "192.168.1.50"
        assert record.hostname == "pixel-ale"
        assert record.first_seen == 1000.0
        assert record.last_seen == 1060.0
        assert record.state == PresenceState.GRACE

        await repo.update_device_state(
            "aa:bb:cc:dd:ee:10",
            PresenceState.AWAY,
            last_seen=1300.0,
        )
        updated = await repo.get_device("aa:bb:cc:dd:ee:10")
        assert updated is not None
        assert updated.state == PresenceState.AWAY
        assert updated.last_seen == 1300.0

        await repo.log_event(
            timestamp=1300.0,
            mac="aa:bb:cc:dd:ee:10",
            event_type="STATE_CHANGE",
            payload={"previous_state": "GRACE", "new_state": "AWAY"},
        )
        events = await repo.list_recent_events(limit=10)
        assert len(events) == 1
        assert events[0]["event_type"] == "STATE_CHANGE"
        assert events[0]["payload"]["new_state"] == "AWAY"


async def test_repository_batch_commits_once_and_prunes_iot_baselines(tmp_path: Path) -> None:
    """Valida atomicidad de `batch()`, poda de baselines huérfanas/antiguas y reset por MAC."""
    active_iot = "aa:bb:cc:dd:ee:20"
    retired_iot = "aa:bb:cc:dd:ee:21"
    db_path = tmp_path / "batch_prune.db"

    async with DeviceRepository(db_path) as repo:
        # Un fallo dentro de `batch()` revierte todo el bloque atómicamente.
        with pytest.raises(RuntimeError, match="fallo simulado"):
            async with repo.batch():
                await repo.upsert_device(mac=active_iot, timestamp=1000.0, role="iot")
                raise RuntimeError("fallo simulado")
        assert await repo.get_device(active_iot) is None

        # Escrituras válidas en `batch()` se confirman juntas al salir.
        async with repo.batch():
            await repo.save_iot_port_baseline(active_iot, {80, 554}, 1000.0)
            await repo.save_iot_port_baseline(retired_iot, {22}, 1000.0)
            await repo.record_iot_dns_domains(active_iot, {"old.cdn.example"}, 1000.0)
            await repo.record_iot_dns_domains(active_iot, {"fresh.vendor.example"}, 5000.0)
            await repo.record_iot_dns_domains(retired_iot, {"retired.example"}, 5000.0)

        # Poda de baselines huérfanas: elimina las de `retired_iot` y conserva las de `active_iot`.
        assert await repo.prune_orphan_iot_baselines([active_iot]) == 4
        has_retired, _ports, _ts = await repo.get_iot_port_baseline(retired_iot)
        assert has_retired is False
        assert await repo.get_iot_dns_baseline(retired_iot) == (None, set())

        # Poda de dominios antiguos: borra `old.cdn.example` preservando el ancla `__baseline__`.
        assert await repo.prune_iot_dns_baseline(older_than_ts=2000.0) == 1
        started_at, domains = await repo.get_iot_dns_baseline(active_iot)
        assert started_at == 1000.0
        assert domains == {"fresh.vendor.example"}

        # Reset explícito de un dispositivo: elimina ambas tablas para esa MAC.
        ports_removed, dns_removed = await repo.reset_iot_baselines(active_iot)
        assert ports_removed == 3
        assert dns_removed == 2
        assert await repo.get_iot_port_baseline(active_iot) == (False, set(), None)
        assert await repo.get_iot_dns_baseline(active_iot) == (None, set())


def test_parse_packet_arp_dhcp_mdns_and_filtering() -> None:
    """Valida parseo de frames Scapy reales (ARP, Gratuitous ARP, DHCP, mDNS) y filtros."""
    # ARP gratuito (IP de origen igual a la de destino): un equipo anuncia su propia IP,
    # normalmente al conectarse a la red o al cambiar de dirección.
    garp_raw = Ether(
        bytes(
            Ether(src="AA:BB:CC:DD:EE:10", dst="ff:ff:ff:ff:ff:ff")
            / ARP(op=1, hwsrc="AA:BB:CC:DD:EE:10", psrc="192.168.1.50", pdst="192.168.1.50")
        )
    )
    garp_event = parse_packet(garp_raw, now=100.0)
    assert garp_event is not None
    assert garp_event.mac == "aa:bb:cc:dd:ee:10"
    assert garp_event.ip == "192.168.1.50"
    assert garp_event.source == "arp"
    assert garp_event.is_gratuitous_arp is True

    # ARP Probe (RFC 5227): antes de usar una IP el equipo comprueba si está libre enviando
    # psrc=0.0.0.0. Aún no tiene IP, pero su MAC ya prueba que está en la red.
    probe_raw = Ether(
        bytes(
            Ether(src="aa:bb:cc:dd:ee:11", dst="ff:ff:ff:ff:ff:ff")
            / ARP(op=1, hwsrc="aa:bb:cc:dd:ee:11", psrc="0.0.0.0", pdst="192.168.1.60")
        )
    )
    probe_event = parse_packet(probe_raw, now=101.0)
    assert probe_event is not None
    assert probe_event.mac == "aa:bb:cc:dd:ee:11"
    assert probe_event.ip is None
    assert probe_event.is_gratuitous_arp is False

    # DHCP REQUEST del cliente: aporta la IP solicitada (opción 50) y el nombre del equipo
    # (opción 12).
    dhcp_req_raw = Ether(
        bytes(
            Ether(src="aa:bb:cc:dd:ee:12", dst="ff:ff:ff:ff:ff:ff")
            / IP(src="0.0.0.0", dst="255.255.255.255")
            / UDP(sport=68, dport=67)
            / BOOTP(op=1, chaddr=bytes.fromhex("aabbccddee12"))
            / DHCP(
                options=[
                    ("message-type", "request"),
                    ("requested_addr", "192.168.1.55"),
                    ("hostname", b"iphone-ale"),
                    "end",
                ]
            )
        )
    )
    dhcp_event = parse_packet(dhcp_req_raw, now=102.0)
    assert dhcp_event is not None
    assert dhcp_event.source == "dhcp"
    assert dhcp_event.mac == "aa:bb:cc:dd:ee:12"
    assert dhcp_event.ip == "192.168.1.55"
    assert dhcp_event.hostname == "iphone-ale"

    # La respuesta del servidor DHCP (BOOTREPLY) se descarta: la envía el router y no prueba
    # que el cliente destinatario esté conectado.
    dhcp_reply_raw = Ether(
        bytes(
            Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:12")
            / IP(src="192.168.1.1", dst="192.168.1.55")
            / UDP(sport=67, dport=68)
            / BOOTP(op=2, yiaddr="192.168.1.55", chaddr=bytes.fromhex("aabbccddee12"))
            / DHCP(options=[("message-type", "ack"), "end"])
        )
    )
    assert parse_packet(dhcp_reply_raw, now=103.0) is None

    # Respuesta mDNS con registro A: el nombre `<equipo>.local` se guarda sin el sufijo.
    mdns_raw = Ether(
        bytes(
            Ether(src="aa:bb:cc:dd:ee:20", dst="01:00:5e:00:00:fb")
            / IP(src="192.168.1.60", dst="224.0.0.251")
            / UDP(sport=5353, dport=5353)
            / DNS(qr=1, an=DNSRR(rrname=b"cam-living.local.", type="A", rdata="192.168.1.60"))
        )
    )
    mdns_event = parse_packet(mdns_raw, now=104.0)
    assert mdns_event is not None
    assert mdns_event.source == "mdns"
    assert mdns_event.mac == "aa:bb:cc:dd:ee:20"
    assert mdns_event.ip == "192.168.1.60"
    assert mdns_event.hostname == "cam-living"

    # Una MAC de origen nula (o broadcast) no identifica a ningún dispositivo y se descarta.
    bad_arp = Ether(
        bytes(
            Ether(src="00:00:00:00:00:00", dst="ff:ff:ff:ff:ff:ff")
            / ARP(op=1, hwsrc="00:00:00:00:00:00", psrc="192.168.1.70", pdst="192.168.1.1")
        )
    )
    assert parse_packet(bad_arp, now=105.0) is None


def test_parse_packet_keeps_both_macs_of_an_arp_frame() -> None:
    """El evento conserva la MAC del ARP y la de la trama, y señala cuándo difieren."""
    arp = ARP(op=2, hwsrc="AA:BB:CC:DD:EE:10", psrc="192.168.1.50", pdst="192.168.1.1")

    def parse(packet: Any) -> NetworkEvent:
        event = parse_packet(packet, now=100.0)
        assert event is not None
        return event

    coherent = parse(Ether(bytes(Ether(src="aa:bb:cc:dd:ee:10") / arp)))
    assert (coherent.mac, coherent.frame_mac) == ("aa:bb:cc:dd:ee:10", "aa:bb:cc:dd:ee:10")
    assert coherent.arp_mac_mismatch is False

    forged = parse(Ether(bytes(Ether(src="DE:AD:BE:EF:00:01") / arp)))
    assert (forged.mac, forged.frame_mac) == ("aa:bb:cc:dd:ee:10", "de:ad:be:ef:00:01")
    assert forged.arp_mac_mismatch is True

    # Sin cabecera Ethernet no hay con qué comparar.
    bare = parse(arp)
    assert bare.frame_mac is None
    assert bare.arp_mac_mismatch is False


async def test_host_binding_reports_current_interface_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`host_binding` consulta la IP en cada llamada y omite interfaces sin MAC o sin IP."""
    addresses: list[str | None] = ["192.168.1.5", "192.168.1.6", None]
    monkeypatch.setattr(
        "netpresence.ingestor.sniffer._resolve_interface_ip",
        lambda _interface: addresses.pop(0),
    )
    queue: asyncio.Queue[NetworkEvent] = asyncio.Queue()
    sniffer = PacketSniffer(NetworkConfig(), queue, interface_mac="AA-BB-CC-00-00-05")
    assert sniffer.host_binding() == ("192.168.1.5", "aa:bb:cc:00:00:05")
    assert sniffer.host_binding() == ("192.168.1.6", "aa:bb:cc:00:00:05")
    assert sniffer.host_binding() is None

    # Sin MAC conocida (captura aún sin iniciar) ni siquiera se consulta la dirección.
    assert PacketSniffer(NetworkConfig(), queue).host_binding() is None


async def test_packet_sniffer_threadsafe_handoff_and_startup_error() -> None:
    """Comprueba la entrega thread-safe desde Scapy y la propagación de fallos de permisos BPF."""
    queue: asyncio.Queue[NetworkEvent] = asyncio.Queue()
    backends: list[FakeSnifferBackend] = []

    def ok_factory(
        _cfg: NetworkConfig,
        on_packet: Callable[[Any], None],
        on_started: Callable[[], None],
    ) -> SnifferBackendProtocol:
        backend = FakeSnifferBackend(on_packet, on_started)
        backends.append(backend)
        return backend

    sniffer = PacketSniffer(NetworkConfig(), queue, sniffer_factory=ok_factory)
    await sniffer.start()

    pkt = Ether(src="aa:bb:cc:dd:ee:10", dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=1,
        hwsrc="aa:bb:cc:dd:ee:10",
        psrc="192.168.1.50",
        pdst="192.168.1.1",
    )
    backends[0].emit_from_thread(pkt)

    received = await asyncio.wait_for(queue.get(), timeout=1.0)
    assert received.mac == "aa:bb:cc:dd:ee:10"
    assert received.ip == "192.168.1.50"
    assert received.source == "arp"

    await sniffer.stop()
    assert backends[0].stopped is True

    def failing_factory(
        _cfg: NetworkConfig,
        on_packet: Callable[[Any], None],
        on_started: Callable[[], None],
    ) -> SnifferBackendProtocol:
        return FakeSnifferBackend(
            on_packet,
            on_started,
            startup_error=PermissionError("CAP_NET_RAW requerido"),
        )

    failing_sniffer = PacketSniffer(NetworkConfig(), queue, sniffer_factory=failing_factory)
    with pytest.raises(RuntimeError, match="CAP_NET_RAW"):
        await failing_sniffer.start()


async def test_packet_sniffer_fails_fast_when_startup_times_out_without_exception() -> None:
    """Si el backend no queda activo dentro de `start_timeout_sec`, limpia y lanza RuntimeError."""
    queue: asyncio.Queue[NetworkEvent] = asyncio.Queue()

    class _HungBackend:
        def __init__(self) -> None:
            self.running = False
            self.exception: Exception | None = None
            self.stopped = False

        def start(self) -> None:
            # Simula un hilo que nunca activa `started_event` ni publica excepción.
            return None

        def stop(self, join: bool = True) -> None:
            self.stopped = True

    created: list[_HungBackend] = []

    def hung_factory(
        _cfg: NetworkConfig,
        _on_packet: Callable[[Any], None],
        _on_started: Callable[[], None],
    ) -> SnifferBackendProtocol:
        backend = _HungBackend()
        created.append(backend)
        return backend

    sniffer = PacketSniffer(
        NetworkConfig(),
        queue,
        sniffer_factory=hung_factory,
        start_timeout_sec=0.05,
    )
    with pytest.raises(RuntimeError, match="no quedó activa"):
        await sniffer.start()
    assert sniffer.is_capturing is False
    assert len(created) == 1


async def test_active_prober_interval_and_probe_event_emission() -> None:
    """Valida primer sondeo inmediato en GRACE, respeto de probe_interval_sec y evento `probe`."""
    now = 1000.0
    queue: asyncio.Queue[NetworkEvent] = asyncio.Queue()
    probed_calls: list[tuple[str, str]] = []
    targets: list[GraceTarget] = [
        GraceTarget(mac="aa:bb:cc:dd:ee:10", ip="192.168.1.50", slug="phone_primary")
    ]
    respond = False

    async def fake_transport(ip: str, mac: str) -> bool:
        probed_calls.append((ip, mac))
        return respond

    prober = ActiveProber(
        NetworkConfig(),
        PresenceConfig(
            probe_interval_sec=20,
            default_grace_period_sec=240,
            iot_grace_period_sec=90,
        ),
        queue,
        targets_provider=lambda: targets,
        probe_transport=fake_transport,
        clock=lambda: now,
    )

    # Un dispositivo recién entrado en GRACE se sondea en el primer tick, sin esperar.
    assert await prober.probe_due_targets() == 1
    assert probed_calls == [("192.168.1.50", "aa:bb:cc:dd:ee:10")]
    assert queue.empty()

    # A los 10 s no se repite: probe_interval_sec es 20.
    now = 1010.0
    assert await prober.probe_due_targets() == 0
    assert len(probed_calls) == 1

    # A los 20 s se sondea de nuevo; esta vez el celular responde y se encola un evento `probe`.
    now = 1020.0
    respond = True
    assert await prober.probe_due_targets() == 1
    assert len(probed_calls) == 2

    event = await asyncio.wait_for(queue.get(), timeout=1.0)
    assert event.source == "probe"
    assert event.mac == "aa:bb:cc:dd:ee:10"
    assert event.ip == "192.168.1.50"
    assert event.timestamp == 1020.0


async def test_packet_sniffer_ignores_own_interface_mac() -> None:
    """El sniffer descarta los paquetes de su propia interfaz (ARP del host, sondeos y barrido)."""
    queue: asyncio.Queue[NetworkEvent] = asyncio.Queue()
    backends: list[FakeSnifferBackend] = []

    def factory(
        _cfg: NetworkConfig,
        on_packet: Callable[[Any], None],
        on_started: Callable[[], None],
    ) -> SnifferBackendProtocol:
        backend = FakeSnifferBackend(on_packet, on_started)
        backends.append(backend)
        return backend

    sniffer = PacketSniffer(
        NetworkConfig(),
        queue,
        sniffer_factory=factory,
        interface_mac="AA-BB-CC-00-00-01",
    )
    await sniffer.start()

    own_request = Ether(src="aa:bb:cc:00:00:01", dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=1,
        hwsrc="aa:bb:cc:00:00:01",
        psrc="192.168.1.10",
        pdst="192.168.1.20",
    )
    neighbour_reply = Ether(src="aa:bb:cc:dd:ee:20", dst="aa:bb:cc:00:00:01") / ARP(
        op=2,
        hwsrc="aa:bb:cc:dd:ee:20",
        psrc="192.168.1.20",
        pdst="192.168.1.10",
    )
    backends[0].emit_from_thread(own_request)
    backends[0].emit_from_thread(neighbour_reply)

    # El orden de entrega se conserva: si el paquete propio pasara, llegaría primero.
    received = await asyncio.wait_for(queue.get(), timeout=1.0)
    assert received.mac == "aa:bb:cc:dd:ee:20"
    assert queue.empty()
    await sniffer.stop()

    # Interfaces inexistentes o sin MAC (loopback) no filtran nada.
    assert _resolve_interface_mac("noexiste0") is None
    assert _resolve_interface_mac("lo") is None
    assert _resolve_interface_ip("noexiste0") is None
    assert _resolve_interface_ip("lo") is None


async def test_soft_sweep_batches_rate_limit_and_probe_events() -> None:
    """Barrido suave: lotes de sweep_rate_pps, un lote por periodo como máximo y eventos `probe`."""
    queue: asyncio.Queue[NetworkEvent] = asyncio.Queue()
    loop = asyncio.get_running_loop()
    batches: list[tuple[float, list[str]]] = []
    alive = {"192.168.50.2": "aa:bb:cc:dd:ee:52", "192.168.50.5": "02:11:22:33:44:55"}

    async def fake_sweep(ips: Sequence[str]) -> list[tuple[str, str]]:
        batches.append((loop.time(), list(ips)))
        return [(ip, alive[ip]) for ip in ips if ip in alive]

    prober = ActiveProber(
        NetworkConfig(subnet="192.168.50.0/29", gateway_ip="192.168.50.1"),
        PresenceConfig(sweep_rate_pps=4),
        queue,
        sweep_transport=fake_sweep,
        clock=lambda: 5000.0,
        sweep_batch_period_sec=0.05,
    )

    # Una /29 tiene 6 hosts; con lotes de 4 se envían [.1-.4] y [.5-.6]. Responden dos hosts.
    assert await prober.sweep_subnet() == 2
    assert [batch for _started, batch in batches] == [
        ["192.168.50.1", "192.168.50.2", "192.168.50.3", "192.168.50.4"],
        ["192.168.50.5", "192.168.50.6"],
    ]
    # El segundo lote no sale antes de cumplirse el periodo del primero.
    assert batches[1][0] - batches[0][0] >= 0.04

    events = [queue.get_nowait() for _ in range(queue.qsize())]
    assert [(ev.ip, ev.mac, ev.source, ev.timestamp) for ev in events] == [
        ("192.168.50.2", "aa:bb:cc:dd:ee:52", "probe", 5000.0),
        ("192.168.50.5", "02:11:22:33:44:55", "probe", 5000.0),
    ]

    # Si llega la parada durante el barrido, no sale el siguiente lote: el apagado no espera a
    # que termine la subred entera.
    stop_event = asyncio.Event()
    stopped_batches: list[list[str]] = []

    async def stopping_sweep(ips: Sequence[str]) -> list[tuple[str, str]]:
        stopped_batches.append(list(ips))
        stop_event.set()
        return []

    stopping = ActiveProber(
        NetworkConfig(subnet="192.168.50.0/29", gateway_ip="192.168.50.1"),
        PresenceConfig(sweep_rate_pps=4),
        queue,
        sweep_transport=stopping_sweep,
        sweep_batch_period_sec=10.0,
    )
    assert await asyncio.wait_for(stopping.sweep_subnet(stop_event), timeout=1.0) == 0
    assert len(stopped_batches) == 1


async def test_active_prober_run_schedules_soft_sweep() -> None:
    """`run` barre la subred al arrancar, respeta sweep_enabled y se detiene sin esperar."""
    queue: asyncio.Queue[NetworkEvent] = asyncio.Queue()
    swept = asyncio.Event()
    calls = 0

    async def fake_sweep(_ips: Sequence[str]) -> list[tuple[str, str]]:
        nonlocal calls
        calls += 1
        swept.set()
        return []

    stop_event = asyncio.Event()
    prober = ActiveProber(
        NetworkConfig(subnet="192.168.50.0/30", gateway_ip="192.168.50.1"),
        PresenceConfig(),
        queue,
        sweep_transport=fake_sweep,
    )
    runner = asyncio.create_task(prober.run(stop_event))
    # Primer barrido inmediato; el siguiente esperaría sweep_interval_sec (600s por defecto).
    await asyncio.wait_for(swept.wait(), timeout=1.0)
    stop_event.set()
    await asyncio.wait_for(runner, timeout=1.0)
    assert calls == 1

    disabled = ActiveProber(
        NetworkConfig(subnet="192.168.50.0/30", gateway_ip="192.168.50.1"),
        PresenceConfig(sweep_enabled=False),
        queue,
        sweep_transport=fake_sweep,
    )
    stop_disabled = asyncio.Event()
    disabled_runner = asyncio.create_task(disabled.run(stop_disabled))
    await asyncio.sleep(0.05)
    stop_disabled.set()
    await asyncio.wait_for(disabled_runner, timeout=1.0)
    assert calls == 1


def test_arp_sweep_batch_parses_replies_and_survives_missing_interface(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """El transporte ARP por defecto filtra respuestas y no tumba el demonio sin interfaz."""
    captured: dict[str, Any] = {}

    def fake_srp(packets: list[Any], **kwargs: Any) -> tuple[list[tuple[Any, Any]], list[Any]]:
        captured["packets"] = packets
        captured["kwargs"] = kwargs
        answered = [
            (
                packets[0],
                Ether(src="aa:bb:cc:dd:ee:51")
                / ARP(op=2, hwsrc="AA:BB:CC:DD:EE:51", psrc="192.168.50.1"),
            ),
            # Respuesta para una IP que no se pidió: se ignora.
            (
                packets[1],
                Ether(src="aa:bb:cc:dd:ee:99")
                / ARP(op=2, hwsrc="aa:bb:cc:dd:ee:99", psrc="10.0.0.9"),
            ),
            # Paquete sin capa ARP: se ignora.
            (packets[1], Ether(src="aa:bb:cc:dd:ee:52") / IP(src="192.168.50.2")),
        ]
        return answered, []

    monkeypatch.setattr(prober_module, "srp", fake_srp)
    replies = prober_module._arp_sweep_batch("wlan0", ["192.168.50.1", "192.168.50.2"], 0.1, 1.0)
    assert replies == [("192.168.50.1", "aa:bb:cc:dd:ee:51")]
    assert captured["kwargs"] == {"iface": "wlan0", "inter": 0.1, "timeout": 1.0, "verbose": False}
    assert [(pkt[Ether].dst, pkt[ARP].op, pkt[ARP].pdst) for pkt in captured["packets"]] == [
        ("ff:ff:ff:ff:ff:ff", 1, "192.168.50.1"),
        ("ff:ff:ff:ff:ff:ff", 1, "192.168.50.2"),
    ]

    # Con una interfaz inexistente Scapy lanza ValueError. Sondeo y barrido deben devolver
    # "sin respuesta" en lugar de propagar la excepción y detener el demonio.
    monkeypatch.undo()
    assert prober_module._arp_sweep_batch("noexiste0", ["192.168.50.1"], 0.0, 0.1) == []
    assert (
        prober_module._send_udp_and_arp_nudge("noexiste0", "127.0.0.1", "aa:bb:cc:dd:ee:10")
        is False
    )
