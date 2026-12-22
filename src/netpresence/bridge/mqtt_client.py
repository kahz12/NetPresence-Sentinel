"""Cliente MQTT asíncrono con reconexión exponencial, LWT y Home Assistant Auto-Discovery."""

import asyncio
import contextlib
import json
import logging
import re
from collections.abc import AsyncIterator, Callable, Sequence
from dataclasses import dataclass
from types import TracebackType
from typing import Any, Literal, Protocol, Self

import aiomqtt

from netpresence import __version__
from netpresence.config import DeviceConfig, MqttConfig
from netpresence.models import MetricsSummary, PresenceState, SecurityAlert, StateTransition

logger = logging.getLogger(__name__)

STATUS_SUBTOPIC = "status"
PRESENCE_SUBTOPIC_TEMPLATE = "presence/{slug}"
IOT_STATE_SUBTOPIC_TEMPLATE = "iot/{slug}/state"
SECURITY_ALERT_STATE_SUBTOPIC = "security/alert/state"
SECURITY_ALERT_ATTRS_SUBTOPIC = "security/alert/attrs"
METRICS_SUMMARY_SUBTOPIC = "metrics/summary"
# Tamaño máximo de la cola de salida. Cabe con holgura el discovery completo más las ráfagas
# habituales; si el broker está caído mucho tiempo, se descartan los mensajes más antiguos en
# lugar de crecer sin límite (el estado completo se republica al vaciarse la cola).
DEFAULT_MAX_OUTBOUND = 1000
# Componentes de Home Assistant en los que el demonio declara entidades. Al conectar se revisan
# sus configuraciones retenidas para retirar las que ya no corresponden a config.yaml.
DISCOVERY_COMPONENTS = ("device_tracker", "binary_sensor", "sensor")

OrphanKind = Literal["discovery", "state"]
_ORPHAN_LOG_MESSAGES: dict[OrphanKind, str] = {
    "discovery": "Entidad huérfana retirada de Home Assistant (%s)",
    "state": "Estado retenido huérfano borrado del broker (%s)",
}


class MqttMessageProtocol(Protocol):
    """Contrato estructural mínimo para mensajes MQTT entrantes."""

    @property
    def topic(self) -> object: ...

    @property
    def payload(self) -> object: ...

    @property
    def retain(self) -> object: ...


class MqttClientProtocol(Protocol):
    """Contrato estructural compatible con `aiomqtt.Client` para facilitar pruebas."""

    async def __aenter__(self) -> Self: ...

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None: ...

    @property
    def messages(self) -> AsyncIterator[MqttMessageProtocol]: ...

    async def subscribe(self, /, topic: str, qos: int = 0) -> object: ...

    async def publish(
        self,
        /,
        topic: str,
        payload: str | bytes | None = None,
        qos: int = 0,
        retain: bool = False,
    ) -> None: ...


ClientFactory = Callable[[MqttConfig, aiomqtt.Will], MqttClientProtocol]


@dataclass(frozen=True, slots=True)
class MqttEnvelope:
    """Mensaje saliente inmutable listo para publicarse en MQTT."""

    topic: str
    payload: str
    qos: int = 1
    retain: bool = True


_DISCOVERY_SAFE_RE = re.compile(r"[^a-zA-Z0-9_-]+")


def _entity_prefix(config: MqttConfig) -> str:
    """Prefijo de `unique_id` y discovery derivado de `base_topic` para aislar instancias."""
    cleaned = _DISCOVERY_SAFE_RE.sub("_", config.base_topic).strip("_")
    return cleaned or "netpresence"


def build_device_info(config: MqttConfig) -> dict[str, Any]:
    """Construye la metadata del dispositivo virtual NetPresence Sentinel en Home Assistant."""
    device_name = (
        "NetPresence Sentinel"
        if config.base_topic == "netpresence"
        else f"NetPresence Sentinel ({config.base_topic})"
    )
    return {
        "identifiers": [f"{config.base_topic}_sentinel"],
        "name": device_name,
        "manufacturer": "kahz12",
        "model": "NetPresence Sentinel Daemon",
        "sw_version": __version__,
    }


def build_availability_info(config: MqttConfig) -> dict[str, str]:
    """Construye el bloque de disponibilidad LWT compartido por todas las entidades HA."""
    return {
        "topic": f"{config.base_topic}/{STATUS_SUBTOPIC}",
        "payload_available": "online",
        "payload_not_available": "offline",
    }


def build_discovery_envelopes(
    config: MqttConfig,
    devices: Sequence[DeviceConfig],
) -> list[MqttEnvelope]:
    """Genera todos los payloads de Home Assistant MQTT Auto-Discovery."""
    base = config.base_topic
    prefix = _entity_prefix(config)
    disc = config.discovery_prefix
    device_info = build_device_info(config)
    availability = [build_availability_info(config)]
    envelopes: list[MqttEnvelope] = []

    for device in devices:
        # Los roles se proyectan sobre dos plataformas de Home Assistant bajo el mismo dispositivo
        # virtual y tópico LWT: `person` como `device_tracker` (home/not_home) para asociarse a
        # personas, e `iot`/`infra` como `binary_sensor` de conectividad (online/offline).
        if device.role == "person":
            state_topic = f"{base}/{PRESENCE_SUBTOPIC_TEMPLATE.format(slug=device.slug)}"
            payload: dict[str, Any] = {
                "name": device.name,
                "unique_id": f"{prefix}_tracker_{device.slug}",
                "state_topic": state_topic,
                "payload_home": "home",
                "payload_not_home": "not_home",
                "source_type": "router",
                "availability": availability,
                "device": device_info,
            }
            topic = f"{disc}/device_tracker/{prefix}_{device.slug}/config"
        else:
            state_topic = f"{base}/{IOT_STATE_SUBTOPIC_TEMPLATE.format(slug=device.slug)}"
            payload = {
                "name": device.name,
                "unique_id": f"{prefix}_iot_{device.slug}",
                "device_class": "connectivity",
                "state_topic": state_topic,
                "payload_on": "online",
                "payload_off": "offline",
                "availability": availability,
                "device": device_info,
            }
            topic = f"{disc}/binary_sensor/{prefix}_{device.slug}/config"

        envelopes.append(MqttEnvelope(topic=topic, payload=json.dumps(payload)))

    security_payload: dict[str, Any] = {
        "name": "Security Alert",
        "unique_id": f"{prefix}_security_alert",
        "device_class": "problem",
        "state_topic": f"{base}/{SECURITY_ALERT_STATE_SUBTOPIC}",
        "payload_on": "ON",
        "payload_off": "OFF",
        "json_attributes_topic": f"{base}/{SECURITY_ALERT_ATTRS_SUBTOPIC}",
        "availability": availability,
        "device": device_info,
    }
    envelopes.append(
        MqttEnvelope(
            topic=f"{disc}/binary_sensor/{prefix}_security_alert/config",
            payload=json.dumps(security_payload),
        )
    )

    metrics_topic = f"{base}/{METRICS_SUMMARY_SUBTOPIC}"
    metrics_payload: dict[str, Any] = {
        "name": "Online Devices",
        "unique_id": f"{prefix}_online_devices",
        "state_class": "measurement",
        "state_topic": metrics_topic,
        "value_template": "{{ value_json.online_total }}",
        "json_attributes_topic": metrics_topic,
        "icon": "mdi:devices",
        "availability": availability,
        "device": device_info,
    }
    envelopes.append(
        MqttEnvelope(
            topic=f"{disc}/sensor/{prefix}_online_devices/config",
            payload=json.dumps(metrics_payload),
        )
    )

    return envelopes


def build_presence_envelope(
    config: MqttConfig,
    transition: StateTransition,
) -> MqttEnvelope | None:
    """Construye el mensaje MQTT para una transición de presencia o `None` si es silenciosa.

    Los equipos `untrusted` no tienen entidad en Home Assistant; las transiciones hacia y desde
    `GRACE` se omiten para que el ahorro de energía Wi-Fi no provoque parpadeos en el estado.
    """
    if transition.role == "untrusted":
        return None
    if transition.new_state == PresenceState.GRACE:
        return None
    if (
        transition.previous_state == PresenceState.GRACE
        and transition.new_state == PresenceState.HOME
    ):
        return None

    base = config.base_topic
    is_home = transition.new_state == PresenceState.HOME
    if transition.role == "person":
        topic = f"{base}/{PRESENCE_SUBTOPIC_TEMPLATE.format(slug=transition.slug)}"
        payload = "home" if is_home else "not_home"
    else:
        topic = f"{base}/{IOT_STATE_SUBTOPIC_TEMPLATE.format(slug=transition.slug)}"
        payload = "online" if is_home else "offline"

    return MqttEnvelope(topic=topic, payload=payload)


def _decode_payload(raw_payload: object) -> str:
    if isinstance(raw_payload, (bytes, bytearray)):
        return raw_payload.decode("utf-8", errors="ignore").strip()
    if isinstance(raw_payload, str):
        return raw_payload.strip()
    return ""


def _declares_device(payload: str, identifier: str) -> bool:
    """Indica si un payload de discovery pertenece al dispositivo virtual con `identifier`."""
    try:
        data = json.loads(payload)
    except ValueError:
        return False
    device = data.get("device") if isinstance(data, dict) else None
    identifiers = device.get("identifiers") if isinstance(device, dict) else None
    return isinstance(identifiers, list) and identifier in identifiers


def _default_client_factory(config: MqttConfig, will: aiomqtt.Will) -> MqttClientProtocol:
    """Construye el cliente `aiomqtt.Client` aplicando parámetros TLS solo cuando está activo."""
    # `TLSParameters` delega la lectura del certificado al pool de hilos que `aiomqtt` usa al
    # conectar (sin bloquear el event loop en reconexiones) y configura `PROTOCOL_TLS_CLIENT` con
    # `CERT_REQUIRED` en paho-mqtt. Con TLS inactivo `tls_insecure` debe ser `None`: paho-mqtt
    # lanza `ValueError` si recibe un booleano (incluso `False`) sin contexto SSL previo.
    tls_params = (
        aiomqtt.TLSParameters(
            ca_certs=str(config.ca_cert) if config.ca_cert is not None else None,
        )
        if config.tls_enabled
        else None
    )
    return aiomqtt.Client(
        hostname=config.host,
        port=config.port,
        username=config.username,
        password=config.password,
        identifier=config.client_id,
        will=will,
        keepalive=config.keepalive_sec,
        tls_params=tls_params,
        tls_insecure=config.tls_insecure if config.tls_enabled else None,
    )


class MqttBridge:
    """Gestiona la publicación de disponibilidad, entidades y alertas hacia Mosquitto/HA.

    La cola de salida está acotada a `max_outbound` mensajes. Si se llena (broker caído o
    lento) se descarta el mensaje más antiguo sin bloquear a quien publica, y en cuanto la
    cola se vacía se republica el estado completo (`_latest_state_by_topic` + discovery), de
    modo que Home Assistant siempre converge al estado más reciente.
    """

    def __init__(
        self,
        config: MqttConfig,
        devices: Sequence[DeviceConfig] = (),
        client_factory: ClientFactory | None = None,
        *,
        max_outbound: int = DEFAULT_MAX_OUTBOUND,
    ) -> None:
        self._config = config
        self._devices = list(devices)
        self._client_factory: ClientFactory = client_factory or _default_client_factory
        self._outbound_queue: asyncio.Queue[MqttEnvelope] = asyncio.Queue(maxsize=max_outbound)
        self._dropped_since_resync = 0
        self._latest_state_by_topic: dict[str, MqttEnvelope] = {
            self.security_alert_attrs_topic: MqttEnvelope(
                topic=self.security_alert_attrs_topic,
                payload="{}",
            ),
            self.security_alert_state_topic: MqttEnvelope(
                topic=self.security_alert_state_topic,
                payload="OFF",
            ),
            self.metrics_summary_topic: MqttEnvelope(
                topic=self.metrics_summary_topic,
                payload=json.dumps(MetricsSummary().to_dict()),
            ),
        }

    @property
    def status_topic(self) -> str:
        """Tópico de disponibilidad LWT (`<base_topic>/status`)."""
        return f"{self._config.base_topic}/{STATUS_SUBTOPIC}"

    @property
    def ha_status_topic(self) -> str:
        """Tópico Birth Message de Home Assistant (`<discovery_prefix>/status`)."""
        return f"{self._config.discovery_prefix}/status"

    @property
    def security_alert_state_topic(self) -> str:
        """Tópico binario de alerta de seguridad (`ON`/`OFF`)."""
        return f"{self._config.base_topic}/{SECURITY_ALERT_STATE_SUBTOPIC}"

    @property
    def security_alert_attrs_topic(self) -> str:
        """Tópico JSON con detalles de la última alerta de seguridad."""
        return f"{self._config.base_topic}/{SECURITY_ALERT_ATTRS_SUBTOPIC}"

    @property
    def security_alert_active(self) -> bool:
        """Indica si el sensor de problema de seguridad está actualmente en `ON`."""
        return self._latest_state_by_topic[self.security_alert_state_topic].payload == "ON"

    @property
    def outbound_pending(self) -> int:
        """Mensajes en la cola de salida pendientes de publicar."""
        return self._outbound_queue.qsize()

    @property
    def dropped_since_resync(self) -> int:
        """Mensajes descartados por cola llena desde la última resincronización completa."""
        return self._dropped_since_resync

    def _enqueue(self, envelope: MqttEnvelope) -> None:
        """Encola sin bloquear; con la cola llena descarta el mensaje más antiguo."""
        try:
            self._outbound_queue.put_nowait(envelope)
            return
        except asyncio.QueueFull:
            pass
        self._outbound_queue.get_nowait()
        self._outbound_queue.put_nowait(envelope)
        if self._dropped_since_resync == 0:
            logger.warning(
                "Cola MQTT llena (%d mensajes): se descartan los más antiguos y se "
                "republicará el estado completo al vaciarse",
                self._outbound_queue.maxsize,
            )
        self._dropped_since_resync += 1

    @property
    def metrics_summary_topic(self) -> str:
        """Tópico JSON con el resumen de métricas de dispositivos en línea."""
        return f"{self._config.base_topic}/{METRICS_SUMMARY_SUBTOPIC}"

    @property
    def discovery_filters(self) -> tuple[str, ...]:
        """Filtros MQTT de las configuraciones de discovery de los componentes del demonio."""
        disc = self._config.discovery_prefix
        return tuple(f"{disc}/{component}/+/config" for component in DISCOVERY_COMPONENTS)

    @property
    def device_state_filters(self) -> tuple[str, ...]:
        """Filtros MQTT de los estados retenidos por dispositivo (`presence/+` e `iot/+/state`)."""
        base = self._config.base_topic
        return (
            f"{base}/{PRESENCE_SUBTOPIC_TEMPLATE.format(slug='+')}",
            f"{base}/{IOT_STATE_SUBTOPIC_TEMPLATE.format(slug='+')}",
        )

    def _expected_retained_topics(self) -> set[str]:
        """Tópicos retenidos que corresponden a la configuración actual de dispositivos."""
        envelopes = build_discovery_envelopes(self._config, self._devices)
        topics = {envelope.topic for envelope in envelopes}
        base = self._config.base_topic
        for device in self._devices:
            if device.role == "person":
                topics.add(f"{base}/{PRESENCE_SUBTOPIC_TEMPLATE.format(slug=device.slug)}")
            else:
                topics.add(f"{base}/{IOT_STATE_SUBTOPIC_TEMPLATE.format(slug=device.slug)}")
        return topics

    def _orphan_kind(self, message: MqttMessageProtocol) -> OrphanKind | None:
        """Clasifica un mensaje retenido propio que ya no corresponde a ningún dispositivo.

        Devuelve `"discovery"` para una configuración de entidad huérfana, `"state"` para un
        estado por dispositivo huérfano y `None` en cualquier otro caso. Solo cuentan los mensajes
        con la marca retain: el broker la pone al entregar lo retenido justo tras suscribirse y la
        quita al reenviar publicaciones en vivo, así que las del propio demonio que vuelven por
        estas suscripciones nunca se confunden con huérfanas. De discovery solo se retiran las
        configuraciones que declaran el dispositivo virtual de esta instancia: las entidades de
        otras integraciones MQTT comparten los mismos filtros y no se tocan.
        """
        if not bool(message.retain):
            return None
        payload = _decode_payload(message.payload)
        topic = aiomqtt.Topic(str(message.topic))
        if not payload or topic.value in self._expected_retained_topics():
            return None
        if any(topic.matches(pattern) for pattern in self.discovery_filters):
            identifier = build_device_info(self._config)["identifiers"][0]
            return "discovery" if _declares_device(payload, identifier) else None
        if any(topic.matches(pattern) for pattern in self.device_state_filters):
            return "state"
        return None

    async def publish_discovery(self, devices: Sequence[DeviceConfig] | None = None) -> None:
        """Encola los payloads de Home Assistant Auto-Discovery con `retain=True`."""
        if devices is not None:
            self._devices = list(devices)
        for envelope in build_discovery_envelopes(self._config, self._devices):
            self._enqueue(envelope)

    async def publish_presence(self, transition: StateTransition) -> None:
        """Encola cambios de presencia (`home`/`not_home` o `online`/`offline`)."""
        envelope = build_presence_envelope(self._config, transition)
        if envelope is None:
            return
        self._latest_state_by_topic[envelope.topic] = envelope
        self._enqueue(envelope)

    async def publish_alert(self, alert: SecurityAlert) -> None:
        """Publica el estado `ON` y atributos JSON de una alerta de seguridad.

        Si el sensor ya estaba en `ON`, publica antes `OFF` para que Home Assistant registre un
        flanco `off -> on` nuevo y las automatizaciones con `to: "on"` se disparen otra vez.
        """
        rearm = self.security_alert_active
        attrs_payload = json.dumps(
            {
                "severity": alert.severity,
                "event_type": alert.event_type,
                "mac": alert.mac,
                "ip": alert.ip,
                "timestamp": alert.timestamp,
                "details": alert.details,
            }
        )
        attrs_env = MqttEnvelope(topic=self.security_alert_attrs_topic, payload=attrs_payload)
        state_env = MqttEnvelope(topic=self.security_alert_state_topic, payload="ON")
        self._latest_state_by_topic[attrs_env.topic] = attrs_env
        self._latest_state_by_topic[state_env.topic] = state_env
        if rearm:
            self._enqueue(MqttEnvelope(topic=self.security_alert_state_topic, payload="OFF"))
        self._enqueue(attrs_env)
        self._enqueue(state_env)

    async def clear_alert(self) -> None:
        """Restablece el sensor de alerta de seguridad a `OFF` con atributos vacíos."""
        attrs_env = MqttEnvelope(topic=self.security_alert_attrs_topic, payload="{}")
        state_env = MqttEnvelope(topic=self.security_alert_state_topic, payload="OFF")
        self._latest_state_by_topic[attrs_env.topic] = attrs_env
        self._latest_state_by_topic[state_env.topic] = state_env
        self._enqueue(attrs_env)
        self._enqueue(state_env)

    async def publish_metrics(self, summary: MetricsSummary) -> None:
        """Encola el resumen JSON de dispositivos en línea."""
        envelope = MqttEnvelope(
            topic=self.metrics_summary_topic,
            payload=json.dumps(summary.to_dict()),
        )
        self._latest_state_by_topic[envelope.topic] = envelope
        self._enqueue(envelope)

    async def connect_and_run(self, stop_event: asyncio.Event) -> None:
        """Mantiene la conexión MQTT con LWT y backoff exponencial hasta `stop_event`."""
        will = aiomqtt.Will(topic=self.status_topic, payload="offline", qos=1, retain=True)
        attempt = 0

        if self._config.tls_enabled and self._config.tls_insecure:
            logger.warning(
                "MQTT TLS activo con tls_insecure=true: no se verificará el nombre del host del "
                "certificado de %s:%d",
                self._config.host,
                self._config.port,
            )

        while not stop_event.is_set():
            try:
                client = self._client_factory(self._config, will)
                async with client:
                    logger.info(
                        "Conectado al broker MQTT %s:%d%s",
                        self._config.host,
                        self._config.port,
                        " (TLS)" if self._config.tls_enabled else "",
                    )
                    attempt = 0
                    await client.subscribe(self.ha_status_topic, qos=1)
                    # Al suscribirse, el broker entrega lo retenido en estos filtros: así se
                    # detectan las entidades y estados de dispositivos retirados de config.yaml
                    # o que cambiaron de slug o de rol (ver `_orphan_kind`).
                    for orphan_filter in (*self.discovery_filters, *self.device_state_filters):
                        await client.subscribe(orphan_filter, qos=1)
                    self._drain_outbound_queue()
                    await self._announce_online_and_discovery(client)

                    sender_task = asyncio.create_task(self._sender_loop(client))
                    listener_task = asyncio.create_task(self._listener_loop(client))
                    stop_task = asyncio.create_task(stop_event.wait())
                    tasks = {sender_task, listener_task, stop_task}

                    done, pending = await asyncio.wait(
                        tasks,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    for pending_task in pending:
                        pending_task.cancel()
                    await asyncio.gather(*pending, return_exceptions=True)

                    if stop_event.is_set():
                        await self._flush_pending_on_shutdown(client)
                        with contextlib.suppress(aiomqtt.MqttError, OSError):
                            await client.publish(
                                self.status_topic,
                                payload="offline",
                                qos=1,
                                retain=True,
                            )
                        logger.info("Desconexión MQTT limpia completada (status=offline)")
                        return

                    for completed in done:
                        exc = completed.exception()
                        if exc is not None:
                            raise exc
                    raise aiomqtt.MqttError("Conexión MQTT cerrada inesperadamente")
            except (aiomqtt.MqttError, OSError) as exc:
                delay = min(
                    self._config.reconnect_initial_sec * (2**attempt),
                    self._config.reconnect_max_sec,
                )
                attempt += 1
                logger.warning(
                    "Conexión MQTT interrumpida (%s:%d): %s. Reintentando en %.2fs",
                    self._config.host,
                    self._config.port,
                    exc,
                    delay,
                )
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=delay)
                except TimeoutError:
                    continue
                return

    def _drain_outbound_queue(self) -> None:
        """Vacía la cola al conectar: `_announce_online_and_discovery` publica el estado actual."""
        while not self._outbound_queue.empty():
            self._outbound_queue.get_nowait()
        self._dropped_since_resync = 0

    async def _publish_envelope(
        self,
        client: MqttClientProtocol,
        envelope: MqttEnvelope,
    ) -> None:
        await client.publish(
            envelope.topic,
            payload=envelope.payload,
            qos=envelope.qos,
            retain=envelope.retain,
        )

    async def _announce_online_and_discovery(self, client: MqttClientProtocol) -> None:
        # El orden es deliberado: primero discovery, después los estados retenidos vigentes y por
        # último `status = online`, para que las entidades pasen a disponibles ya sincronizadas.
        for envelope in build_discovery_envelopes(self._config, self._devices):
            await self._publish_envelope(client, envelope)
        for state_envelope in self._latest_state_by_topic.values():
            await self._publish_envelope(client, state_envelope)
        await self._publish_envelope(
            client,
            MqttEnvelope(topic=self.status_topic, payload="online", qos=1, retain=True),
        )

    async def _sender_loop(self, client: MqttClientProtocol) -> None:
        while True:
            envelope = await self._outbound_queue.get()
            await self._publish_envelope(client, envelope)
            if self._dropped_since_resync and self._outbound_queue.empty():
                dropped = self._dropped_since_resync
                self._dropped_since_resync = 0
                await self._announce_online_and_discovery(client)
                logger.info("Estado MQTT resincronizado tras descartar %d mensajes", dropped)

    async def _listener_loop(self, client: MqttClientProtocol) -> None:
        async for message in client.messages:
            topic = str(message.topic)
            if topic == self.ha_status_topic:
                # Home Assistant publica `homeassistant/status` con retain=True; al suscribirnos
                # el broker reenvía ese mensaje con la marca retain activa justo después de haber
                # ejecutado `_announce_online_and_discovery` en `connect_and_run`. Solo republicamos
                # ante publicaciones en vivo (`retain=False`), cuando HA realmente se reinicia.
                if (
                    not bool(message.retain)
                    and _decode_payload(message.payload).lower() == "online"
                ):
                    logger.info("Birth message de Home Assistant recibido; re-publicando discovery")
                    await self._announce_online_and_discovery(client)
                continue
            orphan_kind = self._orphan_kind(message)
            if orphan_kind is not None:
                # Un payload vacío retenido borra el mensaje del broker; si era una configuración
                # de discovery, Home Assistant además elimina la entidad de su registro.
                logger.info(_ORPHAN_LOG_MESSAGES[orphan_kind], topic)
                self._enqueue(MqttEnvelope(topic=topic, payload=""))

    async def _flush_pending_on_shutdown(self, client: MqttClientProtocol) -> None:
        with contextlib.suppress(aiomqtt.MqttError, OSError):
            while not self._outbound_queue.empty():
                envelope = self._outbound_queue.get_nowait()
                await self._publish_envelope(client, envelope)
