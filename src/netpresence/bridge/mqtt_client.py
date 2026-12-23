"""Asynchronous MQTT client with exponential backoff, LWT, and bidirectional HA Discovery."""

import asyncio
import contextlib
import json
import logging
import re
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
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
DEVICE_ATTRS_SUBTOPIC_TEMPLATE = "device/{slug}/attrs"
SECURITY_ALERT_STATE_SUBTOPIC = "security/alert/state"
SECURITY_ALERT_ATTRS_SUBTOPIC = "security/alert/attrs"
METRICS_SUMMARY_SUBTOPIC = "metrics/summary"
UNKNOWN_DEVICES_SUBTOPIC = "metrics/unknown"
CMD_CLEAR_ALERT_SUBTOPIC = "cmd/clear_alert"
CMD_SWEEP_SUBTOPIC = "cmd/sweep"
CMD_RELOAD_SUBTOPIC = "cmd/reload"
CMD_IOT_RESET_BASELINE_TEMPLATE = "cmd/iot/{slug}/reset_baseline"

# Outbound queue cap. Large enough for full discovery plus normal event bursts; during prolonged
# broker outages the oldest messages are evicted instead of growing RAM unboundedly, and the
# latest authoritative state is republished as soon as the queue drains.
DEFAULT_MAX_OUTBOUND = 1000
# Home Assistant entity domains declared by this daemon. On connect, retained discovery configs
# under these domains are inspected to retire entities that no longer match `config.yaml`.
DISCOVERY_COMPONENTS = ("device_tracker", "binary_sensor", "sensor", "button")

OrphanKind = Literal["discovery", "state"]
CommandAction = Literal["clear_alert", "sweep", "reload", "reset_baseline"]
CommandHandler = Callable[[CommandAction, str | None], Awaitable[None]]

_ORPHAN_LOG_MESSAGES: dict[OrphanKind, str] = {
    "discovery": "Orphan entity removed from Home Assistant (%s)",
    "state": "Orphan retained state cleared from broker (%s)",
}


class MqttMessageProtocol(Protocol):
    """Minimal structural contract for incoming MQTT messages."""

    @property
    def topic(self) -> object: ...

    @property
    def payload(self) -> object: ...

    @property
    def retain(self) -> object: ...


class MqttClientProtocol(Protocol):
    """Structural contract matching `aiomqtt.Client` for dependency injection in tests."""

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
    """Immutable outbound MQTT message queued for publication."""

    topic: str
    payload: str
    qos: int = 1
    retain: bool = True


_DISCOVERY_SAFE_RE = re.compile(r"[^a-zA-Z0-9_-]+")


def _entity_prefix(config: MqttConfig) -> str:
    """Derive a discovery/unique_id prefix from `base_topic` so multiple instances never collide."""
    cleaned = _DISCOVERY_SAFE_RE.sub("_", config.base_topic).strip("_")
    return cleaned or "netpresence"


def build_device_info(config: MqttConfig) -> dict[str, Any]:
    """Build Home Assistant device metadata for the virtual NetPresence Sentinel device."""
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
    """Build the shared LWT availability block attached to every Home Assistant entity."""
    return {
        "topic": f"{config.base_topic}/{STATUS_SUBTOPIC}",
        "payload_available": "online",
        "payload_not_available": "offline",
    }


def _build_button_envelope(
    *,
    disc: str,
    prefix: str,
    object_suffix: str,
    unique_suffix: str,
    name: str,
    command_topic: str,
    entity_category: str,
    icon: str,
    availability: list[dict[str, str]],
    device_info: dict[str, Any],
) -> MqttEnvelope:
    payload: dict[str, Any] = {
        "name": name,
        "unique_id": f"{prefix}_{unique_suffix}",
        "command_topic": command_topic,
        "payload_press": "PRESS",
        "entity_category": entity_category,
        "icon": icon,
        "availability": availability,
        "device": device_info,
    }
    return MqttEnvelope(
        topic=f"{disc}/button/{prefix}_{object_suffix}/config",
        payload=json.dumps(payload),
    )


def build_discovery_envelopes(
    config: MqttConfig,
    devices: Sequence[DeviceConfig],
) -> list[MqttEnvelope]:
    """Build all Home Assistant MQTT Auto-Discovery configuration envelopes."""
    base = config.base_topic
    prefix = _entity_prefix(config)
    disc = config.discovery_prefix
    device_info = build_device_info(config)
    availability = [build_availability_info(config)]
    envelopes: list[MqttEnvelope] = []

    for device in devices:
        attrs_topic = f"{base}/{DEVICE_ATTRS_SUBTOPIC_TEMPLATE.format(slug=device.slug)}"
        # Map device roles onto two Home Assistant platforms sharing the same virtual device and
        # LWT topic: `person` maps to `device_tracker` (`home`/`not_home`) for person binding,
        # while `iot` and `infra` map to connectivity `binary_sensor` (`online`/`offline`).
        if device.role == "person":
            state_topic = f"{base}/{PRESENCE_SUBTOPIC_TEMPLATE.format(slug=device.slug)}"
            payload: dict[str, Any] = {
                "name": device.name,
                "unique_id": f"{prefix}_tracker_{device.slug}",
                "state_topic": state_topic,
                "payload_home": "home",
                "payload_not_home": "not_home",
                "source_type": "router",
                "json_attributes_topic": attrs_topic,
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
                "json_attributes_topic": attrs_topic,
                "availability": availability,
                "device": device_info,
            }
            topic = f"{disc}/binary_sensor/{prefix}_{device.slug}/config"

        envelopes.append(MqttEnvelope(topic=topic, payload=json.dumps(payload)))

        if config.commands_enabled and device.role == "iot":
            envelopes.append(
                _build_button_envelope(
                    disc=disc,
                    prefix=prefix,
                    object_suffix=f"reset_{device.slug}",
                    unique_suffix=f"btn_reset_{device.slug}",
                    name=f"Reset {device.name} Baseline",
                    command_topic=(
                        f"{base}/{CMD_IOT_RESET_BASELINE_TEMPLATE.format(slug=device.slug)}"
                    ),
                    entity_category="config",
                    icon="mdi:restart",
                    availability=availability,
                    device_info=device_info,
                )
            )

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

    unknown_topic = f"{base}/{UNKNOWN_DEVICES_SUBTOPIC}"
    unknown_payload: dict[str, Any] = {
        "name": "Unknown Devices",
        "unique_id": f"{prefix}_unknown_devices",
        "state_class": "measurement",
        "state_topic": unknown_topic,
        "value_template": "{{ value_json.count }}",
        "json_attributes_topic": unknown_topic,
        "icon": "mdi:account-question",
        "availability": availability,
        "device": device_info,
    }
    envelopes.append(
        MqttEnvelope(
            topic=f"{disc}/sensor/{prefix}_unknown_devices/config",
            payload=json.dumps(unknown_payload),
        )
    )

    if config.commands_enabled:
        envelopes.extend(
            [
                _build_button_envelope(
                    disc=disc,
                    prefix=prefix,
                    object_suffix="clear_alert",
                    unique_suffix="btn_clear_alert",
                    name="Clear Security Alert",
                    command_topic=f"{base}/{CMD_CLEAR_ALERT_SUBTOPIC}",
                    entity_category="config",
                    icon="mdi:shield-check",
                    availability=availability,
                    device_info=device_info,
                ),
                _build_button_envelope(
                    disc=disc,
                    prefix=prefix,
                    object_suffix="sweep",
                    unique_suffix="btn_sweep",
                    name="Run Subnet Sweep",
                    command_topic=f"{base}/{CMD_SWEEP_SUBTOPIC}",
                    entity_category="diagnostic",
                    icon="mdi:radar",
                    availability=availability,
                    device_info=device_info,
                ),
                _build_button_envelope(
                    disc=disc,
                    prefix=prefix,
                    object_suffix="reload",
                    unique_suffix="btn_reload",
                    name="Reload Configuration",
                    command_topic=f"{base}/{CMD_RELOAD_SUBTOPIC}",
                    entity_category="config",
                    icon="mdi:reload",
                    availability=availability,
                    device_info=device_info,
                ),
            ]
        )

    return envelopes


def build_presence_envelope(
    config: MqttConfig,
    transition: StateTransition,
) -> MqttEnvelope | None:
    """Build the MQTT payload for a presence transition, or `None` for silent transitions.

    `untrusted` devices have no Home Assistant entity, and transitions into or out of `GRACE` are
    suppressed so transient Wi-Fi power saving never causes presence flapping.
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
    """Return whether a discovery JSON payload belongs to the virtual device `identifier`."""
    try:
        data = json.loads(payload)
    except ValueError:
        return False
    device = data.get("device") if isinstance(data, dict) else None
    identifiers = device.get("identifiers") if isinstance(device, dict) else None
    return isinstance(identifiers, list) and identifier in identifiers


def _default_client_factory(config: MqttConfig, will: aiomqtt.Will) -> MqttClientProtocol:
    """Construct an `aiomqtt.Client`, passing TLS parameters only when TLS is enabled."""
    # `TLSParameters` delegates certificate loading to `aiomqtt`'s connection thread pool (keeping
    # the event loop unblocked on reconnects) and configures `PROTOCOL_TLS_CLIENT` with
    # `CERT_REQUIRED` in paho-mqtt. When TLS is disabled, `tls_insecure` must stay `None` because
    # paho-mqtt raises `ValueError` for any boolean value without an active SSL context.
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
    """Manages availability, entity discovery, attributes, commands, presence, and alerts.

    The outbound queue is bounded to `max_outbound` messages. When full (slow or unreachable
    broker), the oldest message is dropped without blocking publishers; once the queue drains, the
    bridge republishes the full authoritative snapshot (`_latest_state_by_topic` plus discovery) so
    Home Assistant always converges to the latest state.
    """

    def __init__(
        self,
        config: MqttConfig,
        devices: Sequence[DeviceConfig] = (),
        client_factory: ClientFactory | None = None,
        *,
        command_handler: CommandHandler | None = None,
        max_outbound: int = DEFAULT_MAX_OUTBOUND,
    ) -> None:
        self._config = config
        self._devices = list(devices)
        self._client_factory: ClientFactory = client_factory or _default_client_factory
        self._command_handler = command_handler
        self._outbound_queue: asyncio.Queue[MqttEnvelope] = asyncio.Queue(maxsize=max_outbound)
        self._dropped_since_resync = 0
        self._total_dropped = 0
        self._connected = False
        self._command_tasks: set[asyncio.Task[None]] = set()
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
            self.unknown_devices_topic: MqttEnvelope(
                topic=self.unknown_devices_topic,
                payload=json.dumps({"count": 0, "devices": []}),
            ),
        }

    def set_command_handler(self, handler: CommandHandler | None) -> None:
        """Attach the async callback invoked for live Home Assistant button commands."""
        self._command_handler = handler

    @property
    def is_connected(self) -> bool:
        """Return whether the bridge currently holds an active MQTT session."""
        return self._connected

    @property
    def status_topic(self) -> str:
        """LWT availability topic (`<base_topic>/status`)."""
        return f"{self._config.base_topic}/{STATUS_SUBTOPIC}"

    @property
    def ha_status_topic(self) -> str:
        """Home Assistant birth-message topic (`<discovery_prefix>/status`)."""
        return f"{self._config.discovery_prefix}/status"

    @property
    def command_filter(self) -> str:
        """MQTT topic filter receiving live Home Assistant button commands."""
        return f"{self._config.base_topic}/cmd/#"

    @property
    def security_alert_state_topic(self) -> str:
        """Binary security alert state topic (`ON`/`OFF`)."""
        return f"{self._config.base_topic}/{SECURITY_ALERT_STATE_SUBTOPIC}"

    @property
    def security_alert_attrs_topic(self) -> str:
        """JSON topic holding attributes of the latest security alert."""
        return f"{self._config.base_topic}/{SECURITY_ALERT_ATTRS_SUBTOPIC}"

    @property
    def security_alert_active(self) -> bool:
        """Return whether the security problem sensor is currently `ON`."""
        return self._latest_state_by_topic[self.security_alert_state_topic].payload == "ON"

    @property
    def outbound_pending(self) -> int:
        """Number of outbound messages currently queued for publication."""
        return self._outbound_queue.qsize()

    @property
    def dropped_since_resync(self) -> int:
        """Number of messages dropped due to queue overflow since the last full resync."""
        return self._dropped_since_resync

    @property
    def total_dropped(self) -> int:
        """Cumulative count of outbound MQTT messages evicted on queue overflow."""
        return self._total_dropped

    def _enqueue(self, envelope: MqttEnvelope) -> None:
        """Enqueue without blocking, dropping the oldest message when the queue is full."""
        try:
            self._outbound_queue.put_nowait(envelope)
            return
        except asyncio.QueueFull:
            pass
        self._outbound_queue.get_nowait()
        self._outbound_queue.put_nowait(envelope)
        if self._dropped_since_resync == 0:
            logger.warning(
                "MQTT outbound queue full (%d messages): dropping oldest entries and "
                "scheduling a full state resync once drained",
                self._outbound_queue.maxsize,
            )
        self._dropped_since_resync += 1
        self._total_dropped += 1

    @property
    def metrics_summary_topic(self) -> str:
        """JSON topic publishing online-device metrics."""
        return f"{self._config.base_topic}/{METRICS_SUMMARY_SUBTOPIC}"

    @property
    def unknown_devices_topic(self) -> str:
        """JSON topic publishing count and recent details of online untrusted hosts."""
        return f"{self._config.base_topic}/{UNKNOWN_DEVICES_SUBTOPIC}"

    def device_attrs_topic(self, slug: str) -> str:
        """JSON attributes topic for a configured Home Assistant device entity."""
        return f"{self._config.base_topic}/{DEVICE_ATTRS_SUBTOPIC_TEMPLATE.format(slug=slug)}"

    @property
    def discovery_filters(self) -> tuple[str, ...]:
        """MQTT topic filters covering all discovery domains used by this daemon."""
        disc = self._config.discovery_prefix
        return tuple(f"{disc}/{component}/+/config" for component in DISCOVERY_COMPONENTS)

    @property
    def device_state_filters(self) -> tuple[str, ...]:
        """MQTT topic filters covering retained device states and attribute topics."""
        base = self._config.base_topic
        return (
            f"{base}/{PRESENCE_SUBTOPIC_TEMPLATE.format(slug='+')}",
            f"{base}/{IOT_STATE_SUBTOPIC_TEMPLATE.format(slug='+')}",
            f"{base}/{DEVICE_ATTRS_SUBTOPIC_TEMPLATE.format(slug='+')}",
        )

    def _expected_retained_topics(self) -> set[str]:
        """Return the set of retained topics expected for the current device configuration."""
        envelopes = build_discovery_envelopes(self._config, self._devices)
        topics = {envelope.topic for envelope in envelopes}
        base = self._config.base_topic
        for device in self._devices:
            if device.role == "person":
                topics.add(f"{base}/{PRESENCE_SUBTOPIC_TEMPLATE.format(slug=device.slug)}")
            else:
                topics.add(f"{base}/{IOT_STATE_SUBTOPIC_TEMPLATE.format(slug=device.slug)}")
            topics.add(self.device_attrs_topic(device.slug))
        return topics

    def _orphan_kind(self, message: MqttMessageProtocol) -> OrphanKind | None:
        """Classify a retained message owned by this daemon that no longer matches `config.yaml`.

        Returns `"discovery"` for a stale entity config, `"state"` for a stale per-device state or
        attribute topic, or `None` otherwise. Only messages delivered with `retain=True` are
        considered so the daemon's own live publishes are never mistaken for orphans. Under
        discovery topics, only payloads declaring this instance's virtual device identifier are
        touched so entities from other MQTT integrations remain undisturbed.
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

    def _parse_command(self, topic: str) -> tuple[CommandAction, str | None] | None:
        """Resolve an incoming `<base_topic>/cmd/...` topic into `(action, optional_slug)`."""
        prefix = f"{self._config.base_topic}/"
        if not topic.startswith(prefix):
            return None
        subtopic = topic[len(prefix) :]
        if subtopic == CMD_CLEAR_ALERT_SUBTOPIC:
            return ("clear_alert", None)
        if subtopic == CMD_SWEEP_SUBTOPIC:
            return ("sweep", None)
        if subtopic == CMD_RELOAD_SUBTOPIC:
            return ("reload", None)
        parts = subtopic.split("/")
        if (
            len(parts) == 4
            and parts[0] == "cmd"
            and parts[1] == "iot"
            and parts[3] == "reset_baseline"
        ):
            slug = parts[2]
            if any(dev.slug == slug and dev.role == "iot" for dev in self._devices):
                return ("reset_baseline", slug)
        return None

    async def _invoke_command(self, action: CommandAction, target_slug: str | None) -> None:
        if self._command_handler is None:
            return
        try:
            await self._command_handler(action, target_slug)
        except Exception:
            logger.exception(
                "MQTT command '%s' (target=%s) failed",
                action,
                target_slug,
            )

    def _schedule_command(self, action: CommandAction, target_slug: str | None) -> None:
        task = asyncio.create_task(self._invoke_command(action, target_slug))
        self._command_tasks.add(task)
        task.add_done_callback(self._command_tasks.discard)

    def _handle_command_message(self, message: MqttMessageProtocol) -> None:
        topic = str(message.topic)
        if not self._config.commands_enabled:
            return
        if bool(message.retain):
            # Retained `PRESS` payloads would replay every time Sentinel reconnects, causing
            # repeated sweeps or config reloads in a loop.
            logger.warning("Ignoring retained MQTT command on %s", topic)
            return
        if _decode_payload(message.payload).upper() != "PRESS":
            return
        parsed = self._parse_command(topic)
        if parsed is None:
            logger.debug("Ignoring unrecognized MQTT command topic: %s", topic)
            return
        action, target_slug = parsed
        logger.info("Received Home Assistant command '%s' (target=%s)", action, target_slug)
        self._schedule_command(action, target_slug)

    async def update_configuration(
        self,
        new_config: MqttConfig,
        new_devices: Sequence[DeviceConfig],
    ) -> None:
        """Hot-update devices and discovery entities without disconnecting from the broker."""
        old_topics = self._expected_retained_topics()
        self._config = new_config
        self._devices = list(new_devices)
        new_topics = self._expected_retained_topics()

        for stale_topic in sorted(old_topics - new_topics):
            self._latest_state_by_topic.pop(stale_topic, None)
            self._enqueue(MqttEnvelope(topic=stale_topic, payload="", qos=1, retain=True))

        for envelope in build_discovery_envelopes(self._config, self._devices):
            self._enqueue(envelope)

    async def publish_presence(self, transition: StateTransition) -> None:
        """Enqueue a presence state change (`home`/`not_home` or `online`/`offline`)."""
        envelope = build_presence_envelope(self._config, transition)
        if envelope is None:
            return
        self._latest_state_by_topic[envelope.topic] = envelope
        self._enqueue(envelope)

    async def publish_device_attrs(self, slug: str, attrs: dict[str, Any]) -> None:
        """Publish JSON attributes for `slug` only when the serialized payload actually changes."""
        topic = self.device_attrs_topic(slug)
        payload = json.dumps(attrs, sort_keys=True)
        previous = self._latest_state_by_topic.get(topic)
        if previous is not None and previous.payload == payload:
            return
        envelope = MqttEnvelope(topic=topic, payload=payload)
        self._latest_state_by_topic[topic] = envelope
        self._enqueue(envelope)

    async def publish_alert(self, alert: SecurityAlert) -> None:
        """Publish `ON` state and JSON attributes for a security alert.

        When the sensor is already `ON`, publish `OFF` first so Home Assistant observes a fresh
        `off -> on` rising edge and retriggers `to: "on"` automations for consecutive alerts.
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
        """Reset the security alert sensor back to `OFF` with empty attributes."""
        attrs_env = MqttEnvelope(topic=self.security_alert_attrs_topic, payload="{}")
        state_env = MqttEnvelope(topic=self.security_alert_state_topic, payload="OFF")
        self._latest_state_by_topic[attrs_env.topic] = attrs_env
        self._latest_state_by_topic[state_env.topic] = state_env
        self._enqueue(attrs_env)
        self._enqueue(state_env)

    async def publish_metrics(self, summary: MetricsSummary) -> None:
        """Enqueue the JSON summary of online devices."""
        envelope = MqttEnvelope(
            topic=self.metrics_summary_topic,
            payload=json.dumps(summary.to_dict()),
        )
        self._latest_state_by_topic[envelope.topic] = envelope
        self._enqueue(envelope)

    async def publish_unknown_devices(
        self,
        count: int,
        devices: Sequence[dict[str, Any]],
    ) -> None:
        """Publish the online untrusted device count and up to 10 recent entries if changed."""
        payload = json.dumps({"count": count, "devices": list(devices)[:10]}, sort_keys=True)
        previous = self._latest_state_by_topic.get(self.unknown_devices_topic)
        if previous is not None and previous.payload == payload:
            return
        envelope = MqttEnvelope(topic=self.unknown_devices_topic, payload=payload)
        self._latest_state_by_topic[envelope.topic] = envelope
        self._enqueue(envelope)

    async def connect_and_run(self, stop_event: asyncio.Event) -> None:
        """Maintain the MQTT connection with LWT and exponential backoff until `stop_event`."""
        will = aiomqtt.Will(topic=self.status_topic, payload="offline", qos=1, retain=True)
        attempt = 0

        if self._config.tls_enabled and self._config.tls_insecure:
            logger.warning(
                "MQTT TLS enabled with tls_insecure=true: broker certificate hostname "
                "verification is disabled for %s:%d",
                self._config.host,
                self._config.port,
            )

        while not stop_event.is_set():
            try:
                client = self._client_factory(self._config, will)
                async with client:
                    self._connected = True
                    logger.info(
                        "Connected to MQTT broker %s:%d%s",
                        self._config.host,
                        self._config.port,
                        " (TLS)" if self._config.tls_enabled else "",
                    )
                    attempt = 0
                    await client.subscribe(self.ha_status_topic, qos=1)
                    if self._config.commands_enabled:
                        await client.subscribe(self.command_filter, qos=1)
                    # Subscribing triggers broker replay of retained messages matching these
                    # filters, letting `_listener_loop` identify and clear discovery configs and
                    # device states left behind after retiring devices or changing slugs/roles.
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
                        await self._cancel_command_tasks()
                        await self._flush_pending_on_shutdown(client)
                        with contextlib.suppress(aiomqtt.MqttError, OSError):
                            await client.publish(
                                self.status_topic,
                                payload="offline",
                                qos=1,
                                retain=True,
                            )
                        self._connected = False
                        logger.info("Clean MQTT disconnect completed (status=offline)")
                        return

                    for completed in done:
                        exc = completed.exception()
                        if exc is not None:
                            raise exc
                    raise aiomqtt.MqttError("MQTT connection closed unexpectedly")
            except (aiomqtt.MqttError, OSError) as exc:
                self._connected = False
                delay = min(
                    self._config.reconnect_initial_sec * (2**attempt),
                    self._config.reconnect_max_sec,
                )
                attempt += 1
                logger.warning(
                    "MQTT connection interrupted (%s:%d): %s. Retrying in %.2fs",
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
            finally:
                self._connected = False

    async def _cancel_command_tasks(self) -> None:
        if not self._command_tasks:
            return
        tasks = list(self._command_tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    def _drain_outbound_queue(self) -> None:
        """Discard stale queued envelopes on connect before republishing the full snapshot."""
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
        # Ordering matters: publish discovery configs first, then current retained states, and
        # finally `status = online` so entities become available in Home Assistant already synced.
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
                logger.info("MQTT state resynchronized after dropping %d messages", dropped)

    async def _listener_loop(self, client: MqttClientProtocol) -> None:
        cmd_prefix = f"{self._config.base_topic}/cmd/"
        async for message in client.messages:
            topic = str(message.topic)
            if topic == self.ha_status_topic:
                # Home Assistant publishes `homeassistant/status` with `retain=True`, so the broker
                # immediately replays that retained `online` message on subscribe right after
                # `_announce_online_and_discovery` ran. Only republish on live (`retain=False`)
                # birth messages indicating an actual Home Assistant restart.
                if (
                    not bool(message.retain)
                    and _decode_payload(message.payload).lower() == "online"
                ):
                    logger.info(
                        "Home Assistant birth message received; republishing discovery and state"
                    )
                    await self._announce_online_and_discovery(client)
                continue
            if topic.startswith(cmd_prefix):
                self._handle_command_message(message)
                continue
            orphan_kind = self._orphan_kind(message)
            if orphan_kind is not None:
                # Publishing an empty retained payload deletes the retained message on the broker;
                # for discovery configs, Home Assistant also removes the entity from its registry.
                logger.info(_ORPHAN_LOG_MESSAGES[orphan_kind], topic)
                self._enqueue(MqttEnvelope(topic=topic, payload=""))

    async def _flush_pending_on_shutdown(self, client: MqttClientProtocol) -> None:
        with contextlib.suppress(aiomqtt.MqttError, OSError):
            while not self._outbound_queue.empty():
                envelope = self._outbound_queue.get_nowait()
                await self._publish_envelope(client, envelope)
