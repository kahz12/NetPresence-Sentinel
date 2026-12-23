"""Offline passive device fingerprinting from mDNS records and DHCPv4 options.

Extracts model hints, operating system families, and advertised mDNS services strictly from
passively captured frames, providing actionable context for unknown devices even when randomized
MAC addresses hide the IEEE OUI manufacturer.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from netpresence.models import ConfiguredDeviceRole

MAX_MDNS_SERVICES = 12
_MAX_TEXT_LEN = 80

# Canonical mDNS service types mapped to `(fallback_model, os_hint)`.
_MDNS_SERVICE_HINTS: dict[str, tuple[str | None, str | None]] = {
    "_companion-link._tcp": ("Apple Device", "Apple OS"),
    "_apple-mobdev2._tcp": ("Apple Mobile Device", "iOS"),
    "_airplay._tcp": ("AirPlay Receiver", "Apple OS"),
    "_raop._tcp": ("AirPlay Audio", None),
    "_hap._tcp": ("HomeKit Accessory", "IoT"),
    "_homekit._tcp": ("HomeKit Hub", "Apple OS"),
    "_googlecast._tcp": ("Google Cast Device", "Cast OS"),
    "_matter._tcp": ("Matter Device", "Matter"),
    "_matterc._tcp": ("Matter Device", "Matter"),
    "_esphomelib._tcp": ("ESPHome Device", "ESPHome"),
    "_ipp._tcp": ("Network Printer", None),
    "_ipps._tcp": ("Network Printer", None),
    "_printer._tcp": ("Network Printer", None),
    "_sonos._tcp": ("Sonos Speaker", "Sonos"),
    "_spotify-connect._tcp": ("Spotify Connect Speaker", None),
    "_hue._tcp": ("Philips Hue Bridge", "IoT"),
    "_miio._udp": ("Xiaomi MiIO Device", "IoT"),
    "_smb._tcp": (None, None),
    "_afpovertcp._tcp": ("Apple File Server", "macOS"),
    "_ssh._tcp": (None, None),
}

# Hardware model prefixes emitted by Apple devices in mDNS TXT `model=` / `am=` records.
_APPLE_MODEL_PREFIXES: tuple[tuple[str, str, str], ...] = (
    ("iphone", "Apple iPhone", "iOS"),
    ("ipad", "Apple iPad", "iPadOS"),
    ("macbook", "Apple MacBook", "macOS"),
    ("imac", "Apple iMac", "macOS"),
    ("macmini", "Apple Mac mini", "macOS"),
    ("macstudio", "Apple Mac Studio", "macOS"),
    ("macpro", "Apple Mac Pro", "macOS"),
    ("mac", "Apple Mac", "macOS"),
    ("appletv", "Apple TV", "tvOS"),
    ("audioaccessory", "Apple HomePod", "audioOS"),
    ("watch", "Apple Watch", "watchOS"),
)

# Common DHCPv4 Option 55 (Parameter Request List) signatures observed on consumer LANs.
_DHCP_PARAM_SIGNATURES: dict[tuple[int, ...], str] = {
    (1, 121, 3, 6, 15, 114, 119, 252): "Apple iOS/macOS",
    (1, 121, 3, 6, 15, 108, 114, 119, 252): "Apple iOS/macOS",
    (1, 121, 3, 6, 15, 119, 252): "Apple iOS/macOS",
    (1, 121, 3, 6, 15, 119, 252, 95, 44, 46): "Apple macOS",
    (1, 3, 6, 15, 119, 252): "Apple iOS/macOS",
    (1, 3, 6, 15, 26, 28, 51, 58, 59, 43): "Android",
    (1, 3, 6, 15, 26, 28, 51, 58, 59): "Android",
    (1, 3, 6, 15, 26, 28, 51, 58, 59, 43, 114, 108): "Android",
    (1, 3, 6, 15, 26, 28, 51, 58, 59, 43, 108): "Android",
    (1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252): "Windows",
    (1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 121, 249, 252): "Windows",
    (1, 15, 3, 6, 44, 46, 47, 31, 33, 121, 249, 43): "Windows",
    (1, 28, 2, 3, 15, 6, 119, 12, 44, 47, 26, 121, 42): "Linux",
    (1, 28, 2, 121, 15, 6, 12, 40, 41, 42, 26, 119, 3): "Linux",
    (1, 28, 2, 3, 15, 6, 12): "Linux",
    (1, 3, 6, 12, 15, 28, 42): "Embedded / IoT",
    (1, 3, 28, 6): "Embedded / IoT",
}

_MOBILE_OS_TOKENS = ("ios", "ipados", "android", "watchos")


@dataclass(frozen=True, slots=True)
class DeviceFingerprint:
    """Immutable passive fingerprint hints extracted from mDNS or DHCP traffic."""

    device_model: str | None = None
    os_hint: str | None = None
    mdns_services: tuple[str, ...] = ()


def _sanitize_text(raw: bytes | str | None) -> str | None:
    if raw is None:
        return None
    text = raw.decode("utf-8", errors="ignore") if isinstance(raw, (bytes, bytearray)) else str(raw)
    cleaned = "".join(ch for ch in text if ch.isprintable()).strip()
    if not cleaned:
        return None
    return cleaned[:_MAX_TEXT_LEN]


def normalize_mdns_service(raw: bytes | str | None) -> str | None:
    """Extract canonical `_service._proto` from a full mDNS PTR/SRV/TXT owner name."""
    text = _sanitize_text(raw)
    if text is None:
        return None
    lowered = text.lower().rstrip(".")
    if lowered.endswith(".local"):
        lowered = lowered[:-6]
    labels = [label for label in lowered.split(".") if label]
    # Walk from the right to find the `._tcp` / `._udp` transport label and its preceding service
    # label, skipping arbitrary instance names (e.g. `Living Room._airplay._tcp`).
    for idx in range(len(labels) - 1, 0, -1):
        if labels[idx] in ("_tcp", "_udp") and labels[idx - 1].startswith("_"):
            service = f"{labels[idx - 1]}.{labels[idx]}"
            if labels[idx - 1] == "_dns-sd":
                return None
            return service
    return None


def merge_mdns_services(
    existing: Sequence[str],
    incoming: Iterable[bytes | str],
    *,
    limit: int = MAX_MDNS_SERVICES,
) -> tuple[str, ...]:
    """Merge and sort normalized mDNS service names while capping total entries per host."""
    combined = {svc for svc in existing if svc}
    for raw in incoming:
        normalized = normalize_mdns_service(raw)
        if normalized is not None:
            combined.add(normalized)
    return tuple(sorted(combined)[:limit])


def _classify_apple_model(raw_model: str) -> tuple[str, str] | None:
    lowered = raw_model.lower()
    for prefix, family, os_name in _APPLE_MODEL_PREFIXES:
        if lowered.startswith(prefix):
            return f"{family} ({raw_model})", os_name
    return None


def _parse_txt_kv(entries: Iterable[bytes | str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for raw in entries:
        text = _sanitize_text(raw)
        if text is None or "=" not in text:
            continue
        key, _, val = text.partition("=")
        k = key.strip().lower()
        v = val.strip()
        if k and v and k not in parsed:
            parsed[k] = v
    return parsed


def extract_mdns_fingerprint(
    service_names: Iterable[bytes | str],
    txt_records: Iterable[bytes | str] = (),
) -> DeviceFingerprint:
    """Infer device model, OS family, and normalized services from mDNS answer records."""
    services = merge_mdns_services((), service_names)
    kv = _parse_txt_kv(txt_records)

    device_model: str | None = None
    os_hint: str | None = None

    # Prefer explicit hardware model keys (`model`, `am` on Apple, `md` on Cast, `ty` on printers).
    raw_model = kv.get("model") or kv.get("am") or kv.get("md") or kv.get("ty")
    if raw_model is not None:
        apple = _classify_apple_model(raw_model)
        if apple is not None:
            device_model, os_hint = apple
        else:
            device_model = raw_model
    elif "fn" in kv:
        device_model = kv["fn"]

    if "os" in kv and os_hint is None:
        os_hint = kv["os"]

    # Fill missing model or OS hint from the highest-signal mDNS services advertised.
    for svc in services:
        hint = _MDNS_SERVICE_HINTS.get(svc)
        if hint is None:
            continue
        svc_model, svc_os = hint
        if device_model is None and svc_model is not None:
            device_model = svc_model
        if os_hint is None and svc_os is not None:
            os_hint = svc_os

    return DeviceFingerprint(
        device_model=device_model,
        os_hint=os_hint,
        mdns_services=services,
    )


def _normalize_param_req_list(raw: Sequence[int] | bytes | None) -> tuple[int, ...]:
    if raw is None:
        return ()
    if isinstance(raw, (bytes, bytearray)):
        return tuple(int(byte) for byte in raw)
    return tuple(int(item) for item in raw if isinstance(item, int))


def extract_dhcp_fingerprint(
    *,
    vendor_class: bytes | str | None = None,
    param_req_list: Sequence[int] | bytes | None = None,
) -> DeviceFingerprint:
    """Infer OS family and device hints from DHCPv4 Option 60 and Option 55."""
    device_model: str | None = None
    os_hint: str | None = None

    vci = _sanitize_text(vendor_class)
    if vci is not None:
        lowered = vci.lower()
        if lowered.startswith("android-dhcp-"):
            version = vci[len("android-dhcp-") :].split(".", 1)[0].strip()
            os_hint = f"Android {version}" if version.isdigit() else "Android"
        elif lowered.startswith("msft"):
            os_hint = "Windows"
        elif "espressif" in lowered or "esp32" in lowered or "esp8266" in lowered:
            device_model = "Espressif IoT"
            os_hint = "ESP32/ESP8266"
        elif "tuya" in lowered:
            device_model = "Tuya IoT"
            os_hint = "Embedded IoT"
        elif "shelly" in lowered:
            device_model = "Shelly IoT"
            os_hint = "Embedded IoT"
        elif "xbox" in lowered:
            device_model = "Xbox"
            os_hint = "Xbox"
        elif "playstation" in lowered:
            device_model = "PlayStation"
            os_hint = "PlayStation"
        elif lowered.startswith("udhcp"):
            os_hint = "Embedded Linux"
        elif lowered.startswith("dhcpcd"):
            os_hint = "Linux"
        elif "apple" in lowered:
            os_hint = "Apple OS"

    prl = _normalize_param_req_list(param_req_list)
    if prl and os_hint is None:
        os_hint = _DHCP_PARAM_SIGNATURES.get(prl)

    return DeviceFingerprint(device_model=device_model, os_hint=os_hint)


def infer_suggested_role(
    *,
    is_randomized: bool,
    os_hint: str | None = None,
    device_model: str | None = None,
    mdns_services: Sequence[str] = (),
) -> ConfiguredDeviceRole:
    """Suggest a starter `devices[].role` for `--discover` based on passive hints."""
    combined = f"{os_hint or ''} {device_model or ''}".lower()
    if any(token in combined for token in _MOBILE_OS_TOKENS):
        return "person"
    if "_esphomelib._tcp" in mdns_services or "_matter._tcp" in mdns_services:
        return "iot"
    if "_googlecast._tcp" in mdns_services or "_hap._tcp" in mdns_services:
        return "iot"
    if is_randomized:
        return "person"
    return "iot"
