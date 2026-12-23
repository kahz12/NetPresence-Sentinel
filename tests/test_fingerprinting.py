"""Unit tests for offline passive device fingerprinting from mDNS and DHCPv4 metadata."""

from netpresence.fingerprinting import (
    MAX_MDNS_SERVICES,
    extract_dhcp_fingerprint,
    extract_mdns_fingerprint,
    infer_suggested_role,
    merge_mdns_services,
    normalize_mdns_service,
)


def test_normalize_and_merge_mdns_services() -> None:
    """Extract canonical `_service._proto` tokens, skip DNS-SD meta-services, and cap results."""
    assert normalize_mdns_service(b"Living Room._airplay._tcp.local.") == "_airplay._tcp"
    assert normalize_mdns_service("_GOOGLECAST._TCP.local") == "_googlecast._tcp"
    assert normalize_mdns_service("sensor._esphomelib._tcp.") == "_esphomelib._tcp"
    assert normalize_mdns_service("_services._dns-sd._udp.local.") is None
    assert normalize_mdns_service("host.local.") is None
    assert normalize_mdns_service(None) is None
    assert normalize_mdns_service("   ") is None

    merged = merge_mdns_services(
        ("_airplay._tcp",),
        [
            "Speaker._airplay._tcp.local.",
            "Device._raop._tcp.local.",
            "_services._dns-sd._udp.local.",
            "Printer._ipp._tcp.local.",
        ],
    )
    assert merged == ("_airplay._tcp", "_ipp._tcp", "_raop._tcp")

    # Merging enforces `MAX_MDNS_SERVICES` deterministically in sorted order.
    many = [f"_svc{i:02d}._tcp.local." for i in range(MAX_MDNS_SERVICES + 5)]
    capped = merge_mdns_services((), many)
    assert len(capped) == MAX_MDNS_SERVICES
    assert capped[0] == "_svc00._tcp"
    assert capped[-1] == f"_svc{MAX_MDNS_SERVICES - 1:02d}._tcp"


def test_extract_mdns_fingerprint_apple_cast_printer_and_sanitization() -> None:
    """Parse Apple hardware models, Google Cast names, IPP printers, and control characters."""
    apple_fp = extract_mdns_fingerprint(
        [b"Alex's Phone._companion-link._tcp.local.", b"Phone._airplay._tcp.local."],
        [b"model=iPhone15,2", b"rpBA=aa:bb:cc"],
    )
    assert apple_fp.device_model == "Apple iPhone (iPhone15,2)"
    assert apple_fp.os_hint == "iOS"
    assert apple_fp.mdns_services == ("_airplay._tcp", "_companion-link._tcp")

    mac_fp = extract_mdns_fingerprint(
        ["_airplay._tcp.local."],
        ["am=MacBookPro18,3"],
    )
    assert mac_fp.device_model == "Apple MacBook (MacBookPro18,3)"
    assert mac_fp.os_hint == "macOS"

    cast_fp = extract_mdns_fingerprint(
        [b"Nest-Hub._googlecast._tcp.local."],
        [b"md=Nest Hub\x00\x07", b"fn=Kitchen Display"],
    )
    assert cast_fp.device_model == "Nest Hub"
    assert cast_fp.os_hint == "Cast OS"
    assert cast_fp.mdns_services == ("_googlecast._tcp",)

    # Falls back to `fn=` friendly name when `model`/`am`/`md`/`ty` are absent.
    friendly_fp = extract_mdns_fingerprint(
        ["_googlecast._tcp.local."],
        ["fn=Living Room TV"],
    )
    assert friendly_fp.device_model == "Living Room TV"
    assert friendly_fp.os_hint == "Cast OS"

    # Printer TXT `ty=` and explicit `os=` keys populate both fields.
    printer_fp = extract_mdns_fingerprint(
        ["_ipp._tcp.local."],
        ["ty=Brother HL-L2350DW", "os=Embedded RTOS"],
    )
    assert printer_fp.device_model == "Brother HL-L2350DW"
    assert printer_fp.os_hint == "Embedded RTOS"

    # Service-only fallback when TXT records are absent.
    esphome_fp = extract_mdns_fingerprint(["plug._esphomelib._tcp.local."])
    assert esphome_fp.device_model == "ESPHome Device"
    assert esphome_fp.os_hint == "ESPHome"
    assert esphome_fp.mdns_services == ("_esphomelib._tcp",)


def test_extract_dhcp_fingerprint_vci_and_prl() -> None:
    """Identify OS families and embedded vendors from DHCPv4 Option 60 and Option 55."""
    android = extract_dhcp_fingerprint(vendor_class=b"android-dhcp-14")
    assert android.os_hint == "Android 14"
    assert android.device_model is None

    windows = extract_dhcp_fingerprint(vendor_class="MSFT 5.0")
    assert windows.os_hint == "Windows"

    esp = extract_dhcp_fingerprint(vendor_class="espressif-esp32")
    assert esp.device_model == "Espressif IoT"
    assert esp.os_hint == "ESP32/ESP8266"

    tuya = extract_dhcp_fingerprint(vendor_class="tuya-smart")
    assert tuya.device_model == "Tuya IoT"
    assert tuya.os_hint == "Embedded IoT"

    shelly = extract_dhcp_fingerprint(vendor_class="shellyplus1pm")
    assert shelly.device_model == "Shelly IoT"
    assert shelly.os_hint == "Embedded IoT"

    udhcp = extract_dhcp_fingerprint(vendor_class="udhcp 1.35.0")
    assert udhcp.os_hint == "Embedded Linux"

    dhcpcd = extract_dhcp_fingerprint(vendor_class="dhcpcd-9.4.1")
    assert dhcpcd.os_hint == "Linux"

    # When Option 60 is absent or unrecognized, Option 55 Parameter Request List provides OS hint.
    apple_prl = extract_dhcp_fingerprint(
        param_req_list=bytes([1, 121, 3, 6, 15, 114, 119, 252]),
    )
    assert apple_prl.os_hint == "Apple iOS/macOS"

    linux_prl = extract_dhcp_fingerprint(
        vendor_class="custom-vendor",
        param_req_list=[1, 28, 2, 3, 15, 6, 12],
    )
    assert linux_prl.os_hint == "Linux"

    # Option 60 takes precedence over Option 55 when both are present.
    precedence = extract_dhcp_fingerprint(
        vendor_class="MSFT 5.0",
        param_req_list=[1, 28, 2, 3, 15, 6, 12],
    )
    assert precedence.os_hint == "Windows"

    empty = extract_dhcp_fingerprint()
    assert empty.device_model is None
    assert empty.os_hint is None


def test_infer_suggested_role() -> None:
    """Suggest `person` for mobile/randomized devices and `iot` for dedicated appliances."""
    assert infer_suggested_role(is_randomized=False, os_hint="iOS") == "person"
    assert infer_suggested_role(is_randomized=False, os_hint="Android 14") == "person"
    assert (
        infer_suggested_role(
            is_randomized=False,
            mdns_services=("_esphomelib._tcp",),
        )
        == "iot"
    )
    assert (
        infer_suggested_role(
            is_randomized=False,
            mdns_services=("_matter._tcp",),
        )
        == "iot"
    )
    assert infer_suggested_role(is_randomized=True) == "person"
    assert infer_suggested_role(is_randomized=False, os_hint="Linux") == "iot"
