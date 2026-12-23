# NetPresence Sentinel

Local-first Linux daemon that detects household presence on your LAN and monitors IoT device
security, integrated with Home Assistant via bidirectional MQTT Auto-Discovery.

Versión en español: [README.es.md](README.es.md) | [docs/guia-de-uso.md](docs/guia-de-uso.md)

## Features

- **False-positive-free dual-stack presence.** `HOME -> GRACE -> AWAY` state machine with
  hysteresis and targeted IPv4 (UDP/5353 + ARP) and IPv6 (`ICMPv6ND_NS`) active probing to wake
  phones sleeping in Wi-Fi power-saving (*Doze*) mode.
- **Passive capture, discovery, and offline fingerprinting.** Listens to ARP, DHCPv4/v6, mDNS, and
  ICMPv6 NDP/RA through a strict kernel BPF filter, infers device models/OS families/mDNS services
  offline, and includes a `--discover [--active]` YAML onboarding assistant.
- **Defensive LAN and IoT security.** Detects unknown devices (with OUI vendor lookup, randomized
  MAC detection, and passive fingerprints), IPv4/IPv6 spoofing against the gateway and static IPs,
  rogue DHCPv4/v6 servers (`ROGUE_DHCP`), rogue IPv6 Router Advertisements (`ROGUE_RA`), ARP/NDP
  MAC mismatches, ARP storms, IoT offline events, and hybrid IoT TCP port/DNS policies (learned
  baselines or strict `expected_ports` / `allowed_domains` `CRITICAL` enforcement).
- **Optional DNS correlation** with AdGuard Home or Pi-hole (v5 and v6) over IPv4 and IPv6 to flag
  anomalous domains, policy violations, and tunneling or DGA activity from IoT devices.
- **Bidirectional Home Assistant integration.** Auto-discovered entities with deduplicated JSON
  attributes, `Online Devices` and `Unknown Devices` sensors, LWT availability, a security problem
  binary sensor, and live action buttons (`Clear Security Alert`, `Run Subnet Sweep`, `Reload
  Configuration`, and per-IoT `Reset Baseline`).
- **Multi-channel out-of-band alerts.** Telegram plus native `ntfy`, Discord, Slack, and generic
  HMAC-signed webhooks with `NEW_DEVICE` burst digests and `quiet_hours` (which `CRITICAL` alerts
  always bypass).
- **Production ready.** WAL-mode SQLite storage with automatic in-place schema migration, fail-safe
  `SIGHUP` hot-reload, optional local HTTP server (`/healthz`, Prometheus `/metrics`, REST API,
  and embedded zero-build offline dark-mode dashboard), Docker `HEALTHCHECK`, systemd `sd_notify`
  watchdog, read-only non-root container, and hardened systemd unit.

## Requirements

- Linux host attached to the same local network (Wi-Fi or Ethernet) as the monitored devices.
- Linux capabilities `CAP_NET_RAW` and `CAP_NET_ADMIN` (the daemon never runs as root).
- Docker with Compose, or Python 3.12+ with `libpcap`.
- An MQTT broker (for example Mosquitto) and Home Assistant with the MQTT integration.

## Quick start with Docker Compose

```bash
git clone https://github.com/kahz12/NetPresence-Sentinel.git netpresence-sentinel
cd netpresence-sentinel
cp config.example.yaml config.yaml        # edit network, mqtt, and devices
docker compose -f deploy/docker-compose.yml run --rm netpresence-sentinel \
    netpresence --config /app/config.yaml --check-config
docker compose -f deploy/docker-compose.yml up -d --build
docker logs -f netpresence-sentinel
```

The container runs as UID 1000: `config.yaml` must be readable and `data/` writable by that UID.
The user guide walks through every step, native systemd installation, and all configuration keys.

## Documentation

| Document | Contents |
| :--- | :--- |
| [docs/user-guide.md](docs/user-guide.md) | Complete user guide in English |
| [docs/guia-de-uso.md](docs/guia-de-uso.md) | Guía de uso completa en español |
| [README.es.md](README.es.md) | README en español |
| [config.example.yaml](config.example.yaml) | Commented configuration template |

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
.venv/bin/ruff check .
.venv/bin/mypy
```

The test suite requires no elevated privileges and emits no live network traffic: packet capture,
probing, MQTT, and HTTP APIs are isolated behind test doubles.

## Security

- `config.yaml` contains credentials and is excluded from Git and the Docker build context.
- Bot tokens, webhook URLs/tokens, HTTP Bearer tokens, and passwords are never written to logs or
  validation error output.
- The optional local HTTP server is disabled by default (`http.enabled: false`), defaults to
  `127.0.0.1`, refuses non-loopback exposure without `http.auth_token`, and requires a Bearer token
  for every `POST` action.
- The daemon generates local LAN traffic of its own: ARP, ICMPv6 NS, and mDNS probes, periodic TCP
  checks against configured IoT ports, and (when enabled) HTTP calls to your DNS server, Telegram,
  or configured webhooks.
