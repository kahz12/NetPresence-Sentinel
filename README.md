# NetPresence Sentinel

Local-first Linux daemon that detects household presence on your LAN and monitors IoT device
security, integrated with Home Assistant via MQTT Auto-Discovery.

Versión en español: [README.es.md](README.es.md) | [docs/guia-de-uso.md](docs/guia-de-uso.md)

## Features

- **False-positive-free presence.** `HOME -> GRACE -> AWAY` state machine with hysteresis and
  targeted active probing to wake phones sleeping in Wi-Fi power-saving (*Doze*) mode.
- **Passive capture and discovery.** Listens to ARP, DHCP, and mDNS through a kernel BPF filter
  and runs a gentle, rate-limited ARP subnet sweep to discover silent hosts.
- **Defensive security monitoring.** Detects unknown devices (with offline OUI vendor lookup and
  randomized-MAC detection), ARP spoofing against the gateway and any static-IP device, live IP
  conflicts, ARP/Ethernet MAC mismatches, ARP storms, IoT TCP port drift, and IoT offline events.
- **Optional DNS correlation** with AdGuard Home or Pi-hole (v5 and v6) to flag anomalous domains
  and tunneling or DGA activity from IoT devices.
- **Home Assistant integration.** Auto-discovered entities, LWT availability, and a security
  problem binary sensor carrying structured alert details.
- **Out-of-band alerts** via Telegram for `CRITICAL` alerts and any additional event types you
  choose.
- **Production ready.** WAL-mode SQLite storage, exponential-backoff reconnects, Docker
  `HEALTHCHECK` and systemd `sd_notify` watchdog, read-only non-root container, and hardened
  systemd unit.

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
- Bot tokens and passwords are never written to logs or validation error output.
- The daemon generates local LAN traffic of its own: ARP and mDNS probes, periodic TCP checks
  against configured IoT ports, and (when enabled) HTTP calls to your DNS server and Telegram.
