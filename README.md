# NetPresence Sentinel

[![CI](https://github.com/kahz12/NetPresence-Sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/kahz12/NetPresence-Sentinel/actions/workflows/ci.yml)

NetPresence Sentinel is a Linux daemon that tells Home Assistant who is home and warns you when
something on your local network looks wrong. It works by listening to the network: no phone app, no
router access, no cloud account.

[Versión en español](README.es.md)

![Local web panel listing devices, presence states, and security alerts](docs/images/dashboard.png)

*The optional local web panel, shown with simulated devices.*

## What it does

| Area | Behavior |
| :--- | :--- |
| Presence | Tracks phones over IPv4 and IPv6. Silent devices are probed before being marked away, which reduces false departures from sleeping phones. |
| Network security | Alerts on unknown devices, ARP and NDP spoofing, rogue DHCP servers, rogue IPv6 routers, and ARP storms. |
| IoT security | Learns the open ports of each device and alerts on changes, or enforces the port and domain lists you declare. Also alerts when a device goes offline. |
| DNS correlation | Optionally reads AdGuard Home or Pi-hole logs to flag new domains, tunneling, and algorithmically generated names from IoT devices. |
| Home Assistant | Creates its entities through MQTT Auto-Discovery, including buttons to clear alerts, run a sweep, and reload the configuration. |
| Notifications | Sends alerts to Telegram, ntfy, Discord, Slack, or a signed webhook, even when Home Assistant is down. |

With the default settings, an arrival is usually reported within one or two seconds and a departure
about five minutes after the phone's last packet.

## Why NetPresence Sentinel

- **Private by design.** There is no account and no telemetry. State and history live in a local
  SQLite file, and nothing leaves the network except the notifications you enable.
- **Built for Home Assistant.** Presence, security alerts, and controls are all entities you can
  automate, with nothing to configure by hand in Home Assistant.
- **Presence and security in one service.** The same capture that detects an arrival also reveals an
  intruder, so one lightweight daemon covers both.
- **Alerts you can verify.** Each one carries the evidence that triggered it, such as the expected
  and observed MAC addresses or the new open port.
- **Steady through restarts.** State is saved to disk, and devices get a fresh grace period at
  startup, so a power cut does not trigger false departures.
- **Out of the traffic path.** If the daemon stops, your connection keeps working.
- **Free and open.** The full source is MIT licensed, strictly typed, and tested on Python 3.12 to
  3.14.

## Screenshots

Taken from a Docker deployment on a real home network. Addresses, names, and dates have been
replaced.

![Web panel on a real network with thirteen tracked devices and recent events](docs/images/dashboard-live.png)

The same information is available from the command line:

![Output of the status command listing devices by state and role](docs/images/cli-status.png)

## Quick start

You need a Linux host on the same network as your devices, Docker with Compose, and an MQTT broker
connected to Home Assistant.

```bash
git clone https://github.com/kahz12/NetPresence-Sentinel.git netpresence-sentinel
cd netpresence-sentinel
cp config.example.yaml config.yaml
```

Edit the `network`, `mqtt`, and `devices` sections of `config.yaml`. Then validate the file and
start the daemon:

```bash
docker compose -f deploy/docker-compose.yml run --rm netpresence-sentinel \
    netpresence --config /app/config.yaml --check-config
docker compose -f deploy/docker-compose.yml up -d --build
docker logs -f netpresence-sentinel
```

The container runs as UID 1000, which must be able to read `config.yaml` and write to `data/`.

To fill in `devices`, replace `--check-config` with `--discover --active`. This scans your subnet
and prints a YAML block ready to paste.

To install without Docker (Python 3.12 or later), see
[native systemd service](docs/user-guide.md#33-option-b-native-systemd-service).

## Limitations

- It only sees devices on its own subnet and VLAN, and needs an access point without client
  isolation.
- On a switched network it cannot see forged ARP packets sent only to another machine.
- Phones must keep a stable MAC address on your Wi-Fi network.
- It detects and alerts, but does not block. It complements a firewall; it does not replace one.

## Security

- The daemon runs as an unprivileged user with only `CAP_NET_RAW` and `CAP_NET_ADMIN`. The container
  has a read-only filesystem.
- The local web panel, REST API, and Prometheus metrics are disabled by default. Exposing them
  beyond the host requires a token.
- `config.yaml` holds credentials. It is excluded from Git and from the Docker image, and secrets
  are redacted from logs.

## Documentation

- [User guide](docs/user-guide.md): installation, configuration, alerts, automations, and
  troubleshooting.
- [Configuration template](config.example.yaml): every section, with comments.

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
.venv/bin/ruff check .
.venv/bin/mypy
```

The tests need no privileges and send no network traffic.

## License

[MIT](LICENSE)
