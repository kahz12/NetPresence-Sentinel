# NetPresence Sentinel User Guide

This guide explains how to install, configure, integrate and operate NetPresence Sentinel. Read it
from start to finish the first time, then use it as a reference by section.

Versión en español: [guia-de-uso.md](guia-de-uso.md)

## Contents

1. [Introduction](#1-introduction)
2. [Requirements](#2-requirements)
3. [Installation](#3-installation)
4. [Configuration](#4-configuration)
5. [Registering devices](#5-registering-devices)
6. [Presence detection](#6-presence-detection)
7. [Security and alerts](#7-security-and-alerts)
8. [Home Assistant integration](#8-home-assistant-integration)
9. [Telegram alerts](#9-telegram-alerts)
10. [DNS correlation](#10-dns-correlation)
11. [Operations and maintenance](#11-operations-and-maintenance)
12. [Deployment security](#12-deployment-security)
13. [Troubleshooting](#13-troubleshooting)
14. [Frequently asked questions](#14-frequently-asked-questions)
15. [Command-line reference](#15-command-line-reference)

---

## 1. Introduction

### 1.1 What it does

NetPresence Sentinel is a daemon that runs continuously on a Linux machine in your local network
and has two jobs:

- **Presence.** It determines whether each person is at home by checking whether their phone is
  connected to the Wi-Fi network. It needs no GPS, no app on the phone and no access to the
  router.
- **Security.** It watches the network for unknown devices, router impersonation, abnormal ARP
  bursts, newly opened ports on IoT devices, IoT devices going offline and, optionally,
  suspicious DNS domains.

Results are published to Home Assistant through MQTT Auto-Discovery: the entities appear on their
own, with no configuration written in Home Assistant. Critical alerts can also be delivered
through Telegram or webhooks, so they keep working even when Home Assistant or the MQTT broker is
down.

### 1.2 What it does not do

- **It does not intercept traffic.** It performs no ARP spoofing and no man-in-the-middle attacks:
  it only listens to discovery traffic (ARP, DHCP, mDNS and ICMPv6 NDP) and sends lightweight
  probes.
- **It does not sweep IPv6 networks.** IPv6 devices are detected from the traffic they send, and
  are probed directly during `GRACE`. The periodic sweep that finds silent machines covers IPv4
  only.
- **It does not see devices outside its network segment.** It only detects machines on the same
  layer 2 network (the same subnet and VLAN). It does not see Thread, Zigbee or Bluetooth devices,
  because they have no address of their own on the Wi-Fi or Ethernet network.
- **It is not a replacement for a firewall or an IDS.** It is a defensive monitoring layer for
  home networks.

### 1.3 How it works

```text
  sniffer (ARP/DHCP/mDNS/NDP)   prober (GRACE probes + soft sweep)
              \                 /
               v               v
            event queue (asyncio)
                    |
                    v
      state engine HOME / GRACE / AWAY  <---> SQLite (WAL)
                    |
          +---------+---------+
          v                   v
    security rules       MQTT bridge  ---> Home Assistant
          |
          v
   notifier: Telegram, webhooks (CRITICAL + selected types)
```

1. The **sniffer** captures, in a dedicated thread, the ARP, DHCP, mDNS and ICMPv6 NDP packets
   that travel across the network and turns them into events.
2. The **prober** sends targeted probes to devices that have been silent for a while and
   periodically sweeps the subnet with ARP to discover machines that never talk.
3. The **state engine** decides for each device whether it is `HOME`, `GRACE` or `AWAY`.
4. The **security rules** inspect every event and raise alerts.
5. The **MQTT bridge** publishes states, metrics and alerts for Home Assistant.
6. The **notifier** sends critical alerts, and alerts of the types you select, through Telegram
   and webhooks.

---

## 2. Requirements

### 2.1 Host and network

- An always-on Linux machine (home server, mini PC, Raspberry Pi or similar).
- Connected to the **same local network** as the devices to monitor. It works over Wi-Fi or
  Ethernet; a cable is preferable because it does not depend on the Wi-Fi card's power saving.
- The network must not isolate clients from each other. Guest Wi-Fi networks often enable
  "client isolation", which prevents seeing other machines' ARP traffic.
- If the network has several VLANs, the daemon only sees the VLAN of its interface.

### 2.2 Software

| Installation | Requirements |
| :--- | :--- |
| Docker (recommended) | Docker Engine and the Docker Compose plugin (`docker compose version`) |
| Native systemd | Python 3.12 or later, `python3-venv`, `libpcap` and `systemd` |
| Manual or development | Python 3.12 or later, `libpcap` and `setpriv` (package `util-linux`) |

On Debian and Ubuntu, install `libpcap` with `sudo apt install libpcap0.8` (on the most recent
releases the package is called `libpcap0.8t64`).

### 2.3 Permissions

Packet capture and sending ARP require two Linux capabilities:

- `CAP_NET_RAW`: open capture sockets (`AF_PACKET`).
- `CAP_NET_ADMIN`: configure the interface for capture.

The daemon **never** needs to run as full root. The Docker image and the systemd unit grant
exactly those two capabilities to an unprivileged user.

### 2.4 External services

| Service | Required | Purpose |
| :--- | :--- | :--- |
| MQTT broker (Mosquitto or the Home Assistant add-on) | Yes | Publishing states and alerts |
| Home Assistant with the MQTT integration | Recommended | Entities, dashboards and automations |
| Telegram bot | No | Out-of-band alerts |
| ntfy, Discord, Slack or your own webhook | No | Out-of-band alerts |
| AdGuard Home or Pi-hole | No | DNS correlation for IoT devices |

---

## 3. Installation

### 3.1 Get the code

```bash
git clone https://github.com/kahz12/NetPresence-Sentinel.git netpresence-sentinel
cd netpresence-sentinel
cp config.example.yaml config.yaml
```

Edit `config.yaml` before starting (section 4). At a minimum, review `network`, `mqtt` and
`devices`.

### 3.2 Option A: Docker Compose (recommended)

The file `deploy/docker-compose.yml` already includes everything required: host networking,
minimal capabilities, a read-only filesystem, automatic restart and log rotation.

**Step 1. File permissions.** Inside the container the daemon runs as UID 1000. Check your UID
with `id -u`. If it is not 1000, adjust ownership:

```bash
sudo chown 1000:1000 config.yaml data
sudo chmod 600 config.yaml
```

From then on you will need `sudo` to edit `config.yaml`. If your UID is already 1000,
`chmod 600 config.yaml` is enough.

**Step 2. Validate the configuration** without capturing traffic:

```bash
docker compose -f deploy/docker-compose.yml run --rm netpresence-sentinel \
    netpresence --config /app/config.yaml --check-config
```

The first run builds the image. If the configuration is valid you will see a summary without
passwords or tokens, starting with `Valid configuration`; otherwise, a `Fatal startup error`
message that names the offending key.

**Step 3. Start:**

```bash
docker compose -f deploy/docker-compose.yml up -d --build
```

**Step 4. Check the logs and the health status:**

```bash
docker logs -f netpresence-sentinel
docker inspect --format '{{.State.Health.Status}}' netpresence-sentinel
```

The status moves from `starting` to `healthy` in less than a minute if capture is working.

**Common operations:**

| Action | Command |
| :--- | :--- |
| Stop | `docker compose -f deploy/docker-compose.yml down` |
| Restart after editing `config.yaml` | `docker compose -f deploy/docker-compose.yml restart` |
| Upgrade to a new version | `git pull`, then `docker compose -f deploy/docker-compose.yml up -d --build` |
| Show the last 200 log lines | `docker logs --tail 200 netpresence-sentinel` |

**How the container runs.** Docker does not grant effective capabilities to a user other than
root, so the container starts as root with only `NET_RAW`, `NET_ADMIN`, `SETUID` and `SETGID`.
Before running the daemon, `setpriv` switches to UID 1000 and keeps only `NET_RAW` and
`NET_ADMIN` as ambient capabilities. `SETUID` and `SETGID` exist only for that switch and never
reach the daemon.

**Healthcheck.** The image starts the daemon with `--heartbeat-file /tmp/netpresence.heartbeat`.
The daemon refreshes that file every 15 seconds while capture is active, and the `HEALTHCHECK`
fails if it is older than 60 seconds. If you override the container command, keep that option or
the container will be reported as `unhealthy`.

### 3.3 Option B: native systemd service

The unit `deploy/netpresence.service` expects the installation in `/opt/netpresence-sentinel` and
a system user named `netpresence`. Do not install it under `/home`, because the unit sets
`ProtectHome=true`.

```bash
# Create the system user without an interactive shell
sudo useradd --system --home-dir /opt/netpresence-sentinel --shell /usr/sbin/nologin netpresence

# Clone the repository and install the package into a virtual environment
sudo git clone https://github.com/kahz12/NetPresence-Sentinel.git /opt/netpresence-sentinel
cd /opt/netpresence-sentinel
sudo python3 -m venv .venv
sudo .venv/bin/pip install .

# Prepare the local configuration and data directory with minimal permissions
sudo cp config.example.yaml config.yaml
sudo nano config.yaml
sudo mkdir -p data
sudo chown netpresence:netpresence data
sudo chown root:netpresence config.yaml
sudo chmod 640 config.yaml

# Validate the configuration before enabling the service
sudo -u netpresence .venv/bin/netpresence --config config.yaml --check-config

# Install and enable the systemd unit
sudo cp deploy/netpresence.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now netpresence
```

Checks:

```bash
systemctl status netpresence
journalctl -u netpresence -f
```

The unit grants `CAP_NET_RAW` and `CAP_NET_ADMIN` through `AmbientCapabilities`, restricts
everything else with `CapabilityBoundingSet`, monitors the daemon via `Type=notify` and
`WatchdogSec=60`, and applies broad hardening: a read-only filesystem except `data/`, a system call
filter, `NoNewPrivileges`, `PrivateTmp` and `MemoryDenyWriteExecute`, among others. It always
restarts 5 seconds after stopping.

To upgrade:

```bash
cd /opt/netpresence-sentinel
sudo git pull
sudo .venv/bin/pip install .
sudo systemctl restart netpresence
```

### 3.4 Option C: manual run (testing and development)

To try it without Docker or systemd, install the project in a virtual environment:

```bash
python3 -m venv .venv
.venv/bin/pip install .
.venv/bin/netpresence --config config.yaml --check-config
```

Starting the daemon with real capture requires both capabilities. The recommended way is to use
`setpriv` exactly like the Docker image: it is launched with `sudo`, but the daemon runs as your
user with only `NET_RAW` and `NET_ADMIN`:

```bash
sudo setpriv --reuid="$(id -u)" --regid="$(id -g)" --clear-groups \
    --inh-caps=-all,+net_raw,+net_admin --ambient-caps=-all,+net_raw,+net_admin \
    --no-new-privs -- .venv/bin/netpresence --config config.yaml --log-level DEBUG
```

Stop the daemon with `Ctrl+C`: it publishes `offline` to MQTT and closes the database cleanly.

Do not grant capabilities to the Python binary with `setcap`: that would affect every script run
by that interpreter.

---

## 4. Configuration

### 4.1 The config.yaml file

All configuration lives in a single YAML file. It is validated at startup and on any error the
daemon exits immediately (fail-fast) with a message that names the offending key:

- Unknown keys are an error, so typos are caught at startup.
- MAC addresses are accepted with `:` or `-` as the separator and in upper or lower case; they
  are normalized internally to the format `aa:bb:cc:dd:ee:ff`.
- Omitted sections take their default values.
- Write passwords and tokens in quotes. A password made only of digits and written without
  quotes is a number for YAML and is rejected; with quotes there is no ambiguity.

Always validate after editing:

```bash
netpresence --config config.yaml --check-config
```

The summary shows the interface, the subnet, whether gateway protection is active, the MQTT
broker, the number of devices per role, the protected static IPs, the sweep, Telegram, DNS
correlation and the database path. It never shows passwords or tokens.

### 4.2 network section

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `network.interface` | text | `eth0` | Interface used for capture and probing. List interfaces with `ip -br link`. |
| `network.subnet` | IPv4 network (CIDR) | `192.168.1.0/24` | Local subnet covered by the soft sweep and watched for IP conflicts (section 7.2). It is normalized: `192.168.1.7/24` becomes `192.168.1.0/24`. |
| `network.gateway_ip` | IPv4 | `192.168.1.1` | Router IP. Find it with `ip route show default`. |
| `network.gateway_mac` | MAC | not set | The router's real MAC. Protects `gateway_ip` as a static IP against ARP spoofing, anchors IPv6 `ROGUE_RA` and `ROGUE_DHCP` rules, keeps the router from showing up as an intruder and counts it as `infra` in the metrics. |
| `network.ipv6_enabled` | boolean | `true` | Enables Dual-Stack IPv6 passive presence (NDP/DHCPv6/mDNS-AAAA), link-local `fe80::` probing in `GRACE`, and IPv6 `ROGUE_RA` / NDP spoofing detection. Automatically expands the default IPv4 BPF filter to include ICMPv6 types 133-136 and DHCPv6. |
| `network.bpf_filter` | text | `arp or (udp and (port 67 or port 68 or port 5353))` | Capture BPF filter. When left at this default and `network.ipv6_enabled` is `true`, ICMPv6 NDP/RA and DHCPv6 are added automatically. |

To obtain `gateway_mac` reliably:

```bash
ping -c 2 192.168.1.1
ip neigh show 192.168.1.1
```

The MAC follows `lladdr`. Make sure no other IP has that same MAC in `ip neigh show`: if one does,
the ARP table might be poisoned, and you should verify the MAC on the router's label or in its
admin panel.

### 4.3 presence section

| Key | Type | Default | Range | Description |
| :--- | :--- | :--- | :--- | :--- |
| `presence.inactivity_threshold_sec` | integer | `60` | greater than 0 | Seconds without traffic after which a device moves from `HOME` to `GRACE`. |
| `presence.probe_interval_sec` | integer | `20` | greater than 0 | Interval between probes to a device in `GRACE`. Must be lower than both grace periods. |
| `presence.default_grace_period_sec` | integer | `240` | greater than 0 | Default grace for `person`, `infra` and unknown devices. |
| `presence.iot_grace_period_sec` | integer | `90` | greater than 0 | Default grace for `iot`. |
| `presence.sweep_enabled` | boolean | `true` | | Enables the soft ARP sweep of `network.subnet`. |
| `presence.sweep_interval_sec` | integer | `600` | 60 to 86400 | Seconds between sweeps. One sweep always runs at startup. |
| `presence.sweep_rate_pps` | integer | `10` | 1 to 100 | ARP requests per second during the sweep. |

With the sweep enabled, `network.subnet` may contain at most 1024 hosts (a `/22`). For larger
networks, use a smaller subnet or `presence.sweep_enabled: false`.

### 4.4 storage section

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `storage.db_path` | path | `data/netpresence.db` | SQLite database. Relative paths start at the working directory: `/app` in Docker and `/opt/netpresence-sentinel` with systemd. |
| `storage.retention_days` | integer | `30` | Days of `events_log` history to keep. Devices listed in `devices` and baselines never expire. |
| `storage.untrusted_retention_days` | integer | `7` | Days without activity after which an `untrusted` device is forgotten. If it shows up later, it raises `NEW_DEVICE` again. To keep them longer, raise the value (for example, `365`). |

### 4.5 mqtt section

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `mqtt.host` | text | `localhost` | Broker address. |
| `mqtt.port` | integer | `1883` | Broker port (1 to 65535). |
| `mqtt.username` | text | not set | Broker user, if it requires authentication. |
| `mqtt.password` | text | not set | Broker password. |
| `mqtt.tls_enabled` | boolean | `false` | Enables TLS to the broker (also change `mqtt.port`, usually to `8883`). |
| `mqtt.ca_cert` | path | not set | PEM certificate of the broker's CA (a private CA created with `openssl` or `step-ca`). If omitted, the system CAs are used. |
| `mqtt.tls_insecure` | boolean | `false` | Disables hostname matching against the broker certificate while keeping CA verification. Use only for testing. |
| `mqtt.base_topic` | text | `netpresence` | Prefix of all the daemon's own topics. `+` and `#` are not allowed. |
| `mqtt.discovery_prefix` | text | `homeassistant` | Auto-Discovery prefix; must match Home Assistant's. |
| `mqtt.client_id` | text | `netpresence-sentinel` | Client identifier. Must be unique on the broker. |
| `mqtt.keepalive_sec` | integer | `60` | MQTT keepalive (5 to 3600). The broker publishes the LWT if it hears nothing for 1.5 times this value. |
| `mqtt.reconnect_initial_sec` | decimal | `1.0` | Initial wait before reconnecting after losing the broker. |
| `mqtt.reconnect_max_sec` | decimal | `60.0` | Maximum wait between retries. Must be greater than or equal to the initial wait. |
| `mqtt.commands_enabled` | boolean | `true` | Exposes interactive Home Assistant `button` entities over MQTT (clear alert, subnet sweep, config reload, and per-IoT baseline reset). Set to `false` for strictly publish-only MQTT. |

The reconnection wait doubles after each failed attempt until it reaches
`mqtt.reconnect_max_sec`.

If the broker runs on another machine on the LAN, plain MQTT on port `1883` sends the MQTT password
and presence states in clear text across the network. In Mosquitto you can enable a TLS listener on
port `8883` (`cafile`, `certfile` and `keyfile`) using a private CA created with `openssl` or
`step-ca`, then set `mqtt.tls_enabled: true`, `mqtt.port: 8883` and `mqtt.ca_cert` (in Docker,
mount the PEM read-only, for example `../ca.crt:/app/ca.crt:ro`). Include the broker IP or DNS name
in the certificate's `subjectAltName` so that `mqtt.tls_insecure` can stay `false`. See section 8.7 for the step-by-step setup.

### 4.6 telegram section

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `telegram.enabled` | boolean | `false` | Enables Telegram alerts. |
| `telegram.bot_token` | text | empty | Bot token. Required when `telegram.enabled` is `true`. |
| `telegram.chat_id` | text or number | empty | Destination chat, with or without quotes (a group's is negative). Required when `telegram.enabled` is `true`. |
| `telegram.notify_event_types` | list | `[]` | Alert types that are also sent, whatever their severity. `CRITICAL` alerts are always sent. |

Valid values for `telegram.notify_event_types`: `NEW_DEVICE`, `IP_SPOOF`, `ARP_MAC_MISMATCH`,
`IOT_OFFLINE`, `PORT_DRIFT`, `ARP_STORM`, `DNS_ANOMALY`, `ROGUE_DHCP` and `ROGUE_RA`. Duplicates
are removed and a misspelled name prevents startup. See section 9.

### 4.7 security section

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `security.detect_unknown_macs` | boolean | `true` | Raises `NEW_DEVICE` the first time an unknown MAC appears. |
| `security.port_drift_enabled` | boolean | `true` | Enables the periodic port audit of `iot` devices. |
| `security.port_drift_interval_hours` | integer | `24` | Hours between audits of each device. |
| `security.iot_offline_alerts` | boolean | `true` | Raises `IOT_OFFLINE` when an `iot` device goes `offline`. |
| `security.alert_hold_sec` | integer | `300` | Seconds the problem sensor stays `ON` after the last alert (5 to 86400). |
| `security.monitored_iot_ports` | list of integers | `[22, 23, 80, 443, 554, 6668, 8080]` | TCP ports audited on `iot` devices. |
| `security.arp_proxy_macs` | list of MACs | `[]` | MACs allowed to speak on behalf of other machines: repeaters that rewrite frames, proxy ARP, or machines with two interfaces on the same network. They raise neither `ARP_MAC_MISMATCH` nor `IP_SPOOF`. |
| `security.authorized_dhcp_servers` | list of MAC/IP | `[]` | Additional DHCP servers allowed to emit DHCP replies besides `network.gateway_ip` / `network.gateway_mac` (for example Pi-hole or AdGuard DHCP). Any other DHCP server raises `ROGUE_DHCP` (`CRITICAL`). |
| `security.authorized_ra_routers` | list of MACs | `[]` | Additional router MACs authorized to emit IPv6 Router Advertisements besides `network.gateway_mac`. Any unauthorized RA raises `ROGUE_RA` (`CRITICAL`). |

### 4.8 dns section

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `dns.enabled` | boolean | `false` | Enables DNS correlation. |
| `dns.provider` | text | `adguard` | `adguard`, `pihole` (Pi-hole v6) or `pihole_v5`. |
| `dns.base_url` | URL | `http://192.168.1.2:3000` | DNS server address, with `http://` or `https://` and no trailing slash. |
| `dns.username` | text | not set | AdGuard Home user. Pi-hole does not use it. |
| `dns.password` | text | not set | AdGuard Home password, Pi-hole v6 password or app password, or Pi-hole v5 API token. |
| `dns.poll_interval_sec` | integer | `60` | Seconds between reads of the DNS query log (5 to 3600). |
| `dns.query_limit` | integer | `200` | Queries read on each poll (10 to 2000). |
| `dns.learning_period_hours` | decimal | `24.0` | Hours spent learning each device's usual domains. |
| `dns.ignored_suffixes` | list | `.local`, `.lan`, `.home.arpa`, `.in-addr.arpa`, `.ip6.arpa` | Suffixes that are never analyzed. |
| `dns.suspicious_suffixes` | list | `.onion`, `.bit`, `.duckdns.org`, `.ngrok-free.app`, `.trycloudflare.com` | Suffixes considered suspicious. |

Suffixes are normalized to lower case with a leading dot: `DuckDNS.org` becomes `.duckdns.org`.

### 4.9 devices section

Each item of the `devices` list describes a known device:

| Key | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `devices[].mac` | MAC | Yes | The MAC the device uses on this network. Unique in the list. |
| `devices[].slug` | text | Yes | Stable identifier: lower-case letters, digits and `_`. Unique in the list. |
| `devices[].name` | text | Yes | Name shown in Home Assistant. |
| `devices[].role` | text | No (default `person`) | `person`, `iot` or `infra` (section 5.1). |
| `devices[].grace_period_sec` | integer | No | Device-specific grace period; overrides the role's. |
| `devices[].static_ip` | IPv4 | No | The device's static IP, inside `network.subnet` and not repeated. If another MAC claims it, `IP_SPOOF` is raised with `CRITICAL` severity. |
| `devices[].static_ipv6` | IPv6 | No | Optional static IPv6 protected against NDP spoofing (`IP_SPOOF` with `CRITICAL` severity). Unique across `devices`. |
| `devices[].expected_ports` | list of integers | No | Optional strict open-port policy for an `iot` device (overrides automatic port baseline learning). Any open port outside this list raises `CRITICAL` `PORT_DRIFT` and is not auto-learned. |
| `devices[].allowed_domains` | list of patterns | No | Optional strict DNS allowlist for an `iot` device (`pool.ntp.org` or wildcard `*.vendor.com`, overrides learning window). Any query outside this list raises `CRITICAL` `DNS_ANOMALY` and is not auto-learned. |

### 4.10 Complete example

```yaml
network:
  interface: "wlan0"
  subnet: "192.168.1.0/24"
  gateway_ip: "192.168.1.1"
  gateway_mac: "aa:bb:cc:00:00:01"

presence:
  inactivity_threshold_sec: 60
  probe_interval_sec: 20
  default_grace_period_sec: 240
  iot_grace_period_sec: 90
  sweep_enabled: true
  sweep_interval_sec: 600
  sweep_rate_pps: 10

storage:
  db_path: "data/netpresence.db"
  retention_days: 30
  untrusted_retention_days: 7

mqtt:
  host: "192.168.1.10"
  port: 1883
  username: "netpresence"
  password: "a-long-password"
  base_topic: "netpresence"
  discovery_prefix: "homeassistant"

telegram:
  enabled: true
  bot_token: "123456789:AA..."
  chat_id: "123456789"
  notify_event_types: ["NEW_DEVICE"]

security:
  detect_unknown_macs: true
  port_drift_enabled: true
  port_drift_interval_hours: 24
  iot_offline_alerts: true
  alert_hold_sec: 300
  monitored_iot_ports: [22, 23, 80, 443, 554, 6668, 8080]
  arp_proxy_macs: ["9c:53:22:00:00:30"]

dns:
  enabled: false

devices:
  - mac: "b8:27:eb:00:00:05"
    slug: "mqtt_broker"
    name: "MQTT server"
    role: "infra"
    static_ip: "192.168.1.10"

  - mac: "4a:cd:b5:00:00:10"
    slug: "phone_ana"
    name: "Phone Ana"
    role: "person"
    grace_period_sec: 300

  - mac: "38:2c:e5:00:00:20"
    slug: "smart_switch"
    name: "Living room switch"
    role: "iot"

  - mac: "9c:53:22:00:00:30"
    slug: "wifi_repeater"
    name: "Wi-Fi repeater"
    role: "infra"
```

### 4.11 notifications section

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `notifications.quiet_hours` | text | not set | Optional 24-hour window (`HH:MM-HH:MM`, for example `23:00-07:00`) that mutes `INFO` and `WARNING` deliveries on Telegram and webhooks. `CRITICAL` alerts always bypass quiet hours. |
| `notifications.timezone` | text | host local | Optional IANA timezone name (for example `America/New_York` or `Europe/Madrid`) used to evaluate `notifications.quiet_hours`. |
| `notifications.burst_digest_threshold` | integer | `3` | When more than this many `NEW_DEVICE` alerts arrive within `notifications.burst_window_sec`, external channels receive a single digest summary instead of individual messages. Set `0` to disable coalescing. |
| `notifications.burst_window_sec` | decimal | `10.0` | Coalescing window in seconds for `NEW_DEVICE` burst digests (0 to 300). |
| `notifications.webhooks` | list | `[]` | Outbound HTTP webhooks alongside Telegram. Each item defines `name`, `provider` (`ntfy`, `discord`, `slack` or `generic`), `url`, optional `token`, and optional `notify_event_types`. |

### 4.12 http section

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `http.enabled` | boolean | `false` | Enables the optional local observability HTTP server (`/healthz`, `/metrics` Prometheus, `/api/*` JSON and embedded offline mini-dashboard at `/`). |
| `http.host` | text | `127.0.0.1` | Bind address for the HTTP server. Binding outside loopback requires a non-empty `http.auth_token`. |
| `http.port` | integer | `8787` | Listening TCP port (1 to 65535). |
| `http.auth_token` | text | empty | Bearer token required for `POST` actions and for all endpoints when `http.host` is not loopback. Never logged. |

---

## 5. Registering devices

### 5.1 Roles

| Role | Purpose | Home Assistant entity | Own alerts |
| :--- | :--- | :--- | :--- |
| `person` | Phones that tell whether someone is at home | `device_tracker` with `home` and `not_home` | None |
| `iot` | Smart devices that should always be connected | Connectivity `binary_sensor` (`online` or `offline`) | `IOT_OFFLINE`, `PORT_DRIFT`, `DNS_ANOMALY` |
| `infra` | Known machines that must not raise alerts: repeaters, servers, tablets that never leave home, other people's phones | Connectivity `binary_sensor` | None |
| `untrusted` | Assigned automatically to every MAC not listed in `devices` | None | `NEW_DEVICE` the first time, and again if it reappears after being forgotten |

Practical criteria:

- Use `person` only for phones their owner carries around. A tablet that stays at home would make
  Home Assistant believe someone is always in.
- Use `iot` for anything you want to know about when it drops off: plugs, Wi-Fi bulbs, cameras,
  speakers, TVs.
- Use `infra` for everything known that you do not want to monitor: that way it never shows up as
  an intruder.

### 5.2 Finding the right MAC

The MAC that matters is **the one the device uses on your network**, which is not always the
factory one.

**Random (private) MAC.** Android, iOS, Windows and macOS use by default a different random MAC
for each Wi-Fi network. You can recognize it because the second character is `2`, `6`, `a` or `e`
(for example `4a:...` or `fa:...`). With the default option that MAC is stable for each network,
so it works for presence.

- **Android:** Settings, Wi-Fi (or Network and internet), gear icon next to your network, "MAC
  address". Keep "Use randomized MAC" (per network). Avoid the "non-persistent randomized MAC",
  which changes on every connection.
- **iPhone and iPad:** Settings, Wi-Fi, info button next to your network, "Wi-Fi Address". Under
  "Private Wi-Fi Address" choose "Fixed". With "Rotating" the MAC changes periodically and
  presence stops working.
- **Do not use** the MAC shown under "About phone": it is usually the factory MAC, which the phone
  does not use on your network if the private address is enabled.

**Other ways to find MAC addresses:**

- The router's DHCP client list usually shows name, IP and MAC.
- The daemon itself: every unknown machine raises a `NEW_DEVICE` alert with its MAC, IP, vendor and
  host name if it announces one. You can also query the database (section 11.3).
- For a specific device with a known IP: `ping -c 2 <ip>` and then `ip neigh show <ip>`.

**Repeaters with MAC translation.** Some Wi-Fi repeaters in "universal extender" mode replace the
MAC of clients connected through them with one derived from the repeater's MAC. If a device
changes MAC depending on where in the house it is, that is the reason. Mesh systems and access
points in AP or WDS mode keep the original MAC. If a repeater raises `ARP_MAC_MISMATCH` or
`IP_SPOOF` alerts, add the MAC shown in the alert to `security.arp_proxy_macs`.

### 5.3 Slugs and names

- The `slug` builds the Home Assistant unique identifiers (`netpresence_tracker_<slug>` or
  `netpresence_iot_<slug>`) and the MQTT topics. **Changing it creates a new entity** in Home
  Assistant: the previous one is removed when the daemon restarts with the change (section 5.6),
  and its history does not carry over to the new one.
- The `name` is the display name and also the basis of the `entity_id` (section 8.2). You can
  change it at any time: Home Assistant updates the display name but keeps the `entity_id` it
  generated the first time.
- If you replace a phone and keep the `slug` with the new MAC, the Home Assistant entity is kept
  and the old MAC automatically becomes `untrusted`.

### 5.4 Per-device grace period

`devices[].grace_period_sec` overrides the role's grace period. Use it for:

- Phones that sleep deeply: 300 seconds or more.
- IoT devices that save power and answer intermittently (some Tuya plugs, Google speakers): 300
  seconds avoid false `IOT_OFFLINE` alerts.

### 5.5 Devices that cannot be tracked

- **Thread, Zigbee, Z-Wave and Bluetooth:** they talk to their hub over radio and have no MAC on
  your IP network. A Matter bulb over Thread does not show up; a Matter bulb over Wi-Fi does.
- **Devices on another VLAN or behind another router** (double NAT): their ARP packets never reach
  the daemon.
- **Machines that are switched off or unpowered:** they disappear from the network. An `iot`
  device whose power is cut by a wall switch raises `IOT_OFFLINE`; if that is normal, register it
  as `infra`.

### 5.6 Retiring or replacing a device

Remove it from `devices` and restart. At startup, every registered MAC that is no longer in
`config.yaml` becomes `untrusted` and the daemon retires its Home Assistant entity: it deletes
from the broker the discovery configuration and the last state the entity left retained, and
Home Assistant removes it from its registry. The same happens to the old entity when you change
a device's `slug` or `role`; for example, an `infra` device that becomes a `person` swaps its
`binary_sensor` for a `device_tracker`.

The daemon only retires entities that declare its own virtual device (NetPresence Sentinel);
entities from other MQTT integrations sharing the same prefix are left alone. Each retirement
leaves a line in the log:

```text
Orphan entity removed from Home Assistant (homeassistant/binary_sensor/netpresence_<slug>/config)
Orphan retained state cleared from broker (netpresence/iot/<slug>/state)
```

---

## 6. Presence detection

### 6.1 Information sources

| Source | What it provides |
| :--- | :--- |
| ARP | Any IPv4 device that talks on the network sends or answers ARP. It is the main IPv4 source. |
| ICMPv6 NDP / RA (`ndp`) | IPv6 Neighbor Solicitations/Advertisements (including DAD probes) and Router Advertisements, capturing global and link-local (`fe80::`) addresses. |
| DHCP / DHCPv6 (`dhcp`, `dhcp6`) | Immediate arrival on join, hostnames (including DHCPv6 Client FQDN), and passive OS fingerprinting (DHCPv4 Option 60 / Option 55). |
| mDNS | Phones, speakers, printers, and TVs announce hostnames, AAAA IPv6 records, services, and hardware models (`TXT` / `PTR` / `SRV`). |
| Probe (`probe`) | Answers to dual-stack `GRACE` probes and to the soft ARP sweep. |

The daemon ignores packets sent from its own interface, so it never detects itself.

### 6.2 State machine

| Transition | When it happens | What Home Assistant sees |
| :--- | :--- | :--- |
| `AWAY` -> `HOME` | On any packet from the device | `home` or `online` immediately |
| `HOME` -> `GRACE` | After `inactivity_threshold_sec` without traffic | Nothing: still `home` or `online` |
| `GRACE` -> `HOME` | The device answers a probe or sends traffic | Nothing: it never stopped being `home` |
| `GRACE` -> `AWAY` | The grace period expires without an answer | `not_home` or `offline` |

The grace period starts when the device enters `GRACE`. Therefore the departure is reported
`inactivity_threshold_sec + grace period` after the last packet:

| Role | Defaults | Departure reported after the last packet |
| :--- | :--- | :--- |
| `person` | 60 + 240 s | about 5 minutes |
| `iot` | 60 + 90 s | about 2.5 minutes |
| `person` with `grace_period_sec: 300` | 60 + 300 s | about 6 minutes |

Arrival, on the other hand, is almost instant: the phone requests an IP over DHCP when it joins
the Wi-Fi.

### 6.3 Probing in GRACE

While a device is in `GRACE`, it receives targeted probes every `probe_interval_sec`:

1. If an IPv4 address is known: a UDP packet to port 5353 (an mDNS query) that wakes up the Wi-Fi
   interface of many sleeping phones, followed by a unicast ARP request addressed to its MAC.
2. If `network.ipv6_enabled: true` and the IPv4 probe does not answer (or the device is IPv6-only)
   and a link-local address (`fe80::`) is known: a unicast ICMPv6 Neighbor Solicitation addressed
   to its MAC.

If either probe answers with the matching MAC, the device returns to `HOME` without Home Assistant
seeing any change. This prevents false `not_home` states for phones with the screen off.

### 6.4 Soft sweep

At startup and then every `sweep_interval_sec`, the daemon sends an ARP request to every address
in `network.subnet`, at most `sweep_rate_pps` per second. A `/24` with the defaults takes about 26
seconds. The sweep:

- Discovers silent machines (static IP, no DHCP or mDNS).
- Feeds unknown device detection.
- Can be disabled with `presence.sweep_enabled: false` if your network does not tolerate sweeps.

### 6.5 Restarts and power cuts

Each device's state is stored in SQLite: every transition immediately, and the time of last
activity at most once every 30 seconds per device. At startup:

- Devices that were `HOME` but have not been seen for more than `inactivity_threshold_sec` move to
  `GRACE` with a fresh grace period, instead of being declared away all at once.
- Devices that were in `GRACE` also get a fresh grace period.
- Devices that were `AWAY` stay `AWAY` until they send traffic.

As a result, rebooting the host or a power cut does not cause false departure notifications.

### 6.6 Fine-tuning

| Symptom | Adjustment |
| :--- | :--- |
| A phone shows `not_home` while at home | Raise its `grace_period_sec` (300 to 600). Check that its private MAC is not rotating. |
| Departure takes too long to be reported | Lower `inactivity_threshold_sec` or the grace period, at the cost of more false `not_home` states. |
| An IoT device flips between `online` and `offline` | Raise its `grace_period_sec` or register it as `infra`. |
| The sweep generates too much traffic | Lower `sweep_rate_pps` or raise `sweep_interval_sec`. |

---

## 7. Security and alerts

### 7.1 Alert types

| Type | Severity | When it is raised | `details` fields |
| :--- | :--- | :--- | :--- |
| `NEW_DEVICE` | `WARNING` | A MAC that is neither in `devices` nor in the database appears for the first time | `is_randomized_mac`, `vendor`, `source`, `hostname`, plus optional `device_model`, `os_hint`, `mdns_services` |
| `IP_SPOOF` | `CRITICAL` or `WARNING` | An ARP or ICMPv6 NDP packet claims another machine's IPv4 or IPv6: a static IP / gateway `fe80::` (`CRITICAL`) or an active dynamic owner within 60 seconds (`WARNING`) | `owner`, `expected_mac`, `spoofed_mac`, `reason`, `is_gratuitous_arp`, optional `protocol` (`ndp`) |
| `ARP_MAC_MISMATCH` | `WARNING` | The MAC declared inside an ARP or NDP packet differs from the Ethernet frame source MAC | `protocol` (`arp` or `ndp`), `arp_mac`, `frame_mac`, `frame_vendor`, `is_gratuitous_arp` |
| `ROGUE_DHCP` | `CRITICAL` | An unauthorized DHCPv4 or DHCPv6 server replies (`BOOTREPLY` / `Advertise` / `Reply`) on the LAN | `protocol`, `server_mac`, `server_ip`, `offered_ip`, `vendor` |
| `ROGUE_RA` | `CRITICAL` | An unauthorized host emits an ICMPv6 Router Advertisement (type 134) | `router_mac`, `advertised_mac`, `vendor`, `ipv6_link_local`, `ipv6` |
| `ARP_STORM` | `WARNING` | A single MAC sends 100 or more ARP packets within 10 seconds | `packet_count`, `window_sec` |
| `PORT_DRIFT` | `WARNING` or `CRITICAL` | The audit finds a newly opened port (`WARNING`), or a port outside strict `devices[].expected_ports` (`CRITICAL`, `reason: policy_violation`) | `new_ports`, `open_ports`, `baseline_ports` or `expected_ports`, optional `reason` |
| `IOT_OFFLINE` | `WARNING` | An `iot` device exhausts its grace period and goes `offline` | `slug`, `last_seen`, `offline_after_sec`, `grace_period_sec` |
| `DNS_ANOMALY` | `CRITICAL` or `WARNING` | Suspicious DNS query or strict `devices[].allowed_domains` violation (`CRITICAL`), or new domain after learning (`WARNING`) | `slug`, `domain`, `query_type`, `blocked_by_resolver`, `reason` |

Every alert also carries the MAC, the IP and the time.

### 7.2 Rule details

**NEW_DEVICE.** Raised only once per MAC: the device is stored as `untrusted` in the database and
does not alert again, even after the daemon restarts. The exception is a MAC with no activity for
`storage.untrusted_retention_days` days (7 by default): the daemon forgets it and alerts again if
it reappears. The gateway in `network.gateway_mac` is never forgotten. The `vendor` field comes,
offline, from the vendor (OUI) database bundled with Scapy; it is `null` for random MACs and
recent vendors. `is_randomized_mac: true` usually indicates a phone or a laptop; `false`, hardware
with a factory MAC (common in IoT). Disable it with `security.detect_unknown_macs: false`.

On the **first startup** every machine on the network that is not in `devices` raises
`NEW_DEVICE`. Register your devices beforehand to avoid that burst.

**IP_SPOOF.** A machine that announces another machine's IP over ARP may be intercepting its
traffic (ARP spoofing). The daemon keeps a table with the MAC that uses each IP and tells two
cases apart in the `reason` field:

- `static_ip` (`CRITICAL`): the IP is declared as static. That covers the router's, if you set
  `network.gateway_mac`, and the one of every device with `static_ip`. It always alerts, no matter
  how long the owner has been silent, and is sent through Telegram when Telegram is enabled. A false
  positive almost always means that the configured MAC is wrong or that you replaced the machine.
- `live_conflict` (`WARNING`): the IP is not declared, but its owner was active less than 60 seconds
  ago. It is an address conflict or an impersonation. After that time it is taken as a normal DHCP
  reassignment and the IP changes owner without an alert. `expected_mac` is whoever used the IP
  before, which is not always the legitimate machine.

Declare `static_ip` on the machines most worth impersonating: the MQTT broker, Home Assistant, the
DNS server and the NAS. Reserve their IP on the router first so that it does not change. The IP of
the machine running Sentinel is protected on its own as `live_conflict`, with `owner: sentinel`.

Legitimate causes of `live_conflict`: a phone moving from the router to a repeater that translates
MACs, a machine connected over cable and Wi-Fi at the same time, or an Apple TV or HomePod answering
for a sleeping Mac. Add those MACs to `security.arp_proxy_macs`. Do not include any MAC you do not
control: an allowed MAC can claim any IP without an alert, including the router's.

**ARP_MAC_MISMATCH.** Every ARP packet carries the sender's MAC twice: on the Ethernet frame and
inside the message. A normal machine writes the same one in both places. When they differ, usually
someone crafted the packet with a tool, or a repeater rewrites its clients' frames. `frame_mac` is
the MAC that sent the frame: if it is your repeater's, add it to `security.arp_proxy_macs`.

**Scope of ARP detection.** On a switched network the daemon only sees broadcast ARP and ARP
addressed to its own machine. It detects attacks that use broadcast and attacks aimed at itself,
such as sitting between Sentinel and the broker. It does not see a forged ARP sent only to another
machine, for example one sent to Home Assistant to impersonate a camera.

**ARP_STORM.** A burst of ARP from a single MAC is usually a network scan (for example an
inventory app or a compromised machine) or a faulty device. Only passively captured ARP counts.

**PORT_DRIFT.** Every `port_drift_interval_hours`, the daemon attempts a TCP connection to each
port in `monitored_iot_ports` on the `iot` devices that are `HOME`, with a one-second timeout per
port and a 50-millisecond pause between ports. When `devices[].expected_ports` is omitted, the
first audit builds a cumulative baseline silently and each newly discovered open port raises a
`WARNING` once. When `devices[].expected_ports` is explicitly set (including `[]` to require zero
open ports), strict policy mode applies immediately without auto-learning: any open port outside
the declared list raises a `CRITICAL` `PORT_DRIFT` with `reason: policy_violation` on every audit
until closed. Ports that close do not raise alerts, and devices in `GRACE` are skipped.

**ROGUE_DHCP and ROGUE_RA.** When a DHCPv4 (`BOOTREPLY`) or DHCPv6 (`Advertise`/`Reply`) server
message arrives from a host not matching `network.gateway_mac` / `network.gateway_ip` or
`security.authorized_dhcp_servers`, Sentinel emits `ROGUE_DHCP` (`CRITICAL`). Likewise, any IPv6
Router Advertisement (ICMPv6 type 134) from a MAC outside `network.gateway_mac` and
`security.authorized_ra_routers` emits `ROGUE_RA` (`CRITICAL`). The gateway's observed link-local
IPv6 (`fe80::`) is automatically locked as a static address alongside any `devices[].static_ipv6`.

A new port may come from a legitimate firmware update or from a compromise (for example Telnet
on port 23). Always check the context.

**IOT_OFFLINE.** Only for the `iot` role. `offline_after_sec` says how long it has been since the
last packet. Disable it with `security.iot_offline_alerts: false`.

**DNS_ANOMALY.** See section 10.

### 7.3 Repeat suppression

`IP_SPOOF`, `ARP_MAC_MISMATCH`, `ARP_STORM` and `DNS_ANOMALY` do not repeat within 60 seconds, so a
continuous attack does not flood Home Assistant or Telegram. `ARP_STORM` is grouped by MAC,
`IP_SPOOF` by MAC and claimed IP, `ARP_MAC_MISMATCH` by the frame's MAC and `DNS_ANOMALY` by MAC and
domain.

### 7.4 Problem sensor in Home Assistant

Every alert turns on the "Security Alert" entity (a `binary_sensor` with class `problem`):

- It switches to `ON` with each alert and its attributes hold `severity`, `event_type`, `mac`,
  `ip`, `timestamp` and `details` of the latest one.
- It returns to `OFF` on its own after `security.alert_hold_sec` seconds without new alerts.
- If a new alert arrives while it is `ON`, the daemon publishes `OFF` and immediately `ON`. This
  way, automations triggered by `to: "on"` also run for back-to-back alerts.

### 7.5 History

Every alert and every state change is stored in the SQLite `events_log` table for
`storage.retention_days` days. See section 11.3 to read them.

---

## 8. Home Assistant integration

### 8.1 Preparation

1. Install an MQTT broker. The simplest option is the official "Mosquitto broker" add-on.
2. Add the MQTT integration in Home Assistant (Settings, Devices and services). Discovery is
   enabled by default with the `homeassistant` prefix.
3. Create a user for NetPresence Sentinel on the broker and write its details in the `mqtt`
   section of `config.yaml`.

When the daemon starts, the **NetPresence Sentinel** device appears in Home Assistant with all
its entities.

### 8.2 Entities

| Entity | Type | Unique identifier | State |
| :--- | :--- | :--- | :--- |
| One per `person` | `device_tracker` | `netpresence_tracker_<slug>` | `home` or `not_home`, with JSON attributes (`mac`, `ip`, `ipv6`, `vendor`, `hostname`, `model`, `os_hint`, `services`) |
| One per `iot` and `infra` | `binary_sensor` (connectivity) | `netpresence_iot_<slug>` | on (`online`) or off (`offline`), with JSON attributes |
| Security Alert | `binary_sensor` (problem) | `netpresence_security_alert` | `ON` or `OFF`, with the details as attributes |
| Online Devices | `sensor` (measurement) | `netpresence_online_devices` | Number of online devices, with the breakdown as attributes |
| Unknown Devices | `sensor` (measurement) | `netpresence_unknown_devices` | Number of online `untrusted` hosts, with up to 10 recent entries as attributes |
| Action buttons (when `mqtt.commands_enabled: true`) | `button` | `netpresence_btn_clear_alert`, `netpresence_btn_sweep`, `netpresence_btn_reload`, `netpresence_btn_reset_<slug>` | Live (`retain=false`) triggers for clearing alerts, running sweeps, reloading config, and resetting IoT baselines |

All entities belong to a single Home Assistant device named "NetPresence Sentinel". Home
Assistant builds each `entity_id` by joining that device's name and the entity's name, which for
the machines in `devices` is their `name` (not their `slug`):

| Entity | Generated `entity_id` |
| :--- | :--- |
| `person` with `name: "Phone Ana"` | `device_tracker.netpresence_sentinel_phone_ana` |
| `iot` with `name: "Living room switch"` | `binary_sensor.netpresence_sentinel_living_room_switch` |
| Security Alert | `binary_sensor.netpresence_sentinel_security_alert` |
| Online Devices | `sensor.netpresence_sentinel_online_devices` |
| Unknown Devices | `sensor.netpresence_sentinel_unknown_devices` |

The `entity_id` is fixed the first time the entity appears. Check or change it in Settings,
Devices and services, MQTT, NetPresence Sentinel.

The "Online Devices" sensor counts devices in `HOME` or `GRACE` and exposes `online_total`,
`persons_home`, `iot_online`, `infra_online` and `untrusted_online` as attributes. Per-device
attributes (`netpresence/device/<slug>/attrs`) are published only when state or metadata actually
change, keeping the Home Assistant recorder clean.

### 8.3 MQTT topics

With `base_topic: netpresence`:

| Topic | Content | Retained |
| :--- | :--- | :--- |
| `netpresence/status` | `online` or `offline` (availability and LWT) | Yes |
| `netpresence/presence/<slug>` | `home` or `not_home` | Yes |
| `netpresence/iot/<slug>/state` | `online` or `offline` (roles `iot` and `infra`) | Yes |
| `netpresence/device/<slug>/attrs` | Deduplicated JSON metadata (IP, IPv6, vendor, model, OS, mDNS services) | Yes |
| `netpresence/security/alert/state` | `ON` or `OFF` | Yes |
| `netpresence/security/alert/attrs` | JSON with the latest alert | Yes |
| `netpresence/metrics/summary` | JSON with the online device breakdown | Yes |
| `netpresence/metrics/unknown` | JSON with online `untrusted` count and up to 10 recent entries | Yes |
| `netpresence/cmd/clear_alert` | Live `PRESS` command to clear the security alert sensor | No |
| `netpresence/cmd/sweep` | Live `PRESS` command to run a soft subnet ARP sweep | No |
| `netpresence/cmd/reload` | Live `PRESS` command to hot-reload `config.yaml` | No |
| `netpresence/cmd/iot/<slug>/reset_baseline` | Live `PRESS` command to clear port and DNS baselines for an IoT device | No |

To watch the traffic live:

```bash
mosquitto_sub -h <broker> -u <user> -P <password> -t 'netpresence/#' -v
```

### 8.4 Availability

- On connecting, the daemon publishes `online` to `netpresence/status` and every entity becomes
  available.
- On a clean shutdown it publishes `offline` immediately.
- If the process dies abruptly (`kill -9`, a crash), the operating system closes its connection
  and the broker publishes `offline` through the LWT immediately.
- If the connection disappears without being closed (the network drops, or the daemon's host
  loses power while the broker runs elsewhere), the broker publishes the LWT after 1.5 times
  `keepalive_sec` without hearing from it (90 seconds by default).
- If the connection to the broker is lost, the daemon retries with increasing waits. Meanwhile it
  keeps at most 1000 pending messages, dropping the oldest, and republishes the full state when
  it reconnects.
- When Home Assistant restarts, the daemon detects its birth message (`homeassistant/status` with
  value `online`) and publishes discovery and states again.

### 8.5 Using the device_tracker with people

In Settings, People, open your person and add your phone's `device_tracker` under "Track device".
The person will be at home whenever the phone is connected to the Wi-Fi. You can combine it with
the Home Assistant companion app to also get the location away from home.

### 8.6 Automation examples

The examples use the `entity_id` values generated by the configuration in section 4.10; replace
them with the ones in your installation.

**Notify on any security alert:**

```yaml
alias: "NetPresence: security alert"
triggers:
  - trigger: state
    entity_id: binary_sensor.netpresence_sentinel_security_alert
    to: "on"
actions:
  - action: notify.notify
    data:
      title: "Security alert: {{ state_attr(trigger.entity_id, 'event_type') }}"
      message: >-
        Severity {{ state_attr(trigger.entity_id, 'severity') }}.
        MAC {{ state_attr(trigger.entity_id, 'mac') }},
        IP {{ state_attr(trigger.entity_id, 'ip') }}.
mode: queued
```

**Turn off the lights when the last phone leaves home:**

```yaml
alias: "Lights off when leaving"
triggers:
  - trigger: state
    entity_id: device_tracker.netpresence_sentinel_phone_ana
    from: "home"
    to: "not_home"
actions:
  - action: light.turn_off
    target:
      entity_id: all
```

**Warn when an IoT device disconnects:**

```yaml
alias: "Living room switch offline"
triggers:
  - trigger: state
    entity_id: binary_sensor.netpresence_sentinel_living_room_switch
    to: "off"
    for: "00:05:00"
actions:
  - action: notify.notify
    data:
      message: "The living room switch has been offline for 5 minutes."
```

The examples use the syntax of Home Assistant 2024.10 and later. On earlier versions, write
`trigger:` instead of `triggers:`, `platform: state` instead of `trigger: state`, `action:`
instead of `actions:` and, inside each action, `service:` instead of `action:`.

### 8.7 Encrypting MQTT with TLS

If Mosquitto runs on another machine on the LAN, you can create a private CA with `openssl` on the
broker host in three steps. Replace `192.168.1.10` with the broker's real IP address.

**1. Create the private CA:**

```bash
mkdir -p ~/mqtt-ca && chmod 700 ~/mqtt-ca && cd ~/mqtt-ca
openssl req -x509 -new -nodes -newkey rsa:4096 -sha256 -days 3650 \
  -keyout ca.key -out ca.crt -subj "/CN=Home MQTT CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
```

The `basicConstraints` and `keyUsage` extensions ensure the CA also passes the strict X.509
verification enabled in Python 3.13 and later (such as Home Assistant).

**2. Create and sign the broker certificate.** The `subjectAltName` (SAN) is mandatory: without it,
Python rejects the certificate even if the CA is trusted.

```bash
openssl req -new -nodes -newkey rsa:2048 -keyout server.key -out server.csr \
  -subj "/CN=mqtt.local"
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 825 -sha256 \
  -extfile <(printf "subjectAltName=IP:192.168.1.10,DNS:mqtt.local")
```

**3. Configure Mosquitto** in `/etc/mosquitto/conf.d/tls.conf`:

```text
listener 8883
cafile /etc/mosquitto/certs/ca.crt
certfile /etc/mosquitto/certs/server.crt
keyfile /etc/mosquitto/certs/server.key
```

Copy only `ca.crt`, `server.crt` and `server.key` to `/etc/mosquitto/certs/`, set ownership and
permissions, and restart the broker:

```bash
sudo install -d -o mosquitto -g mosquitto -m 750 /etc/mosquitto/certs
sudo cp ca.crt server.crt server.key /etc/mosquitto/certs/
sudo chown -R mosquitto: /etc/mosquitto/certs
sudo chmod 600 /etc/mosquitto/certs/server.key
sudo systemctl restart mosquitto
```

**Test the TLS listener:**

```bash
mosquitto_sub -h 192.168.1.10 -p 8883 --cafile ca.crt -u USER -P PASS -t '#' -v
```

**Key handling and client rollout:**

- `ca.key` is the master signing key: anyone with it can issue trusted certificates for your
  network. Never copy it to git, `/etc/mosquitto/certs/` or Docker. Distribute only `ca.crt` to
  clients (it is public).
- In NetPresence Sentinel, copy `ca.crt`, set `mqtt.tls_enabled: true`, change `mqtt.port` to
  `8883` and point `mqtt.ca_cert` to the file (in Docker, mount it as `../ca.crt:/app/ca.crt:ro`).
- In Home Assistant's MQTT integration, provide the same `ca.crt` and switch the port to `8883`.
- Once all clients connect over `8883`, close port `1883` or bind it to loopback only with
  `listener 1883 127.0.0.1`.

---

## 9. Telegram alerts

### 9.1 Create the bot

1. In Telegram, open a conversation with `@BotFather`.
2. Send `/newbot` and choose a display name and a username ending in `bot`.
3. BotFather replies with the **token** (`123456789:AA...`). Store it as a secret.

### 9.2 Obtain the chat_id

**Private chat:**

1. Open a conversation with your bot and send `/start`. A bot cannot write to you until you have
   written to it.
2. Open `https://api.telegram.org/bot<TOKEN>/getUpdates` in a browser.
3. Look for `"chat":{"id":123456789,...}`: that number is the `chat_id`.

**Group:** add the bot to the group, post a message in it and query `getUpdates` the same way. A
group's `chat_id` is negative (for example `-1001234567890`).

To check the token and the chat before configuring the daemon:

```bash
curl -s "https://api.telegram.org/bot<TOKEN>/sendMessage" \
    -d chat_id=<CHAT_ID> -d text="NetPresence Sentinel test"
```

The response must contain `"ok":true`. This command stays in your shell history; delete it
afterwards, or prefix it with a space if your shell supports that.

### 9.3 Configuration

```yaml
telegram:
  enabled: true
  bot_token: "123456789:AA..."
  chat_id: "123456789"
  notify_event_types: ["NEW_DEVICE"]
```

- `CRITICAL` alerts (`IP_SPOOF` on a static IP and suspicious `DNS_ANOMALY`) are always sent.
- `notify_event_types` adds specific types whatever their severity. With `["NEW_DEVICE"]` you will
  receive a message every time an unknown device joins your network.

### 9.4 Behavior

- Messages include the severity, the type, the MAC, the IP, the time in UTC and the details as
  JSON (vendor, host name, ports or domain, depending on the type).
- Sending happens in the background: a slow or unavailable Telegram never delays detection.
- At most one message per second is sent, Telegram's per-chat limit. If Telegram answers "too
  many requests" (HTTP 429), the daemon waits for the time it indicates, up to 30 seconds, and
  retries.
- A transient error is retried once. If it persists, it is logged and the alert is dropped (it
  remains in Home Assistant and in `events_log`).
- The queue holds 100 pending alerts. On shutdown, the daemon tries to send pending alerts for at
  most 5 seconds.
- The token never appears in the logs, not even in error messages.
- Additional webhook channels (`ntfy`, `discord`, `slack`, `generic` with optional Bearer/HMAC
  signing), `quiet_hours` (suppressing `WARNING`/`INFO` while always passing `CRITICAL`), and
  `NEW_DEVICE` burst digests are configured under `notifications` (section 4.11).

---

## 10. DNS correlation

### 10.1 What it detects

With correlation enabled, the daemon periodically reads the query log of AdGuard Home or Pi-hole
and matches each query, by source IP, with the online `iot` devices:

- **Suspicious query (`CRITICAL`):** a name longer than 120 characters or with a label longer
  than 50 (a sign of DNS tunneling), a suffix from `dns.suspicious_suffixes`, or a high-entropy
  subdomain typical of domain generation algorithms (DGA). The `reason` field is
  `dns_tunneling_length`, `suspicious_suffix` or `high_entropy_subdomain`.
- **New domain (`WARNING`, `reason: new_domain`):** for `dns.learning_period_hours`, counted from
  the first query observed from each device, its usual domains are learned. After that, every
  domain outside that list raises an alert and is added to it, so each new domain alerts only
  once.

Baselines are stored in the `iot_dns_baseline` table and survive restarts.

### 10.2 Essential requirement

IoT devices must use your AdGuard Home or Pi-hole directly as their DNS server, and it must see
their real IPs. Configure the router's DHCP server to hand out the IP of AdGuard or Pi-hole as the
DNS server. If the router forwards queries on behalf of its clients, all of them will appear with
the router's IP and correlation will find no device.

### 10.3 AdGuard Home

```yaml
dns:
  enabled: true
  provider: "adguard"
  base_url: "http://192.168.1.2:3000"
  username: "admin"
  password: "adguard-password"
```

`base_url` is the address of the AdGuard Home web interface (port 3000 during the initial setup
and usually 80 afterwards). The query log must be enabled. The daemon reads `/control/querylog`
with basic authentication.

### 10.4 Pi-hole v6

```yaml
dns:
  enabled: true
  provider: "pihole"
  base_url: "http://192.168.1.2"
  password: "app-password"
```

Use the web interface password or, better, an app password generated in Pi-hole's API settings.
The daemon opens a session at `/api/auth`, reads `/api/queries` and renews the session when it
expires.

### 10.5 Pi-hole v5

```yaml
dns:
  enabled: true
  provider: "pihole_v5"
  base_url: "http://192.168.1.2"
  password: "api-token"
```

`password` is the API token (Settings, API, "Show API token"). The daemon queries
`/admin/api.php`. Pi-hole v5 requires the token in the URL; the daemon never logs that URL.

### 10.6 Tuning

- Raise `dns.learning_period_hours` if your devices take a while to show all their usual domains
  (for example, weekly updates).
- Add your network's internal domains to `dns.ignored_suffixes`.
- `dns.query_limit` must cover the queries your whole network makes during
  `dns.poll_interval_sec`; if it falls short, queries are lost between polls.

---

## 11. Operations and maintenance

### 11.1 Logs

Format: `date | level | module | message`. Levels available through `--log-level`: `DEBUG`,
`INFO` (default), `WARNING` and `ERROR`.

| Installation | Command |
| :--- | :--- |
| Docker | `docker logs -f netpresence-sentinel` |
| systemd | `journalctl -u netpresence -f` |

Useful startup messages:

- `Starting NetPresence Sentinel vX (iface=..., broker=..., devices=N)`: the daemon is starting
  with N configured devices.
- `Passive BPF capture started on interface ...`: capture is working.
- `ActiveProber started (...)`: probing and sweeping are running.
- `Connected to MQTT broker ...`: the broker connection is established.
- `Orphan entity removed from Home Assistant (...)`: the entity of a device that was retired or
  changed its `slug` or `role` was removed (section 5.6).

With `DEBUG`, every sweep (`Soft sweep of ... completed: N hosts responded`) and every probe are
logged too.

### 11.2 Health

In Docker, `docker inspect --format '{{.State.Health.Status}}' netpresence-sentinel` returns
`healthy` while capture is working. The manual check is:

```bash
docker exec netpresence-sentinel python3 -m netpresence.health /tmp/netpresence.heartbeat
```

The container is not restarted just for being `unhealthy`; the daemon retries capture by itself
with increasing waits. If it stays `unhealthy`, check the logs (section 13).

**Hot configuration reload (`SIGHUP`).** After editing `devices`, `presence`, `security`,
`telegram`, `notifications`, or `http.auth_token` in `config.yaml`, reload without restarting the
daemon:

```bash
# systemd
sudo systemctl reload netpresence
# Docker
docker kill -s HUP netpresence-sentinel
```

You can also trigger reload from Home Assistant's `Reload Configuration` button or via
`POST /api/reload` when the local HTTP server is enabled. Invalid YAML edits are rejected safely
without disrupting active monitoring; transport changes (`network.interface`, `mqtt.host`,
`storage.db_path`, `http.enabled`/`host`/`port`) log a warning indicating a full restart is needed.

**Optional local HTTP server and Prometheus.** When `http.enabled: true` (section 4.12), Sentinel
exposes `/healthz`, Prometheus `/metrics`, `/api/status`, `/api/events`, `/api/discover`,
authenticated `POST` control endpoints, and a zero-dependency offline dark-mode web dashboard at
`/`.

### 11.3 Database

The SQLite database (`data/netpresence.db`) contains:

| Table | Content |
| :--- | :--- |
| `devices` | Every MAC seen: role, slug, name, vendor, IP, host name, whether it is random, first and last time seen, and state |
| `events_log` | State changes (`STATE_CHANGE`) and alerts (`SECURITY_ALERT`) |
| `iot_port_baseline` | Known ports of each IoT device |
| `iot_dns_baseline` | Known domains of each IoT device |

Useful queries with `sqlite3` (install it with `sudo apt install sqlite3`):

```bash
# Unknown devices, newest first
sqlite3 -header -column data/netpresence.db \
  "SELECT mac, last_ip, vendor, hostname, is_randomized,
          datetime(last_seen, 'unixepoch', 'localtime') AS seen
   FROM devices WHERE role = 'untrusted' ORDER BY last_seen DESC;"

# Last 20 alerts
sqlite3 -header -column data/netpresence.db \
  "SELECT datetime(timestamp, 'unixepoch', 'localtime') AS time, mac, payload_json
   FROM events_log WHERE event_type = 'SECURITY_ALERT'
   ORDER BY timestamp DESC LIMIT 20;"
```

The database uses WAL mode: the files `.db-wal` and `.db-shm` may appear next to the `.db` file
and are part of it.

**Backups.** While the daemon is running, use SQLite's online backup:

```bash
sqlite3 data/netpresence.db ".backup 'netpresence-backup.db'"
```

Or stop the daemon and copy the three files.

**Starting from scratch.** Stop the daemon and delete `data/netpresence.db*`. On the next start,
every device that is not in `devices` will raise `NEW_DEVICE` again, and the port and DNS
baselines will be learned again.

**Retention.** At startup and then once a day, the daemon deletes `events_log` records older than
`storage.retention_days` and away `untrusted` devices with no activity for more than
`storage.untrusted_retention_days` days. This keeps random MACs from visitors and neighbors from
piling up. Devices listed in `devices`, the gateway and the baselines are always kept.

### 11.4 Traffic generated by the daemon

So you know what to expect on your network:

| Traffic | Frequency |
| :--- | :--- |
| ARP to the whole subnet | At startup and every `sweep_interval_sec`, at `sweep_rate_pps` |
| Targeted UDP 5353, ARP and ICMPv6 NS | Every `probe_interval_sec` to devices in `GRACE` |
| TCP connections to the audited ports | Every `port_drift_interval_hours` per `iot` device |
| HTTP to AdGuard Home or Pi-hole | Every `dns.poll_interval_sec`, if enabled |
| HTTPS to `api.telegram.org` | Only when sending alerts, if enabled |
| HTTP or HTTPS to each URL in `notifications.webhooks` | Only when sending alerts, if configured |
| MQTT to the broker | Continuous |

The daemon sends data outside your network only through Telegram and webhooks, and only if you
configure them. A webhook to a server of your own, such as a local `ntfy`, stays on your network.

---

## 12. Deployment security

- **Least privilege.** The daemon runs as an unprivileged user with only `CAP_NET_RAW` and
  `CAP_NET_ADMIN`. In Docker, the filesystem is read-only except `/app/data` and `/tmp`, and
  `no-new-privileges` prevents gaining privileges.
- **Secrets.** `config.yaml` contains the MQTT password, the Telegram token, the DNS credentials,
  the webhook URLs and tokens, and the HTTP server token. It is excluded from git and from the
  Docker image. Protect it with `chmod 600` (or `640` with the service's group). Do not paste it in
  chats or issues; `--check-config` prints a summary without secrets that you can share.
- **Logs.** Tokens and passwords are removed from error messages before they are logged, and the
  HTTP libraries' logging is restricted so that URLs with credentials are never shown.
- **MQTT broker.** Use a dedicated user with permissions only on `netpresence/#` and
  `homeassistant/#`. If the broker runs on another host on the LAN, encrypt the channel with
  `mqtt.tls_enabled: true`, `mqtt.port: 8883` and `mqtt.ca_cert` to protect credentials and
  presence states against sniffing or ARP spoofing.
- **Exposure.** The optional local HTTP server is disabled by default (`http.enabled: false`). When
  enabled, it defaults to `127.0.0.1`, refuses to start on non-loopback addresses without
  `http.auth_token`, and requires a valid Bearer token for all `POST` control endpoints.

---

## 13. Troubleshooting

### 13.1 The daemon does not start

| Message | Cause | Solution |
| :--- | :--- | :--- |
| `Configuration file not found` | Wrong `--config` path | Check the path. In Docker the file is mounted at `/app/config.yaml`. |
| `Fatal startup error: ... validation error ...` | Out-of-range value, unknown key or wrong type | The message names the key. Correct it and validate with `--check-config`. |
| `probe_interval_sec must be less than ...` | Probing slower than the grace period | Lower `probe_interval_sec` or raise the grace periods. |
| `network.subnet ... has N hosts` | Subnet too large for the sweep | Use a subnet with 1024 hosts or fewer, or `presence.sweep_enabled: false`. |
| `Duplicate MAC address` or `Duplicate slug` | Two identical `devices` entries | Remove the duplicate. |
| `Input should be a valid string` | A password or token made only of digits, without quotes | Write it in quotes. |
| `Invalid YAML in ... (line N, column M)` | Syntax error: unclosed quote, wrong indentation or tabs | Check the indicated line. The message never quotes its content. |
| `mqtt.ca_cert does not exist` or `does not contain a valid CA PEM certificate` | Wrong path, missing read permissions or invalid PEM with `mqtt.tls_enabled: true` | Check the path, read permissions for UID 1000 or `netpresence`, and the `:ro` volume mount in Docker. |
| `Failed to start BPF capture ... Operation not permitted` | `CAP_NET_RAW` or `CAP_NET_ADMIN` missing | Use Docker Compose, the systemd unit or `setpriv` (section 3). |
| `Failed to start BPF capture ... Interface '...' not found` | The interface does not exist | Check `network.interface` with `ip -br link`. |
| `Permission denied` on `data/` | The service user cannot write | Docker: `sudo chown 1000:1000 data`. systemd: `sudo chown netpresence:netpresence data`. |

### 13.2 Presence

| Symptom | Likely cause | Solution |
| :--- | :--- | :--- |
| My phone never shows as `home` | Wrong MAC (the factory one instead of the private one) | Check the Wi-Fi network's MAC on the phone (section 5.2). |
| The phone flips between `home` and `not_home` | Deep sleep or a rotating private MAC | Raise `grace_period_sec`; on iPhone use the "Fixed" private address. |
| `not_home` takes about 5 minutes | Expected behavior: inactivity plus grace | Adjust the timings (section 6.6). |
| No device is detected | Wrong interface, client isolation or a different VLAN | Check the interface and that the host is on the same network as the devices. |

### 13.3 Alerts

| Symptom | Likely cause | Solution |
| :--- | :--- | :--- |
| Many `NEW_DEVICE` at startup | First startup with unregistered devices | Register them in `devices` as `infra` or with their role. |
| Repeated `NEW_DEVICE` from "the same" phone | Non-persistent random MAC | Use the per-network private MAC, or "Fixed" on iPhone. |
| `IP_SPOOF` without an attack, with `reason: static_ip` | Wrong `gateway_mac` or `mac`, or a replaced machine | Verify the machine's MAC (sections 4.2 and 5.2). |
| `IP_SPOOF` without an attack, with `reason: live_conflict` | Repeater that translates MACs, machine on cable and Wi-Fi at once, or duplicate IP | Fix the duplicate IP or add the MAC to `security.arp_proxy_macs` (section 7.2). |
| `ARP_MAC_MISMATCH` every minute | Repeater that rewrites frames | Add `frame_mac` to `security.arp_proxy_macs`. |
| Frequent `IOT_OFFLINE` from one device | Power saving or power cuts | Raise its `grace_period_sec` or register it as `infra`. |
| `PORT_DRIFT` after updating a device | The firmware opened a new port | Verify it is legitimate; it will not alert again for that port. |
| `ARP_STORM` from one of your own machines | A network scanning app | Find out which app is scanning. |

### 13.4 Home Assistant and MQTT

| Symptom | Likely cause | Solution |
| :--- | :--- | :--- |
| The NetPresence Sentinel device does not appear | MQTT integration missing, different prefix or wrong credentials | Check `mqtt.discovery_prefix` and look for `Connected to MQTT broker` in the logs. |
| Entities are `unavailable` | The daemon is stopped or disconnected from the broker | Check the daemon's logs and that the broker is running. |
| Constant disconnections from the broker | Two clients with the same `client_id` | Use a different `mqtt.client_id` for each client. |
| States do not update after restarting Home Assistant | The broker does not deliver the birth message | Check that Home Assistant publishes `homeassistant/status`; restart the daemon. |
| `CERTIFICATE_VERIFY_FAILED` in the logs | `mqtt.ca_cert` missing for a private CA, or broker IP/hostname missing from the certificate SAN | Set `mqtt.ca_cert` to the CA PEM and include the IP or DNS name in `subjectAltName` (or use `mqtt.tls_insecure: true` for testing only). |

### 13.5 Telegram

| Symptom | Likely cause | Solution |
| :--- | :--- | :--- |
| No message arrives | `telegram.enabled: false`, wrong token or `chat_id` | Test with `curl` (section 9.2) and check the logs. |
| `HTTP 403 Forbidden` in the logs | You never sent `/start` to the bot, or you blocked it | Send it `/start`. |
| `HTTP 400 Bad Request` | Wrong `chat_id` | Obtain the `chat_id` again with `getUpdates`. |
| `NEW_DEVICE` alerts do not arrive | Not listed in `notify_event_types` | Add `NEW_DEVICE` to `telegram.notify_event_types`. |

### 13.6 Docker

| Symptom | Likely cause | Solution |
| :--- | :--- | :--- |
| `unhealthy` status | Capture is down (interface disconnected) or the command lacks `--heartbeat-file` | Look for `BPF capture ... is inactive` messages and check the container command. |
| The container restarts in a loop | Configuration error | `docker logs netpresence-sentinel` shows `Fatal startup error`. |

---

## 14. Frequently asked questions

**Does it need access to the router?** No. It works only with what travels across the local
network.

**Does it work if the host is connected over Wi-Fi?** Yes. A cable is preferable, but Wi-Fi works
as long as the access point does not isolate clients.

**Does it affect phones that use a VPN such as Tailscale?** No. The VPN encrypts the apps'
traffic, but the phone stays connected to the Wi-Fi with its MAC and keeps answering ARP.

**Can I run two instances?** Yes, even against the same broker and the same Home Assistant (for
example, one per VLAN). Give each instance a distinct `mqtt.base_topic`, `mqtt.client_id` and
`storage.db_path`: the discovery topics, entity `unique_id` values and Home Assistant virtual
device are derived from `mqtt.base_topic` so they do not collide.

**Can it run on a Raspberry Pi?** Yes, on any Linux with Python 3.12 or Docker.

**What data leaves my network?** Only the alerts sent through Telegram or external webhooks, if you
configure them. Everything else stays on the host and in your MQTT broker.

**What happens if Home Assistant goes down?** The daemon keeps working, keeps storing state, and
critical alerts keep arriving through Telegram and webhooks, if configured. When Home Assistant
comes back, the state is republished.

**How long does it take to detect that I am home?** Usually one or two seconds after the phone
joins the Wi-Fi.

---

## 15. Command-line reference

```text
netpresence [--config PATH] [--log-level LEVEL] [--heartbeat-file PATH]
            [--check-config | --status | --events [--limit N]
             | --reset-baseline SLUG_OR_MAC | --discover [--active]]
```

| Option | Default | Description |
| :--- | :--- | :--- |
| `--config` | `config.yaml` | Path of the configuration file. |
| `--log-level` | `INFO` | `DEBUG`, `INFO`, `WARNING` or `ERROR`. |
| `--heartbeat-file` | disabled | File the daemon refreshes every 15 seconds while capture is working; used by the Docker `HEALTHCHECK`. It is deleted on shutdown. |
| `--check-config` | | Validates the configuration, prints a summary without secrets and exits. It captures no traffic. |
| `--status` | | Reads the SQLite database in read-only mode and prints the current state, passive fingerprints, and IPv6 addresses of tracked devices. |
| `--events` | | Prints recent entries from `events_log` (state changes and security alerts) in read-only mode. |
| `--limit` | `20` | Maximum number of rows shown with `--events`. |
| `--reset-baseline` | | Clears port and DNS baselines for an IoT device (by slug or MAC) so they are learned again. |
| `--discover` | | Reads unknown (`untrusted`) hosts from SQLite in read-only mode and prints a paste-ready `devices:` YAML block with suggested slugs and roles. |
| `--active` | | Combined with `--discover`: runs an on-demand ARP subnet sweep and multicast mDNS browse before printing YAML (requires `CAP_NET_RAW`). |

Exit codes: `0` on a normal shutdown or with a valid configuration; `1` on a configuration or
startup error.

The daemon shuts down cleanly on `SIGTERM` or `SIGINT` (`Ctrl+C`), and hot-reloads `config.yaml`
on `SIGHUP` (`systemctl reload netpresence` or `docker kill -s HUP`).

**Health check:**

```text
python3 -m netpresence.health FILE [--max-age SECONDS]
```

Exits with `0` if the file was refreshed less than `--max-age` seconds ago (60 by default) and
with `1` if it is missing or stale.
