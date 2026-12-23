# NetPresence Sentinel

Demonio *local-first* para Linux que detecta la presencia de personas en la red doméstica y vigila
la seguridad de los dispositivos IoT, integrado con Home Assistant mediante MQTT Auto-Discovery
bidireccional.

English version: [README.md](README.md) | [docs/user-guide.md](docs/user-guide.md)

## Características

- **Presencia Dual-Stack sin falsos positivos.** Máquina de estados `HOME -> GRACE -> AWAY` con
  histéresis y sondeo activo dirigido IPv4 (UDP/5353 + ARP) e IPv6 (`ICMPv6ND_NS`) para despertar
  teléfonos en modo de ahorro de energía (*Doze*).
- **Captura pasiva, descubrimiento y fingerprinting offline.** Escucha ARP, DHCPv4/v6, mDNS e
  ICMPv6 NDP/RA con un filtro BPF estricto en kernel, infiere modelos/sistemas operativos/servicios
  mDNS sin conexión e incluye el asistente `--discover [--active]` para generar YAML de `devices:`.
- **Vigilancia de seguridad LAN e IoT.** Dispositivos desconocidos (fabricante OUI, MAC aleatoria y
  huella pasiva), suplantación IPv4/IPv6 del gateway e IPs fijas, servidores DHCP intrusos
  (`ROGUE_DHCP`), anuncios de router IPv6 no autorizados (`ROGUE_RA`), discrepancias L2 en ARP/NDP,
  ráfagas ARP, caídas de equipos IoT y políticas IoT híbridas (línea base aprendida o listas
  estrictas `expected_ports` / `allowed_domains` como `CRITICAL`).
- **Correlación DNS opcional** con AdGuard Home o Pi-hole (v5 y v6) sobre IPv4 e IPv6 para
  detectar dominios anómalos, violaciones de política y túneles o DGA en dispositivos IoT.
- **Home Assistant bidireccional.** Entidades creadas automáticamente con atributos JSON sin ruido,
  sensores `Online Devices` y `Unknown Devices`, disponibilidad LWT, sensor de problema de
  seguridad y botones de acción en vivo (`Clear Security Alert`, `Run Subnet Sweep`, `Reload
  Configuration` y `Reset Baseline` por dispositivo IoT).
- **Alertas fuera de banda multi-canal.** Telegram y webhooks nativos (`ntfy`, Discord, Slack y
  JSON genérico con firma HMAC), resumen anti-ráfaga en `NEW_DEVICE` y `quiet_hours` (que las
  alertas `CRITICAL` siempre ignoran).
- **Preparado para producción.** SQLite en modo WAL con migración automática de esquema, recarga en
  caliente `SIGHUP`, servidor HTTP local opcional (`/healthz`, métricas Prometheus `/metrics`, API
  REST y mini-panel web oscuro offline sin dependencias), *healthcheck* Docker, watchdog `sd_notify`,
  contenedor de solo lectura sin root y unidad systemd endurecida.

## Requisitos

- Host Linux conectado a la misma red local (Wi-Fi o Ethernet) que los dispositivos a vigilar.
- Capacidades `CAP_NET_RAW` y `CAP_NET_ADMIN` (el demonio nunca se ejecuta como root).
- Docker con Compose, o Python 3.12 o superior con `libpcap`.
- Un broker MQTT (por ejemplo Mosquitto) y Home Assistant con la integración MQTT.

## Inicio rápido con Docker Compose

```bash
git clone https://github.com/kahz12/NetPresence-Sentinel.git netpresence-sentinel
cd netpresence-sentinel
cp config.example.yaml config.yaml        # editar network, mqtt y devices
docker compose -f deploy/docker-compose.yml run --rm netpresence-sentinel \
    netpresence --config /app/config.yaml --check-config
docker compose -f deploy/docker-compose.yml up -d --build
docker logs -f netpresence-sentinel
```

El contenedor se ejecuta con el UID 1000: `config.yaml` debe ser legible y `data/` escribible
para ese usuario. La guía de uso explica cada paso, la instalación con systemd y la configuración
completa.

## Documentación

| Documento | Contenido |
| :--- | :--- |
| [docs/guia-de-uso.md](docs/guia-de-uso.md) | Guía de uso completa en español |
| [docs/user-guide.md](docs/user-guide.md) | Complete user guide in English |
| [README.md](README.md) | README in English |
| [config.example.yaml](config.example.yaml) | Plantilla de configuración comentada |

## Desarrollo

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
.venv/bin/ruff check .
.venv/bin/mypy
```

Las pruebas no necesitan privilegios ni generan tráfico de red: la captura, el sondeo, MQTT y
las APIs HTTP se sustituyen por dobles de prueba.

## Seguridad

- `config.yaml` contiene credenciales: está excluido de git y de la imagen Docker.
- Los tokens de bot, URLs/tokens de webhooks, tokens Bearer HTTP y contraseñas nunca se escriben en
  los registros ni en los errores de validación.
- El servidor HTTP local opcional viene apagado por defecto (`http.enabled: false`), escucha por
  defecto en `127.0.0.1`, rechaza exponerse fuera de loopback sin `http.auth_token` y exige token
  Bearer en toda acción `POST`.
- El demonio genera tráfico propio en la LAN: ARP, ICMPv6 NS y mDNS, sondeos TCP diarios a los
  puertos configurados de los dispositivos IoT y, si se activan, consultas a la API DNS, a Telegram
  o a los webhooks configurados.
