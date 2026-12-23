# NetPresence Sentinel

Demonio *local-first* para Linux que detecta la presencia de personas en la red doméstica y vigila
la seguridad de los dispositivos IoT, integrado con Home Assistant mediante MQTT Auto-Discovery.

English version: [README.md](README.md) | [docs/user-guide.md](docs/user-guide.md)

## Características

- **Presencia sin falsos positivos.** Máquina de estados `HOME -> GRACE -> AWAY` con histéresis y
  sondeo activo dirigido para despertar teléfonos en modo de ahorro de energía (*Doze*).
- **Captura pasiva y descubrimiento.** Escucha ARP, DHCP y mDNS con un filtro BPF y realiza un
  barrido ARP suave y limitado de la subred para descubrir equipos silenciosos.
- **Vigilancia de seguridad.** Dispositivos desconocidos (con fabricante y detección de MAC
  aleatoria), suplantación ARP del gateway y de cualquier equipo con IP fija, choques de IP, ARP
  con MAC incoherente, ráfagas ARP, deriva de puertos e indisponibilidad de dispositivos IoT.
- **Correlación DNS opcional** con AdGuard Home o Pi-hole para detectar dominios anómalos.
- **Home Assistant.** Entidades creadas automáticamente, disponibilidad mediante LWT y un sensor
  de problema de seguridad con los detalles de cada alerta.
- **Alertas fuera de banda** por Telegram para eventos críticos y los tipos que elijas.
- **Preparado para producción.** SQLite en modo WAL, reconexión con *backoff*, *healthcheck*,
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
- Los tokens y contraseñas nunca se escriben en los registros.
- El demonio genera tráfico propio en la LAN: ARP y mDNS, sondeos TCP diarios a los puertos
  configurados de los dispositivos IoT y, si se activan, consultas a la API DNS y a Telegram.
