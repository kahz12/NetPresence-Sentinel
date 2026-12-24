# Guía de uso de NetPresence Sentinel

Esta guía explica cómo instalar, configurar, integrar y operar NetPresence Sentinel. Está pensada
para leerse de principio a fin la primera vez y para consultarse por secciones después.

English version: [user-guide.md](user-guide.md)

El demonio emite sus registros, la salida de `--check-config` y los mensajes de Telegram en inglés.
Esta guía cita esos textos literalmente y explica su significado en español.

## Índice

1. [Introducción](#1-introducción)
2. [Requisitos](#2-requisitos)
3. [Instalación](#3-instalación)
4. [Configuración](#4-configuración)
5. [Registro de dispositivos](#5-registro-de-dispositivos)
6. [Detección de presencia](#6-detección-de-presencia)
7. [Seguridad y alertas](#7-seguridad-y-alertas)
8. [Integración con Home Assistant](#8-integración-con-home-assistant)
9. [Alertas por Telegram](#9-alertas-por-telegram)
10. [Correlación DNS](#10-correlación-dns)
11. [Operación y mantenimiento](#11-operación-y-mantenimiento)
12. [Seguridad del despliegue](#12-seguridad-del-despliegue)
13. [Solución de problemas](#13-solución-de-problemas)
14. [Preguntas frecuentes](#14-preguntas-frecuentes)
15. [Referencia de la línea de comandos](#15-referencia-de-la-línea-de-comandos)

---

## 1. Introducción

### 1.1 Qué hace

NetPresence Sentinel es un demonio que se ejecuta de forma continua en un equipo Linux de tu red
local y cumple dos funciones:

- **Presencia.** Determina si cada persona está en casa observando si su teléfono está conectado
  a la red Wi-Fi. No necesita GPS, aplicaciones en el teléfono ni acceso al router.
- **Seguridad.** Vigila la red en busca de dispositivos desconocidos, suplantación del router,
  ráfagas ARP anómalas, puertos nuevos abiertos en dispositivos IoT, dispositivos IoT caídos y,
  opcionalmente, dominios DNS sospechosos.

Los resultados se publican en Home Assistant mediante MQTT Auto-Discovery: las entidades aparecen
solas, sin escribir configuración en Home Assistant. Las alertas críticas también pueden llegar
por Telegram o webhooks, de modo que siguen funcionando aunque Home Assistant o el broker MQTT
estén caídos.

### 1.2 Qué no hace

- **No intercepta tráfico.** No realiza ARP spoofing ni ataques de intermediario: solo escucha
  tráfico de descubrimiento (ARP, DHCP, mDNS e ICMPv6 NDP) y envía sondeos ligeros.
- **No barre redes IPv6.** Los dispositivos IPv6 se detectan por el tráfico que envían y se sondean
  de forma directa durante `GRACE`. El barrido periódico que descubre equipos silenciosos solo
  cubre IPv4.
- **No ve dispositivos fuera de su segmento de red.** Solo detecta equipos de la misma red de
  capa 2 (la misma subred y VLAN). No ve dispositivos Thread, Zigbee o Bluetooth, porque no tienen
  dirección propia en la red Wi-Fi o Ethernet.
- **No sustituye a un cortafuegos ni a un IDS.** Es una capa de vigilancia defensiva doméstica.

### 1.3 Cómo funciona

```text
  sniffer (ARP/DHCP/mDNS/NDP)   prober (sondeos GRACE + barrido suave)
              \                 /
               v               v
          cola de eventos (asyncio)
                    |
                    v
        motor de estados HOME / GRACE / AWAY  <---> SQLite (WAL)
                    |
          +---------+---------+
          v                   v
   reglas de seguridad   puente MQTT  ---> Home Assistant
          |
          v
   notificador: Telegram, webhooks (CRITICAL + tipos elegidos)
```

1. El **sniffer** captura en un hilo dedicado los paquetes ARP, DHCP, mDNS e ICMPv6 NDP que
   circulan por la red y los convierte en eventos.
2. El **prober** envía sondeos dirigidos a los dispositivos que llevan un rato en silencio y
   barre periódicamente la subred con ARP para descubrir equipos que nunca hablan.
3. El **motor de estados** decide para cada dispositivo si está `HOME`, `GRACE` o `AWAY`.
4. Las **reglas de seguridad** analizan cada evento y emiten alertas.
5. El **puente MQTT** publica estados, métricas y alertas para Home Assistant.
6. El **notificador** envía por Telegram y webhooks las alertas críticas y las de los tipos que
   elijas.

---

## 2. Requisitos

### 2.1 Equipo y red

- Un equipo Linux siempre encendido (servidor doméstico, mini PC, Raspberry Pi o similar).
- Conectado a la **misma red local** que los dispositivos a vigilar. Funciona por Wi-Fi o por
  Ethernet; el cable es preferible porque no depende del ahorro de energía de la tarjeta Wi-Fi.
- La red no debe aislar a los clientes entre sí. Las redes Wi-Fi de invitados suelen activar el
  "aislamiento de clientes", que impide ver el tráfico ARP de otros equipos.
- Si la red tiene varias VLAN, el demonio solo ve la VLAN de su interfaz.

### 2.2 Software

| Instalación | Requisitos |
| :--- | :--- |
| Docker (recomendada) | Docker Engine y el complemento Docker Compose (`docker compose version`) |
| systemd nativa | Python 3.12 o superior, `python3-venv`, `libpcap` y `systemd` |
| Manual o desarrollo | Python 3.12 o superior, `libpcap` y `setpriv` (paquete `util-linux`) |

En Debian y Ubuntu, `libpcap` se instala con `sudo apt install libpcap0.8` (en las versiones
más recientes el paquete se llama `libpcap0.8t64`).

### 2.3 Permisos

La captura de paquetes y el envío de ARP requieren dos capacidades de Linux:

- `CAP_NET_RAW`: abrir sockets de captura (`AF_PACKET`).
- `CAP_NET_ADMIN`: configurar la interfaz para la captura.

El demonio **nunca** necesita ejecutarse como root completo. La imagen Docker y la unidad systemd
le conceden exactamente esas dos capacidades a un usuario sin privilegios.

### 2.4 Servicios externos

| Servicio | Obligatorio | Uso |
| :--- | :--- | :--- |
| Broker MQTT (Mosquitto o el complemento de Home Assistant) | Sí | Publicación de estados y alertas |
| Home Assistant con la integración MQTT | Recomendado | Entidades, paneles y automatizaciones |
| Bot de Telegram | No | Alertas fuera de banda |
| ntfy, Discord, Slack o un webhook propio | No | Alertas fuera de banda |
| AdGuard Home o Pi-hole | No | Correlación DNS de dispositivos IoT |

---

## 3. Instalación

### 3.1 Obtener el código

```bash
git clone https://github.com/kahz12/NetPresence-Sentinel.git netpresence-sentinel
cd netpresence-sentinel
cp config.example.yaml config.yaml
```

Edita `config.yaml` antes de arrancar (sección 4). Como mínimo revisa `network`, `mqtt` y
`devices`.

### 3.2 Opción A: Docker Compose (recomendada)

El archivo `deploy/docker-compose.yml` ya incluye todo lo necesario: red del host, capacidades
mínimas, sistema de archivos de solo lectura, reinicio automático y rotación de registros.

**Paso 1. Permisos de archivos.** Dentro del contenedor el demonio se ejecuta como UID 1000.
Comprueba tu UID con `id -u`. Si no es 1000, ajusta la propiedad:

```bash
sudo chown 1000:1000 config.yaml data
sudo chmod 600 config.yaml
```

Después tendrás que editar `config.yaml` con `sudo`. Si tu UID ya es 1000, basta con
`chmod 600 config.yaml`.

**Paso 2. Validar la configuración** sin capturar tráfico:

```bash
docker compose -f deploy/docker-compose.yml run --rm netpresence-sentinel \
    netpresence --config /app/config.yaml --check-config
```

La primera vez construye la imagen. Si la configuración es válida verás un resumen sin
contraseñas ni tokens que empieza por `Valid configuration`; si no, un mensaje
`Fatal startup error` que indica la clave incorrecta.

**Paso 3. Arrancar:**

```bash
docker compose -f deploy/docker-compose.yml up -d --build
```

**Paso 4. Revisar los registros y el estado de salud:**

```bash
docker logs -f netpresence-sentinel
docker inspect --format '{{.State.Health.Status}}' netpresence-sentinel
```

El estado pasa de `starting` a `healthy` en menos de un minuto si la captura funciona.

**Operaciones habituales:**

| Acción | Comando |
| :--- | :--- |
| Detener | `docker compose -f deploy/docker-compose.yml down` |
| Reiniciar tras cambiar `config.yaml` | `docker compose -f deploy/docker-compose.yml restart` |
| Actualizar a una versión nueva | `git pull` y después `docker compose -f deploy/docker-compose.yml up -d --build` |
| Ver los últimos 200 registros | `docker logs --tail 200 netpresence-sentinel` |

**Cómo se ejecuta el contenedor.** Docker no concede capacidades efectivas a un usuario distinto
de root, así que el contenedor arranca como root con solo `NET_RAW`, `NET_ADMIN`, `SETUID` y
`SETGID`. Antes de ejecutar el demonio, `setpriv` cambia al UID 1000 y conserva únicamente
`NET_RAW` y `NET_ADMIN` como capacidades *ambient*. `SETUID` y `SETGID` solo sirven para ese cambio
y nunca llegan al demonio.

**Healthcheck.** La imagen arranca el demonio con `--heartbeat-file /tmp/netpresence.heartbeat`.
El demonio actualiza ese archivo cada 15 segundos mientras la captura está activa y el
`HEALTHCHECK` falla si tiene más de 60 segundos. Si sobrescribes el comando del contenedor,
conserva esa opción o el contenedor aparecerá como `unhealthy`.

### 3.3 Opción B: servicio systemd nativo

La unidad `deploy/netpresence.service` espera la instalación en `/opt/netpresence-sentinel` y un
usuario de sistema `netpresence`. No debe instalarse dentro de `/home`, porque la unidad aplica
`ProtectHome=true`.

```bash
# Crear el usuario de sistema sin shell interactiva
sudo useradd --system --home-dir /opt/netpresence-sentinel --shell /usr/sbin/nologin netpresence

# Clonar el repositorio e instalar el paquete en un entorno virtual
sudo git clone https://github.com/kahz12/NetPresence-Sentinel.git /opt/netpresence-sentinel
cd /opt/netpresence-sentinel
sudo python3 -m venv .venv
sudo .venv/bin/pip install .

# Preparar la configuración local y el directorio de datos con permisos mínimos
sudo cp config.example.yaml config.yaml
sudo nano config.yaml
sudo mkdir -p data
sudo chown netpresence:netpresence data
sudo chown root:netpresence config.yaml
sudo chmod 640 config.yaml

# Validar la configuración antes de activar el servicio
sudo -u netpresence .venv/bin/netpresence --config config.yaml --check-config

# Instalar y habilitar la unidad de systemd
sudo cp deploy/netpresence.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now netpresence
```

Comprobaciones:

```bash
systemctl status netpresence
journalctl -u netpresence -f
```

La unidad concede `CAP_NET_RAW` y `CAP_NET_ADMIN` mediante `AmbientCapabilities`, limita el resto
con `CapabilityBoundingSet`, supervisa el proceso mediante `Type=notify` y `WatchdogSec=60` y
aplica un endurecimiento amplio: sistema de archivos de solo lectura salvo `data/`, filtro de
llamadas al sistema, `NoNewPrivileges`, `PrivateTmp` y `MemoryDenyWriteExecute`, entre otras. Se
reinicia siempre a los 5 segundos si se detiene.

Para actualizar:

```bash
cd /opt/netpresence-sentinel
sudo git pull
sudo .venv/bin/pip install .
sudo systemctl restart netpresence
```

### 3.4 Opción C: ejecución manual (pruebas y desarrollo)

Para probar sin Docker ni systemd, instala el proyecto en un entorno virtual:

```bash
python3 -m venv .venv
.venv/bin/pip install .
.venv/bin/netpresence --config config.yaml --check-config
```

Para arrancar el demonio con captura real hacen falta las dos capacidades. La forma recomendada
es usar `setpriv` igual que la imagen Docker: se lanza con `sudo`, pero el demonio se ejecuta con
tu usuario y solo con `NET_RAW` y `NET_ADMIN`:

```bash
sudo setpriv --reuid="$(id -u)" --regid="$(id -g)" --clear-groups \
    --inh-caps=-all,+net_raw,+net_admin --ambient-caps=-all,+net_raw,+net_admin \
    --no-new-privs -- .venv/bin/netpresence --config config.yaml --log-level DEBUG
```

Detén el demonio con `Ctrl+C`: publica `offline` en MQTT y cierra la base de datos de forma
ordenada.

No concedas capacidades al binario de Python con `setcap`: afectaría a cualquier script que use
ese intérprete.

---

## 4. Configuración

### 4.1 El archivo config.yaml

Toda la configuración está en un único archivo YAML. Se valida al arrancar y ante cualquier error
el demonio termina de inmediato (*fail-fast*) con un mensaje que indica la clave problemática:

- Las claves desconocidas son un error, así que las erratas se detectan al arrancar.
- Las MAC se aceptan con `:` o `-` como separador y en mayúsculas o minúsculas; internamente se
  normalizan al formato `aa:bb:cc:dd:ee:ff`.
- Las secciones omitidas toman sus valores por defecto.
- Escribe las contraseñas y los tokens entre comillas. Una contraseña formada solo por dígitos y
  sin comillas es un número para YAML y se rechaza; con comillas no hay ambigüedad.

Valida siempre después de editar:

```bash
netpresence --config config.yaml --check-config
```

El resumen muestra la interfaz, la subred, el estado de la protección del gateway, el broker
MQTT, el número de dispositivos por rol, las IP fijas protegidas, el barrido, Telegram, la
correlación DNS y la ruta de la base de datos. Nunca muestra contraseñas ni tokens.

### 4.2 Sección network

| Clave | Tipo | Por defecto | Descripción |
| :--- | :--- | :--- | :--- |
| `network.interface` | texto | `eth0` | Interfaz donde se captura y se sondea. Lista las interfaces con `ip -br link`. |
| `network.subnet` | red IPv4 (CIDR) | `192.168.1.0/24` | Subred local que recorre el barrido suave y en la que se vigilan los choques de IP (sección 7.2). Se normaliza: `192.168.1.7/24` pasa a `192.168.1.0/24`. |
| `network.gateway_ip` | IPv4 | `192.168.1.1` | IP del router. Consúltala con `ip route show default`. |
| `network.gateway_mac` | MAC | sin valor | MAC real del router. Protege `gateway_ip` como IP fija frente a ARP spoofing, ancla las reglas IPv6 `ROGUE_RA` y `ROGUE_DHCP`, evita que el router aparezca como intruso y lo cuenta como `infra` en las métricas. |
| `network.ipv6_enabled` | booleano | `true` | Activa presencia Dual-Stack IPv6 (NDP/DHCPv6/mDNS-AAAA), sondeo link-local `fe80::` en `GRACE` y detección IPv6 `ROGUE_RA` / NDP spoofing. Amplía automáticamente el filtro BPF por defecto para incluir ICMPv6 tipos 133-136 y DHCPv6. |
| `network.bpf_filter` | texto | `arp or (udp and (port 67 or port 68 or port 5353))` | Filtro BPF de captura. Si se conserva este valor por defecto con `network.ipv6_enabled: true`, se añaden automáticamente ICMPv6 NDP/RA y DHCPv6. |

Para obtener `gateway_mac` de forma fiable:

```bash
ping -c 2 192.168.1.1
ip neigh show 192.168.1.1
```

La MAC aparece después de `lladdr`. Comprueba que ninguna otra IP tenga esa misma MAC en
`ip neigh show`: si la tiene, la tabla ARP podría estar envenenada y conviene verificar la MAC en
la etiqueta del router o en su panel de administración.

### 4.3 Sección presence

| Clave | Tipo | Por defecto | Rango | Descripción |
| :--- | :--- | :--- | :--- | :--- |
| `presence.inactivity_threshold_sec` | entero | `60` | mayor que 0 | Segundos sin tráfico tras los que un dispositivo pasa de `HOME` a `GRACE`. |
| `presence.probe_interval_sec` | entero | `20` | mayor que 0 | Intervalo entre sondeos a un dispositivo en `GRACE`. Debe ser menor que los dos periodos de gracia. |
| `presence.default_grace_period_sec` | entero | `240` | mayor que 0 | Gracia por defecto para `person`, `infra` y dispositivos desconocidos. |
| `presence.iot_grace_period_sec` | entero | `90` | mayor que 0 | Gracia por defecto para `iot`. |
| `presence.sweep_enabled` | booleano | `true` | | Activa el barrido ARP suave de `network.subnet`. |
| `presence.sweep_interval_sec` | entero | `600` | 60 a 86400 | Segundos entre barridos. Siempre se hace uno al arrancar. |
| `presence.sweep_rate_pps` | entero | `10` | 1 a 100 | Solicitudes ARP por segundo durante el barrido. |

Con el barrido activado, `network.subnet` admite como máximo 1024 hosts (una `/22`). Para redes
mayores, usa una subred más pequeña o `presence.sweep_enabled: false`.

### 4.4 Sección storage

| Clave | Tipo | Por defecto | Descripción |
| :--- | :--- | :--- | :--- |
| `storage.db_path` | ruta | `data/netpresence.db` | Base de datos SQLite. Las rutas relativas parten del directorio de trabajo: `/app` en Docker y `/opt/netpresence-sentinel` con systemd. |
| `storage.retention_days` | entero | `30` | Días que se conserva el historial `events_log`. Los dispositivos de `devices` y las líneas base no caducan. |
| `storage.untrusted_retention_days` | entero | `7` | Días sin actividad tras los que se olvida un dispositivo `untrusted`. Si reaparece después, vuelve a emitir `NEW_DEVICE`. Para conservarlos más tiempo, sube el valor (por ejemplo, `365`). |

### 4.5 Sección mqtt

| Clave | Tipo | Por defecto | Descripción |
| :--- | :--- | :--- | :--- |
| `mqtt.host` | texto | `localhost` | Dirección del broker. |
| `mqtt.port` | entero | `1883` | Puerto del broker (1 a 65535). |
| `mqtt.username` | texto | sin valor | Usuario del broker, si exige autenticación. |
| `mqtt.password` | texto | sin valor | Contraseña del broker. |
| `mqtt.tls_enabled` | booleano | `false` | Activa TLS contra el broker (cambia también `mqtt.port`, normalmente a `8883`). |
| `mqtt.ca_cert` | ruta | sin valor | Certificado PEM de la CA del broker (CA propia hecha con `openssl` o `step-ca`). Si se omite, se usan las CA del sistema. |
| `mqtt.tls_insecure` | booleano | `false` | Desactiva la comprobación del nombre del host en el certificado del broker, manteniendo la verificación de la CA. Úsalo solo en pruebas. |
| `mqtt.base_topic` | texto | `netpresence` | Prefijo de todos los tópicos propios. No admite `+` ni `#`. |
| `mqtt.discovery_prefix` | texto | `homeassistant` | Prefijo de Auto-Discovery; debe coincidir con el de Home Assistant. |
| `mqtt.client_id` | texto | `netpresence-sentinel` | Identificador del cliente. Debe ser único en el broker. |
| `mqtt.keepalive_sec` | entero | `60` | Keepalive MQTT (5 a 3600). El broker publica el LWT si no recibe nada en 1,5 veces este valor. |
| `mqtt.reconnect_initial_sec` | decimal | `1.0` | Espera inicial antes de reconectar tras perder el broker. |
| `mqtt.reconnect_max_sec` | decimal | `60.0` | Espera máxima entre reintentos. Debe ser mayor o igual que la inicial. |
| `mqtt.commands_enabled` | booleano | `true` | Expone botones interactivos `button` en Home Assistant por MQTT (limpiar alerta, barrido de red, recargar configuración y reiniciar línea base IoT). Usa `false` para un MQTT estrictamente de solo publicación. |

Las esperas de reconexión se duplican en cada intento fallido hasta llegar a
`mqtt.reconnect_max_sec`.

Si el broker corre en otra máquina de la LAN, la conexión sin cifrar por el puerto `1883` envía la
contraseña MQTT y los estados de presencia en claro por la red. En Mosquitto puedes activar un
listener TLS en el puerto `8883` (`cafile`, `certfile` y `keyfile`) con una CA propia creada con
`openssl` o `step-ca`, y configurar `mqtt.tls_enabled: true`, `mqtt.port: 8883` y `mqtt.ca_cert`
(en Docker, monta el PEM en solo lectura, por ejemplo `../ca.crt:/app/ca.crt:ro`). Incluye la IP o
el nombre DNS del broker en el `subjectAltName` del certificado para mantener
`mqtt.tls_insecure: false`. Consulta los pasos completos en la sección 8.7.

### 4.6 Sección telegram

| Clave | Tipo | Por defecto | Descripción |
| :--- | :--- | :--- | :--- |
| `telegram.enabled` | booleano | `false` | Activa las alertas por Telegram. |
| `telegram.bot_token` | texto | vacío | Token del bot. Obligatorio si `telegram.enabled` es `true`. |
| `telegram.chat_id` | texto o número | vacío | Chat de destino, con o sin comillas (el de un grupo es negativo). Obligatorio si `telegram.enabled` es `true`. |
| `telegram.notify_event_types` | lista | `[]` | Tipos de alerta que también se envían, sea cual sea su severidad. Las alertas `CRITICAL` se envían siempre. |

Valores válidos de `telegram.notify_event_types`: `NEW_DEVICE`, `IP_SPOOF`, `ARP_MAC_MISMATCH`,
`IOT_OFFLINE`, `PORT_DRIFT`, `ARP_STORM`, `DNS_ANOMALY`, `ROGUE_DHCP` y `ROGUE_RA`. Los duplicados
se eliminan y un nombre mal escrito impide arrancar. Consulta la sección 9.

### 4.7 Sección security

| Clave | Tipo | Por defecto | Descripción |
| :--- | :--- | :--- | :--- |
| `security.detect_unknown_macs` | booleano | `true` | Emite `NEW_DEVICE` la primera vez que aparece una MAC desconocida. |
| `security.port_drift_enabled` | booleano | `true` | Activa la auditoría periódica de puertos de los dispositivos `iot`. |
| `security.port_drift_interval_hours` | entero | `24` | Horas entre auditorías de cada dispositivo. |
| `security.iot_offline_alerts` | booleano | `true` | Emite `IOT_OFFLINE` cuando un dispositivo `iot` pasa a `offline`. |
| `security.alert_hold_sec` | entero | `300` | Segundos que el sensor de problema permanece en `ON` tras la última alerta (5 a 86400). |
| `security.monitored_iot_ports` | lista de enteros | `[22, 23, 80, 443, 554, 6668, 8080]` | Puertos TCP que se auditan en los dispositivos `iot`. |
| `security.arp_proxy_macs` | lista de MAC | `[]` | MAC autorizadas a hablar en nombre de otros equipos: repetidores que reescriben tramas, proxy ARP o equipos con dos interfaces en la misma red. No generan `ARP_MAC_MISMATCH` ni `IP_SPOOF`. |
| `security.authorized_dhcp_servers` | lista de MAC/IP | `[]` | Servidores DHCP adicionales autorizados a responder en la red además de `network.gateway_ip` / `network.gateway_mac` (por ejemplo Pi-hole o AdGuard DHCP). Cualquier otro servidor DHCP emite `ROGUE_DHCP` (`CRITICAL`). |
| `security.authorized_ra_routers` | lista de MAC | `[]` | MAC de routers adicionales autorizados a emitir Router Advertisements IPv6 además de `network.gateway_mac`. Cualquier RA no autorizado emite `ROGUE_RA` (`CRITICAL`). |

### 4.8 Sección dns

| Clave | Tipo | Por defecto | Descripción |
| :--- | :--- | :--- | :--- |
| `dns.enabled` | booleano | `false` | Activa la correlación DNS. |
| `dns.provider` | texto | `adguard` | `adguard`, `pihole` (Pi-hole v6) o `pihole_v5`. |
| `dns.base_url` | URL | `http://192.168.1.2:3000` | Dirección del servidor DNS, con `http://` o `https://` y sin barra final. |
| `dns.username` | texto | sin valor | Usuario de AdGuard Home. Pi-hole no lo usa. |
| `dns.password` | texto | sin valor | Contraseña de AdGuard Home, contraseña o contraseña de aplicación de Pi-hole v6, o token de API de Pi-hole v5. |
| `dns.poll_interval_sec` | entero | `60` | Segundos entre consultas al registro DNS (5 a 3600). |
| `dns.query_limit` | entero | `200` | Consultas que se leen en cada sondeo (10 a 2000). |
| `dns.learning_period_hours` | decimal | `24.0` | Horas de aprendizaje de los dominios habituales de cada dispositivo. |
| `dns.ignored_suffixes` | lista | `.local`, `.lan`, `.home.arpa`, `.in-addr.arpa`, `.ip6.arpa` | Sufijos que nunca se analizan. |
| `dns.suspicious_suffixes` | lista | `.onion`, `.bit`, `.duckdns.org`, `.ngrok-free.app`, `.trycloudflare.com` | Sufijos que se consideran sospechosos. |

Los sufijos se normalizan a minúsculas y con punto inicial: `DuckDNS.org` pasa a `.duckdns.org`.

### 4.9 Sección devices

Cada elemento de la lista `devices` describe un dispositivo conocido:

| Clave | Tipo | Obligatoria | Descripción |
| :--- | :--- | :--- | :--- |
| `devices[].mac` | MAC | Sí | MAC que el dispositivo usa en esta red. Única en la lista. |
| `devices[].slug` | texto | Sí | Identificador estable: minúsculas, dígitos y `_`. Único en la lista. |
| `devices[].name` | texto | Sí | Nombre visible en Home Assistant. |
| `devices[].role` | texto | No (por defecto `person`) | `person`, `iot` o `infra` (sección 5.1). |
| `devices[].grace_period_sec` | entero | No | Periodo de gracia propio; sustituye al del rol. |
| `devices[].static_ip` | IPv4 | No | IP fija del dispositivo, dentro de `network.subnet` y sin repetir. Si otra MAC la reclama se emite `IP_SPOOF` con severidad `CRITICAL`. |
| `devices[].static_ipv6` | IPv6 | No | IPv6 fija opcional protegida frente a NDP spoofing (`IP_SPOOF` con severidad `CRITICAL`). Única dentro de `devices`. |
| `devices[].expected_ports` | lista de enteros | No | Política estricta opcional de puertos abiertos para un dispositivo `iot` (sustituye al aprendizaje automático). Cualquier puerto abierto fuera de la lista emite `PORT_DRIFT` `CRITICAL` y no se auto-aprende. |
| `devices[].allowed_domains` | lista de patrones | No | Lista blanca estricta opcional de dominios DNS para un dispositivo `iot` (`pool.ntp.org` o comodín `*.vendor.com`, sustituye al periodo de aprendizaje). Cualquier consulta fuera de la lista emite `DNS_ANOMALY` `CRITICAL` y no se auto-aprende. |

### 4.10 Ejemplo completo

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
  password: "una-contraseña-larga"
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
    name: "Servidor MQTT"
    role: "infra"
    static_ip: "192.168.1.10"

  - mac: "4a:cd:b5:00:00:10"
    slug: "phone_ana"
    name: "Teléfono de Ana"
    role: "person"
    grace_period_sec: 300

  - mac: "38:2c:e5:00:00:20"
    slug: "smart_switch"
    name: "Interruptor del salón"
    role: "iot"

  - mac: "9c:53:22:00:00:30"
    slug: "wifi_repeater"
    name: "Repetidor Wi-Fi"
    role: "infra"
```

### 4.11 Sección notifications

| Clave | Tipo | Por defecto | Descripción |
| :--- | :--- | :--- | :--- |
| `notifications.quiet_hours` | texto | sin valor | Franja opcional en formato 24 horas (`HH:MM-HH:MM`, por ejemplo `23:00-07:00`) que silencia envíos `INFO` y `WARNING` en Telegram y webhooks. Las alertas `CRITICAL` nunca se silencian. |
| `notifications.timezone` | texto | hora local | Zona horaria IANA opcional (por ejemplo `Europe/Madrid` o `America/Bogota`) para evaluar `notifications.quiet_hours`. |
| `notifications.burst_digest_threshold` | entero | `3` | Si llegan más de este número de alertas `NEW_DEVICE` dentro de `notifications.burst_window_sec`, los canales externos reciben un único resumen consolidado. Usa `0` para desactivar la agrupación. |
| `notifications.burst_window_sec` | decimal | `10.0` | Ventana en segundos para agrupar ráfagas de `NEW_DEVICE` (0 a 300). |
| `notifications.webhooks` | lista | `[]` | Webhooks HTTP salientes adicionales a Telegram. Cada entrada define `name`, `provider` (`ntfy`, `discord`, `slack` o `generic`), `url`, `token` opcional y `notify_event_types` opcional. |

### 4.12 Sección http

| Clave | Tipo | Por defecto | Descripción |
| :--- | :--- | :--- | :--- |
| `http.enabled` | booleano | `false` | Activa el servidor HTTP local opcional de observabilidad (`/healthz`, `/metrics` Prometheus, `/api/*` JSON y mini-panel web offline en `/`). |
| `http.host` | texto | `127.0.0.1` | Dirección de escucha del servidor HTTP. Escuchar fuera de loopback exige definir `http.auth_token`. |
| `http.port` | entero | `8787` | Puerto TCP de escucha (1 a 65535). |
| `http.auth_token` | texto | vacío | Token Bearer exigido para acciones `POST` y para cualquier petición si `http.host` no es loopback. Nunca se escribe en los registros. |

---

## 5. Registro de dispositivos

### 5.1 Roles

| Rol | Para qué sirve | Entidad en Home Assistant | Alertas propias |
| :--- | :--- | :--- | :--- |
| `person` | Teléfonos que indican si alguien está en casa | `device_tracker` con `home` y `not_home` | Ninguna |
| `iot` | Dispositivos inteligentes que deben estar siempre conectados | `binary_sensor` de conectividad (`online` u `offline`) | `IOT_OFFLINE`, `PORT_DRIFT`, `DNS_ANOMALY` |
| `infra` | Equipos conocidos que no deben generar alertas: repetidores, servidores, tablets que no salen de casa, teléfonos de otras personas | `binary_sensor` de conectividad | Ninguna |
| `untrusted` | Asignado automáticamente a toda MAC que no está en `devices` | Ninguna | `NEW_DEVICE` la primera vez, y de nuevo si reaparece tras haber sido olvidada |

Criterios prácticos:

- Usa `person` solo para teléfonos que su dueño lleva consigo. Una tablet que se queda en casa
  haría creer a Home Assistant que siempre hay alguien.
- Usa `iot` para lo que te interesa saber si se cae: enchufes, bombillas Wi-Fi, cámaras,
  altavoces, televisores.
- Usa `infra` para todo lo conocido que no quieras vigilar: así no aparece como intruso.

### 5.2 Encontrar la MAC correcta

La MAC que importa es **la que el dispositivo usa en tu red**, que no siempre es la de fábrica.

**MAC aleatoria (privada).** Android, iOS, Windows y macOS usan por defecto una MAC aleatoria
distinta para cada red Wi-Fi. Se reconoce porque el segundo carácter es `2`, `6`, `a` o `e`
(por ejemplo `4a:...` o `fa:...`). Con la opción por defecto esa MAC es estable para cada red, así
que sirve para la presencia.

- **Android:** Ajustes, Wi-Fi (o Red e Internet), engranaje junto a tu red, "Dirección MAC".
  Mantén la opción "Usar MAC aleatoria" (por red). Evita la "MAC aleatoria no persistente", que
  cambia en cada conexión.
- **iPhone y iPad:** Ajustes, Wi-Fi, botón de información junto a tu red, "Dirección Wi-Fi". En
  "Dirección Wi-Fi privada" elige "Fija". Con "Rotativa" la MAC cambia periódicamente y la
  presencia deja de funcionar.
- **No uses** la MAC que aparece en "Acerca del teléfono": suele ser la de fábrica, que el
  teléfono no usa en tu red si tiene activada la MAC privada.

**Otras formas de encontrar las MAC:**

- La lista de clientes DHCP del router suele mostrar nombre, IP y MAC.
- El propio demonio: cada equipo desconocido genera una alerta `NEW_DEVICE` con su MAC, IP,
  fabricante y nombre de equipo si lo anuncia. También puedes consultar la base de datos
  (sección 11.3).
- Para un dispositivo concreto con IP conocida: `ping -c 2 <ip>` y después `ip neigh show <ip>`.

**Repetidores con traducción de MAC.** Algunos repetidores Wi-Fi en modo "extensor universal"
sustituyen la MAC de los clientes que se conectan a través de ellos por otra derivada de la del
repetidor. Si un dispositivo cambia de MAC según en qué parte de la casa esté, ese es el motivo.
Los sistemas mesh y los puntos de acceso en modo AP o WDS conservan la MAC original. Si un
repetidor genera alertas `ARP_MAC_MISMATCH` o `IP_SPOOF`, añade a `security.arp_proxy_macs` la MAC
que aparece en la alerta.

### 5.3 Slugs y nombres

- El `slug` forma los identificadores únicos de Home Assistant (`netpresence_tracker_<slug>` o
  `netpresence_iot_<slug>`) y los tópicos MQTT. **Cambiarlo crea una entidad nueva** en Home
  Assistant: la anterior se elimina al reiniciar el demonio con el cambio (sección 5.6) y su
  historial no pasa a la nueva.
- El `name` es el nombre visible y también la base del `entity_id` (sección 8.2). Puedes
  cambiarlo cuando quieras: Home Assistant actualiza el nombre visible, pero conserva el
  `entity_id` que generó la primera vez.
- Si sustituyes un teléfono y conservas el `slug` con la MAC nueva, la entidad de Home Assistant
  se mantiene y la MAC antigua pasa automáticamente a `untrusted`.

### 5.4 Periodo de gracia por dispositivo

`devices[].grace_period_sec` sustituye al periodo de gracia del rol. Úsalo para:

- Teléfonos que se duermen mucho: 300 segundos o más.
- Dispositivos IoT que ahorran energía y responden de forma intermitente (algunos enchufes Tuya,
  altavoces Google): 300 segundos evitan alertas `IOT_OFFLINE` falsas.

### 5.5 Dispositivos que no se pueden seguir

- **Thread, Zigbee, Z-Wave y Bluetooth:** se comunican con su concentrador por radio y no tienen
  MAC en tu red IP. Una bombilla Matter sobre Thread no aparece; una bombilla Matter sobre Wi-Fi
  sí.
- **Dispositivos en otra VLAN o detrás de otro router** (doble NAT): sus paquetes ARP no llegan
  al demonio.
- **Equipos apagados o sin corriente:** desaparecen de la red. Un dispositivo `iot` al que se
  corta la corriente con un interruptor de pared genera `IOT_OFFLINE`; si eso es lo normal,
  regístralo como `infra`.

### 5.6 Retirar o sustituir un dispositivo

Basta con quitarlo de `devices` y reiniciar. Al arrancar, toda MAC registrada que ya no esté en
`config.yaml` pasa a `untrusted` y el demonio retira su entidad de Home Assistant: borra del
broker la configuración de discovery y el último estado que la entidad dejó retenidos, y Home
Assistant la elimina de su registro. Lo mismo ocurre con la entidad antigua cuando cambias el
`slug` o el `role` de un dispositivo; por ejemplo, un `infra` que pasa a `person` cambia su
`binary_sensor` por un `device_tracker`.

El demonio solo retira entidades que declaran su propio dispositivo virtual (NetPresence
Sentinel); las de otras integraciones MQTT que usen el mismo prefijo no se tocan. Cada retirada
deja una línea en el registro:

```text
Orphan entity removed from Home Assistant (homeassistant/binary_sensor/netpresence_<slug>/config)
Orphan retained state cleared from broker (netpresence/iot/<slug>/state)
```

---

## 6. Detección de presencia

### 6.1 Fuentes de información

| Fuente | Qué aporta |
| :--- | :--- |
| ARP | Cualquier dispositivo IPv4 que se comunica en la red emite o responde ARP. Es la fuente principal en IPv4. |
| ICMPv6 NDP / RA (`ndp`) | Neighbor Solicitations/Advertisements IPv6 (incluidas sondas DAD) y Router Advertisements, capturando direcciones globales y link-local (`fe80::`). |
| DHCP / DHCPv6 (`dhcp`, `dhcp6`) | Llegada inmediata al conectarse, nombres de equipo (incluido Client FQDN en DHCPv6) y fingerprinting pasivo de sistema operativo (Option 60 / Option 55). |
| mDNS | Teléfonos, altavoces, impresoras y televisores anuncian nombres, registros `AAAA`, servicios y modelos de hardware (`TXT` / `PTR` / `SRV`). |
| Sondeo (`probe`) | Respuestas a los sondeos dual-stack en `GRACE` y al barrido ARP suave. |

El demonio ignora los paquetes que salen de su propia interfaz, para no detectarse a sí mismo.

### 6.2 Máquina de estados

| Transición | Cuándo ocurre | Qué ve Home Assistant |
| :--- | :--- | :--- |
| `AWAY` -> `HOME` | Al recibir cualquier paquete del dispositivo | `home` u `online` de inmediato |
| `HOME` -> `GRACE` | Tras `inactivity_threshold_sec` sin tráfico | Nada: sigue `home` u `online` |
| `GRACE` -> `HOME` | El dispositivo responde a un sondeo o envía tráfico | Nada: nunca dejó de estar `home` |
| `GRACE` -> `AWAY` | Se agota el periodo de gracia sin respuesta | `not_home` u `offline` |

El periodo de gracia empieza a contar al entrar en `GRACE`. Por eso el aviso de ausencia llega
`inactivity_threshold_sec + periodo de gracia` después del último paquete:

| Rol | Valores por defecto | Ausencia notificada tras el último paquete |
| :--- | :--- | :--- |
| `person` | 60 + 240 s | unos 5 minutos |
| `iot` | 60 + 90 s | unos 2,5 minutos |
| `person` con `grace_period_sec: 300` | 60 + 300 s | unos 6 minutos |

La llegada, en cambio, es casi instantánea: el teléfono pide IP por DHCP al conectarse al Wi-Fi.

### 6.3 Sondeo en GRACE

Mientras un dispositivo está en `GRACE`, cada `probe_interval_sec` recibe sondeos dirigidos:

1. Si se conoce su IPv4: un paquete UDP al puerto 5353 (consulta mDNS) que despierta la interfaz
   Wi-Fi de muchos teléfonos en reposo, seguido de una solicitud ARP unicast dirigida a su MAC.
2. Si `network.ipv6_enabled: true` y el sondeo IPv4 no responde (o el equipo es solo IPv6) y se
   conoce su dirección link-local (`fe80::`): un ICMPv6 Neighbor Solicitation unicast a su MAC.

Si cualquiera responde con la MAC esperada, vuelve a `HOME` sin que Home Assistant vea ningún
cambio. Esto evita los falsos `not_home` de teléfonos con la pantalla apagada.

### 6.4 Barrido suave

Al arrancar y después cada `sweep_interval_sec`, el demonio envía una solicitud ARP a cada
dirección de `network.subnet`, como máximo `sweep_rate_pps` por segundo. Una `/24` con los
valores por defecto tarda unos 26 segundos. El barrido:

- Descubre equipos silenciosos (IP fija, sin DHCP ni mDNS).
- Alimenta la detección de dispositivos desconocidos.
- Se puede desactivar con `presence.sweep_enabled: false` si tu red no tolera barridos.

### 6.5 Reinicios y cortes de energía

El estado de cada dispositivo se guarda en SQLite: cada transición, al momento, y la hora de la
última actividad, como máximo una vez cada 30 segundos por dispositivo. Al arrancar:

- Los dispositivos que estaban en `HOME` pero llevan más de `inactivity_threshold_sec` sin verse
  pasan a `GRACE` con un periodo de gracia nuevo, en lugar de declararse ausentes de golpe.
- Los que estaban en `GRACE` reciben también un periodo de gracia nuevo.
- Los que estaban en `AWAY` siguen en `AWAY` hasta que envíen tráfico.

Así, un reinicio del equipo o un corte de luz no provoca avisos de ausencia falsos.

### 6.6 Ajuste fino

| Síntoma | Ajuste |
| :--- | :--- |
| Un teléfono aparece como `not_home` estando en casa | Sube su `grace_period_sec` (300 a 600). Comprueba que su MAC privada no sea rotativa. |
| La ausencia tarda demasiado en notificarse | Baja `inactivity_threshold_sec` o el periodo de gracia, a costa de más falsos `not_home`. |
| Un dispositivo IoT alterna entre `online` y `offline` | Sube su `grace_period_sec` o regístralo como `infra`. |
| El barrido genera demasiado tráfico | Baja `sweep_rate_pps` o sube `sweep_interval_sec`. |

---

## 7. Seguridad y alertas

### 7.1 Tipos de alerta

| Tipo | Severidad | Cuándo se emite | Campos de `details` |
| :--- | :--- | :--- | :--- |
| `NEW_DEVICE` | `WARNING` | Aparece por primera vez una MAC que no está en `devices` ni en la base de datos | `is_randomized_mac`, `vendor`, `source`, `hostname`, más opcionales `device_model`, `os_hint`, `mdns_services` |
| `IP_SPOOF` | `CRITICAL` o `WARNING` | Un ARP o ICMPv6 NDP reclama la IPv4/IPv6 de otro equipo: una IP fija o `fe80::` del gateway (`CRITICAL`) o un dueño dinámico activo hace menos de 60 segundos (`WARNING`) | `owner`, `expected_mac`, `spoofed_mac`, `reason`, `is_gratuitous_arp`, opcional `protocol` (`ndp`) |
| `ARP_MAC_MISMATCH` | `WARNING` | La MAC declarada dentro de un paquete ARP o NDP difiere de la MAC origen de la trama Ethernet | `protocol` (`arp` o `ndp`), `arp_mac`, `frame_mac`, `frame_vendor`, `is_gratuitous_arp` |
| `ROGUE_DHCP` | `CRITICAL` | Un servidor DHCPv4 o DHCPv6 no autorizado responde (`BOOTREPLY` / `Advertise` / `Reply`) en la LAN | `protocol`, `server_mac`, `server_ip`, `offered_ip`, `vendor` |
| `ROGUE_RA` | `CRITICAL` | Un equipo no autorizado emite un ICMPv6 Router Advertisement (tipo 134) | `router_mac`, `advertised_mac`, `vendor`, `ipv6_link_local`, `ipv6` |
| `ARP_STORM` | `WARNING` | Una misma MAC emite 100 o más paquetes ARP en 10 segundos | `packet_count`, `window_sec` |
| `PORT_DRIFT` | `WARNING` o `CRITICAL` | La auditoría detecta un puerto abierto nuevo (`WARNING`), o un puerto fuera de `devices[].expected_ports` (`CRITICAL`, `reason: policy_violation`) | `new_ports`, `open_ports`, `baseline_ports` o `expected_ports`, opcional `reason` |
| `IOT_OFFLINE` | `WARNING` | Un dispositivo `iot` agota su gracia y pasa a `offline` | `slug`, `last_seen`, `offline_after_sec`, `grace_period_sec` |
| `DNS_ANOMALY` | `CRITICAL` o `WARNING` | Consulta DNS sospechosa o violación estricta de `devices[].allowed_domains` (`CRITICAL`), o dominio nuevo tras el aprendizaje (`WARNING`) | `slug`, `domain`, `query_type`, `blocked_by_resolver`, `reason` |

Toda alerta incluye además la MAC, la IP y la hora.

### 7.2 Detalle de cada regla

**NEW_DEVICE.** Se emite una sola vez por MAC: el dispositivo queda registrado como `untrusted` en
la base de datos y no vuelve a alertar aunque se reinicie el demonio. La excepción es una MAC sin
actividad durante `storage.untrusted_retention_days` días (7 por defecto): el demonio la olvida y,
si reaparece, alerta otra vez. El gateway de `network.gateway_mac` nunca se olvida. El campo
`vendor` se obtiene sin conexión de la base de fabricantes (OUI) incluida en Scapy; vale `null`
para MACs aleatorias y fabricantes recientes. `is_randomized_mac: true` suele indicar un teléfono
o un portátil; `false`, hardware con MAC de fábrica (habitual en IoT). Se desactiva con
`security.detect_unknown_macs: false`.

En el **primer arranque** todos los equipos de la red que no estén en `devices` generan
`NEW_DEVICE`. Registra antes tus dispositivos para evitar esa ráfaga.

**IP_SPOOF.** Si un equipo anuncia por ARP la IP de otro, puede estar interceptando su tráfico (ARP
spoofing). El demonio mantiene una tabla con la MAC que usa cada IP y distingue dos casos en el
campo `reason`:

- `static_ip` (`CRITICAL`): la IP está declarada como fija. Son fijas la del router, si configuras
  `network.gateway_mac`, y la de cada dispositivo con `static_ip`. Alerta siempre, sin importar
  cuánto lleve callado el dueño, y se envía por Telegram si está activado. Un falso positivo indica
  casi siempre que la MAC configurada no es la correcta o que cambiaste de equipo.
- `live_conflict` (`WARNING`): la IP no está declarada, pero su dueño estaba activo hace menos de 60
  segundos. Es un conflicto de direcciones o una suplantación. Pasado ese tiempo se interpreta como
  una reasignación normal de DHCP y la IP cambia de dueño sin alerta. `expected_mac` es quien la
  usaba antes, que no siempre es el equipo legítimo.

Declara `static_ip` en los equipos que más interesa suplantar: el broker MQTT, Home Assistant, el
servidor DNS y el NAS. Antes, reserva su IP en el router para que no cambie. La IP del propio equipo
donde corre Sentinel se protege sola como `live_conflict`, con `owner: sentinel`.

Causas legítimas de `live_conflict`: un teléfono que pasa del router a un repetidor que traduce la
MAC, un equipo conectado a la vez por cable y por Wi-Fi, o un Apple TV o HomePod que responde por un
Mac dormido. Añade esas MAC a `security.arp_proxy_macs`. No incluyas ninguna que no controles: una
MAC autorizada puede reclamar cualquier IP sin alerta, también la del router.

**ARP_MAC_MISMATCH.** Todo ARP lleva la MAC del remitente dos veces: en la trama Ethernet y dentro
del mensaje. Un equipo normal escribe la misma en ambas. Cuando difieren, lo habitual es que alguien
haya construido el paquete con una herramienta, o que un repetidor reescriba las tramas de sus
clientes. `frame_mac` es la MAC que envió la trama: si es la de tu repetidor, añádela a
`security.arp_proxy_macs`.

**Alcance de la detección ARP.** En una red con switch, el demonio solo ve los ARP de difusión y los
dirigidos a su propio equipo. Detecta los ataques que usan difusión y los que se dirigen contra él,
como ponerse entre Sentinel y el broker. No ve un ARP falso enviado solo a otro equipo, por ejemplo
uno dirigido a Home Assistant para suplantar a una cámara.

**ARP_STORM.** Una ráfaga de ARP de una misma MAC suele ser un escaneo de la red (por ejemplo, una
aplicación de inventario o un equipo comprometido) o un dispositivo averiado. Solo cuenta el ARP
capturado de forma pasiva.

**PORT_DRIFT.** Cada `port_drift_interval_hours`, el demonio intenta una conexión TCP a cada
puerto de `monitored_iot_ports` en los dispositivos `iot` que están en `HOME`, con un segundo de
espera por puerto y una pausa de 50 milisegundos entre puertos. Cuando no se define
`devices[].expected_ports`, la primera auditoría crea una línea base acumulativa en silencio y
cada puerto abierto nuevo genera un `WARNING` una sola vez. Cuando se define
`devices[].expected_ports` (incluido `[]` para exigir cero puertos abiertos), se aplica modo
estricto inmediato sin auto-aprendizaje: cualquier puerto abierto fuera de esa lista genera
`PORT_DRIFT` `CRITICAL` con `reason: policy_violation` en cada auditoría mientras siga abierto. Los
puertos que se cierran no alertan y los dispositivos en `GRACE` se omiten.

**ROGUE_DHCP y ROGUE_RA.** Cuando llega una respuesta de servidor DHCPv4 (`BOOTREPLY`) o DHCPv6
(`Advertise`/`Reply`) desde un equipo que no coincide con `network.gateway_mac` /
`network.gateway_ip` ni con `security.authorized_dhcp_servers`, Sentinel emite `ROGUE_DHCP`
(`CRITICAL`). Del mismo modo, cualquier Router Advertisement IPv6 (ICMPv6 tipo 134) emitido por una
MAC fuera de `network.gateway_mac` y `security.authorized_ra_routers` genera `ROGUE_RA`
(`CRITICAL`). La dirección link-local (`fe80::`) observada del gateway se protege automáticamente
como estática junto con cualquier `devices[].static_ipv6`.

Un puerto nuevo puede deberse a una actualización de firmware legítima o a un compromiso (por
ejemplo, Telnet en el puerto 23). Revisa siempre el contexto.

**IOT_OFFLINE.** Solo para el rol `iot`. `offline_after_sec` indica cuánto tiempo pasó desde el
último paquete. Se desactiva con `security.iot_offline_alerts: false`.

**DNS_ANOMALY.** Consulta la sección 10.

### 7.3 Antirrepetición

`IP_SPOOF`, `ARP_MAC_MISMATCH`, `ARP_STORM` y `DNS_ANOMALY` no se repiten durante 60 segundos, para
no inundar Home Assistant ni Telegram durante un ataque continuo. `ARP_STORM` se agrupa por MAC,
`IP_SPOOF` por MAC e IP reclamada, `ARP_MAC_MISMATCH` por la MAC de la trama y `DNS_ANOMALY` por MAC
y dominio.

### 7.4 Sensor de problema en Home Assistant

Todas las alertas activan la entidad "Security Alert" (`binary_sensor` con clase `problem`):

- Pasa a `ON` con cada alerta y sus atributos contienen `severity`, `event_type`, `mac`, `ip`,
  `timestamp` y `details` de la última.
- Vuelve a `OFF` sola cuando pasan `security.alert_hold_sec` segundos sin alertas nuevas.
- Si llega una alerta nueva mientras está en `ON`, el demonio publica `OFF` y de inmediato `ON`.
  Así las automatizaciones con disparador `to: "on"` se ejecutan también para alertas seguidas.

### 7.5 Historial

Cada alerta y cada cambio de estado se guardan en la tabla `events_log` de SQLite durante
`storage.retention_days` días. Consulta la sección 11.3 para leerlos.

---

## 8. Integración con Home Assistant

### 8.1 Preparación

1. Instala un broker MQTT. La opción más sencilla es el complemento oficial "Mosquitto broker".
2. Añade la integración MQTT en Home Assistant (Ajustes, Dispositivos y servicios). El
   descubrimiento automático está activado por defecto con el prefijo `homeassistant`.
3. Crea un usuario para NetPresence Sentinel en el broker y escribe sus datos en la sección
   `mqtt` de `config.yaml`.

Al arrancar el demonio aparece en Home Assistant el dispositivo **NetPresence Sentinel** con todas
sus entidades.

### 8.2 Entidades

| Entidad | Tipo | Identificador único | Estado |
| :--- | :--- | :--- | :--- |
| Una por cada `person` | `device_tracker` | `netpresence_tracker_<slug>` | `home` o `not_home`, con atributos JSON (`mac`, `ip`, `ipv6`, `vendor`, `hostname`, `model`, `os_hint`, `services`) |
| Una por cada `iot` e `infra` | `binary_sensor` (conectividad) | `netpresence_iot_<slug>` | encendido (`online`) o apagado (`offline`), con atributos JSON |
| Security Alert | `binary_sensor` (problema) | `netpresence_security_alert` | `ON` u `OFF`, con los detalles como atributos |
| Online Devices | `sensor` (medida) | `netpresence_online_devices` | Número de dispositivos en línea, con el desglose como atributos |
| Unknown Devices | `sensor` (medida) | `netpresence_unknown_devices` | Número de equipos `untrusted` en línea, con hasta los 10 más recientes como atributos |
| Botones de acción (con `mqtt.commands_enabled: true`) | `button` | `netpresence_btn_clear_alert`, `netpresence_btn_sweep`, `netpresence_btn_reload`, `netpresence_btn_reset_<slug>` | Disparadores en vivo (`retain=false`) para limpiar alertas, lanzar barridos, recargar configuración y reiniciar líneas base IoT |

Todas las entidades pertenecen a un único dispositivo de Home Assistant llamado "NetPresence
Sentinel". Home Assistant genera cada `entity_id` uniendo el nombre de ese dispositivo y el de la
entidad, que para los equipos de `devices` es su `name` (no su `slug`):

| Entidad | `entity_id` generado |
| :--- | :--- |
| `person` con `name: "Teléfono de Ana"` | `device_tracker.netpresence_sentinel_telefono_de_ana` |
| `iot` con `name: "Interruptor del salón"` | `binary_sensor.netpresence_sentinel_interruptor_del_salon` |
| Security Alert | `binary_sensor.netpresence_sentinel_security_alert` |
| Online Devices | `sensor.netpresence_sentinel_online_devices` |
| Unknown Devices | `sensor.netpresence_sentinel_unknown_devices` |

El `entity_id` se fija la primera vez que aparece la entidad. Compruébalo o cámbialo en Ajustes,
Dispositivos y servicios, MQTT, NetPresence Sentinel.

El sensor "Online Devices" cuenta los dispositivos en `HOME` o `GRACE` y expone como atributos
`online_total`, `persons_home`, `iot_online`, `infra_online` y `untrusted_online`. Los atributos
por dispositivo (`netpresence/device/<slug>/attrs`) solo se publican cuando cambian realmente el
estado o los metadatos, evitando inflar el `recorder` de Home Assistant.

### 8.3 Tópicos MQTT

Con `base_topic: netpresence`:

| Tópico | Contenido | Retenido |
| :--- | :--- | :--- |
| `netpresence/status` | `online` u `offline` (disponibilidad y LWT) | Sí |
| `netpresence/presence/<slug>` | `home` o `not_home` | Sí |
| `netpresence/iot/<slug>/state` | `online` u `offline` (roles `iot` e `infra`) | Sí |
| `netpresence/device/<slug>/attrs` | JSON deduplicado de metadatos (IP, IPv6, fabricante, modelo, OS, servicios mDNS) | Sí |
| `netpresence/security/alert/state` | `ON` u `OFF` | Sí |
| `netpresence/security/alert/attrs` | JSON con la última alerta | Sí |
| `netpresence/metrics/summary` | JSON con el desglose de dispositivos en línea | Sí |
| `netpresence/metrics/unknown` | JSON con el conteo de `untrusted` en línea y hasta los 10 más recientes | Sí |
| `netpresence/cmd/clear_alert` | Comando `PRESS` en vivo para limpiar el sensor de alerta | No |
| `netpresence/cmd/sweep` | Comando `PRESS` en vivo para lanzar un barrido ARP suave | No |
| `netpresence/cmd/reload` | Comando `PRESS` en vivo para recargar `config.yaml` en caliente | No |
| `netpresence/cmd/iot/<slug>/reset_baseline` | Comando `PRESS` en vivo para reiniciar líneas base de puertos y DNS de un IoT | No |

Para ver el tráfico en directo:

```bash
mosquitto_sub -h <broker> -u <usuario> -P <contraseña> -t 'netpresence/#' -v
```

### 8.4 Disponibilidad

- Al conectarse, el demonio publica `online` en `netpresence/status` y todas las entidades pasan
  a estar disponibles.
- Al detenerse de forma ordenada publica `offline` de inmediato.
- Si el proceso muere de forma abrupta (`kill -9`, un fallo), el sistema operativo cierra su
  conexión y el broker publica `offline` mediante el LWT al instante.
- Si la conexión desaparece sin cerrarse (se cae la red o se va la luz en el equipo del demonio
  con el broker en otro equipo), el broker publica el LWT tras 1,5 veces `keepalive_sec` sin
  noticias (90 segundos por defecto).
- Si se pierde la conexión con el broker, el demonio reintenta con esperas crecientes. Mientras
  tanto guarda como máximo 1000 mensajes pendientes, descartando los más antiguos, y al reconectar
  republica el estado completo.
- Cuando Home Assistant se reinicia, el demonio detecta su mensaje de nacimiento
  (`homeassistant/status` con valor `online`) y vuelve a publicar el descubrimiento y los estados.

### 8.5 Usar el device_tracker con personas

En Ajustes, Personas, abre tu persona y añade el `device_tracker` de tu teléfono en "Rastrear
dispositivo". La persona estará en casa cuando el teléfono esté conectado al Wi-Fi. Puedes
combinarlo con la aplicación móvil de Home Assistant para tener también la ubicación fuera de
casa.

### 8.6 Ejemplos de automatizaciones

Los ejemplos usan los `entity_id` que genera la configuración de la sección 4.10; sustitúyelos
por los de tu instalación.

**Notificar cualquier alerta de seguridad:**

```yaml
alias: "NetPresence: alerta de seguridad"
triggers:
  - trigger: state
    entity_id: binary_sensor.netpresence_sentinel_security_alert
    to: "on"
actions:
  - action: notify.notify
    data:
      title: "Alerta de seguridad: {{ state_attr(trigger.entity_id, 'event_type') }}"
      message: >-
        Severidad {{ state_attr(trigger.entity_id, 'severity') }}.
        MAC {{ state_attr(trigger.entity_id, 'mac') }},
        IP {{ state_attr(trigger.entity_id, 'ip') }}.
mode: queued
```

**Apagar las luces cuando el último teléfono sale de casa:**

```yaml
alias: "Apagar luces al salir"
triggers:
  - trigger: state
    entity_id: device_tracker.netpresence_sentinel_telefono_de_ana
    from: "home"
    to: "not_home"
actions:
  - action: light.turn_off
    target:
      entity_id: all
```

**Avisar si un dispositivo IoT se desconecta:**

```yaml
alias: "Enchufe del salón desconectado"
triggers:
  - trigger: state
    entity_id: binary_sensor.netpresence_sentinel_interruptor_del_salon
    to: "off"
    for: "00:05:00"
actions:
  - action: notify.notify
    data:
      message: "El interruptor del salón lleva 5 minutos sin conexión."
```

Los ejemplos usan la sintaxis de Home Assistant 2024.10 y posteriores. En versiones anteriores,
escribe `trigger:` en lugar de `triggers:`, `platform: state` en lugar de `trigger: state`,
`action:` en lugar de `actions:` y, dentro de cada acción, `service:` en lugar de `action:`.

### 8.7 Cifrar MQTT con TLS

Si Mosquitto corre en otra máquina de la LAN, puedes crear una CA privada con `openssl` en el
servidor del broker en tres pasos. Sustituye `192.168.1.10` por la IP real del broker.

**1. Crear la CA privada:**

```bash
mkdir -p ~/mqtt-ca && chmod 700 ~/mqtt-ca && cd ~/mqtt-ca
openssl req -x509 -new -nodes -newkey rsa:4096 -sha256 -days 3650 \
  -keyout ca.key -out ca.crt -subj "/CN=Home MQTT CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
```

Las extensiones `basicConstraints` y `keyUsage` garantizan que la CA supere también la
verificación estricta X.509 de Python 3.13 y posteriores (como la que usa Home Assistant).

**2. Crear y firmar el certificado del broker.** El `subjectAltName` (SAN) es obligatorio: sin él,
Python rechaza el certificado aunque la CA sea válida.

```bash
openssl req -new -nodes -newkey rsa:2048 -keyout server.key -out server.csr \
  -subj "/CN=mqtt.local"
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 825 -sha256 \
  -extfile <(printf "subjectAltName=IP:192.168.1.10,DNS:mqtt.local")
```

**3. Configurar Mosquitto** en `/etc/mosquitto/conf.d/tls.conf`:

```text
listener 8883
cafile /etc/mosquitto/certs/ca.crt
certfile /etc/mosquitto/certs/server.crt
keyfile /etc/mosquitto/certs/server.key
```

Copia únicamente `ca.crt`, `server.crt` y `server.key` a `/etc/mosquitto/certs/`, ajusta los
permisos y reinicia el broker:

```bash
sudo install -d -o mosquitto -g mosquitto -m 750 /etc/mosquitto/certs
sudo cp ca.crt server.crt server.key /etc/mosquitto/certs/
sudo chown -R mosquitto: /etc/mosquitto/certs
sudo chmod 600 /etc/mosquitto/certs/server.key
sudo systemctl restart mosquitto
```

**Probar la conexión TLS:**

```bash
mosquitto_sub -h 192.168.1.10 -p 8883 --cafile ca.crt -u USER -P PASS -t '#' -v
```

**Custodia de claves y configuración de clientes:**

- `ca.key` es la llave maestra: quien la tenga puede firmar certificados válidos para tu red. No
  la copies nunca a git, ni a `/etc/mosquitto/certs/`, ni a Docker. A los clientes solo se les
  entrega `ca.crt`, que es público.
- En NetPresence Sentinel, copia `ca.crt`, activa `mqtt.tls_enabled: true`, cambia `mqtt.port` a
  `8883` y apunta `mqtt.ca_cert` al archivo (en Docker, móntalo como `../ca.crt:/app/ca.crt:ro`).
- En la integración MQTT de Home Assistant, carga el mismo `ca.crt` y cambia el puerto a `8883`.
- Cuando todos los clientes conecten por `8883`, cierra el puerto `1883` o limítalo al equipo
  local con `listener 1883 127.0.0.1`.

---

## 9. Alertas por Telegram

### 9.1 Crear el bot

1. En Telegram, abre una conversación con `@BotFather`.
2. Envía `/newbot`, elige un nombre y un nombre de usuario terminado en `bot`.
3. BotFather responde con el **token** (`123456789:AA...`). Guárdalo como un secreto.

### 9.2 Obtener el chat_id

**Chat privado:**

1. Abre una conversación con tu bot y envía `/start`. Un bot no puede escribirte hasta que tú le
   hayas escrito.
2. Abre en el navegador `https://api.telegram.org/bot<TOKEN>/getUpdates`.
3. Busca `"chat":{"id":123456789,...}`: ese número es el `chat_id`.

**Grupo:** añade el bot al grupo, escribe un mensaje en él y consulta `getUpdates` igual. El
`chat_id` de un grupo es negativo (por ejemplo `-1001234567890`).

Para comprobar el token y el chat antes de configurar el demonio:

```bash
curl -s "https://api.telegram.org/bot<TOKEN>/sendMessage" \
    -d chat_id=<CHAT_ID> -d text="Prueba de NetPresence Sentinel"
```

La respuesta debe contener `"ok":true`. Este comando queda en el historial de la shell; bórralo
después o antepón un espacio si tu shell lo permite.

### 9.3 Configuración

```yaml
telegram:
  enabled: true
  bot_token: "123456789:AA..."
  chat_id: "123456789"
  notify_event_types: ["NEW_DEVICE"]
```

- Las alertas `CRITICAL` (`IP_SPOOF` sobre una IP fija y las `DNS_ANOMALY` sospechosas) se envían
  siempre.
- `notify_event_types` añade tipos concretos sea cual sea su severidad. Con `["NEW_DEVICE"]`
  recibirás un mensaje cada vez que un dispositivo desconocido se conecte a tu red.

### 9.4 Funcionamiento

- Los mensajes incluyen la severidad, el tipo, la MAC, la IP, la hora en UTC y los detalles en
  JSON (fabricante, nombre de equipo, puertos, dominio, según el tipo). Sus etiquetas aparecen en
  inglés: `Event` (evento), `Time` (hora) y `Details` (detalles).
- El envío ocurre en segundo plano: un Telegram lento o caído nunca retrasa la detección.
- Se envía como máximo un mensaje por segundo, el límite de Telegram por chat. Si Telegram
  responde "demasiadas peticiones" (HTTP 429), el demonio espera el tiempo que indica, hasta 30
  segundos, y reintenta.
- Un error transitorio se reintenta una vez. Si persiste, se registra en el log y la alerta se
  descarta (sigue estando en Home Assistant y en `events_log`).
- La cola admite 100 alertas pendientes. Al detenerse, el demonio intenta enviar las pendientes
  durante 5 segundos como máximo.
- El token nunca aparece en los registros, ni siquiera en los mensajes de error.
- Canales webhook adicionales (`ntfy`, `discord`, `slack`, `generic` con firma Bearer/HMAC
  opcional), `quiet_hours` (silencia `WARNING`/`INFO` sin bloquear nunca `CRITICAL`) y el resumen
  anti-ráfaga de `NEW_DEVICE` se configuran en `notifications` (sección 4.11).

---

## 10. Correlación DNS

### 10.1 Qué detecta

Con la correlación activada, el demonio lee periódicamente el registro de consultas de AdGuard
Home o Pi-hole y asocia cada consulta, por la IP de origen, a los dispositivos `iot` en línea:

- **Consulta sospechosa (`CRITICAL`):** nombre de más de 120 caracteres o con una etiqueta de más
  de 50 (indicio de túnel DNS), sufijo de `dns.suspicious_suffixes`, o subdominio de alta
  entropía típico de algoritmos de generación de dominios (DGA). El campo `reason` vale
  `dns_tunneling_length`, `suspicious_suffix` o `high_entropy_subdomain`.
- **Dominio nuevo (`WARNING`, `reason: new_domain`):** durante `dns.learning_period_hours`,
  contadas desde la primera consulta observada de cada dispositivo, se aprenden sus dominios
  habituales. Después, cada dominio fuera de esa lista genera una alerta y se incorpora a ella,
  así que cada dominio nuevo alerta una sola vez.

Las líneas base se guardan en la tabla `iot_dns_baseline` y sobreviven a los reinicios.

### 10.2 Requisito imprescindible

Los dispositivos IoT deben usar directamente tu AdGuard Home o Pi-hole como servidor DNS, y este
debe ver sus IP reales. Configura el servidor DHCP del router para que entregue la IP de AdGuard o
Pi-hole como DNS. Si el router reenvía las consultas en nombre de los clientes, todas aparecerán
con la IP del router y la correlación no encontrará ningún dispositivo.

### 10.3 AdGuard Home

```yaml
dns:
  enabled: true
  provider: "adguard"
  base_url: "http://192.168.1.2:3000"
  username: "admin"
  password: "contraseña-de-adguard"
```

`base_url` es la dirección de la interfaz web de AdGuard Home (puerto 3000 durante la instalación
inicial y normalmente 80 después). El registro de consultas debe estar activado. El demonio lee
`/control/querylog` con autenticación básica.

### 10.4 Pi-hole v6

```yaml
dns:
  enabled: true
  provider: "pihole"
  base_url: "http://192.168.1.2"
  password: "contraseña-de-aplicación"
```

Usa la contraseña de la interfaz web o, mejor, una contraseña de aplicación generada en los
ajustes de la API de Pi-hole. El demonio abre una sesión en `/api/auth`, lee `/api/queries` y
renueva la sesión si caduca.

### 10.5 Pi-hole v5

```yaml
dns:
  enabled: true
  provider: "pihole_v5"
  base_url: "http://192.168.1.2"
  password: "token-de-la-api"
```

`password` es el token de la API (Ajustes, API, "Show API token"). El demonio consulta
`/admin/api.php`. Pi-hole v5 exige enviar el token en la URL; el demonio nunca registra esa URL.

### 10.6 Ajustes

- Sube `dns.learning_period_hours` si tus dispositivos tardan en mostrar todos sus dominios
  habituales (por ejemplo, actualizaciones semanales).
- Añade a `dns.ignored_suffixes` los dominios internos de tu red.
- `dns.query_limit` debe cubrir las consultas que hace toda tu red durante
  `dns.poll_interval_sec`; si se quedan cortos, se pierden consultas entre sondeos.

---

## 11. Operación y mantenimiento

### 11.1 Registros

Formato: `fecha | nivel | módulo | mensaje`. Niveles disponibles con `--log-level`: `DEBUG`,
`INFO` (por defecto), `WARNING` y `ERROR`.

| Instalación | Comando |
| :--- | :--- |
| Docker | `docker logs -f netpresence-sentinel` |
| systemd | `journalctl -u netpresence -f` |

Mensajes útiles en el arranque:

- `Starting NetPresence Sentinel vX (iface=..., broker=..., devices=N)`: el demonio arranca con N
  dispositivos configurados.
- `Passive BPF capture started on interface ...`: la captura funciona.
- `ActiveProber started (...)`: sondeo y barrido en marcha.
- `Connected to MQTT broker ...`: conexión con el broker establecida.
- `Orphan entity removed from Home Assistant (...)`: se eliminó la entidad de un dispositivo
  retirado o que cambió de `slug` o de `role` (sección 5.6).

Con `DEBUG` se registra también cada barrido (`Soft sweep of ... completed: N hosts responded`) y
cada sondeo.

### 11.2 Salud

En Docker, `docker inspect --format '{{.State.Health.Status}}' netpresence-sentinel` devuelve
`healthy` mientras la captura funciona. El chequeo manual es:

```bash
docker exec netpresence-sentinel python3 -m netpresence.health /tmp/netpresence.heartbeat
```

El contenedor no se reinicia solo por estar `unhealthy`; el demonio reintenta la captura por su
cuenta con esperas crecientes. Si sigue `unhealthy`, revisa los registros (sección 13).

**Recarga en caliente (`SIGHUP`).** Tras editar `devices`, `presence`, `security`, `telegram`,
`notifications` o `http.auth_token` en `config.yaml`, recarga sin reiniciar el demonio:

```bash
# systemd
sudo systemctl reload netpresence
# Docker
docker kill -s HUP netpresence-sentinel
```

También puedes disparar la recarga desde el botón `Reload Configuration` de Home Assistant o con
`POST /api/reload` si el servidor HTTP local está activo. Los errores de YAML se rechazan sin
interrumpir la configuración en curso; los cambios de transporte (`network.interface`, `mqtt.host`,
`storage.db_path`, `http.enabled`/`host`/`port`) registran un aviso indicando que requieren
reinicio completo.

**Servidor HTTP local opcional y Prometheus.** Al activar `http.enabled: true` (sección 4.12),
Sentinel expone `/healthz`, métricas Prometheus en `/metrics`, `/api/status`, `/api/events`,
`/api/discover`, acciones `POST` autenticadas y un mini-panel web oscuro offline embebido en `/`.

### 11.3 Base de datos

La base de datos SQLite (`data/netpresence.db`) contiene:

| Tabla | Contenido |
| :--- | :--- |
| `devices` | Cada MAC vista: rol, slug, nombre, fabricante, IP, nombre de equipo, si es aleatoria, primera y última vez vista y estado |
| `events_log` | Cambios de estado (`STATE_CHANGE`) y alertas (`SECURITY_ALERT`) |
| `iot_port_baseline` | Puertos conocidos de cada dispositivo IoT |
| `iot_dns_baseline` | Dominios conocidos de cada dispositivo IoT |

Consultas útiles con `sqlite3` (instálalo con `sudo apt install sqlite3`):

```bash
# Dispositivos desconocidos, del más reciente al más antiguo
sqlite3 -header -column data/netpresence.db \
  "SELECT mac, last_ip, vendor, hostname, is_randomized,
          datetime(last_seen, 'unixepoch', 'localtime') AS visto
   FROM devices WHERE role = 'untrusted' ORDER BY last_seen DESC;"

# Últimas 20 alertas
sqlite3 -header -column data/netpresence.db \
  "SELECT datetime(timestamp, 'unixepoch', 'localtime') AS hora, mac, payload_json
   FROM events_log WHERE event_type = 'SECURITY_ALERT'
   ORDER BY timestamp DESC LIMIT 20;"
```

La base usa el modo WAL: junto al archivo `.db` pueden aparecer `.db-wal` y `.db-shm`, que forman
parte de ella.

**Copias de seguridad.** Con el demonio en marcha, usa la copia en caliente de SQLite:

```bash
sqlite3 data/netpresence.db ".backup 'netpresence-backup.db'"
```

O detén el demonio y copia los tres archivos.

**Empezar de cero.** Detén el demonio y borra `data/netpresence.db*`. En el siguiente arranque
todos los dispositivos que no estén en `devices` volverán a generar `NEW_DEVICE` y las líneas base
de puertos y DNS se aprenderán de nuevo.

**Retención.** Al arrancar y después una vez al día se eliminan los registros de `events_log` más
antiguos que `storage.retention_days` y los dispositivos `untrusted` ausentes que llevan más de
`storage.untrusted_retention_days` días sin actividad. Así, las MACs aleatorias de visitas y
vecinos no se acumulan. Los dispositivos de `devices`, el gateway y las líneas base se conservan
siempre.

### 11.4 Tráfico que genera el demonio

Para que sepas qué esperar en tu red:

| Tráfico | Frecuencia |
| :--- | :--- |
| ARP a toda la subred | Al arrancar y cada `sweep_interval_sec`, a `sweep_rate_pps` |
| UDP 5353, ARP e ICMPv6 NS dirigidos | Cada `probe_interval_sec` a los dispositivos en `GRACE` |
| Conexiones TCP a los puertos auditados | Cada `port_drift_interval_hours` por dispositivo `iot` |
| HTTP a AdGuard Home o Pi-hole | Cada `dns.poll_interval_sec`, si está activado |
| HTTPS a `api.telegram.org` | Solo al enviar alertas, si está activado |
| HTTP o HTTPS a cada URL de `notifications.webhooks` | Solo al enviar alertas, si hay webhooks configurados |
| MQTT al broker | Continuo |

El demonio solo envía datos fuera de tu red por Telegram y webhooks, y solo si los configuras. Un
webhook hacia un servidor propio, como un `ntfy` local, no sale de tu red.

---

## 12. Seguridad del despliegue

- **Privilegios mínimos.** El demonio se ejecuta como usuario sin privilegios con solo
  `CAP_NET_RAW` y `CAP_NET_ADMIN`. En Docker, el sistema de archivos es de solo lectura salvo
  `/app/data` y `/tmp`, y `no-new-privileges` impide ganar privilegios.
- **Secretos.** `config.yaml` contiene la contraseña MQTT, el token de Telegram, las credenciales
  DNS, las URL y tokens de los webhooks y el token del servidor HTTP. Está excluido de git y de la
  imagen Docker. Protégelo con `chmod 600` (o `640` con el grupo del servicio). No lo pegues en
  chats ni en incidencias; `--check-config` muestra un resumen sin secretos que sí puedes compartir.
- **Registros.** Los tokens y contraseñas se eliminan de los mensajes de error antes de
  registrarlos, y los registros de las bibliotecas HTTP se limitan para que nunca muestren URLs
  con credenciales.
- **Broker MQTT.** Usa un usuario propio con permisos solo sobre `netpresence/#` y
  `homeassistant/#`. Si el broker está en otra máquina de la LAN, cifra el canal con
  `mqtt.tls_enabled: true`, `mqtt.port: 8883` y `mqtt.ca_cert` para proteger las credenciales y los
  estados de presencia frente a captura pasiva o ARP spoofing.
- **Exposición.** El servidor HTTP local opcional está desactivado por defecto
  (`http.enabled: false`). Al activarlo escucha en `127.0.0.1`, rechaza arrancar fuera de loopback
  sin `http.auth_token` y exige token Bearer válido en todas las acciones `POST`.

---

## 13. Solución de problemas

### 13.1 El demonio no arranca

| Mensaje | Causa | Solución |
| :--- | :--- | :--- |
| `Configuration file not found` | Ruta de `--config` incorrecta | Comprueba la ruta. En Docker el archivo se monta en `/app/config.yaml`. |
| `Fatal startup error: ... validation error ...` | Valor fuera de rango, clave desconocida o tipo incorrecto | El mensaje indica la clave. Corrige y valida con `--check-config`. |
| `probe_interval_sec must be less than ...` | Sondeo más lento que el periodo de gracia | Baja `probe_interval_sec` o sube los periodos de gracia. |
| `network.subnet ... has N hosts` | Subred demasiado grande para el barrido | Usa una subred de 1024 hosts o menos, o `presence.sweep_enabled: false`. |
| `Duplicate MAC address` o `Duplicate slug` | Dos entradas de `devices` iguales | Elimina el duplicado. |
| `Input should be a valid string` | Una contraseña o un token formado solo por dígitos y sin comillas | Escríbelo entre comillas. |
| `Invalid YAML in ... (line N, column M)` | Error de sintaxis: comilla sin cerrar, sangría incorrecta o tabuladores | Revisa la línea indicada. El mensaje nunca cita su contenido. |
| `mqtt.ca_cert does not exist` o `does not contain a valid CA PEM certificate` | Ruta incorrecta, archivo sin permisos de lectura o PEM inválido con `mqtt.tls_enabled: true` | Comprueba la ruta, los permisos para UID 1000 o `netpresence`, y el montaje `:ro` en Docker. |
| `Failed to start BPF capture ... Operation not permitted` | Faltan `CAP_NET_RAW` o `CAP_NET_ADMIN` | Usa Docker Compose, la unidad systemd o `setpriv` (sección 3). |
| `Failed to start BPF capture ... Interface '...' not found` | La interfaz no existe | Revisa `network.interface` con `ip -br link`. |
| `Permission denied` sobre `data/` | El usuario del servicio no puede escribir | Docker: `sudo chown 1000:1000 data`. systemd: `sudo chown netpresence:netpresence data`. |

### 13.2 Presencia

| Síntoma | Causa probable | Solución |
| :--- | :--- | :--- |
| Mi teléfono nunca aparece como `home` | MAC incorrecta (la de fábrica en lugar de la privada) | Consulta la MAC de la red Wi-Fi en el teléfono (sección 5.2). |
| El teléfono alterna `home` y `not_home` | Reposo profundo o MAC privada rotativa | Sube `grace_period_sec`; en iPhone usa la dirección privada "Fija". |
| Tarda unos 5 minutos en marcar `not_home` | Comportamiento esperado: inactividad más gracia | Ajusta los tiempos (sección 6.6). |
| No se detecta ningún dispositivo | Interfaz equivocada, aislamiento de clientes o VLAN distinta | Comprueba la interfaz y que el equipo esté en la misma red que los dispositivos. |

### 13.3 Alertas

| Síntoma | Causa probable | Solución |
| :--- | :--- | :--- |
| Muchos `NEW_DEVICE` al arrancar | Primer arranque con dispositivos sin registrar | Regístralos en `devices` como `infra` o con su rol. |
| `NEW_DEVICE` repetidos de "el mismo" teléfono | MAC aleatoria no persistente | Usa la MAC privada por red, o "Fija" en iPhone. |
| `IP_SPOOF` sin ataque, con `reason: static_ip` | `gateway_mac` o `mac` incorrecta, o equipo sustituido | Verifica la MAC del equipo (secciones 4.2 y 5.2). |
| `IP_SPOOF` sin ataque, con `reason: live_conflict` | Repetidor que traduce la MAC, equipo con cable y Wi-Fi a la vez, o IP duplicada | Corrige la IP duplicada o añade la MAC a `security.arp_proxy_macs` (sección 7.2). |
| `ARP_MAC_MISMATCH` cada minuto | Repetidor que reescribe las tramas | Añade `frame_mac` a `security.arp_proxy_macs`. |
| `IOT_OFFLINE` frecuentes de un dispositivo | Ahorro de energía o cortes de corriente | Sube su `grace_period_sec` o regístralo como `infra`. |
| `PORT_DRIFT` tras actualizar un dispositivo | El firmware abrió un puerto nuevo | Verifica que es legítimo; no volverá a alertar por ese puerto. |
| `ARP_STORM` de un equipo propio | Una aplicación de escaneo de red | Revisa qué aplicación hace el escaneo. |

### 13.4 Home Assistant y MQTT

| Síntoma | Causa probable | Solución |
| :--- | :--- | :--- |
| No aparece el dispositivo NetPresence Sentinel | Integración MQTT ausente, prefijo distinto o credenciales incorrectas | Revisa `mqtt.discovery_prefix` y busca `Connected to MQTT broker` en los registros. |
| Entidades `unavailable` | El demonio está detenido o desconectado del broker | Revisa los registros del demonio y que el broker esté en marcha. |
| Desconexiones continuas del broker | Dos clientes con el mismo `client_id` | Usa un `mqtt.client_id` distinto en cada instancia. |
| Los estados no se actualizan tras reiniciar Home Assistant | El broker no reenvía el mensaje de nacimiento | Comprueba que Home Assistant publica `homeassistant/status`; reinicia el demonio. |
| `CERTIFICATE_VERIFY_FAILED` en los registros | Falta `mqtt.ca_cert` para una CA propia o la IP/host del broker no está en el SAN del certificado | Configura `mqtt.ca_cert` con el PEM de la CA e incluye la IP o nombre DNS en `subjectAltName` (o usa `mqtt.tls_insecure: true` solo en pruebas). |

### 13.5 Telegram

| Síntoma | Causa probable | Solución |
| :--- | :--- | :--- |
| No llega ningún mensaje | `telegram.enabled: false`, token o `chat_id` incorrectos | Prueba con `curl` (sección 9.2) y revisa los registros. |
| `HTTP 403 Forbidden` en los registros | Nunca escribiste `/start` al bot o lo bloqueaste | Escríbele `/start`. |
| `HTTP 400 Bad Request` | `chat_id` incorrecto | Obtén de nuevo el `chat_id` con `getUpdates`. |
| No llegan los `NEW_DEVICE` | No está en `notify_event_types` | Añade `NEW_DEVICE` a `telegram.notify_event_types`. |

### 13.6 Docker

| Síntoma | Causa probable | Solución |
| :--- | :--- | :--- |
| Estado `unhealthy` | La captura está caída (interfaz desconectada) o el comando no incluye `--heartbeat-file` | Revisa los mensajes `BPF capture ... is inactive` y el comando del contenedor. |
| El contenedor se reinicia en bucle | Error de configuración | `docker logs netpresence-sentinel` muestra `Fatal startup error`. |

---

## 14. Preguntas frecuentes

**¿Necesita acceso al router?** No. Funciona solo con lo que circula por la red local.

**¿Funciona si el equipo está conectado por Wi-Fi?** Sí. El cable es preferible, pero por Wi-Fi
funciona siempre que el punto de acceso no aísle a los clientes.

**¿Afecta a los teléfonos que usan una VPN como Tailscale?** No. La VPN cifra el tráfico de las
aplicaciones, pero el teléfono sigue conectado al Wi-Fi con su MAC y sigue respondiendo a ARP.

**¿Puedo ejecutar dos instancias?** Sí, incluso contra el mismo broker y el mismo Home Assistant
(por ejemplo, una por cada VLAN). Asigna a cada instancia un `mqtt.base_topic`, un `mqtt.client_id`
y un `storage.db_path` distintos: los tópicos de descubrimiento, los `unique_id` y el dispositivo
virtual de Home Assistant se derivan automáticamente de `mqtt.base_topic` para que no colisionen.

**¿Se puede ejecutar en una Raspberry Pi?** Sí, en cualquier Linux con Python 3.12 o Docker.

**¿Qué datos salen de mi red?** Solo las alertas enviadas por Telegram o por webhooks externos, si
los configuras. Todo lo demás se queda en el equipo y en tu broker MQTT.

**¿Qué pasa si se cae Home Assistant?** El demonio sigue funcionando, guarda el estado y las
alertas críticas siguen llegando por Telegram y webhooks, si los configuraste. Al volver Home
Assistant, el estado se republica.

**¿Cuánto tarda en detectar que llego a casa?** Normalmente uno o dos segundos desde que el
teléfono se conecta al Wi-Fi.

---

## 15. Referencia de la línea de comandos

```text
netpresence [--config RUTA] [--log-level NIVEL] [--heartbeat-file RUTA]
            [--check-config | --status | --events [--limit N]
             | --reset-baseline SLUG_O_MAC | --discover [--active]]
```

| Opción | Por defecto | Descripción |
| :--- | :--- | :--- |
| `--config` | `config.yaml` | Ruta del archivo de configuración. |
| `--log-level` | `INFO` | `DEBUG`, `INFO`, `WARNING` o `ERROR`. |
| `--heartbeat-file` | desactivado | Archivo que el demonio actualiza cada 15 segundos mientras la captura funciona; lo usa el `HEALTHCHECK` de Docker. Se borra al detenerse. |
| `--check-config` | | Valida la configuración, muestra un resumen sin secretos y termina. No captura tráfico. |
| `--status` | | Consulta la base SQLite en solo lectura y muestra el estado, huellas pasivas e IPv6 de los dispositivos registrados. |
| `--events` | | Muestra los últimos eventos de `events_log` (cambios de estado y alertas) en solo lectura. |
| `--limit` | `20` | Número máximo de registros a mostrar con `--events`. |
| `--reset-baseline` | | Reinicia las líneas base de puertos y DNS de un dispositivo IoT (por slug o MAC). |
| `--discover` | | Lee los equipos desconocidos (`untrusted`) de SQLite en solo lectura e imprime un bloque YAML `devices:` con slugs y roles sugeridos. |
| `--active` | | Combinado con `--discover`: ejecuta un barrido ARP y una consulta multicast mDNS antes de generar el YAML (requiere `CAP_NET_RAW`). |

Códigos de salida: `0` en una parada normal o con una configuración válida; `1` ante un error de
configuración o de arranque.

El demonio se detiene de forma ordenada con `SIGTERM` o `SIGINT` (`Ctrl+C`), y recarga
`config.yaml` en caliente al recibir `SIGHUP` (`systemctl reload netpresence` o
`docker kill -s HUP`).

**Chequeo de salud:**

```text
python3 -m netpresence.health ARCHIVO [--max-age SEGUNDOS]
```

Termina con `0` si el archivo se actualizó hace menos de `--max-age` segundos (60 por defecto) y
con `1` si no existe o está vencido.
