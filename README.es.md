# NetPresence Sentinel

[![CI](https://github.com/kahz12/NetPresence-Sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/kahz12/NetPresence-Sentinel/actions/workflows/ci.yml)

NetPresence Sentinel es un demonio para Linux que indica a Home Assistant quién está en casa y avisa
cuando algo en la red local no es normal. Funciona escuchando la red: sin aplicación en el teléfono,
sin acceso al router y sin cuenta en la nube.

[English version](README.md)

![Panel web local con dispositivos, estados de presencia y alertas de seguridad](docs/images/dashboard.png)

*El panel web local opcional, con dispositivos simulados.*

## Qué hace

| Área | Comportamiento |
| :--- | :--- |
| Presencia | Sigue los teléfonos por IPv4 e IPv6. Sondea los dispositivos en silencio antes de darlos por ausentes, lo que reduce las salidas falsas de teléfonos en reposo. |
| Seguridad de red | Alerta de dispositivos desconocidos, suplantación ARP y NDP, servidores DHCP intrusos, routers IPv6 no autorizados y ráfagas ARP. |
| Seguridad IoT | Aprende los puertos abiertos de cada dispositivo y alerta de los cambios, o aplica las listas de puertos y dominios que declares. También avisa cuando un dispositivo se desconecta. |
| Correlación DNS | De forma opcional, lee los registros de AdGuard Home o Pi-hole para señalar dominios nuevos, túneles y nombres generados por algoritmo en dispositivos IoT. |
| Home Assistant | Crea sus entidades mediante MQTT Auto-Discovery, con botones para limpiar alertas, lanzar un barrido y recargar la configuración. |
| Notificaciones | Envía alertas a Telegram, ntfy, Discord, Slack o un webhook firmado, incluso con Home Assistant caído. |

Con los valores por defecto, una llegada suele notificarse en uno o dos segundos y una salida unos
cinco minutos después del último paquete del teléfono.

## Por qué NetPresence Sentinel

- **Privado por diseño.** No hay cuenta ni telemetría. El estado y el historial se guardan en un
  archivo SQLite local, y nada sale de la red salvo las notificaciones que actives.
- **Hecho para Home Assistant.** La presencia, las alertas de seguridad y los controles son
  entidades que puedes automatizar, sin configurar nada a mano en Home Assistant.
- **Presencia y seguridad en un solo servicio.** La misma captura que detecta una llegada también
  revela a un intruso, así que un único demonio ligero cubre ambas tareas.
- **Alertas que puedes verificar.** Cada una incluye la evidencia que la provocó, como las
  direcciones MAC esperada y observada o el nuevo puerto abierto.
- **Estable ante reinicios.** El estado se guarda en disco y los dispositivos reciben un nuevo
  periodo de gracia al arrancar, de modo que un corte de luz no provoca salidas falsas.
- **Fuera del camino del tráfico.** Si el demonio se detiene, la conexión sigue funcionando.
- **Libre y abierto.** El código completo tiene licencia MIT, tipado estricto y pruebas en Python
  3.12 a 3.14.

## Capturas

Tomadas de un despliegue con Docker en una red doméstica real. Las direcciones, los nombres y las
fechas se han sustituido.

![Panel web en una red real con trece dispositivos registrados y eventos recientes](docs/images/dashboard-live.png)

La misma información está disponible desde la línea de comandos:

![Salida del comando de estado con los dispositivos por estado y rol](docs/images/cli-status.png)

## Inicio rápido

Necesitas un equipo Linux en la misma red que tus dispositivos, Docker con Compose y un broker MQTT
conectado a Home Assistant.

```bash
git clone https://github.com/kahz12/NetPresence-Sentinel.git netpresence-sentinel
cd netpresence-sentinel
cp config.example.yaml config.yaml
```

Edita las secciones `network`, `mqtt` y `devices` de `config.yaml`. Después, valida el archivo e
inicia el demonio:

```bash
docker compose -f deploy/docker-compose.yml run --rm netpresence-sentinel \
    netpresence --config /app/config.yaml --check-config
docker compose -f deploy/docker-compose.yml up -d --build
docker logs -f netpresence-sentinel
```

El contenedor se ejecuta con el UID 1000, que debe poder leer `config.yaml` y escribir en `data/`.

Para completar `devices`, sustituye `--check-config` por `--discover --active`. Esa orden explora tu
subred e imprime un bloque YAML listo para pegar.

Para instalarlo sin Docker (Python 3.12 o posterior), consulta
[servicio systemd nativo](docs/guia-de-uso.md#33-opción-b-servicio-systemd-nativo).

## Limitaciones

- Solo ve los dispositivos de su propia subred y VLAN, y necesita un punto de acceso sin aislamiento
  de clientes.
- En una red conmutada no puede ver paquetes ARP falsificados que se envían solo a otro equipo.
- Los teléfonos deben mantener una dirección MAC estable en tu red Wi-Fi.
- Detecta y avisa, pero no bloquea. Complementa a un firewall; no lo sustituye.

## Seguridad

- El demonio se ejecuta con un usuario sin privilegios y solo con `CAP_NET_RAW` y `CAP_NET_ADMIN`. El
  contenedor tiene el sistema de archivos en solo lectura.
- El panel web local, la API REST y las métricas Prometheus vienen desactivados. Para exponerlos
  fuera del equipo se exige un token.
- `config.yaml` contiene credenciales. Está excluido de Git y de la imagen Docker, y los secretos se
  eliminan de los registros.

## Documentación

- [Guía de uso](docs/guia-de-uso.md): instalación, configuración, alertas, automatizaciones y
  resolución de problemas.
- [Plantilla de configuración](config.example.yaml): todas las secciones, comentadas en inglés.

## Desarrollo

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
.venv/bin/ruff check .
.venv/bin/mypy
```

Las pruebas no necesitan privilegios ni envían tráfico a la red.

## Licencia

[MIT](LICENSE)
