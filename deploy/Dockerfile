FROM python:3.12-slim

# El contenedor se ejecuta con la raíz en solo lectura: PYTHONDONTWRITEBYTECODE evita intentos de
# escribir `__pycache__` y XDG_CACHE_HOME lleva la caché de protocolos y fabricantes de Scapy al
# tmpfs de /tmp. PYTHONUNBUFFERED entrega cada registro a `docker logs` sin retenerlo en un búfer.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    XDG_CACHE_HOME=/tmp

# Se instala libpcap (con alternativa entre libpcap0.8t64 de la transición time_t de 64 bits en
# Debian reciente y el nombre clásico libpcap0.8), ca-certificates para verificar brokers MQTT TLS
# firmados por CAs públicas y setpriv para bajar privilegios al iniciar.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && (apt-get install -y --no-install-recommends libpcap0.8t64 \
        || apt-get install -y --no-install-recommends libpcap0.8) \
    && (command -v setpriv >/dev/null 2>&1 \
        || apt-get install -y --no-install-recommends setpriv) \
    && rm -rf /var/lib/apt/lists/* \
    && setpriv --version \
    && groupadd --gid 1000 netpresence \
    && useradd --uid 1000 --gid 1000 --shell /usr/sbin/nologin --create-home netpresence

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src

# El código y el entorno Python quedan propiedad de root (solo lectura para el demonio); el usuario
# de servicio (UID 1000) únicamente tiene permisos de escritura sobre /app/data y el tmpfs /tmp.
RUN pip install --no-cache-dir . \
    && mkdir -p /app/data \
    && chown 1000:1000 /app/data

# Se omite deliberadamente la directiva USER: Docker no transfiere capacidades efectivas a un
# proceso que arranca como usuario sin privilegios (`cap_add` solo amplía el bounding set) y
# `no-new-privileges` bloquea las file capabilities de setcap. Por ello el contenedor inicia como
# root con únicamente NET_RAW, NET_ADMIN, SETUID y SETGID (definidas en docker-compose.yml) y el
# ENTRYPOINT con setpriv desciende a 1000:1000 conservando solo NET_RAW y NET_ADMIN como
# capacidades ambient antes de ejecutar el demonio, replicando AmbientCapabilities de systemd.

STOPSIGNAL SIGTERM

# El demonio refresca /tmp/netpresence.heartbeat cada 15 s mientras la captura BPF permanece activa
# (ver --heartbeat-file en CMD); el chequeo falla si el archivo falta o supera los 60 s de antigüedad.
# Cualquier sobrescritura de CMD debe preservar --heartbeat-file para no marcar el contenedor unhealthy.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["python3", "-m", "netpresence.health", "/tmp/netpresence.heartbeat", "--max-age", "60"]

ENTRYPOINT ["setpriv", "--reuid=1000", "--regid=1000", "--clear-groups", \
            "--inh-caps=-all,+net_raw,+net_admin", "--ambient-caps=-all,+net_raw,+net_admin", \
            "--no-new-privs", "--"]

CMD ["netpresence", "--config", "/app/config.yaml", "--heartbeat-file", "/tmp/netpresence.heartbeat"]
