FROM python:3.12-slim

# The container runs with a read-only root filesystem: PYTHONDONTWRITEBYTECODE prevents writes to
# `__pycache__` and XDG_CACHE_HOME redirects Scapy's protocol and OUI caches to the `/tmp` tmpfs.
# PYTHONUNBUFFERED flushes every log line to `docker logs` immediately without buffering.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    XDG_CACHE_HOME=/tmp

# Install libpcap (falling back between Debian's 64-bit time_t package `libpcap0.8t64` and the
# classic `libpcap0.8`), `ca-certificates` for verifying public-CA MQTT TLS brokers, and `setpriv`
# to drop privileges at container startup.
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

# Keep application code and the Python environment root-owned (read-only for the daemon); the
# service user (UID 1000) receives write permissions strictly on `/app/data` and the `/tmp` tmpfs.
RUN pip install --no-cache-dir . \
    && mkdir -p /app/data \
    && chown 1000:1000 /app/data

# `USER` is intentionally omitted: Docker does not grant effective capabilities to a process that
# starts as a non-root user (`cap_add` only widens the bounding set), and `no-new-privileges`
# blocks file capabilities set via `setcap`. Instead, the container launches as root holding only
# NET_RAW, NET_ADMIN, SETUID, and SETGID (declared in `docker-compose.yml`), and the `setpriv`
# ENTRYPOINT drops to 1000:1000 while retaining solely NET_RAW and NET_ADMIN as ambient
# capabilities before exec'ing the daemon—mirroring systemd's `AmbientCapabilities`.

STOPSIGNAL SIGTERM

# The daemon touches `/tmp/netpresence.heartbeat` every 15 s while BPF capture remains active
# (see `--heartbeat-file` in CMD); the probe fails if the file is absent or older than 60 s.
# Any CMD override must preserve `--heartbeat-file` or Docker will mark the container unhealthy.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["python3", "-m", "netpresence.health", "/tmp/netpresence.heartbeat", "--max-age", "60"]

ENTRYPOINT ["setpriv", "--reuid=1000", "--regid=1000", "--clear-groups", \
            "--inh-caps=-all,+net_raw,+net_admin", "--ambient-caps=-all,+net_raw,+net_admin", \
            "--no-new-privs", "--"]

CMD ["netpresence", "--config", "/app/config.yaml", "--heartbeat-file", "/tmp/netpresence.heartbeat"]
