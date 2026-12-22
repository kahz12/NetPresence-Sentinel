"""Repositorio asíncrono de dispositivos, historial de eventos y líneas base IoT (puertos y DNS)."""

import asyncio
import contextlib
import json
from collections.abc import AsyncIterator, Collection
from pathlib import Path
from types import TracebackType
from typing import Any, Self

import aiosqlite

from netpresence.models import DeviceRecord, DeviceRole, PresenceState, normalize_mac

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY,
    slug TEXT UNIQUE,
    name TEXT,
    role TEXT NOT NULL DEFAULT 'untrusted', -- person | iot | infra | untrusted
    vendor TEXT,
    last_ip TEXT,
    hostname TEXT,
    is_randomized INTEGER NOT NULL DEFAULT 0,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    state TEXT NOT NULL DEFAULT 'AWAY'      -- HOME | GRACE | AWAY
);

CREATE TABLE IF NOT EXISTS events_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    mac TEXT NOT NULL,
    event_type TEXT NOT NULL,               -- STATE_CHANGE | SECURITY_ALERT
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS iot_port_baseline (
    mac TEXT NOT NULL,
    port INTEGER NOT NULL,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    PRIMARY KEY (mac, port)
);

CREATE TABLE IF NOT EXISTS iot_dns_baseline (
    mac TEXT NOT NULL,
    domain TEXT NOT NULL,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (mac, domain)
);

CREATE TABLE IF NOT EXISTS daemon_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON events_log(timestamp);
""".strip()


def _parse_role(raw: object) -> DeviceRole:
    role_str = str(raw)
    if role_str == "person":
        return "person"
    if role_str == "iot":
        return "iot"
    if role_str == "infra":
        return "infra"
    return "untrusted"


def _row_to_device_record(row: aiosqlite.Row) -> DeviceRecord:
    return DeviceRecord(
        mac=str(row["mac"]),
        slug=str(row["slug"]) if row["slug"] is not None else None,
        name=str(row["name"]) if row["name"] is not None else None,
        role=_parse_role(row["role"]),
        vendor=str(row["vendor"]) if row["vendor"] is not None else None,
        last_ip=str(row["last_ip"]) if row["last_ip"] is not None else None,
        hostname=str(row["hostname"]) if row["hostname"] is not None else None,
        is_randomized=bool(row["is_randomized"]),
        first_seen=float(row["first_seen"]),
        last_seen=float(row["last_seen"]),
        state=PresenceState(str(row["state"])),
    )


class DeviceRepository:
    """Acceso asíncrono a SQLite con `PRAGMA journal_mode=WAL` y `synchronous=NORMAL`."""

    def __init__(self, db_path: Path, *, read_only: bool = False) -> None:
        self._db_path = db_path
        self._read_only = read_only
        self._conn: aiosqlite.Connection | None = None
        self._batch_depth = 0

    async def _maybe_commit(self, conn: aiosqlite.Connection) -> None:
        if self._batch_depth == 0:
            await conn.commit()

    @contextlib.asynccontextmanager
    async def batch(self) -> AsyncIterator[None]:
        """Agrupa múltiples escrituras en una única transacción SQLite para reducir fsync.

        Admite anidamiento mediante `_batch_depth`: solo el bloque más externo ejecuta `commit()`
        al salir con éxito o `rollback()` si se propaga una excepción.
        """
        conn = self._require_conn()
        self._batch_depth += 1
        try:
            yield
        except BaseException:
            self._batch_depth -= 1
            if self._batch_depth == 0:
                with contextlib.suppress(aiosqlite.Error):
                    await conn.rollback()
            raise
        else:
            self._batch_depth -= 1
            if self._batch_depth == 0:
                await conn.commit()

    async def __aenter__(self) -> Self:
        await self.connect()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    def _require_conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("DeviceRepository no está conectado")
        return self._conn

    async def connect(self) -> None:
        """Abre la conexión SQLite, habilita modo WAL y aplica `SCHEMA_SQL`."""
        if self._conn is not None:
            return

        if self._read_only:
            if not self._db_path.is_file():
                raise FileNotFoundError(f"Base de datos no encontrada: {self._db_path}")
            # La apertura por URI con `mode=ro` impide crear archivos vacíos o ejecutar DDL en
            # consultas CLI, y permite leer en paralelo mientras el demonio escribe en modo WAL.
            uri = f"{self._db_path.resolve().as_uri()}?mode=ro"
            conn = await aiosqlite.connect(uri, uri=True)
            conn.row_factory = aiosqlite.Row
            await conn.execute("PRAGMA busy_timeout=5000;")
            self._conn = conn
            return

        await asyncio.to_thread(self._db_path.parent.mkdir, parents=True, exist_ok=True)
        conn = await aiosqlite.connect(self._db_path)
        conn.row_factory = aiosqlite.Row
        # WAL habilita lecturas externas (consultas sqlite3 o copias en caliente) sin bloquear al
        # demonio; `synchronous=NORMAL` reduce fsync en tarjetas SD/eMMC preservando consistencia
        # ante caídas del proceso; `busy_timeout` absorbe bloqueos breves de respaldo.
        await conn.execute("PRAGMA journal_mode=WAL;")
        await conn.execute("PRAGMA synchronous=NORMAL;")
        await conn.execute("PRAGMA foreign_keys=ON;")
        await conn.execute("PRAGMA busy_timeout=5000;")
        await conn.executescript(SCHEMA_SQL)
        await conn.commit()
        self._conn = conn

    async def close(self) -> None:
        """Ejecuta checkpoint WAL truncado y cierra la conexión SQLite de forma segura."""
        if self._conn is not None:
            if not self._read_only:
                # Consolida las páginas pendientes del WAL en el archivo `.db` principal y trunca el
                # `.db-wal` a cero bytes para dejar el repositorio autocontenido al detenerse.
                with contextlib.suppress(aiosqlite.Error):
                    await self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            await self._conn.close()
            self._conn = None

    async def get_journal_mode(self) -> str:
        """Retorna el modo de journal activo de SQLite (esperado: `wal`)."""
        conn = self._require_conn()
        async with conn.execute("PRAGMA journal_mode;") as cursor:
            row = await cursor.fetchone()
        return str(row[0]).lower() if row is not None else ""

    async def upsert_device(
        self,
        *,
        mac: str,
        timestamp: float,
        slug: str | None = None,
        name: str | None = None,
        role: DeviceRole = "untrusted",
        vendor: str | None = None,
        last_ip: str | None = None,
        hostname: str | None = None,
        is_randomized: bool = False,
        state: PresenceState = PresenceState.AWAY,
    ) -> None:
        """Inserta o actualiza un dispositivo preservando campos previamente conocidos.

        Si `slug` ya pertenece a otra MAC (p. ej. un teléfono reemplazado que conserva su slug en
        config.yaml), se libera de la MAC anterior para respetar la restricción UNIQUE. En caso de
        conflicto sobre `mac`, `COALESCE` evita borrar IP o hostname previos cuando llegan tramas
        sin esos metadatos (como un ARP Probe), `role` nunca se degrada a `untrusted` desde eventos
        pasivos y `MAX(last_seen)` protege frente a marcas temporales desordenadas.
        """
        conn = self._require_conn()
        normalized_mac = normalize_mac(mac)
        if slug is not None:
            await conn.execute(
                "UPDATE devices SET slug = NULL WHERE slug = ? AND mac <> ?",
                (slug, normalized_mac),
            )
        await conn.execute(
            """
            INSERT INTO devices (
                mac, slug, name, role, vendor, last_ip, hostname,
                is_randomized, first_seen, last_seen, state
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(mac) DO UPDATE SET
                slug = COALESCE(excluded.slug, devices.slug),
                name = COALESCE(excluded.name, devices.name),
                role = CASE
                    WHEN excluded.role != 'untrusted' THEN excluded.role
                    ELSE devices.role
                END,
                vendor = COALESCE(excluded.vendor, devices.vendor),
                last_ip = COALESCE(excluded.last_ip, devices.last_ip),
                hostname = COALESCE(excluded.hostname, devices.hostname),
                is_randomized = CASE
                    WHEN excluded.is_randomized != 0 THEN 1
                    ELSE devices.is_randomized
                END,
                last_seen = MAX(devices.last_seen, excluded.last_seen),
                state = excluded.state
            """,
            (
                normalized_mac,
                slug,
                name,
                role,
                vendor,
                last_ip,
                hostname,
                int(is_randomized),
                timestamp,
                timestamp,
                state.value,
            ),
        )
        await self._maybe_commit(conn)

    async def demote_unconfigured_devices(self, configured_macs: Collection[str]) -> int:
        """Degrada a `untrusted` y sin slug los dispositivos que ya no están en config.yaml."""
        conn = self._require_conn()
        normalized = sorted({normalize_mac(mac) for mac in configured_macs})
        # `json_each(?)` enlaza la lista completa como un único parámetro JSON, evitando construir
        # cláusulas `IN (?, ?, ...)` dinámicas y funcionando sin casos especiales con lista vacía.
        cursor = await conn.execute(
            """
            UPDATE devices
            SET slug = NULL,
                role = 'untrusted'
            WHERE (slug IS NOT NULL OR role <> 'untrusted')
              AND mac NOT IN (SELECT value FROM json_each(?))
            """,
            (json.dumps(normalized),),
        )
        await self._maybe_commit(conn)
        return int(cursor.rowcount) if cursor.rowcount is not None and cursor.rowcount > 0 else 0

    async def update_device_state(
        self,
        mac: str,
        state: PresenceState,
        *,
        last_seen: float | None = None,
        last_ip: str | None = None,
        hostname: str | None = None,
    ) -> None:
        """Actualiza el estado y metadatos recientes de un dispositivo existente."""
        conn = self._require_conn()
        normalized_mac = normalize_mac(mac)
        await conn.execute(
            """
            UPDATE devices
            SET state = ?,
                last_seen = CASE
                    WHEN ? IS NOT NULL THEN MAX(last_seen, ?)
                    ELSE last_seen
                END,
                last_ip = COALESCE(?, last_ip),
                hostname = COALESCE(?, hostname)
            WHERE mac = ?
            """,
            (
                state.value,
                last_seen,
                last_seen,
                last_ip,
                hostname,
                normalized_mac,
            ),
        )
        await self._maybe_commit(conn)

    async def get_device(self, mac: str) -> DeviceRecord | None:
        """Obtiene el registro persistido para una MAC o `None` si no existe."""
        conn = self._require_conn()
        normalized_mac = normalize_mac(mac)
        async with conn.execute(
            """
            SELECT mac, slug, name, role, vendor, last_ip, hostname,
                   is_randomized, first_seen, last_seen, state
            FROM devices
            WHERE mac = ?
            """,
            (normalized_mac,),
        ) as cursor:
            row = await cursor.fetchone()
        return _row_to_device_record(row) if row is not None else None

    async def list_devices(self) -> list[DeviceRecord]:
        """Retorna todos los dispositivos persistidos ordenados por MAC."""
        conn = self._require_conn()
        async with conn.execute(
            """
            SELECT mac, slug, name, role, vendor, last_ip, hostname,
                   is_randomized, first_seen, last_seen, state
            FROM devices
            ORDER BY mac ASC
            """
        ) as cursor:
            rows = await cursor.fetchall()
        return [_row_to_device_record(row) for row in rows]

    async def log_event(
        self,
        *,
        timestamp: float,
        mac: str,
        event_type: str,
        payload: dict[str, Any],
    ) -> None:
        """Registra un evento de transición o alerta en `events_log`."""
        conn = self._require_conn()
        normalized_mac = normalize_mac(mac)
        await conn.execute(
            """
            INSERT INTO events_log (timestamp, mac, event_type, payload_json)
            VALUES (?, ?, ?, ?)
            """,
            (timestamp, normalized_mac, event_type, json.dumps(payload)),
        )
        await self._maybe_commit(conn)

    async def list_recent_events(self, limit: int = 100) -> list[dict[str, Any]]:
        """Consulta los eventos más recientes de `events_log`."""
        conn = self._require_conn()
        async with conn.execute(
            """
            SELECT id, timestamp, mac, event_type, payload_json
            FROM events_log
            ORDER BY timestamp DESC, id DESC
            LIMIT ?
            """,
            (limit,),
        ) as cursor:
            rows = await cursor.fetchall()
        return [
            {
                "id": int(row["id"]),
                "timestamp": float(row["timestamp"]),
                "mac": str(row["mac"]),
                "event_type": str(row["event_type"]),
                "payload": json.loads(str(row["payload_json"])),
            }
            for row in rows
        ]

    async def get_iot_port_baseline(self, mac: str) -> tuple[bool, set[int], float | None]:
        """Obtiene `(has_baseline, open_ports, last_scan_ts)` desde `iot_port_baseline`."""
        conn = self._require_conn()
        normalized_mac = normalize_mac(mac)
        async with conn.execute(
            """
            SELECT port, last_seen
            FROM iot_port_baseline
            WHERE mac = ?
            """,
            (normalized_mac,),
        ) as cursor:
            rows = await cursor.fetchall()

        if not rows:
            return False, set(), None

        ports = {int(row["port"]) for row in rows if int(row["port"]) > 0}
        last_scan = max(float(row["last_seen"]) for row in rows)
        return True, ports, last_scan

    async def save_iot_port_baseline(
        self,
        mac: str,
        open_ports: set[int] | frozenset[int],
        timestamp: float,
    ) -> None:
        """Guarda o actualiza la línea base de puertos IoT de un dispositivo.

        Siempre se escribe una fila centinela con `port=0` (no es un puerto TCP válido). Así un
        dispositivo auditado sin ningún puerto abierto sigue teniendo línea base, y su `last_seen`
        registra la fecha del último escaneo. `get_iot_port_baseline` excluye esa fila al devolver
        los puertos. Los puertos se acumulan: uno que se cierra no se elimina de la línea base.
        """
        conn = self._require_conn()
        normalized_mac = normalize_mac(mac)
        rows = [(normalized_mac, 0, timestamp, timestamp)]
        rows.extend((normalized_mac, port, timestamp, timestamp) for port in sorted(open_ports))
        await conn.executemany(
            """
            INSERT INTO iot_port_baseline (mac, port, first_seen, last_seen)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(mac, port) DO UPDATE SET
                last_seen = MAX(iot_port_baseline.last_seen, excluded.last_seen)
            """,
            rows,
        )
        await self._maybe_commit(conn)

    async def list_iot_last_scans(self) -> dict[str, float]:
        """Retorna el último timestamp de escaneo de puertos registrado por cada MAC IoT."""
        conn = self._require_conn()
        async with conn.execute(
            """
            SELECT mac, MAX(last_seen) AS last_scan
            FROM iot_port_baseline
            GROUP BY mac
            """
        ) as cursor:
            rows = await cursor.fetchall()
        return {str(row["mac"]): float(row["last_scan"]) for row in rows}

    async def prune_events(self, *, older_than_ts: float) -> int:
        """Elimina registros de `events_log` anteriores a `older_than_ts` usando idx_events_ts."""
        conn = self._require_conn()
        cursor = await conn.execute(
            "DELETE FROM events_log WHERE timestamp < ?",
            (older_than_ts,),
        )
        await self._maybe_commit(conn)
        return int(cursor.rowcount) if cursor.rowcount is not None and cursor.rowcount > 0 else 0

    async def delete_untrusted_devices(self, macs: Collection[str]) -> int:
        """Elimina de `devices` las MACs indicadas, solo si su rol persistido es `untrusted`."""
        conn = self._require_conn()
        normalized = sorted({normalize_mac(mac) for mac in macs})
        cursor = await conn.execute(
            """
            DELETE FROM devices
            WHERE role = 'untrusted'
              AND mac IN (SELECT value FROM json_each(?))
            """,
            (json.dumps(normalized),),
        )
        await self._maybe_commit(conn)
        return int(cursor.rowcount) if cursor.rowcount is not None and cursor.rowcount > 0 else 0

    async def prune_orphan_iot_baselines(self, active_iot_macs: Collection[str]) -> int:
        """Elimina líneas base de puertos y DNS de MACs que ya no figuran como IoT activas."""
        conn = self._require_conn()
        normalized = json.dumps(sorted({normalize_mac(mac) for mac in active_iot_macs}))
        ports_cur = await conn.execute(
            """
            DELETE FROM iot_port_baseline
            WHERE mac NOT IN (SELECT value FROM json_each(?))
            """,
            (normalized,),
        )
        dns_cur = await conn.execute(
            """
            DELETE FROM iot_dns_baseline
            WHERE mac NOT IN (SELECT value FROM json_each(?))
            """,
            (normalized,),
        )
        await self._maybe_commit(conn)
        ports_deleted = (
            int(ports_cur.rowcount)
            if ports_cur.rowcount is not None and ports_cur.rowcount > 0
            else 0
        )
        dns_deleted = (
            int(dns_cur.rowcount) if dns_cur.rowcount is not None and dns_cur.rowcount > 0 else 0
        )
        return ports_deleted + dns_deleted

    async def prune_iot_dns_baseline(self, *, older_than_ts: float) -> int:
        """Elimina dominios antiguos de `iot_dns_baseline` conservando el ancla `__baseline__`."""
        conn = self._require_conn()
        cursor = await conn.execute(
            """
            DELETE FROM iot_dns_baseline
            WHERE domain <> '__baseline__'
              AND last_seen < ?
            """,
            (older_than_ts,),
        )
        await self._maybe_commit(conn)
        return int(cursor.rowcount) if cursor.rowcount is not None and cursor.rowcount > 0 else 0

    async def reset_iot_baselines(self, mac: str) -> tuple[int, int]:
        """Elimina las líneas base de puertos y DNS de una MAC para reaprenderlas desde cero."""
        conn = self._require_conn()
        normalized_mac = normalize_mac(mac)
        ports_cur = await conn.execute(
            "DELETE FROM iot_port_baseline WHERE mac = ?",
            (normalized_mac,),
        )
        dns_cur = await conn.execute(
            "DELETE FROM iot_dns_baseline WHERE mac = ?",
            (normalized_mac,),
        )
        await self._maybe_commit(conn)
        ports_deleted = (
            int(ports_cur.rowcount)
            if ports_cur.rowcount is not None and ports_cur.rowcount > 0
            else 0
        )
        dns_deleted = (
            int(dns_cur.rowcount) if dns_cur.rowcount is not None and dns_cur.rowcount > 0 else 0
        )
        return ports_deleted, dns_deleted

    async def get_iot_dns_baseline(self, mac: str) -> tuple[float | None, set[str]]:
        """Obtiene `(baseline_started_at, known_domains)` desde `iot_dns_baseline`."""
        conn = self._require_conn()
        normalized_mac = normalize_mac(mac)
        async with conn.execute(
            """
            SELECT domain, first_seen
            FROM iot_dns_baseline
            WHERE mac = ?
            """,
            (normalized_mac,),
        ) as cursor:
            rows = await cursor.fetchall()

        if not rows:
            return None, set()

        started_at = min(float(row["first_seen"]) for row in rows)
        domains = {str(row["domain"]) for row in rows if str(row["domain"]) != "__baseline__"}
        return started_at, domains

    async def record_iot_dns_domains(
        self,
        mac: str,
        domains: set[str] | frozenset[str],
        timestamp: float,
    ) -> None:
        """Registra dominios observados en la línea base DNS de un dispositivo IoT.

        Siempre se inserta la fila centinela `"__baseline__"` (análoga a `port=0` en
        `iot_port_baseline`) para anclar en `MIN(first_seen)` el inicio de la ventana de
        aprendizaje aunque el lote llegue vacío. `get_iot_dns_baseline` excluye esta marca al
        devolver los dominios aprendidos.
        """
        conn = self._require_conn()
        normalized_mac = normalize_mac(mac)
        rows = [(normalized_mac, "__baseline__", timestamp, timestamp)]
        rows.extend((normalized_mac, domain, timestamp, timestamp) for domain in sorted(domains))
        await conn.executemany(
            """
            INSERT INTO iot_dns_baseline (mac, domain, first_seen, last_seen, hit_count)
            VALUES (?, ?, ?, ?, 1)
            ON CONFLICT(mac, domain) DO UPDATE SET
                last_seen = MAX(iot_dns_baseline.last_seen, excluded.last_seen),
                hit_count = iot_dns_baseline.hit_count + 1
            """,
            rows,
        )
        await self._maybe_commit(conn)

    async def get_daemon_state(self, key: str) -> str | None:
        """Obtiene un valor de estado operativo persistido por clave o `None` si no existe."""
        conn = self._require_conn()
        async with conn.execute(
            "SELECT value FROM daemon_state WHERE key = ?",
            (key,),
        ) as cursor:
            row = await cursor.fetchone()
        return str(row["value"]) if row is not None else None

    async def set_daemon_state(self, key: str, value: str) -> None:
        """Persiste un valor de estado operativo en `daemon_state`."""
        conn = self._require_conn()
        await conn.execute(
            """
            INSERT INTO daemon_state (key, value)
            VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (key, value),
        )
        await self._maybe_commit(conn)
