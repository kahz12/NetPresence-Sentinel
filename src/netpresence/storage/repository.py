"""Asynchronous SQLite repository for devices, event history, and IoT port/DNS baselines."""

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
    """Asynchronous SQLite access configured with `journal_mode=WAL` and `synchronous=NORMAL`."""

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
        """Group multiple writes into a single SQLite transaction to minimize `fsync` overhead.

        Supports re-entrant nesting via `_batch_depth`: only the outermost context executes
        `commit()` on normal exit or `rollback()` if an exception propagates.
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
            raise RuntimeError("DeviceRepository is not connected")
        return self._conn

    async def connect(self) -> None:
        """Open the SQLite connection, enable WAL mode, and ensure `SCHEMA_SQL` is applied."""
        if self._conn is not None:
            return

        if self._read_only:
            if not self._db_path.is_file():
                raise FileNotFoundError(f"Database not found: {self._db_path}")
            # Opening with URI `mode=ro` guarantees CLI inspection commands never create empty DB
            # files or run DDL, while allowing concurrent reads alongside a WAL-mode writer daemon.
            uri = f"{self._db_path.resolve().as_uri()}?mode=ro"
            conn = await aiosqlite.connect(uri, uri=True)
            conn.row_factory = aiosqlite.Row
            await conn.execute("PRAGMA busy_timeout=5000;")
            self._conn = conn
            return

        await asyncio.to_thread(self._db_path.parent.mkdir, parents=True, exist_ok=True)
        conn = await aiosqlite.connect(self._db_path)
        conn.row_factory = aiosqlite.Row
        # WAL allows external readers (CLI queries or online backups) without blocking writes;
        # `synchronous=NORMAL` cuts `fsync` wear on SD/eMMC storage while remaining crash-safe for
        # process failures; `busy_timeout` absorbs brief contention during backups.
        await conn.execute("PRAGMA journal_mode=WAL;")
        await conn.execute("PRAGMA synchronous=NORMAL;")
        await conn.execute("PRAGMA foreign_keys=ON;")
        await conn.execute("PRAGMA busy_timeout=5000;")
        await conn.executescript(SCHEMA_SQL)
        await conn.commit()
        self._conn = conn

    async def close(self) -> None:
        """Run a truncating WAL checkpoint and close the SQLite connection cleanly."""
        if self._conn is not None:
            if not self._read_only:
                # Fold remaining WAL frames back into the main `.db` file and truncate `.db-wal` to
                # zero bytes so the database is self-contained on shutdown.
                with contextlib.suppress(aiosqlite.Error):
                    await self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            await self._conn.close()
            self._conn = None

    async def get_journal_mode(self) -> str:
        """Return the active SQLite journal mode (expected: `wal`)."""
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
        """Insert or update a device row while preserving previously learned metadata.

        If `slug` is currently attached to a different MAC (such as hardware replacement reusing an
        existing slug in `config.yaml`), clear it from the previous row first to satisfy the UNIQUE
        constraint. On MAC conflict, `COALESCE` preserves known IPs and hostnames when metadata-free
        frames (like ARP probes) arrive, `role` is never downgraded to `untrusted` by passive
        events, and `MAX(last_seen)` guards against out-of-order timestamps.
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
                first_seen = CASE
                    WHEN devices.first_seen <= 0.0 THEN excluded.first_seen
                    ELSE devices.first_seen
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
        """Demote devices no longer present in `config.yaml` to `untrusted` and clear their slug."""
        conn = self._require_conn()
        normalized = sorted({normalize_mac(mac) for mac in configured_macs})
        # `json_each(?)` binds the entire MAC set as a single JSON parameter, avoiding dynamic
        # `IN (?, ?, ...)` SQL generation and handling empty collections uniformly.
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
        """Update presence state and recent metadata for an existing device row."""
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
        """Fetch the persisted record for `mac`, or `None` if absent."""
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
        """Return all persisted devices ordered ascending by MAC."""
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
        """Append a state transition or security alert row to `events_log`."""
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
        """Return the most recent rows from `events_log`, newest first."""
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
        """Return `(has_baseline, open_ports, last_scan_ts)` from `iot_port_baseline`."""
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
        """Create or cumulatively update the TCP port baseline for an IoT device.

        Always stores a sentinel row with `port=0` (not a valid TCP port) so devices audited with
        zero open ports still have a recorded baseline and `last_seen` tracks the latest scan time.
        `get_iot_port_baseline` strips `port=0` when returning open ports. Baselines are additive:
        closing a previously seen port does not delete it from the baseline.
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
        """Return the latest port-audit timestamp persisted for each IoT MAC."""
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
        """Delete `events_log` entries older than `older_than_ts` using `idx_events_ts`."""
        conn = self._require_conn()
        cursor = await conn.execute(
            "DELETE FROM events_log WHERE timestamp < ?",
            (older_than_ts,),
        )
        await self._maybe_commit(conn)
        return int(cursor.rowcount) if cursor.rowcount is not None and cursor.rowcount > 0 else 0

    async def delete_untrusted_devices(self, macs: Collection[str]) -> int:
        """Delete the specified MACs from `devices`, guarded strictly to `role = 'untrusted'`."""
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
        """Delete port and DNS baseline rows for MACs no longer configured as active IoT devices."""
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
        """Prune inactive domains from `iot_dns_baseline` while preserving `__baseline__`."""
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
        """Clear both port and DNS baselines for `mac` so they are learned again from scratch."""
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
        """Return `(baseline_started_at, known_domains)` from `iot_dns_baseline`."""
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
        """Record observed domains in an IoT device's DNS baseline.

        Always writes a `"__baseline__"` sentinel row (mirroring `port=0` in `iot_port_baseline`)
        so `MIN(first_seen)` anchors the start of the learning window even when a batch contains
        no domains. `get_iot_dns_baseline` filters out this sentinel when returning learned names.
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
        """Fetch a persisted runtime state entry by key, or `None` if not present."""
        conn = self._require_conn()
        async with conn.execute(
            "SELECT value FROM daemon_state WHERE key = ?",
            (key,),
        ) as cursor:
            row = await cursor.fetchone()
        return str(row["value"]) if row is not None else None

    async def set_daemon_state(self, key: str, value: str) -> None:
        """Persist a key-value runtime state entry in `daemon_state`."""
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
