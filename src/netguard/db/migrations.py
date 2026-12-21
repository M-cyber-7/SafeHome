"""Ordered schema migrations. Each version is committed with its schema changes."""

from __future__ import annotations

import sqlite3

from netguard.core.models import NetguardError

_SCHEMA = (
    """CREATE TABLE devices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        mac TEXT NOT NULL UNIQUE, vendor TEXT, hostname TEXT, label TEXT,
        trust TEXT NOT NULL DEFAULT 'unknown'
            CHECK (trust IN ('unknown','trusted','ignored','blocked_watch')),
        is_randomized_mac INTEGER NOT NULL DEFAULT 0 CHECK (is_randomized_mac IN (0,1)),
        device_type_hint TEXT, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, last_ip TEXT NOT NULL,
        online INTEGER NOT NULL DEFAULT 1 CHECK (online IN (0,1)),
        missed_scans INTEGER NOT NULL DEFAULT 0 CHECK (missed_scans >= 0), notes TEXT
    )""",
    """CREATE TABLE ip_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        ip TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL
    )""",
    """CREATE TABLE port_states (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
        proto TEXT NOT NULL CHECK (proto IN ('tcp','udp')),
        state TEXT NOT NULL CHECK (state IN ('open','closed')),
        service_hint TEXT, banner TEXT, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
        UNIQUE (device_id, port, proto)
    )""",
    """CREATE TABLE scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        started_at TEXT NOT NULL, finished_at TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('arp','ports')),
        hosts_found INTEGER NOT NULL CHECK (hosts_found >= 0),
        duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0), error TEXT
    )""",
    """CREATE TABLE alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at TEXT NOT NULL,
        severity TEXT NOT NULL CHECK (severity IN ('info','low','medium','high','critical')),
        type TEXT NOT NULL, device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
        title TEXT NOT NULL, message TEXT NOT NULL, dedup_key TEXT NOT NULL,
        delivered_channels TEXT NOT NULL DEFAULT '[]',
        acknowledged INTEGER NOT NULL DEFAULT 0 CHECK (acknowledged IN (0,1))
    )""",
    """CREATE TABLE audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
        actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, detail TEXT NOT NULL
    )""",
    "CREATE TABLE meta (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL)",
    "CREATE INDEX devices_last_seen ON devices(last_seen)",
    "CREATE INDEX alerts_created_at ON alerts(created_at)",
    "CREATE INDEX alerts_dedup_key ON alerts(dedup_key)",
    "CREATE INDEX port_states_device_id ON port_states(device_id)",
    "CREATE INDEX history_device_id ON ip_history(device_id, id)",
    "PRAGMA user_version=1",
)
MIGRATIONS = (_SCHEMA,)


def migrate(conn: sqlite3.Connection) -> None:
    """Serialize first-open races. Never downgrade a database created by a newer daemon."""
    if conn.execute("PRAGMA user_version").fetchone()[0] == len(MIGRATIONS):
        return
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if not 0 <= version <= len(MIGRATIONS):
            raise NetguardError("unsupported database schema version")
        for migration in MIGRATIONS[version:]:
            for statement in migration:
                conn.execute(statement)
