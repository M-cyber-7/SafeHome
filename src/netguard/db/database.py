"""Synchronous SQLite unit of work. Use one database context per worker thread."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import sys
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import TypeAlias

from netguard.core.config import RetentionConfig
from netguard.core.models import (
    Alert,
    Device,
    Gateway,
    Host,
    KnownState,
    NetguardError,
    PortProto,
    PortState,
    PortStateKind,
    ScanResult,
    Severity,
    StateDelta,
    Trust,
    full_mac,
    utc,
)
from netguard.db.migrations import migrate

Row: TypeAlias = dict[str, object]
MAX_LIMIT = 200


@dataclass(frozen=True, slots=True)
class Page:
    items: list[Row]
    next_cursor: int | None


def _stamp(value: datetime) -> str:
    return utc(value).isoformat(timespec="microseconds")


def _time(value: str) -> datetime:
    return utc(datetime.fromisoformat(value))


def _insert_id(cursor: sqlite3.Cursor) -> int:
    if cursor.lastrowid is None:
        raise NetguardError("missing insert ID")
    return cursor.lastrowid


def row_to_dict(row: sqlite3.Row) -> Row:
    """Return JSON primitives, converting SQLite flags and the channel array."""
    result: Row = dict(row)
    for key in ("online", "is_randomized_mac", "acknowledged"):
        if key in result:
            result[key] = bool(row[key])
    if "delivered_channels" in result:
        result["delivered_channels"] = json.loads(row["delivered_channels"])
    return result


def _device(row: sqlite3.Row) -> Device:
    return Device(
        mac=row["mac"],
        first_seen=_time(row["first_seen"]),
        last_seen=_time(row["last_seen"]),
        last_ip=row["last_ip"],
        vendor=row["vendor"],
        hostname=row["hostname"],
        label=row["label"],
        trust=Trust(row["trust"]),
        is_randomized_mac=bool(row["is_randomized_mac"]),
        device_type_hint=row["device_type_hint"],
        online=bool(row["online"]),
        missed_scans=row["missed_scans"],
        notes=row["notes"],
    )


def _port(row: sqlite3.Row) -> PortState:
    return PortState(
        device_mac=row["device_mac"],
        port=row["port"],
        proto=PortProto(row["proto"]),
        state=PortStateKind(row["state"]),
        first_seen=_time(row["first_seen"]),
        last_seen=_time(row["last_seen"]),
        service_hint=row["service_hint"],
        banner=row["banner"],
    )


def _prepare(path: Path) -> None:
    """Create private files before SQLite creates any journals. Never chmod shared parents."""
    parent = path.parent
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if parent.is_symlink() or path.is_symlink():
        raise NetguardError("database path must not be a symlink")
    if os.name == "posix" and stat.S_IMODE(parent.stat().st_mode) != 0o700:
        raise NetguardError("use a dedicated database directory with mode 0700")
    fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise NetguardError("expected a private regular database file")
        if sys.platform != "win32":
            os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


@contextmanager
def database(path: Path | str) -> Iterator[Database]:
    """Commit on clean exit, roll back on failure, always close on the opening thread."""
    file = Path(path)
    _prepare(file)
    conn = sqlite3.connect(file, timeout=5)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA journal_mode=WAL")
        migrate(conn)
        with conn:
            yield Database(conn)
    finally:
        conn.close()


class Database:
    """Connection-bound repository. Cursors page through descending, non-reused row IDs."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def _page(self, sql: str, args: Sequence[object], limit: int, cursor: int | None) -> Page:
        if not 1 <= limit <= MAX_LIMIT:
            raise ValueError("limit must be between 1 and 200")
        if cursor is not None and not 1 <= cursor < 2**63:
            raise ValueError("invalid cursor")
        rows = self.conn.execute(sql, (*args, cursor, cursor, limit + 1)).fetchall()
        return Page(
            [row_to_dict(row) for row in rows[:limit]],
            rows[limit - 1]["id"] if len(rows) > limit else None,
        )

    def upsert_device(self, device: Device) -> None:
        self.conn.execute(
            """INSERT INTO devices
               (mac,vendor,hostname,label,trust,is_randomized_mac,device_type_hint,
                first_seen,last_seen,last_ip,online,missed_scans,notes)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(mac) DO UPDATE SET
                 vendor=excluded.vendor, hostname=excluded.hostname, label=excluded.label,
                 trust=excluded.trust, is_randomized_mac=excluded.is_randomized_mac,
                 device_type_hint=excluded.device_type_hint, last_seen=excluded.last_seen,
                 last_ip=excluded.last_ip, online=excluded.online,
                 missed_scans=excluded.missed_scans, notes=excluded.notes""",
            (
                device.mac,
                device.vendor,
                device.hostname,
                device.label,
                device.trust.value,
                device.is_randomized_mac,
                device.device_type_hint,
                _stamp(device.first_seen),
                _stamp(device.last_seen),
                device.last_ip,
                device.online,
                device.missed_scans,
                device.notes,
            ),
        )

    def get_device(self, mac: str) -> Device | None:
        row = self.conn.execute("SELECT * FROM devices WHERE mac=?", (full_mac(mac),)).fetchone()
        return _device(row) if row else None

    def _device_id(self, mac: str) -> int:
        row = self.conn.execute("SELECT id FROM devices WHERE mac=?", (full_mac(mac),)).fetchone()
        if not row:
            raise KeyError("unknown device")
        return int(row["id"])

    def delete_device(self, mac: str) -> None:
        self.conn.execute("DELETE FROM devices WHERE mac=?", (full_mac(mac),))

    def list_devices(
        self,
        *,
        limit: int = 50,
        cursor: int | None = None,
        online: bool | None = None,
        trust: Trust | None = None,
        q: str = "",
    ) -> Page:
        return self._page(
            """SELECT * FROM devices WHERE (? IS NULL OR online=?) AND (? IS NULL OR trust=?)
               AND instr(lower(mac||' '||coalesce(last_ip,'')||' '||coalesce(hostname,'')||
                   ' '||coalesce(label,'')||' '||coalesce(vendor,'')),lower(?)) > 0
               AND (? IS NULL OR id < ?) ORDER BY id DESC LIMIT ?""",
            (online, online, trust, trust, q),
            limit,
            cursor,
        )

    def record_ip(self, host: Host) -> None:
        """Extend an uninterrupted IP assignment. Returning to an old IP starts a new row."""
        device_id = self._device_id(host.mac)
        head = self.conn.execute(
            "SELECT id, ip FROM ip_history WHERE device_id=? ORDER BY id DESC LIMIT 1",
            (device_id,),
        ).fetchone()
        seen = _stamp(host.seen_at)
        if head and head["ip"] == host.ip:
            self.conn.execute(
                "UPDATE ip_history SET last_seen=max(last_seen,?) WHERE id=?", (seen, head["id"])
            )
        else:
            self.conn.execute(
                "INSERT INTO ip_history(device_id,ip,first_seen,last_seen) VALUES (?,?,?,?)",
                (device_id, host.ip, seen, seen),
            )

    def list_history(self, mac: str, *, limit: int = 50, cursor: int | None = None) -> Page:
        return self._page(
            """SELECT * FROM ip_history WHERE device_id=? AND (? IS NULL OR id < ?)
               ORDER BY id DESC LIMIT ?""",
            (self._device_id(mac),),
            limit,
            cursor,
        )

    def delete_history(self, entry_id: int) -> None:
        self.conn.execute("DELETE FROM ip_history WHERE id=?", (entry_id,))

    def upsert_port(self, port: PortState) -> None:
        self.conn.execute(
            """INSERT INTO port_states
               (device_id,port,proto,state,service_hint,banner,first_seen,last_seen)
               VALUES (?,?,?,?,?,?,?,?)
               ON CONFLICT(device_id,port,proto) DO UPDATE SET
                 state=excluded.state, service_hint=excluded.service_hint,
                 banner=excluded.banner, last_seen=excluded.last_seen""",
            (
                self._device_id(port.device_mac),
                port.port,
                port.proto.value,
                port.state.value,
                port.service_hint,
                port.banner,
                _stamp(port.first_seen),
                _stamp(port.last_seen),
            ),
        )

    def list_ports(
        self,
        *,
        mac: str | None = None,
        open_only: bool | None = None,
        limit: int = 50,
        cursor: int | None = None,
    ) -> Page:
        key = full_mac(mac) if mac is not None else None
        return self._page(
            """SELECT p.*, d.mac AS device_mac FROM port_states p JOIN devices d ON d.id=p.device_id
               WHERE (? IS NULL OR d.mac=?) AND (? IS NULL OR (p.state='open')=?)
               AND (? IS NULL OR p.id < ?) ORDER BY p.id DESC LIMIT ?""",
            (key, key, open_only, open_only),
            limit,
            cursor,
        )

    def delete_port(self, entry_id: int) -> None:
        self.conn.execute("DELETE FROM port_states WHERE id=?", (entry_id,))

    def save_scan(self, scan: ScanResult, scan_id: int | None = None) -> int:
        cursor = self.conn.execute(
            """INSERT INTO scans(id,started_at,finished_at,kind,hosts_found,duration_ms,error)
               VALUES (?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
               started_at=excluded.started_at, finished_at=excluded.finished_at,
               kind=excluded.kind, hosts_found=excluded.hosts_found,
               duration_ms=excluded.duration_ms, error=excluded.error""",
            (
                scan_id,
                _stamp(scan.started_at),
                _stamp(scan.finished_at),
                scan.kind,
                scan.hosts_found,
                scan.duration_ms,
                scan.error,
            ),
        )
        return _insert_id(cursor) if scan_id is None else scan_id

    def list_scans(self, *, limit: int = 50, cursor: int | None = None) -> Page:
        return self._page(
            "SELECT * FROM scans WHERE (? IS NULL OR id < ?) ORDER BY id DESC LIMIT ?",
            (),
            limit,
            cursor,
        )

    def delete_scan(self, scan_id: int) -> None:
        self.conn.execute("DELETE FROM scans WHERE id=?", (scan_id,))

    def add_alert(self, alert: Alert) -> int:
        device_id = self._device_id(alert.device_mac) if alert.device_mac is not None else None
        return _insert_id(
            self.conn.execute(
                """INSERT INTO alerts(created_at,severity,type,device_id,title,message,dedup_key)
                   VALUES (?,?,?,?,?,?,?)""",
                (
                    _stamp(alert.created_at),
                    alert.severity.name.lower(),
                    alert.type.value,
                    device_id,
                    alert.title,
                    alert.message,
                    alert.dedup_key,
                ),
            )
        )

    def set_delivered(self, alert_id: int, channels: Sequence[str]) -> None:
        self.conn.execute(
            "UPDATE alerts SET delivered_channels=? WHERE id=?",
            (json.dumps(list(channels)), alert_id),
        )

    def acknowledge(self, alert_id: int, actor: str, now: datetime) -> None:
        updated = self.conn.execute("UPDATE alerts SET acknowledged=1 WHERE id=?", (alert_id,))
        if not updated.rowcount:
            raise KeyError("unknown alert")
        self.audit(now, actor, "acknowledge", str(alert_id))

    def list_alerts(
        self,
        *,
        since: datetime | None = None,
        severity: Severity | None = None,
        acknowledged: bool | None = None,
        mac: str | None = None,
        limit: int = 50,
        cursor: int | None = None,
    ) -> Page:
        start = _stamp(since) if since else None
        level = severity.name.lower() if severity is not None else None
        key = full_mac(mac) if mac is not None else None
        return self._page(
            """SELECT a.*, d.mac AS device_mac FROM alerts a LEFT JOIN devices d ON d.id=a.device_id
               WHERE (? IS NULL OR a.created_at>=?) AND (? IS NULL OR a.severity=?)
               AND (? IS NULL OR a.acknowledged=?) AND (? IS NULL OR d.mac=?)
               AND (? IS NULL OR a.id < ?) ORDER BY a.id DESC LIMIT ?""",
            (start, start, level, level, acknowledged, acknowledged, key, key),
            limit,
            cursor,
        )

    def delete_alert(self, alert_id: int) -> None:
        self.conn.execute("DELETE FROM alerts WHERE id=?", (alert_id,))

    def audit(self, ts: datetime, actor: str, action: str, target: str, detail: str = "") -> int:
        return _insert_id(
            self.conn.execute(
                "INSERT INTO audit_log(ts,actor,action,target,detail) VALUES (?,?,?,?,?)",
                (_stamp(ts), actor, action, target, detail),
            )
        )

    def list_audit(self, *, limit: int = 50, cursor: int | None = None) -> Page:
        return self._page(
            "SELECT * FROM audit_log WHERE (? IS NULL OR id < ?) ORDER BY id DESC LIMIT ?",
            (),
            limit,
            cursor,
        )

    def set_audit_detail(self, entry_id: int, detail: str) -> None:
        self.conn.execute("UPDATE audit_log SET detail=? WHERE id=?", (detail, entry_id))

    def delete_audit(self, entry_id: int) -> None:
        self.conn.execute("DELETE FROM audit_log WHERE id=?", (entry_id,))

    def set_meta(self, key: str, value: str) -> None:
        self.conn.execute(
            "INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )

    def get_meta(self, key: str) -> str | None:
        row = self.conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return str(row[0]) if row else None

    def delete_meta(self, key: str) -> None:
        self.conn.execute("DELETE FROM meta WHERE key=?", (key,))

    def load_known_state(self) -> KnownState:
        """Read state and latest dedup times from one consistent snapshot."""
        with self._savepoint():
            devices = [_device(r) for r in self.conn.execute("SELECT * FROM devices")]
            ports = [
                _port(r)
                for r in self.conn.execute(
                    """SELECT p.*,d.mac AS device_mac FROM port_states p
                       JOIN devices d ON d.id=p.device_id"""
                )
            ]
            heads = self.conn.execute(
                """SELECT d.mac,h.ip FROM devices d JOIN ip_history h ON h.device_id=d.id
                   WHERE h.id=(SELECT max(id) FROM ip_history WHERE device_id=d.id)"""
            ).fetchall()
            alerts = self.conn.execute(
                "SELECT dedup_key,max(created_at) FROM alerts GROUP BY dedup_key"
            ).fetchall()
            gateway = self.get_meta("gateway_baseline")
            started = self.get_meta("baseline_started_at")
            return KnownState(
                devices={d.mac: d for d in devices},
                port_states={p.key: p for p in ports},
                ip_history_heads=dict(heads),
                gateway_baseline=Gateway(**json.loads(gateway)) if gateway else None,
                baseline_complete=self.get_meta("baseline_complete") == "true",
                baseline_started_at=_time(started) if started else None,
                last_alert_at={row[0]: _time(row[1]) for row in alerts},
            )

    @contextmanager
    def _savepoint(self) -> Iterator[None]:
        self.conn.execute("SAVEPOINT netguard_state")
        try:
            yield
        except BaseException:
            self.conn.execute("ROLLBACK TO netguard_state")
            raise
        finally:
            self.conn.execute("RELEASE netguard_state")

    def apply_delta(self, delta: StateDelta) -> None:
        if not self.conn.in_transaction:
            self.conn.execute("BEGIN IMMEDIATE")
        with self._savepoint():
            for device in delta.device_upserts:
                self.upsert_device(device)
            for mac, count in delta.missed_scans.items():
                self.conn.execute(
                    "UPDATE devices SET missed_scans=? WHERE id=?", (count, self._device_id(mac))
                )
            for host in delta.ip_history:
                self.record_ip(host)
            for port in delta.port_states:
                self.upsert_port(port)
            if gateway := delta.gateway_baseline:
                self.set_meta(
                    "gateway_baseline", json.dumps({"ip": gateway.ip, "mac": gateway.mac})
                )
            if delta.baseline_complete is not None:
                self.set_meta("baseline_complete", json.dumps(delta.baseline_complete))
            if delta.baseline_started_at is not None:
                self.set_meta("baseline_started_at", _stamp(delta.baseline_started_at))

    def prune(self, retention: RetentionConfig, now: datetime) -> dict[str, int]:
        def cutoff(days: int) -> tuple[str]:
            return (_stamp(utc(now) - timedelta(days=days)),)

        return {
            "alerts": self.conn.execute(
                "DELETE FROM alerts WHERE created_at < ?", cutoff(retention.alerts_days)
            ).rowcount,
            "ip_history": self.conn.execute(
                "DELETE FROM ip_history WHERE last_seen < ?", cutoff(retention.ip_history_days)
            ).rowcount,
            "scans": self.conn.execute(
                "DELETE FROM scans WHERE finished_at < ?", cutoff(retention.scans_days)
            ).rowcount,
        }
