from __future__ import annotations

import json
import os
import sqlite3
import stat
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless

from netguard.core.config import RetentionConfig
from netguard.core.models import (
    Alert,
    AlertType,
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
)
from netguard.db.database import database
from netguard.db.migrations import MIGRATIONS, migrate

NOW = datetime(2026, 1, 12, tzinfo=UTC)
MAC = "00:11:22:33:44:55"
IP = "192.168.1.10"
DEVICE = Device(MAC, NOW, NOW, IP, hostname="'); DROP TABLE devices; --")
HOST = Host(IP, MAC, NOW)
PORT = PortState(MAC, 80, PortProto.TCP, PortStateKind.OPEN, NOW, NOW, "HTTP")
ALERT = Alert(AlertType.NEW_DEVICE, Severity.INFO, "new", "message", MAC, "dedup", NOW)
SCAN = ScanResult(NOW, NOW, "arp", 1, 10)


class DatabaseTests(TestCase):
    def setUp(self) -> None:
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "state" / "test.db"

    def test_migrations(self) -> None:
        with database(self.path) as db:
            conn = db.conn
            self.assertEqual(db.load_known_state(), KnownState())
            self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0], "wal")
            self.assertEqual(conn.execute("PRAGMA busy_timeout").fetchone()[0], 5000)
            self.assertEqual(conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], len(MIGRATIONS))
            db.set_meta("key", "original")
            conn.commit()
            migrate(conn)
            db.set_meta("key", "updated")
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        with database(self.path) as db:
            self.assertEqual(db.get_meta("key"), "updated")
            db.delete_meta("key")
            self.assertIsNone(db.get_meta("key"))
            db.conn.execute("PRAGMA user_version=999")
        with self.assertRaises(NetguardError), database(self.path):
            self.fail("future schema accepted")

    @skipUnless(os.name == "posix", "requires POSIX modes")
    def test_permissions(self) -> None:
        with database(self.path):
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(self.path.parent.stat().st_mode), 0o700)
        self.path.chmod(0o644)
        with database(self.path):
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        link = self.path.with_suffix(".link")
        link.symlink_to(self.path)
        with self.assertRaises(NetguardError), database(link):
            self.fail("symlink accepted")
        self.path.parent.chmod(0o755)
        with self.assertRaises(NetguardError), database(self.path):
            self.fail("insecure parent accepted")

    def test_constraints(self) -> None:
        with database(self.path) as db:
            db.upsert_device(DEVICE)
            db.upsert_port(PORT)
            db.add_alert(ALERT)
            db.save_scan(SCAN)
            for sql, params in [
                ("UPDATE devices SET trust=?", ("bad",)),
                ("UPDATE devices SET online=?", (2,)),
                ("UPDATE devices SET mac=?", (None,)),
                (
                    "INSERT INTO devices(mac,first_seen,last_seen,last_ip) VALUES (?,?,?,?)",
                    (MAC, "", "", IP),
                ),
                ("UPDATE port_states SET state=?", ("unknown",)),
                ("UPDATE port_states SET port=?", (0,)),
                ("UPDATE port_states SET device_id=?", (12345,)),
                (
                    """INSERT INTO port_states(device_id,port,proto,state,first_seen,last_seen)
                       SELECT device_id,port,proto,state,first_seen,last_seen FROM port_states""",
                    (),
                ),
                ("UPDATE alerts SET severity=?", ("unknown",)),
                ("UPDATE alerts SET device_id=?", (12345,)),
                ("UPDATE scans SET kind=?", ("invalid",)),
            ]:
                with self.subTest(sql=sql), self.assertRaises(sqlite3.IntegrityError):
                    db.conn.execute(sql, params)

    def test_delta(self) -> None:
        gateway = Gateway(IP, MAC)
        with database(self.path) as db:
            db.apply_delta(StateDelta((DEVICE,), {MAC: 2}, (HOST,), (PORT,), gateway, True, NOW))
            db.add_alert(ALERT)
        with database(self.path) as db:
            known = db.load_known_state()
            self.assertEqual(known.devices[MAC], replace(DEVICE, missed_scans=2))
            self.assertEqual(known.port_states[PORT.key], PORT)
            self.assertEqual(known.ip_history_heads[MAC], IP)
            self.assertEqual(known.gateway_baseline, gateway)
            self.assertTrue(known.baseline_complete)
            self.assertEqual(known.baseline_started_at, NOW)
            self.assertEqual(known.last_alert_at[ALERT.dedup_key], NOW)
            changed = replace(DEVICE, trust=Trust.TRUSTED, online=False)
            closed = replace(PORT, state=PortStateKind.CLOSED)
            db.apply_delta(StateDelta((changed,), port_states=(closed,), baseline_complete=False))
            self.assertEqual(db.get_device(MAC), changed)
            self.assertFalse(db.load_known_state().baseline_complete)
            self.assertFalse(db.list_ports(open_only=True).items)
            self.assertEqual(db.list_ports(mac=MAC, open_only=False).items[0]["state"], "closed")
            filtered = db.list_devices(online=False, trust=Trust.TRUSTED)
            self.assertEqual(filtered.items[0]["mac"], MAC)
            self.assertEqual(db.list_devices(q="DROP TABLE").items[0]["online"], False)
            self.assertFalse(db.list_devices(q="%").items)
            db.delete_device(MAC)
            self.assertIsNone(db.get_device(MAC))
            self.assertFalse(db.list_ports().items)
            self.assertIsNone(db.list_alerts().items[0]["device_mac"])
            self.assertFalse(db.load_known_state().ip_history_heads)

    def test_rollback(self) -> None:
        with database(self.path) as db:
            db.set_meta("prior", "retained")
            with self.assertRaises(KeyError):
                db.apply_delta(StateDelta((DEVICE,), {"001122334466": 2}))
            self.assertIsNone(db.get_device(MAC))
        with self.assertRaises(RuntimeError), database(self.path) as db:
            db.apply_delta(StateDelta((DEVICE,)))
            raise RuntimeError("abort unit of work")
        with database(self.path) as db:
            self.assertEqual(db.get_meta("prior"), "retained")
            self.assertIsNone(db.get_device(MAC))

    def test_ip_history(self) -> None:
        with database(self.path) as db:
            db.upsert_device(DEVICE)
            db.record_ip(HOST)
            db.record_ip(replace(HOST, seen_at=NOW + timedelta(seconds=1)))
            db.record_ip(replace(HOST, ip="192.168.1.11", seen_at=NOW + timedelta(seconds=2)))
            db.record_ip(replace(HOST, seen_at=NOW + timedelta(seconds=3)))
            history = db.list_history(MAC).items
            self.assertEqual([row["ip"] for row in history], [IP, "192.168.1.11", IP])
            self.assertNotEqual(history[-1]["first_seen"], history[-1]["last_seen"])
            db.delete_history(3)
            self.assertEqual(db.load_known_state().ip_history_heads[MAC], "192.168.1.11")

    def test_pagination(self) -> None:
        with database(self.path) as db:
            for n in range(201):
                db.upsert_device(replace(DEVICE, mac=f"00:11:22:33:44:{n:02x}"))
            page = db.list_devices(limit=200)
            self.assertEqual(len(page.items), 200)
            self.assertEqual(page.next_cursor, 2)
            db.upsert_device(replace(DEVICE, mac="00:11:22:33:44:ff"))
            last = db.list_devices(cursor=page.next_cursor)
            self.assertEqual([row["id"] for row in last.items], [1])
            self.assertIsNone(last.next_cursor)
            for limit in (0, -1, 201):
                with self.assertRaises(ValueError):
                    db.list_alerts(limit=limit)
            with self.assertRaises(ValueError):
                db.list_ports(cursor=-1)

    def test_alerts_and_audit(self) -> None:
        with database(self.path) as db:
            db.upsert_device(DEVICE)
            alert_id = db.add_alert(ALERT)
            db.add_alert(replace(ALERT, device_mac=None, severity=Severity.CRITICAL))
            db.set_delivered(alert_id, ["console"])
            db.acknowledge(alert_id, "operator", NOW)
            with self.assertRaises(KeyError):
                db.acknowledge(999, "operator", NOW)
            page = db.list_alerts(since=NOW, severity=Severity.INFO, acknowledged=True, mac=MAC)
            self.assertEqual(len(page.items), 1)
            self.assertIs(page.items[0]["acknowledged"], True)
            self.assertEqual(page.items[0]["delivered_channels"], ["console"])
            json.dumps(page.items)
            self.assertEqual(db.list_audit().items[0]["action"], "acknowledge")
            db.set_audit_detail(1, "confirmed")
            self.assertEqual(db.list_audit().items[0]["detail"], "confirmed")
            db.delete_audit(1)
            self.assertFalse(db.list_audit().items)
            db.delete_alert(alert_id)
            self.assertEqual(len(db.list_alerts().items), 1)

    def test_retention(self) -> None:
        with database(self.path) as db:
            db.upsert_device(DEVICE)
            db.upsert_port(PORT)
            db.delete_port(1)
            self.assertFalse(db.list_ports().items)
            old = NOW - timedelta(days=181)
            db.record_ip(replace(HOST, seen_at=old))
            db.record_ip(replace(HOST, ip="192.168.1.20"))
            db.add_alert(replace(ALERT, created_at=old))
            db.add_alert(replace(ALERT, created_at=NOW - timedelta(days=90)))
            db.save_scan(replace(SCAN, started_at=old, finished_at=old))
            scan_id = db.save_scan(SCAN)
            db.audit(NOW, "operator", "prune", "all")
            self.assertEqual(db.save_scan(replace(SCAN, error="timeout"), scan_id), scan_id)
            counts = db.prune(RetentionConfig(), NOW)
            self.assertEqual(counts, {"alerts": 1, "ip_history": 1, "scans": 1})
            self.assertEqual(db.list_scans().items[0]["error"], "timeout")
            self.assertEqual(len(db.list_alerts().items), 1)
            self.assertEqual(len(db.list_history(MAC).items), 1)
            db.delete_scan(scan_id)
            self.assertFalse(db.list_scans().items)
            self.assertTrue(db.list_audit().items)

    def test_concurrent_snapshot(self) -> None:
        with database(self.path) as writer:
            writer.upsert_device(DEVICE)
            with database(self.path) as reader:
                self.assertIsNone(reader.get_device(MAC))
        with database(self.path) as reader:
            self.assertEqual(reader.get_device(MAC), DEVICE)

    def test_threads(self) -> None:
        def writer(index: int) -> None:
            with database(self.path) as db:
                db.audit(NOW, "worker", "write", str(index))

        with database(self.path) as db:
            self.assertEqual(db.list_audit().items, [])
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(writer, range(16)))
        with database(self.path) as db:
            self.assertEqual({int(row["target"]) for row in db.list_audit().items}, set(range(16)))
