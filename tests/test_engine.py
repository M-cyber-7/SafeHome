from __future__ import annotations

import asyncio
import json
import signal
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase, TestCase
from unittest.mock import patch

from pydantic import SecretStr

from netguard.core.config import (
    AlertsConfig,
    Config,
    DatabaseConfig,
    FingerprintConfig,
    ScanConfig,
)
from netguard.core.engine import Components, Engine, EventBus, InstanceLock, Schedule
from netguard.core.fingerprint import Fingerprinter
from netguard.core.models import (
    Alert,
    AlertType,
    DeliveryResult,
    Device,
    Host,
    NetguardError,
    PortProto,
    ScanResult,
    Severity,
)
from netguard.core.scanner import DemoScanner, DiscoverySession, PortScanner, PortSpec
from netguard.db.database import database

NOW = datetime(2026, 1, 15, tzinfo=UTC)
PROFILE = (
    PortSpec(22, PortProto.TCP, "SSH", Severity.LOW, "Remote shell"),
    PortSpec(23, PortProto.TCP, "Telnet", Severity.HIGH, "Remote terminal"),
    PortSpec(554, PortProto.TCP, "RTSP", Severity.MEDIUM, "Media stream"),
)


class Clock:
    def __init__(self) -> None:
        self.seconds = 0.0

    def wall(self) -> datetime:
        return NOW + timedelta(seconds=self.seconds)

    def monotonic(self) -> float:
        return self.seconds


class RecordingNotifier:
    def __init__(self, path: str, *, fail: bool = False) -> None:
        self.path = path
        self.fail = fail
        self.batches: list[tuple[Alert, ...]] = []
        self.closed = False
        self.persisted_before_delivery = True

    async def send_many(self, alerts: Sequence[Alert]) -> tuple[tuple[DeliveryResult, ...], ...]:
        self.batches.append(tuple(alerts))
        with database(self.path) as db:
            persisted = {row["dedup_key"] for row in db.list_alerts(limit=200).items}
            self.persisted_before_delivery &= all(alert.dedup_key in persisted for alert in alerts)
        if self.fail:
            raise RuntimeError("sensitive notifier failure")
        return tuple(
            (DeliveryResult("console", True), DeliveryResult("telegram", False)) for _ in alerts
        )

    async def aclose(self) -> None:
        self.closed = True


def config(path: Path, *, arp: int = 300, baseline: int = 10) -> Config:
    return Config(
        database=DatabaseConfig(path=str(path)),
        scan=ScanConfig(backend="demo", arp_interval_seconds=arp, port_scan_interval_minutes=5),
        alerts=AlertsConfig(baseline_learning_minutes=baseline, cooldown_minutes=0),
        fingerprint=FingerprintConfig(reverse_dns=False),
    )


def components(
    cfg: Config, clock: Clock, notifier: RecordingNotifier, demo: DemoScanner | None = None
) -> Components:
    backend = demo if demo is not None else DemoScanner(clock=clock.wall)
    session = DiscoverySession(backend, backend.network)
    return Components(
        session,
        PortScanner(session, cfg.scan, PROFILE),
        Fingerprinter(cfg.fingerprint),
        notifier,
    )


class BusAndLockTests(TestCase):
    def test_event_replay_and_slow_consumer(self) -> None:
        bus = EventBus(replay_size=3, queue_size=2)
        with bus.subscribe() as active:
            for index in range(5):
                event = bus.publish("scan_started", {"index": index, "text": "\n<script>"})
                self.assertEqual(event.id, index + 1)
                self.assertNotIn("\n", event.data)
            self.assertEqual([active.get_nowait().id for _ in range(2)], [4, 5])
        with bus.subscribe(after_id=2) as replay:
            self.assertEqual([replay.get_nowait().id for _ in range(2)], [4, 5])
        with bus.subscribe(after_id=5) as live:
            self.assertTrue(live.empty())
            self.assertEqual(bus.publish("scan_finished", {}).id, 6)
            self.assertEqual(live.get_nowait().id, 6)

    def test_single_instance_lock_and_release(self) -> None:
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "netguard.db"
            with InstanceLock(path):
                with self.assertRaises(NetguardError), InstanceLock(path):
                    self.fail("second lock acquired")
            with InstanceLock(path):
                self.assertTrue(path.with_name("netguard.db.lock").is_file())

    def test_backoff_and_jitter_reset(self) -> None:
        schedule = Schedule(0, 30)
        schedule.completed(0, False, 0.0)
        self.assertEqual(schedule.due, 1)
        schedule.completed(1, False, 0.0)
        self.assertEqual(schedule.due, 3)
        schedule.completed(3, True, 0.05)
        self.assertEqual(schedule.due, 34.5)
        self.assertEqual(schedule.failures, 0)
        for _ in range(20):
            schedule.completed(0, False, 0.0)
        self.assertEqual(schedule.due, 300)


class EngineTests(IsolatedAsyncioTestCase):
    async def test_manual_scan_reuses_pipeline_without_daemon_audit(self) -> None:
        with TemporaryDirectory() as tmp:
            cfg = config(Path(tmp) / "manual.db", baseline=0)
            clock = Clock()
            notifier = RecordingNotifier(cfg.database.path)
            engine = Engine(
                cfg,
                components=components(cfg, clock, notifier),
                clock=clock.wall,
                monotonic=clock.monotonic,
            )
            results = await engine.scan_once(ports=True)
            self.assertEqual([result.kind for result in results], ["arp", "ports"])
            self.assertTrue(all(result.error is None for result in results))
            self.assertTrue(notifier.closed)
            self.assertTrue(notifier.persisted_before_delivery)
            with InstanceLock(cfg.database.path), database(cfg.database.path) as db:
                self.assertEqual(len(db.list_scans().items), 2)
                self.assertEqual(len(db.list_alerts().items), 3)
                self.assertEqual(db.list_audit().items, [])

    async def test_demo_story_exact_alerts_delivery_and_events(self) -> None:
        expected = [
            [],
            [],
            [AlertType.NEW_DEVICE, AlertType.NEW_OPEN_PORT, AlertType.NEW_OPEN_PORT],
            [AlertType.NEW_DEVICE, AlertType.RANDOMIZED_MAC_DEVICE],
            [AlertType.NEW_OPEN_PORT],
            [AlertType.NEW_DEVICE, AlertType.ARP_SPOOF_SUSPECTED],
        ]
        with TemporaryDirectory() as tmp:
            cfg = config(Path(tmp) / "state.db")
            clock = Clock()
            notifier = RecordingNotifier(cfg.database.path)
            bus = EventBus(replay_size=128, queue_size=128)
            actual: list[Counter[str]] = []

            async def wait(wake: asyncio.Event, delay: float) -> None:
                with database(cfg.database.path) as db:
                    rows = db.list_alerts(limit=200).items
                    cumulative = Counter(str(row["type"]) for row in rows)
                previous = sum(actual, Counter())
                actual.append(cumulative - previous)
                if len(actual) == 6:
                    engine.request_stop()
                else:
                    clock.seconds += delay

            engine = Engine(
                cfg,
                components=components(cfg, clock, notifier),
                events=bus,
                clock=clock.wall,
                monotonic=clock.monotonic,
                jitter=lambda: 0.0,
                wait=wait,
            )
            with bus.subscribe() as queue:
                await engine.run(install_signals=False)
                events = [queue.get_nowait() for _ in range(queue.qsize())]
            expected_counts = [Counter(kind.value for kind in row) for row in expected]
            self.assertEqual(actual, expected_counts)
            self.assertTrue(notifier.closed)
            self.assertTrue(notifier.persisted_before_delivery)
            self.assertEqual([event.id for event in events], list(range(1, len(events) + 1)))
            self.assertEqual(sum(event.name == "scan_started" for event in events), 12)
            self.assertEqual(sum(event.name == "scan_finished" for event in events), 12)
            self.assertEqual(sum(event.name == "alert_created" for event in events), 8)
            gateways = [
                json.loads(event.data) for event in events if event.name == "gateway_status"
            ]
            self.assertEqual([g["status"] for g in gateways], ["ok", "suspect"])
            self.assertEqual(engine.gateway["status"], "suspect")
            with database(cfg.database.path) as db:
                self.assertTrue(db.load_known_state().baseline_complete)
                rows = db.list_alerts(limit=200).items
                self.assertEqual(len(rows), 8)
                self.assertTrue(all(row["delivered_channels"] == ["console"] for row in rows))
                self.assertEqual(len(db.list_scans().items), 12)
                self.assertEqual(
                    [row["action"] for row in db.list_audit().items],
                    ["daemon_stop", "daemon_start"],
                )

    async def test_independent_port_schedule_does_not_count_missed_discovery_twice(self) -> None:
        with TemporaryDirectory() as tmp:
            cfg = config(Path(tmp) / "state.db", arp=600)
            clock = Clock()
            notifier = RecordingNotifier(cfg.database.path)
            missing = "00:11:22:33:44:55"
            with database(cfg.database.path) as db:
                db.upsert_device(Device(missing, NOW, NOW, "192.168.50.5"))
            waits: list[float] = []

            async def wait(wake: asyncio.Event, delay: float) -> None:
                waits.append(delay)
                if len(waits) == 2:
                    engine.request_stop()
                else:
                    clock.seconds += delay

            engine = Engine(
                cfg,
                components=components(cfg, clock, notifier),
                clock=clock.wall,
                monotonic=clock.monotonic,
                jitter=lambda: 0.0,
                wait=wait,
            )
            await engine.run(install_signals=False)
            self.assertEqual(waits, [300, 300])
            with database(cfg.database.path) as db:
                device = db.get_device(missing)
                assert device is not None
                self.assertEqual(device.missed_scans, 1)
                self.assertTrue(device.online)
                self.assertEqual(
                    Counter(row["kind"] for row in db.list_scans().items),
                    {"arp": 1, "ports": 2},
                )

    async def test_failure_backoff_then_recovery_without_stale_ports(self) -> None:
        class Flaky(DemoScanner):
            failures = 0

            async def discover(self) -> list[Host]:
                if self.failures < 2:
                    self.failures += 1
                    raise OSError("sensitive scan failure")
                return await super().discover()

        with TemporaryDirectory() as tmp:
            cfg = config(Path(tmp) / "state.db")
            clock = Clock()
            notifier = RecordingNotifier(cfg.database.path)
            demo = Flaky(clock=clock.wall)
            waits: list[float] = []

            async def wait(wake: asyncio.Event, delay: float) -> None:
                waits.append(delay)
                if len(waits) == 3:
                    engine.request_stop()
                else:
                    clock.seconds += delay

            engine = Engine(
                cfg,
                components=components(cfg, clock, notifier, demo),
                clock=clock.wall,
                monotonic=clock.monotonic,
                jitter=lambda: 0.0,
                wait=wait,
            )
            await engine.run(install_signals=False)
            self.assertEqual(waits, [1, 2, 300])
            with database(cfg.database.path) as db:
                rows = db.list_scans().items
                self.assertEqual(len(rows), 4)
                self.assertEqual(
                    [row["error"] for row in reversed(rows)],
                    ["arp scan failed", "arp scan failed", None, None],
                )
                self.assertEqual(len(db.load_known_state().devices), 2)

    async def test_stop_finishes_inflight_cycle_and_releases_resources(self) -> None:
        entered, release = asyncio.Event(), asyncio.Event()

        class Slow(DemoScanner):
            async def discover(self) -> list[Host]:
                entered.set()
                await release.wait()
                return await super().discover()

        with TemporaryDirectory() as tmp:
            cfg = config(Path(tmp) / "state.db")
            clock = Clock()
            notifier = RecordingNotifier(cfg.database.path)
            engine = Engine(
                cfg,
                components=components(cfg, clock, notifier, Slow(clock=clock.wall)),
                clock=clock.wall,
                monotonic=clock.monotonic,
            )
            running = asyncio.create_task(engine.run(install_signals=False))
            await asyncio.wait_for(entered.wait(), 3)
            engine.request_stop()
            self.assertFalse(running.done())
            self.assertFalse(notifier.closed)
            with self.assertRaises(NetguardError), InstanceLock(cfg.database.path):
                self.fail("lock released during scan")
            release.set()
            await asyncio.wait_for(running, 3)
            self.assertTrue(notifier.closed)
            with InstanceLock(cfg.database.path), database(cfg.database.path) as db:
                self.assertEqual(len(db.list_scans().items), 1)
                self.assertEqual(len(db.load_known_state().devices), 2)
                self.assertEqual(db.list_audit().items[0]["action"], "daemon_stop")

    async def test_notifier_failure_does_not_rollback_alerts(self) -> None:
        with TemporaryDirectory() as tmp:
            cfg = config(Path(tmp) / "state.db", baseline=0)
            clock = Clock()
            notifier = RecordingNotifier(cfg.database.path, fail=True)

            async def wait(wake: asyncio.Event, delay: float) -> None:
                engine.request_stop()

            engine = Engine(
                cfg,
                components=components(cfg, clock, notifier),
                clock=clock.wall,
                monotonic=clock.monotonic,
                jitter=lambda: 0.0,
                wait=wait,
            )
            await engine.run(install_signals=False)
            self.assertTrue(notifier.persisted_before_delivery)
            with database(cfg.database.path) as db:
                self.assertEqual(len(db.list_alerts().items), 3)
                self.assertTrue(
                    all(row["delivered_channels"] == [] for row in db.list_alerts().items)
                )
                self.assertTrue(all(row["error"] is None for row in db.list_scans().items))

    async def test_reload_swaps_components_and_retains_demo_story(self) -> None:
        with TemporaryDirectory() as tmp:
            cfg = config(Path(tmp) / "state.db")
            replacement = config(Path(tmp) / "state.db", arp=600)
            clock = Clock()
            old, new = RecordingNotifier(cfg.database.path), RecordingNotifier(cfg.database.path)
            initial = components(cfg, clock, old)
            waits: list[float] = []

            async def wait(wake: asyncio.Event, delay: float) -> None:
                waits.append(delay)
                if len(waits) == 1:
                    engine.request_reload()
                else:
                    engine.request_stop()

            engine = Engine(
                cfg,
                components=initial,
                factory=lambda settings: components(settings, clock, new),
                reload_config=lambda: replacement,
                clock=clock.wall,
                monotonic=clock.monotonic,
                jitter=lambda: 0.0,
                wait=wait,
            )
            await engine.run(install_signals=False)
            self.assertEqual(engine.config, replacement)
            self.assertTrue(old.closed and new.closed)
            demo = initial.discovery.backend
            assert isinstance(demo, DemoScanner)
            self.assertEqual(demo.scan_count, 2)
            self.assertEqual(waits, [300, 300])

    async def test_rejected_reload_and_retention(self) -> None:
        with TemporaryDirectory() as tmp:
            cfg = config(Path(tmp) / "state.db")
            replacement = config(Path(tmp) / "different.db")
            clock = Clock()
            notifier = RecordingNotifier(cfg.database.path)
            old = NOW - timedelta(days=31)
            with database(cfg.database.path) as db:
                db.save_scan(ScanResult(old, old, "arp", 0, 0))
            waits = 0

            async def wait(wake: asyncio.Event, delay: float) -> None:
                nonlocal waits
                waits += 1
                if waits == 1:
                    engine.request_reload()
                else:
                    engine.request_stop()

            def forbidden(settings: Config) -> Components:
                raise AssertionError("restart-only configuration reached factory")

            engine = Engine(
                cfg,
                components=components(cfg, clock, notifier),
                factory=forbidden,
                reload_config=lambda: replacement,
                clock=clock.wall,
                monotonic=clock.monotonic,
                jitter=lambda: 0.0,
                wait=wait,
            )
            await engine.run(install_signals=False)
            self.assertEqual(engine.config, cfg)
            self.assertFalse(Path(replacement.database.path).exists())
            with database(cfg.database.path) as db:
                self.assertEqual(len(db.list_scans().items), 2)

    async def test_credential_changes_require_restart(self) -> None:
        with TemporaryDirectory() as tmp:
            cfg = config(Path(tmp) / "state.db")
            telegram = cfg.alerts.channels.telegram.model_copy(
                update={"bot_token": SecretStr("rotated-test-token")}
            )
            channels = cfg.alerts.channels.model_copy(update={"telegram": telegram})
            replacement = cfg.model_copy(
                update={"alerts": cfg.alerts.model_copy(update={"channels": channels})}
            )
            clock = Clock()
            notifier = RecordingNotifier(cfg.database.path)
            with patch("netguard.core.engine.build_components") as factory:
                engine = Engine(
                    cfg,
                    components=components(cfg, clock, notifier),
                    reload_config=lambda: replacement,
                )
                self.assertFalse(await engine._reload_settings())
                factory.assert_not_called()
                self.assertEqual(engine.config, cfg)

    async def test_signal_handlers_request_stop_and_are_restored(self) -> None:
        for signum in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(signum=signum), TemporaryDirectory() as tmp:
                cfg = config(Path(tmp) / "state.db")
                clock = Clock()
                notifier = RecordingNotifier(cfg.database.path)
                handlers: dict[int, object] = {}

                def register(number: int, handler: object) -> object:
                    old = handlers.get(number, signal.SIG_DFL)
                    handlers[number] = handler
                    return old

                async def wait(wake: asyncio.Event, delay: float) -> None:
                    handler = handlers[signum]
                    assert callable(handler)
                    handler(signum, None)
                    await asyncio.wait_for(wake.wait(), 1)

                engine = Engine(
                    cfg,
                    components=components(cfg, clock, notifier),
                    clock=clock.wall,
                    monotonic=clock.monotonic,
                    wait=wait,
                )
                with patch("netguard.core.engine.signal.signal", side_effect=register):
                    await engine.run()
                self.assertTrue(notifier.closed)
                self.assertEqual(handlers[signum], signal.SIG_DFL)

    async def test_external_cancellation_finishes_scan(self) -> None:
        entered, release = asyncio.Event(), asyncio.Event()

        class Slow(DemoScanner):
            async def discover(self) -> list[Host]:
                entered.set()
                await release.wait()
                return await super().discover()

        with TemporaryDirectory() as tmp:
            cfg = config(Path(tmp) / "state.db")
            clock = Clock()
            notifier = RecordingNotifier(cfg.database.path)
            engine = Engine(
                cfg,
                components=components(cfg, clock, notifier, Slow(clock=clock.wall)),
                clock=clock.wall,
                monotonic=clock.monotonic,
            )
            running = asyncio.create_task(engine.run(install_signals=False))
            await asyncio.wait_for(entered.wait(), 3)
            running.cancel()
            await asyncio.sleep(0)
            self.assertFalse(running.done())
            release.set()
            with self.assertRaises(asyncio.CancelledError):
                await running
            self.assertTrue(notifier.closed)
            with InstanceLock(cfg.database.path), database(cfg.database.path) as db:
                self.assertEqual(len(db.list_scans().items), 1)
                self.assertEqual(db.list_audit().items[0]["action"], "daemon_stop")

    async def test_retention_runs_again_after_monotonic_day(self) -> None:
        with TemporaryDirectory() as tmp:
            cfg = config(Path(tmp) / "state.db", arp=86400)
            clock = Clock()
            notifier = RecordingNotifier(cfg.database.path)
            waits = 0
            old = NOW - timedelta(days=30)
            with database(cfg.database.path) as db:
                db.save_scan(ScanResult(old, old, "arp", 0, 0))

            async def wait(wake: asyncio.Event, delay: float) -> None:
                nonlocal waits
                waits += 1
                with database(cfg.database.path) as db:
                    count = sum(
                        row["started_at"] == old.isoformat(timespec="microseconds")
                        for row in db.list_scans().items
                    )
                if waits == 1:
                    self.assertEqual(count, 1)
                    clock.seconds += 86400
                else:
                    self.assertEqual(count, 0)
                    engine.request_stop()

            engine = Engine(
                cfg,
                components=components(cfg, clock, notifier),
                clock=clock.wall,
                monotonic=clock.monotonic,
                wait=wait,
                jitter=lambda: 0.0,
            )
            await engine.run(install_signals=False)
            self.assertEqual(waits, 2)
