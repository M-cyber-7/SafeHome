"""Single-instance LAN monitor, transactional scan cycles and bounded event delivery."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import random
import signal
import stat
import sys
import time
from collections import deque
from collections.abc import Awaitable, Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol, TypeVar

from netguard.core.config import Config, load_config
from netguard.core.fingerprint import Fingerprinter, device_type_hint
from netguard.core.models import (
    Alert,
    AlertType,
    DeliveryResult,
    Device,
    KnownState,
    NetguardError,
    Observation,
    PortProto,
    PortStateKind,
    ScanKind,
    ScanResult,
    Severity,
    StateDelta,
    utc,
)
from netguard.core.notifier import create_notifier
from netguard.core.rules import evaluate
from netguard.core.scanner import (
    DemoScanner,
    DiscoverySession,
    PortScanner,
    create_scanner,
    load_port_profile,
)
from netguard.db.database import database

_LOG = logging.getLogger(__name__)
_T = TypeVar("_T")
_PORT_ALERTS = {AlertType.NEW_OPEN_PORT, AlertType.PORT_CLOSED}
_DAY = 86400.0


@dataclass(frozen=True, slots=True)
class Event:
    id: int
    name: str
    data: str


class EventBus:
    """Single-event-loop bus; immutable JSON events with bounded replay and queues."""

    def __init__(self, *, replay_size: int = 256, queue_size: int = 64) -> None:
        if replay_size < 1 or queue_size < 1:
            raise ValueError("event buffer sizes must be positive")
        self._replay: deque[Event] = deque(maxlen=replay_size)
        self._queue_size = queue_size
        self._subscribers: set[asyncio.Queue[Event]] = set()
        self._id = 0

    @staticmethod
    def _offer(queue: asyncio.Queue[Event], event: Event) -> None:
        if queue.full():
            queue.get_nowait()
            queue.task_done()
        queue.put_nowait(event)

    def publish(self, name: str, data: dict[str, object]) -> Event:
        payload = json.dumps(data, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
        self._id += 1
        event = Event(self._id, name, payload)
        self._replay.append(event)
        for queue in self._subscribers:
            self._offer(queue, event)
        return event

    @contextmanager
    def subscribe(self, after_id: int | None = None) -> Iterator[asyncio.Queue[Event]]:
        if len(self._subscribers) >= 128:
            raise NetguardError("too many event subscribers")
        queue: asyncio.Queue[Event] = asyncio.Queue(self._queue_size)
        if after_id is not None:
            for event in self._replay:
                if event.id > after_id:
                    self._offer(queue, event)
        self._subscribers.add(queue)
        try:
            yield queue
        finally:
            self._subscribers.remove(queue)


class InstanceLock:
    """Hold a nonblocking OS file lock for the complete daemon lifetime.

    Never unlink the lock: another process could otherwise lock a different inode.
    Windows byte locking is provided for offline demo execution.
    """

    def __init__(self, database_path: str | Path) -> None:
        path = Path(database_path).absolute()
        self.path = path.with_name(path.name + ".lock")
        self._fd: int | None = None

    def __enter__(self) -> InstanceLock:
        if self._fd is not None:
            raise NetguardError("instance lock already held")
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(
            self.path,
            os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise NetguardError("expected a private regular lock file")
            if self.path.is_symlink():
                raise NetguardError("lock file must not be a symlink")
            if sys.platform == "win32":
                import msvcrt

                # Locking a byte beyond EOF is supported by Windows.
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                os.fchmod(fd, 0o600)
        except OSError:
            os.close(fd)
            raise NetguardError("another instance holds the lock or lock is unavailable") from None
        except BaseException:
            os.close(fd)
            raise
        self._fd = fd
        return self

    def __exit__(self, *args: object) -> None:
        if self._fd is not None:
            # Closing the descriptor releases flock/byte locking, even after an exception.
            os.close(self._fd)
            self._fd = None


class BatchNotifier(Protocol):
    async def send_many(
        self, alerts: Sequence[Alert]
    ) -> tuple[tuple[DeliveryResult, ...], ...]: ...

    async def aclose(self) -> None: ...


@dataclass(frozen=True, slots=True)
class Components:
    discovery: DiscoverySession
    ports: PortScanner
    fingerprinter: Fingerprinter
    notifier: BatchNotifier


def build_components(config: Config, *, allow_public: bool = False) -> Components:
    discovery = create_scanner(config, allow_public=allow_public)
    ports = PortScanner(discovery, config.scan, load_port_profile(config.ports))
    fingerprint_config = config.fingerprint
    alerts = config.alerts
    if isinstance(discovery.backend, DemoScanner):
        # A demo must not perform real DNS queries or contact remote notification providers.
        fingerprint_config = fingerprint_config.model_copy(update={"reverse_dns": False})
        channels = alerts.channels.model_copy(
            update={
                "telegram": alerts.channels.telegram.model_copy(update={"enabled": False}),
                "discord": alerts.channels.discord.model_copy(update={"enabled": False}),
            }
        )
        alerts = alerts.model_copy(update={"channels": channels})
    return Components(
        discovery,
        ports,
        Fingerprinter(fingerprint_config),
        create_notifier(alerts, extra_secrets=config.secrets()),
    )


@dataclass(slots=True)
class Schedule:
    due: float
    interval: float
    failures: int = 0

    def completed(self, now: float, success: bool, jitter: float) -> None:
        if success:
            self.failures = 0
            self.due = now + self.interval * (1 + jitter)
        else:
            self.failures = min(self.failures + 1, 10)
            self.due = now + min(300.0, 2.0 ** (self.failures - 1)) * (1 + jitter)


@dataclass(frozen=True, slots=True)
class _Committed:
    before: KnownState
    after: KnownState
    alerts: tuple[Alert, ...]
    ids: tuple[int, ...]


def _persist(config: Config, observation: Observation, scan: ScanResult) -> _Committed:
    with database(config.database.path) as db:
        # Lock the snapshot through the commit, including concurrent trust changes.
        db.conn.execute("BEGIN IMMEDIATE")
        before = db.load_known_state()
        if scan.kind == "ports":
            # A device removed through the API after discovery must not be resurrected.
            observation = replace(
                observation,
                open_ports={
                    mac: ports
                    for mac, ports in (observation.open_ports or {}).items()
                    if mac in before.devices
                },
            )
        result = evaluate(before, observation, config, observation.timestamp)
        delta, alerts = result.delta, result.alerts
        if scan.kind == "ports":
            # Port scans reuse the last successful discovery, not a new liveness sample.
            hints: list[Device] = []
            updated_ports = {**before.port_states, **{p.key: p for p in delta.port_states}}
            scanned = {p.device_mac for p in delta.port_states}
            for mac in sorted(scanned):
                device = before.devices[mac]
                hint = device_type_hint(
                    device.last_ip,
                    device.vendor,
                    (
                        p.port
                        for p in updated_ports.values()
                        if p.device_mac == mac and p.state == PortStateKind.OPEN
                    ),
                    gateway_ip=observation.gateway_ip,
                )
                if hint != device.device_type_hint:
                    hints.append(replace(device, device_type_hint=hint))
            delta = StateDelta(device_upserts=tuple(hints), port_states=delta.port_states)
            alerts = tuple(alert for alert in alerts if alert.type in _PORT_ALERTS)
        db.apply_delta(delta)
        ids = tuple(db.add_alert(alert) for alert in alerts)
        db.save_scan(scan)
        return _Committed(before, db.load_known_state(), alerts, ids)


def _record_failure(config: Config, scan: ScanResult) -> None:
    with database(config.database.path) as db:
        db.save_scan(scan)


def _record_delivery(
    config: Config, ids: tuple[int, ...], results: tuple[tuple[DeliveryResult, ...], ...]
) -> None:
    if len(ids) != len(results):
        raise NetguardError("notification result count mismatch")
    with database(config.database.path) as db:
        for alert_id, row in zip(ids, results, strict=True):
            db.set_delivered(alert_id, [item.channel for item in row if item.delivered])


def _audit(config: Config, now: datetime, action: str) -> None:
    with database(config.database.path) as db:
        db.audit(now, "daemon", action, "daemon")


def _prune(config: Config, now: datetime) -> None:
    with database(config.database.path) as db:
        db.prune(config.retention, now)


async def _in_thread(function: Callable[[], _T]) -> _T:
    """Finish a DB unit of work before cancellation releases the instance lock."""
    task = asyncio.create_task(asyncio.to_thread(function))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        await task
        raise


async def _wait(wake: asyncio.Event, delay: float) -> None:
    try:
        await asyncio.wait_for(wake.wait(), timeout=delay)
    except TimeoutError:
        return


def _device_data(
    device: Device, state: KnownState, severities: dict[tuple[int, PortProto], Severity]
) -> dict[str, object]:
    ports = [
        {
            "port": port.port,
            "proto": port.proto.value,
            "service_hint": port.service_hint,
            "severity": severities.get((port.port, port.proto), Severity.INFO).name.lower(),
        }
        for port in sorted(state.port_states.values(), key=lambda item: (item.port, item.proto))
        if port.device_mac == device.mac and port.state == PortStateKind.OPEN
    ]
    return {
        "mac": device.mac,
        "vendor": device.vendor,
        "hostname": device.hostname,
        "label": device.label,
        "trust": device.trust.value,
        "is_randomized_mac": device.is_randomized_mac,
        "device_type_hint": device.device_type_hint,
        "first_seen": device.first_seen.isoformat(),
        "last_seen": device.last_seen.isoformat(),
        "last_ip": device.last_ip,
        "online": device.online,
        "open_ports": ports,
    }


def _alert_data(alert: Alert, alert_id: int) -> dict[str, object]:
    return {
        "id": alert_id,
        "created_at": alert.created_at.isoformat(),
        "severity": alert.severity.name.lower(),
        "type": alert.type.value,
        "device_mac": alert.device_mac,
        "title": alert.title,
        "message": alert.message,
        "acknowledged": False,
    }


class Engine:
    """Run one monitor; all scan and reload work is serialized at cycle boundaries."""

    def __init__(
        self,
        config: Config,
        *,
        config_path: Path | None = None,
        allow_public: bool = False,
        components: Components | None = None,
        factory: Callable[[Config], Components] | None = None,
        reload_config: Callable[[], Config] | None = None,
        events: EventBus | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        monotonic: Callable[[], float] = time.monotonic,
        jitter: Callable[[], float] = lambda: random.uniform(0.0, 0.05),
        wait: Callable[[asyncio.Event, float], Awaitable[None]] = _wait,
    ) -> None:
        self.config = config
        self.events = events if events is not None else EventBus()
        self._factory: Callable[[Config], Components] = (
            factory
            if factory is not None
            else lambda cfg: build_components(cfg, allow_public=allow_public)
        )
        self._components = components
        self._reload_config: Callable[[], Config] | None = reload_config
        if reload_config is None and config_path is not None:
            self._reload_config = lambda: load_config(config_path, allow_public=allow_public)
        self._clock = clock
        self._monotonic = monotonic
        self._jitter = jitter
        self._wait = wait
        self._wake = asyncio.Event()
        self._stop = False
        self._reload = False
        self._running = False
        self._discovery_valid = False
        self.scan_in_progress: ScanKind | None = None
        self.gateway: dict[str, object] = {"ip": None, "mac": None, "status": "unknown"}
        self.last_scan_at: datetime | None = None
        self.last_port_scan_at: datetime | None = None

    def request_stop(self) -> None:
        self._stop = True
        self._wake.set()

    def request_reload(self) -> None:
        self._reload = True
        self._wake.set()

    @contextmanager
    def _signals(self, enabled: bool) -> Iterator[None]:
        if not enabled:
            yield
            return
        loop = asyncio.get_running_loop()
        previous: dict[signal.Signals, signal.Handlers | Callable[..., object] | int | None] = {}

        def handle(signum: int, frame: object) -> None:
            callback = (
                self.request_reload
                if signum == getattr(signal, "SIGHUP", -1)
                else self.request_stop
            )
            loop.call_soon_threadsafe(callback)

        signals = [signal.SIGINT, signal.SIGTERM]
        if hasattr(signal, "SIGHUP"):
            signals.append(signal.SIGHUP)
        try:
            for item in signals:
                previous[item] = signal.signal(item, handle)
            yield
        finally:
            for item, handler in previous.items():
                if handler is not None:
                    signal.signal(item, handler)

    def _active(self) -> Components:
        if self._components is None:
            raise NetguardError("engine components are not initialized")
        return self._components

    def _schedules(self, now: float) -> dict[ScanKind, Schedule]:
        return {
            "arp": Schedule(now, float(self.config.scan.arp_interval_seconds)),
            "ports": Schedule(now, float(self.config.scan.port_scan_interval_minutes * 60)),
        }

    async def _reload_settings(self) -> bool:
        loader = self._reload_config
        if loader is None:
            _LOG.warning("configuration reload requires a configuration file")
            return False
        old = self._active()
        candidate: Components | None = None
        try:
            config = await _in_thread(loader)
            # These settings identify the monitored LAN, DB or external server.
            if (
                config.database != self.config.database
                or config.network != self.config.network
                or config.safety != self.config.safety
                or config.web != self.config.web
                or config.logging != self.config.logging
                or config.secrets() != self.config.secrets()
                or (config.scan.backend == "demo") != (self.config.scan.backend == "demo")
            ):
                raise NetguardError("configuration change requires a restart")
            candidate = await _in_thread(lambda: self._factory(config))
            if candidate.discovery.network != old.discovery.network:
                raise NetguardError("network scope changed; restart required")
        except Exception:
            if candidate is not None:
                await self._close(candidate)
            _LOG.warning("configuration reload rejected; continuing with previous settings")
            return False
        if candidate is None:
            return False
        if isinstance(old.discovery.backend, DemoScanner):
            candidate.discovery.backend = old.discovery.backend
        self.config = config
        self._components = candidate
        self._discovery_valid = False
        await self._close(old)
        _LOG.info("configuration reloaded")
        return True

    @staticmethod
    async def _close(components: Components) -> None:
        try:
            await components.notifier.aclose()
        except Exception:
            _LOG.warning("notification client close failed")

    def _publish_committed(
        self, committed: _Committed, observation: Observation, kind: ScanKind
    ) -> None:
        if kind == "arp":
            for mac, device in sorted(committed.after.devices.items()):
                previous = committed.before.devices.get(mac)
                if previous is None:
                    event = "new_device"
                elif device.online != previous.online:
                    event = "device_online" if device.online else "device_offline"
                else:
                    continue
                self.events.publish(
                    event, _device_data(device, committed.after, self._active().ports.severities)
                )
            baseline = committed.after.gateway_baseline
            ip = observation.gateway_ip or (baseline.ip if baseline else None)
            claims = {host.mac for host in observation.hosts if host.ip == ip}
            status = "unknown"
            if len(claims) > 1:
                status = "suspect"
            elif baseline is not None and claims:
                status = "ok" if ip == baseline.ip and claims == {baseline.mac} else "suspect"
            gateway: dict[str, object] = {
                "ip": ip,
                "mac": baseline.mac if baseline is not None else None,
                "status": status,
            }
            if gateway != self.gateway:
                self.gateway = gateway
                self.events.publish("gateway_status", gateway)
        for alert, alert_id in zip(committed.alerts, committed.ids, strict=True):
            self.events.publish("alert_created", _alert_data(alert, alert_id))

    async def _observe(self, kind: ScanKind) -> Observation:
        components = self._active()
        session = components.discovery
        gateway = session.network.gateway_ip
        gateway_ip = str(gateway) if gateway is not None else None
        if kind == "arp":
            self._discovery_valid = False
            hosts = tuple(await session.discover())
            # Fingerprinter bounds parallel DNS work and each lookup timeout.
            fingerprints = await components.fingerprinter.enrich_hosts(hosts, gateway_ip=gateway_ip)
            return Observation(hosts, utc(self._clock()), gateway_ip, fingerprints=fingerprints)
        latest_hosts = session.latest_hosts
        if not self._discovery_valid or latest_hosts is None:
            raise NetguardError("port scan requires committed discovery")
        open_ports = await components.ports.scan()
        return Observation(
            latest_hosts,
            utc(self._clock()),
            gateway_ip,
            open_ports,
            port_severities=components.ports.severities,
        )

    async def _notify(self, committed: _Committed) -> None:
        if not committed.alerts:
            return
        try:
            results = await self._active().notifier.send_many(committed.alerts)
            await _in_thread(lambda: _record_delivery(self.config, committed.ids, results))
        except Exception:
            # Alerts have already committed; a notification failure must not replay rules.
            _LOG.warning("notification delivery or recording failed")

    async def _scan(self, kind: ScanKind) -> ScanResult:
        self.scan_in_progress = kind
        started_at = utc(self._clock())
        started = self._monotonic()
        self.events.publish("scan_started", {"kind": kind, "started_at": started_at.isoformat()})
        hosts_found = 0
        error: str | None = None

        def result() -> ScanResult:
            return ScanResult(
                started_at,
                max(started_at, utc(self._clock())),
                kind,
                hosts_found,
                max(0, int((self._monotonic() - started) * 1000)),
                error,
            )

        try:
            observation = await self._observe(kind)
            hosts_found = len(observation.hosts)
            scan = result()
            committed = await _in_thread(lambda: _persist(self.config, observation, scan))
        except Exception:
            error = f"{kind} scan failed"
            if kind == "arp":
                self._discovery_valid = False
            scan = result()
            _LOG.warning("%s", error)
            try:
                await _in_thread(lambda: _record_failure(self.config, scan))
            except Exception:
                _LOG.warning("failed to record scan failure")
        else:
            if kind == "arp":
                self._discovery_valid = True
                self.last_scan_at = scan.finished_at
            else:
                self.last_port_scan_at = scan.finished_at
            try:
                self._publish_committed(committed, observation, kind)
            except Exception:
                _LOG.warning("committed scan event publication failed")
            await self._notify(committed)
        finally:
            self.scan_in_progress = None
        self.events.publish(
            "scan_finished",
            {
                "kind": kind,
                "started_at": scan.started_at.isoformat(),
                "finished_at": scan.finished_at.isoformat(),
                "hosts_found": scan.hosts_found,
                "duration_ms": scan.duration_ms,
                "error": scan.error,
            },
        )
        return scan

    async def _loop(self) -> None:
        schedules = self._schedules(self._monotonic())
        maintenance = Schedule(self._monotonic(), _DAY)
        kinds: tuple[ScanKind, ...] = ("arp", "ports")
        while not self._stop:
            if self._reload:
                self._reload = False
                if await self._reload_settings():
                    schedules = self._schedules(self._monotonic())
            if self._stop:
                break
            for kind in kinds:
                schedule = schedules[kind]
                if self._stop or self._reload:
                    break
                if kind == "ports" and not self._discovery_valid:
                    # Do not retry stale observations; wait for successful ARP recovery.
                    continue
                if schedule.due <= self._monotonic():
                    scan = await self._scan(kind)
                    schedule.completed(self._monotonic(), scan.error is None, self._jitter())
            if self._stop or self._reload:
                continue
            if maintenance.due <= self._monotonic():
                success = True
                try:
                    await _in_thread(lambda: _prune(self.config, utc(self._clock())))
                except Exception:
                    success = False
                    _LOG.warning("retention pruning failed")
                maintenance.completed(self._monotonic(), success, 0.0)
            deadlines = [schedules["arp"].due, maintenance.due]
            if self._discovery_valid:
                deadlines.append(schedules["ports"].due)
            self._wake.clear()
            if not self._stop and not self._reload:
                await self._wait(self._wake, max(0.0, min(deadlines) - self._monotonic()))

    async def _run_locked(self, install_signals: bool) -> None:
        with InstanceLock(self.config.database.path), self._signals(install_signals):
            if self._components is None:
                self._components = await _in_thread(lambda: self._factory(self.config))
            started = False
            try:
                await _in_thread(lambda: _audit(self.config, utc(self._clock()), "daemon_start"))
                started = True
                await self._loop()
            finally:
                if started:
                    try:
                        await _in_thread(
                            lambda: _audit(self.config, utc(self._clock()), "daemon_stop")
                        )
                    except Exception:
                        _LOG.error("daemon stop audit failed")
                await self._close(self._active())
                self._components = None

    async def run(self, *, install_signals: bool = True) -> None:
        """Own the instance lock and all clients until the final audited shutdown."""
        if self._running:
            raise NetguardError("engine is already running")
        self._running = True
        task = asyncio.create_task(self._run_locked(install_signals))
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            self.request_stop()
            await task
            raise
        finally:
            self._running = False

    async def scan_once(self, *, ports: bool = False) -> tuple[ScanResult, ...]:
        """Run the same transactional pipeline under the daemon lock, then close.

        Manual scans do not write daemon lifecycle audit entries. Cancellation
        drains any in-flight cycle before closing the notifier and releasing the lock.
        """
        if self._running:
            raise NetguardError("engine is already running")
        self._running = True

        async def once() -> tuple[ScanResult, ...]:
            with InstanceLock(self.config.database.path):
                if self._components is None:
                    self._components = await _in_thread(lambda: self._factory(self.config))
                try:
                    arp = await self._scan("arp")
                    if arp.error is None and ports and not self._stop:
                        return arp, await self._scan("ports")
                    return (arp,)
                finally:
                    await self._close(self._active())
                    self._components = None

        task = asyncio.create_task(once())
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            self.request_stop()
            await task
            raise
        finally:
            self._running = False
