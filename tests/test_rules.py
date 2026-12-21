from __future__ import annotations

from collections import Counter
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase, TestCase

from netguard.core.config import AlertsConfig, RulesConfig, ScanConfig
from netguard.core.models import (
    AlertType,
    Device,
    Gateway,
    Host,
    KnownState,
    Observation,
    PortProto,
    PortState,
    PortStateKind,
    RuleResult,
    Severity,
    Trust,
)
from netguard.core.rules import evaluate
from netguard.core.scanner import DemoScanner, DiscoverySession, PortScanner, PortSpec
from netguard.db.database import database

NOW = datetime(2026, 1, 15, 12, tzinfo=UTC)
PC = "00:11:22:33:44:01"
ROUTER = "00:11:22:33:44:02"
OTHER = "00:11:22:33:44:03"
PHONE = "02:11:22:33:44:04"
ROTATED = "06:11:22:33:44:05"
PC_IP = "192.168.1.10"
GATEWAY_IP = "192.168.1.1"
OTHER_IP = "192.168.1.11"
PORT_MAP = {(23, PortProto.TCP): Severity.HIGH, (22, PortProto.TCP): Severity.LOW}
CFG = RulesConfig(alerts=AlertsConfig(cooldown_minutes=0))


def host(mac: str = PC, ip: str = PC_IP, when: datetime = NOW) -> Host:
    return Host(ip, mac, when)


def device(
    mac: str = PC,
    ip: str = PC_IP,
    *,
    trust: Trust = Trust.UNKNOWN,
    hostname: str | None = None,
    seen: datetime = NOW,
) -> Device:
    return Device(
        mac,
        seen,
        seen,
        ip,
        hostname=hostname,
        trust=trust,
        is_randomized_mac=bool(int(mac[:2], 16) & 2),
    )


def port(
    mac: str = PC,
    number: int = 23,
    when: datetime = NOW,
    *,
    state: PortStateKind = PortStateKind.OPEN,
    proto: PortProto = PortProto.TCP,
) -> PortState:
    return PortState(mac, number, proto, state, when, when, "service")


def ready(*devices: Device, **kwargs: object) -> KnownState:
    return KnownState(devices={d.mac: d for d in devices}, baseline_complete=True, **kwargs)


def types(result: RuleResult) -> list[AlertType]:
    return [alert.type for alert in result.alerts]


class RuleTests(TestCase):
    def test_new_device_and_purity(self) -> None:
        observation = Observation((host(),), NOW)
        known = ready()
        original = deepcopy((known, observation, CFG))
        result = evaluate(known, observation, CFG, NOW)
        self.assertEqual(types(result), [AlertType.NEW_DEVICE])
        self.assertEqual(result.alerts[0].severity, Severity.MEDIUM)
        self.assertEqual(result.alerts[0].device_mac, PC)
        self.assertEqual(result.alerts[0].created_at, NOW)
        self.assertEqual(result.alerts[0].dedup_key, f"NEW_DEVICE:{PC}")
        self.assertEqual(result.delta.device_upserts, (device(),))
        self.assertEqual(result.delta.ip_history, (host(),))
        self.assertEqual(result, evaluate(known, observation, CFG, NOW))
        self.assertEqual((known, observation, CFG), original)
        with self.assertRaises(ValueError):
            evaluate(known, observation, CFG, NOW.replace(tzinfo=None))

    def test_learning_persists_and_first_post_learning_port_scan(self) -> None:
        cfg = RulesConfig(alerts=AlertsConfig(baseline_learning_minutes=10, cooldown_minutes=0))
        with TemporaryDirectory() as tmp, database(Path(tmp) / "state" / "netguard.db") as db:
            first = Observation(
                (host(), host(ROUTER, GATEWAY_IP)),
                NOW,
                GATEWAY_IP,
                {PC: (port(),)},
                port_severities=PORT_MAP,
            )
            result = evaluate(db.load_known_state(), first, cfg, NOW)
            self.assertEqual(result.alerts, ())
            self.assertEqual(result.delta.baseline_started_at, NOW)
            self.assertEqual(result.delta.gateway_baseline, Gateway(GATEWAY_IP, ROUTER))
            db.apply_delta(result.delta)
            snapshot = db.load_known_state()
            self.assertFalse(snapshot.baseline_complete)
            self.assertEqual(snapshot.port_states[port().key].state, PortStateKind.OPEN)

            just_before = NOW + timedelta(minutes=9, seconds=59)
            learning = Observation(
                (host(PC, when=just_before), host(OTHER, GATEWAY_IP, just_before)),
                just_before,
                GATEWAY_IP,
            )
            result = evaluate(snapshot, learning, cfg, just_before)
            self.assertEqual(result.alerts, ())
            self.assertIsNone(result.delta.gateway_baseline)
            db.apply_delta(result.delta)
            self.assertEqual(db.load_known_state().gateway_baseline, Gateway(GATEWAY_IP, ROUTER))

            cutoff = NOW + timedelta(minutes=10)
            after = Observation(
                (host(PC, when=cutoff), host(ROUTER, GATEWAY_IP, cutoff)),
                cutoff,
                GATEWAY_IP,
            )
            result = evaluate(db.load_known_state(), after, cfg, cutoff)
            self.assertEqual(result.alerts, ())
            self.assertTrue(result.delta.baseline_complete)
            db.apply_delta(result.delta)

            later = cutoff + timedelta(minutes=1)
            scan = replace(
                after,
                hosts=(host(PC, when=later), host(ROUTER, GATEWAY_IP, later)),
                timestamp=later,
                open_ports={PC: (port(when=later),)},
                port_severities=PORT_MAP,
            )
            result = evaluate(db.load_known_state(), scan, cfg, later)
            self.assertEqual(types(result), [AlertType.NEW_OPEN_PORT])
            self.assertEqual(result.alerts[0].severity, Severity.CRITICAL)
            db.apply_delta(result.delta)
            db.add_alert(result.alerts[0])
            self.assertEqual(db.load_known_state().baseline_started_at, NOW)
            self.assertEqual(db.load_known_state().port_states[port().key].first_seen, NOW)
            self.assertEqual(evaluate(db.load_known_state(), scan, cfg, later).alerts, ())

    def test_learning_zero_and_repeated_baseline(self) -> None:
        cfg = RulesConfig(alerts=AlertsConfig(baseline_learning_minutes=0))
        result = evaluate(KnownState(), Observation((host(),), NOW), cfg, NOW)
        self.assertTrue(result.delta.baseline_complete)
        self.assertEqual(result.delta.baseline_started_at, NOW)
        self.assertEqual(types(result), [AlertType.NEW_DEVICE])
        # An already completed baseline stays complete even if its duration is changed.
        snapshot = KnownState(
            devices={PC: device()}, baseline_complete=True, baseline_started_at=NOW
        )
        result = evaluate(snapshot, Observation((host(), host(OTHER, OTHER_IP)), NOW), CFG, NOW)
        self.assertEqual(types(result), [AlertType.NEW_DEVICE])
        self.assertIsNone(result.delta.baseline_complete)

    def test_randomized_mac_and_hostname_correlation(self) -> None:
        first = Observation(
            (host(PHONE),), NOW, fingerprints={PHONE: device(PHONE, hostname="PHONE.Local.")}
        )
        result = evaluate(ready(), first, CFG, NOW)
        self.assertEqual(types(result), [AlertType.NEW_DEVICE, AlertType.RANDOMIZED_MAC_DEVICE])
        self.assertEqual([a.severity for a in result.alerts], [Severity.LOW, Severity.INFO])
        self.assertTrue(result.delta.device_upserts[0].is_randomized_mac)
        cfg = RulesConfig(alerts=AlertsConfig(randomized_mac_new_device_severity="high"))
        self.assertEqual(evaluate(ready(), first, cfg, NOW).alerts[0].severity, Severity.HIGH)

        prior = replace(device(PHONE, hostname="phone.local", trust=Trust.TRUSTED), label="Mine")
        rotation = Observation(
            (host(ROTATED),),
            NOW,
            fingerprints={
                ROTATED: replace(device(ROTATED, hostname="Phone.Local"), trust=Trust.TRUSTED)
            },
        )
        result = evaluate(ready(prior), rotation, CFG, NOW)
        self.assertEqual(types(result), [AlertType.RANDOMIZED_MAC_DEVICE])
        self.assertEqual(result.alerts[0].meta["correlated_mac"], PHONE)
        rotated = next(d for d in result.delta.device_upserts if d.mac == ROTATED)
        self.assertEqual(rotated.trust, Trust.UNKNOWN)
        self.assertIsNone(rotated.label)
        self.assertEqual(rotated.hostname, "phone.local")
        self.assertEqual(result.delta.missed_scans[PHONE], 1)

        # Shared hostnames, and a simultaneously responding old device, are not rotation evidence.
        shared = ready(prior, device(OTHER, hostname="phone.local"))
        self.assertIn(AlertType.NEW_DEVICE, types(evaluate(shared, rotation, CFG, NOW)))
        simultaneous = replace(rotation, hosts=(host(ROTATED, OTHER_IP), host(PHONE)))
        self.assertIn(AlertType.NEW_DEVICE, types(evaluate(ready(prior), simultaneous, CFG, NOW)))
        shared_now = replace(
            rotation,
            hosts=(host(ROTATED), host(OTHER, OTHER_IP)),
            fingerprints={
                ROTATED: device(ROTATED, hostname="phone.local"),
                OTHER: device(OTHER, hostname="phone.local"),
            },
        )
        self.assertEqual(
            types(evaluate(ready(prior), shared_now, CFG, NOW)).count(AlertType.NEW_DEVICE), 2
        )
        repeat = evaluate(ready(rotated), rotation, CFG, NOW)
        self.assertEqual(repeat.alerts, ())

    def test_port_severity_and_state_transitions(self) -> None:
        first = Observation((host(),), NOW, open_ports={PC: (port(),)}, port_severities=PORT_MAP)
        for trust, expected in (
            (Trust.UNKNOWN, Severity.CRITICAL),
            (Trust.BLOCKED_WATCH, Severity.CRITICAL),
            (Trust.TRUSTED, Severity.HIGH),
        ):
            with self.subTest(trust=trust):
                result = evaluate(ready(device(trust=trust)), first, CFG, NOW)
                self.assertEqual(types(result), [AlertType.NEW_OPEN_PORT])
                self.assertEqual(result.alerts[0].severity, expected)
                self.assertEqual(result.alerts[0].dedup_key, f"NEW_OPEN_PORT:{PC}:23:tcp")
        low = replace(first, open_ports={PC: (port(number=22),)})
        self.assertEqual(
            evaluate(ready(device()), low, CFG, NOW).alerts[0].severity, Severity.MEDIUM
        )
        critical_map = replace(first, port_severities={(23, PortProto.TCP): Severity.CRITICAL})
        self.assertEqual(
            evaluate(ready(device()), critical_map, CFG, NOW).alerts[0].severity, Severity.CRITICAL
        )
        known = ready(device(), port_states={port().key: port()})
        later = NOW + timedelta(minutes=2)
        repeat = replace(
            first,
            hosts=(host(when=later),),
            timestamp=later,
            open_ports={PC: (port(when=later),)},
        )
        result = evaluate(known, repeat, CFG, later)
        self.assertEqual(result.alerts, ())
        self.assertEqual(result.delta.port_states[0].first_seen, NOW)
        self.assertEqual(result.delta.port_states[0].last_seen, later)
        closed = evaluate(known, replace(repeat, open_ports={PC: ()}), CFG, later)
        self.assertEqual(types(closed), [AlertType.PORT_CLOSED])
        self.assertEqual(closed.alerts[0].severity, Severity.INFO)
        self.assertEqual(closed.delta.port_states[0].state, PortStateKind.CLOSED)
        self.assertEqual(closed.delta.port_states[0].last_seen, later)
        known = replace(known, port_states={port().key: closed.delta.port_states[0]})
        self.assertEqual(
            evaluate(known, replace(repeat, open_ports={PC: ()}), CFG, later).alerts, ()
        )
        reopened = evaluate(known, repeat, CFG, later)
        self.assertEqual(types(reopened), [AlertType.NEW_OPEN_PORT])

    def test_port_scan_scope_and_missing_evidence(self) -> None:
        later = NOW + timedelta(minutes=1)
        known = ready(device(), port_states={port().key: port()})
        for partial in (None, {}, {OTHER: (port(OTHER),)}):
            obs = Observation((host(when=later),), later, open_ports=partial)
            result = evaluate(known, obs, CFG, later)
            self.assertEqual(result.alerts, ())
            self.assertEqual(result.delta.port_states, ())
        # A changed profile that omitted port 23 is not evidence that port 23 closed.
        obs = Observation(
            (host(when=later),),
            later,
            open_ports={PC: ()},
            port_severities={(22, PortProto.TCP): Severity.LOW},
        )
        self.assertEqual(evaluate(known, obs, CFG, later).delta.port_states, ())
        # A malformed/misattributed scan result is not closed-port evidence either.
        for malformed in (port(OTHER), port(number=0), port(state=PortStateKind.CLOSED)):
            result = evaluate(known, replace(obs, open_ports={PC: (malformed,)}), CFG, later)
            self.assertEqual(result.delta.port_states, ())
        ambiguous = replace(
            obs, hosts=(host(when=later), host(OTHER, PC_IP, later)), open_ports={PC: ()}
        )
        self.assertEqual(evaluate(known, ambiguous, CFG, later).delta.port_states, ())
        old_port = port(when=NOW - timedelta(minutes=1))
        stale = replace(obs, open_ports={PC: (old_port,)}, port_severities=PORT_MAP)
        self.assertEqual(evaluate(known, stale, CFG, later).delta.port_states, ())

    def test_offline_hysteresis_and_return(self) -> None:
        cfg = RulesConfig(
            scan=ScanConfig(offline_after_missed_scans=3),
            alerts=AlertsConfig(notify_on_device_offline="all", cooldown_minutes=0),
        )
        with TemporaryDirectory() as tmp, database(Path(tmp) / "state" / "netguard.db") as db:
            db.upsert_device(device())
            db.record_ip(host())
            db.set_meta("baseline_complete", "true")
            for count in range(1, 5):
                when = NOW + timedelta(minutes=count)
                result = evaluate(db.load_known_state(), Observation((), when), cfg, when)
                self.assertEqual(result.delta.missed_scans[PC], count)
                self.assertEqual(types(result), [AlertType.DEVICE_OFFLINE] if count == 3 else [])
                db.apply_delta(result.delta)
                prior = db.load_known_state().devices[PC]
                self.assertEqual(prior.online, count < 3)
                self.assertEqual(prior.last_seen, NOW)
            when = NOW + timedelta(minutes=5)
            returned = Observation((host(when=when),), when)
            result = evaluate(db.load_known_state(), returned, cfg, when)
            self.assertEqual(types(result), [AlertType.DEVICE_BACK_ONLINE])
            self.assertEqual(result.delta.missed_scans, {PC: 0})
            db.apply_delta(result.delta)
            self.assertTrue(db.load_known_state().devices[PC].online)
            self.assertEqual(db.load_known_state().devices[PC].first_seen, NOW)
            self.assertEqual(db.load_known_state().devices[PC].missed_scans, 0)
            self.assertEqual(evaluate(db.load_known_state(), returned, cfg, when).alerts, ())

    def test_liveness_policy_and_early_reappearance(self) -> None:
        for policy in ("none", "trusted_only", "all"):
            for trust in Trust:
                with self.subTest(policy=policy, trust=trust):
                    cfg = RulesConfig(
                        scan=ScanConfig(offline_after_missed_scans=2),
                        alerts=AlertsConfig(notify_on_device_offline=policy),
                    )
                    when = NOW + timedelta(minutes=1)
                    prior = replace(device(trust=trust), missed_scans=1)
                    result = evaluate(ready(prior), Observation((), when), cfg, when)
                    expected = trust != Trust.IGNORED and (
                        policy == "all" or (policy == "trusted_only" and trust == Trust.TRUSTED)
                    )
                    self.assertEqual(bool(result.alerts), expected)
                    offline = result.delta.device_upserts[0]
                    self.assertFalse(offline.online)
                    returned = evaluate(
                        ready(offline), Observation((host(when=when),), when), cfg, when
                    )
                    self.assertEqual(
                        types(returned), [AlertType.DEVICE_BACK_ONLINE] if expected else []
                    )
                    self.assertEqual(returned.delta.device_upserts[0].missed_scans, 0)
                    early = evaluate(ready(prior), Observation((host(when=when),), when), cfg, when)
                    self.assertEqual(early.alerts, ())
                    self.assertEqual(early.delta.missed_scans, {PC: 0})

    def test_ip_changed_and_preserving_user_fields(self) -> None:
        prior = replace(
            device(trust=Trust.TRUSTED, hostname="old.local"),
            first_seen=NOW - timedelta(days=2),
            vendor="Original",
            label="My label",
            notes="My notes",
        )
        later = NOW + timedelta(minutes=1)
        fp = replace(
            device(ip=OTHER_IP, hostname="NEW.Local.", seen=later),
            label="forged",
            notes="forged",
            is_randomized_mac=True,
            vendor="New Vendor",
        )
        observation = Observation((host(ip=OTHER_IP, when=later),), later, fingerprints={PC: fp})
        result = evaluate(ready(prior, ip_history_heads={PC: PC_IP}), observation, CFG, later)
        self.assertEqual(types(result), [AlertType.IP_CHANGED])
        self.assertEqual(result.alerts[0].severity, Severity.INFO)
        self.assertEqual(result.alerts[0].meta["previous_ip"], PC_IP)
        updated = result.delta.device_upserts[0]
        self.assertEqual(updated.last_ip, OTHER_IP)
        self.assertEqual(updated.first_seen, prior.first_seen)
        self.assertEqual(updated.last_seen, later)
        self.assertEqual(updated.trust, Trust.TRUSTED)
        self.assertEqual(updated.label, prior.label)
        self.assertEqual(updated.notes, prior.notes)
        self.assertEqual(updated.hostname, "new.local")
        self.assertEqual(updated.vendor, "New Vendor")
        self.assertFalse(updated.is_randomized_mac)
        self.assertEqual(result.delta.ip_history, (host(ip=OTHER_IP, when=later),))
        unchanged = evaluate(
            ready(updated, ip_history_heads={PC: OTHER_IP}), observation, CFG, later
        )
        self.assertEqual(unchanged.alerts, ())
        # Keep a previous address while it is still claimed by a multi-IP device.
        multi = replace(observation, hosts=(host(when=later), host(ip=OTHER_IP, when=later)))
        self.assertEqual(evaluate(ready(prior), multi, CFG, later).alerts, ())

    def test_ip_conflict_and_dedup(self) -> None:
        cfg = RulesConfig(alerts=AlertsConfig(cooldown_minutes=10))
        known = ready(device(), device(OTHER, PC_IP))
        obs = Observation((host(), host(OTHER), host(), host(OTHER)), NOW)
        result = evaluate(known, obs, cfg, NOW)
        self.assertEqual(types(result), [AlertType.IP_CONFLICT])
        alert = result.alerts[0]
        self.assertEqual(alert.severity, Severity.HIGH)
        self.assertEqual(alert.meta["count"], 2)
        self.assertIsNone(alert.device_mac)
        saved = replace(known, last_alert_at={alert.dedup_key: NOW})
        reverse = replace(obs, hosts=tuple(reversed(obs.hosts)))
        self.assertEqual(evaluate(saved, reverse, cfg, NOW + timedelta(minutes=9)).alerts, ())
        repeated = evaluate(saved, reverse, cfg, NOW + timedelta(minutes=10))
        self.assertEqual(types(repeated), [AlertType.IP_CONFLICT])
        self.assertEqual(repeated.alerts[0].dedup_key, alert.dedup_key)

    def test_gateway_baseline_and_reset(self) -> None:
        prior = ready(device(ROUTER, GATEWAY_IP), device(OTHER, GATEWAY_IP))
        initial = Observation((host(ROUTER, GATEWAY_IP),), NOW, GATEWAY_IP)
        result = evaluate(prior, initial, CFG, NOW)
        self.assertEqual(result.delta.gateway_baseline, Gateway(GATEWAY_IP, ROUTER))
        self.assertEqual(result.alerts, ())
        baseline = replace(prior, gateway_baseline=result.delta.gateway_baseline)
        flip = replace(initial, hosts=(host(OTHER, GATEWAY_IP),))
        result = evaluate(baseline, flip, CFG, NOW)
        self.assertEqual(types(result), [AlertType.ARP_SPOOF_SUSPECTED])
        self.assertEqual(result.alerts[0].severity, Severity.CRITICAL)
        self.assertEqual(result.alerts[0].device_mac, OTHER)
        self.assertIsNone(result.delta.gateway_baseline)
        # Reset is performed by the caller in T6; the engine accepts a new TOFU baseline.
        reset = replace(baseline, gateway_baseline=None)
        result = evaluate(reset, flip, CFG, NOW)
        self.assertEqual(result.delta.gateway_baseline, Gateway(GATEWAY_IP, OTHER))
        self.assertEqual(result.alerts, ())
        no_gateway = replace(initial, hosts=(), gateway_ip=None)
        self.assertIsNone(evaluate(prior, no_gateway, CFG, NOW).delta.gateway_baseline)

    def test_gateway_multiple_claimants_and_exclusions(self) -> None:
        known = ready(
            device(ROUTER, GATEWAY_IP, trust=Trust.TRUSTED),
            device(OTHER, GATEWAY_IP, trust=Trust.IGNORED),
            gateway_baseline=Gateway(GATEWAY_IP, ROUTER),
        )
        obs = Observation(
            (
                host(ROUTER, GATEWAY_IP),
                host(ROUTER, PC_IP),
                host(OTHER, GATEWAY_IP),
                host(OTHER, OTHER_IP),
            ),
            NOW,
            GATEWAY_IP,
        )
        result = evaluate(known, obs, CFG, NOW)
        self.assertEqual(
            types(result),
            [
                AlertType.IP_CONFLICT,
                AlertType.ARP_SPOOF_SUSPECTED,
                AlertType.MAC_CLAIMS_MULTIPLE_IPS,
            ],
        )
        self.assertEqual(
            [a.severity for a in result.alerts], [Severity.HIGH, Severity.CRITICAL, Severity.HIGH]
        )
        self.assertEqual(result.alerts[-1].device_mac, OTHER)
        cfg = RulesConfig(alerts=AlertsConfig(gateway_multi_ip_exceptions=[OTHER]))
        result = evaluate(known, obs, cfg, NOW)
        self.assertEqual(types(result), [AlertType.IP_CONFLICT, AlertType.ARP_SPOOF_SUSPECTED])
        # Multiple claimants on first observation are never pinned as the TOFU baseline.
        unlearned = evaluate(replace(known, gateway_baseline=None), obs, cfg, NOW)
        self.assertIsNone(unlearned.delta.gateway_baseline)
        self.assertIn(AlertType.ARP_SPOOF_SUSPECTED, types(unlearned))
        # With no currently resolved gateway, use the pinned IP.
        missing_gateway = evaluate(known, replace(obs, gateway_ip=None), cfg, NOW)
        self.assertIn(AlertType.ARP_SPOOF_SUSPECTED, types(missing_gateway))

    def test_cooldown_port_updates_while_suppressed(self) -> None:
        cfg = RulesConfig(alerts=AlertsConfig(cooldown_minutes=10))
        closed = port(state=PortStateKind.CLOSED)
        prior = ready(device(), port_states={closed.key: closed})
        obs = Observation((host(),), NOW, open_ports={PC: (port(),)})
        initial = evaluate(prior, obs, cfg, NOW)
        key = initial.alerts[0].dedup_key
        later = NOW + timedelta(minutes=2)
        prior = replace(prior, last_alert_at={key: NOW})
        obs = replace(
            obs,
            timestamp=later,
            hosts=(host(when=later),),
            open_ports={PC: (port(when=later),)},
        )
        result = evaluate(prior, obs, cfg, later)
        self.assertEqual(result.alerts, ())
        self.assertEqual(result.delta.port_states[0].state, PortStateKind.OPEN)
        self.assertEqual(result.delta.port_states[0].last_seen, later)
        # Different protocol is independent; a boundary-threshold retry is allowed.
        other = replace(obs, open_ports={PC: (port(when=later, proto=PortProto.UDP),)})
        self.assertIn(AlertType.NEW_OPEN_PORT, types(evaluate(prior, other, cfg, later)))
        allowed = evaluate(prior, obs, cfg, NOW + timedelta(minutes=10))
        self.assertEqual(types(allowed), [AlertType.NEW_OPEN_PORT])

    def test_hostile_input_and_ignored_devices(self) -> None:
        fingerprint = replace(
            device(hostname="<img src=x onerror=alert(1)>"),
            vendor="@everyone",
            device_type_hint="[bold]bad[/bold]",
            trust=Trust.TRUSTED,
            label="bogus",
        )
        observation = Observation(
            (
                host(),
                host(OTHER, "not an IP"),
                host("ff:ff:ff:ff:ff:ff", OTHER_IP),
                host("00:00:00:00:00:00", OTHER_IP),
                host(OTHER, "224.0.0.1"),
            ),
            NOW,
            open_ports={
                PC: (replace(port(), service_hint="@everyone", banner="hello\x1b\x00\r\n"),)
            },
            fingerprints={PC: fingerprint},
        )
        result = evaluate(ready(), observation, CFG, NOW)
        self.assertEqual(
            Counter(types(result)), Counter([AlertType.NEW_DEVICE, AlertType.NEW_OPEN_PORT])
        )
        self.assertEqual(len(result.delta.device_upserts), 1)
        stored = result.delta.device_upserts[0]
        self.assertEqual(stored.trust, Trust.UNKNOWN)
        self.assertIsNone(stored.hostname)
        self.assertIsNone(stored.vendor)
        self.assertIsNone(stored.label)
        self.assertIsNone(stored.device_type_hint)
        self.assertEqual(result.delta.port_states[0].banner, "hello")
        self.assertIsNone(result.delta.port_states[0].service_hint)
        ignored = ready(device(trust=Trust.IGNORED))
        result = evaluate(ignored, observation, CFG, NOW)
        self.assertEqual(result.alerts, ())
        self.assertEqual(result.delta.port_states[0].state, PortStateKind.OPEN)
        self.assertEqual(result.delta.device_upserts[0].trust, Trust.IGNORED)

    def test_stale_observations_do_not_regress_state(self) -> None:
        later = NOW + timedelta(minutes=1)
        prior = ready(device(seen=later), port_states={port(when=later).key: port(when=later)})
        stale = Observation((host(ip=OTHER_IP),), NOW, open_ports={PC: ()})
        result = evaluate(prior, stale, CFG, later)
        self.assertEqual(result.alerts, ())
        self.assertEqual(result.delta.device_upserts, ())
        self.assertEqual(result.delta.ip_history, ())
        self.assertEqual(result.delta.port_states, ())
        missing = evaluate(prior, Observation((), NOW), CFG, later)
        self.assertEqual(missing.delta.missed_scans, {})


class DemoRuleTests(IsolatedAsyncioTestCase):
    async def test_scripted_discovery_and_port_story(self) -> None:
        tick = NOW

        def clock() -> datetime:
            return tick

        demo = DemoScanner(clock=clock)
        session = DiscoverySession(demo, demo.network)
        cfg = RulesConfig(alerts=AlertsConfig(baseline_learning_minutes=2, cooldown_minutes=0))
        scanner = PortScanner(
            session,
            cfg.scan,
            (
                PortSpec(22, PortProto.TCP, "SSH", Severity.LOW, "Remote shell"),
                PortSpec(23, PortProto.TCP, "Telnet", Severity.HIGH, "Remote terminal"),
                PortSpec(554, PortProto.TCP, "RTSP", Severity.MEDIUM, "Media stream"),
            ),
        )
        expected = [
            [],
            [],
            [AlertType.NEW_DEVICE, AlertType.NEW_OPEN_PORT, AlertType.NEW_OPEN_PORT],
            [AlertType.NEW_DEVICE, AlertType.RANDOMIZED_MAC_DEVICE],
            [AlertType.NEW_OPEN_PORT],
            [AlertType.NEW_DEVICE, AlertType.ARP_SPOOF_SUSPECTED],
        ]
        with TemporaryDirectory() as tmp, database(Path(tmp) / "state" / "netguard.db") as db:
            for index, expected_types in enumerate(expected):
                tick = NOW + timedelta(minutes=index)
                hosts = await session.discover()
                open_ports = await scanner.scan()
                obs = Observation(
                    tuple(hosts),
                    tick,
                    str(demo.network.gateway_ip),
                    open_ports,
                    port_severities=scanner.severities,
                )
                result = evaluate(db.load_known_state(), obs, cfg, tick)
                self.assertEqual(Counter(types(result)), Counter(expected_types))
                db.apply_delta(result.delta)
                for alert in result.alerts:
                    db.add_alert(alert)
            self.assertTrue(db.load_known_state().baseline_complete)
            self.assertEqual(len(db.list_alerts().items), sum(map(len, expected)))
