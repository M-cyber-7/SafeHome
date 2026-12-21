"""Pure network-monitor rule evaluation, with no I/O or implicit clock reads.

evaluate(known: KnownState, obs: Observation, cfg: RulesConfig, now: datetime) -> RuleResult

The returned delta is applied before persisting alerts. Each observation represents
one successful discovery cycle, optionally including its port scan.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from hashlib import sha256
from ipaddress import IPv4Address
from typing import TypeAlias

from netguard.core.config import RulesConfig
from netguard.core.fingerprint import randomized_mac, sanitize_hostname, sanitize_vendor
from netguard.core.models import (
    Alert,
    AlertType,
    Device,
    Gateway,
    Host,
    KnownState,
    Observation,
    PortKey,
    PortProto,
    PortState,
    PortStateKind,
    RuleResult,
    Severity,
    StateDelta,
    Trust,
    utc,
)
from netguard.core.scanner import sanitize_banner

Evaluate: TypeAlias = Callable[[KnownState, Observation, RulesConfig, datetime], RuleResult]
Meta: TypeAlias = Mapping[str, str | int | bool | None]


@dataclass(frozen=True, slots=True)
class _Baseline:
    learning: bool
    cutoff: datetime | None
    started_update: datetime | None
    complete_update: bool | None


def _baseline(known: KnownState, cfg: RulesConfig, now: datetime) -> _Baseline:
    started = known.baseline_started_at
    if known.baseline_complete:
        cutoff = (
            started + timedelta(minutes=cfg.alerts.baseline_learning_minutes) if started else None
        )
        return _Baseline(False, cutoff, None, None)
    start = started if started is not None else now
    cutoff = start + timedelta(minutes=cfg.alerts.baseline_learning_minutes)
    learning = now < cutoff
    return _Baseline(
        learning, cutoff, start if started is None else None, True if not learning else None
    )


class _Alerts:
    """Collect only new eligible decisions. Delivery filters belong to the notifier."""

    def __init__(self, known: KnownState, cfg: RulesConfig, now: datetime, learning: bool) -> None:
        self.known = known
        self.cooldown = timedelta(minutes=cfg.alerts.cooldown_minutes)
        self.now = now
        self.learning = learning
        self.items: list[Alert] = []
        self._keys: set[str] = set()

    def add(
        self,
        kind: AlertType,
        severity: Severity,
        title: str,
        message: str,
        *,
        subject: str,
        mac: str | None = None,
        meta: Meta | None = None,
    ) -> None:
        if self.learning:
            return
        key = f"{kind.value}:{subject}"
        last = self.known.last_alert_at.get(key)
        if key in self._keys or (
            self.cooldown > timedelta(0)
            and last is not None
            and self.now - utc(last) < self.cooldown
        ):
            return
        self._keys.add(key)
        self.items.append(Alert(kind, severity, title, message, mac, key, self.now, meta or {}))


def _ip(value: str) -> str | None:
    try:
        address = IPv4Address(value)
    except ValueError:
        return None
    if address.is_multicast or address.is_unspecified or address.is_loopback or address.is_reserved:
        return None
    return str(address)


def _claims(obs: Observation) -> tuple[dict[str, dict[str, Host]], dict[str, set[str]]]:
    """Retain all valid claims, collapsing only repeated identical IP/MAC replies."""
    by_mac: dict[str, dict[str, Host]] = defaultdict(dict)
    by_ip: dict[str, set[str]] = defaultdict(set)
    for host in obs.hosts:
        ip = _ip(host.ip)
        if ip is None or not randomized_mac(host.mac).valid:
            continue
        canonical = replace(host, ip=ip)
        previous = by_mac[host.mac].get(ip)
        if previous is None or previous.seen_at < canonical.seen_at:
            by_mac[host.mac][ip] = canonical
        by_ip[ip].add(host.mac)
    return dict(by_mac), dict(by_ip)


def _representative(hosts: Mapping[str, Host], prior: Device | None) -> Host:
    # A multi-IP device keeps its previous address if it still claims it.
    if prior is not None and prior.last_ip in hosts:
        return hosts[prior.last_ip]
    latest = max(host.seen_at for host in hosts.values())
    return min(
        (host for host in hosts.values() if host.seen_at == latest),
        key=lambda host: IPv4Address(host.ip),
    )


def _name(value: str | None) -> str | None:
    return sanitize_hostname(value) if value is not None else None


def _text(value: str | None) -> str | None:
    return sanitize_vendor(value) if value is not None else None


def _observed_device(
    host: Host,
    earliest: datetime,
    latest: datetime,
    previous: Device | None,
    fingerprint: Device | None,
) -> Device:
    """Keep user metadata and first-seen time separate from network fingerprint data."""
    if fingerprint is not None and fingerprint.mac != host.mac:
        fingerprint = None
    vendor = _text(fingerprint.vendor) if fingerprint else None
    hostname = _name(fingerprint.hostname) if fingerprint else None
    hint = _text(fingerprint.device_type_hint) if fingerprint else None
    if previous is None:
        return Device(
            mac=host.mac,
            first_seen=earliest,
            last_seen=latest,
            last_ip=host.ip,
            vendor=vendor,
            hostname=hostname,
            is_randomized_mac=randomized_mac(host.mac).is_randomized,
            device_type_hint=hint,
        )
    return replace(
        previous,
        last_seen=latest,
        last_ip=host.ip,
        vendor=vendor or previous.vendor,
        hostname=hostname or previous.hostname,
        device_type_hint=hint or previous.device_type_hint,
        is_randomized_mac=randomized_mac(host.mac).is_randomized,
        online=True,
        missed_scans=0,
    )


def _correlated_mac(
    device: Device,
    names: Mapping[str, set[str]],
    current_names: Mapping[str, set[str]],
    observed: set[str],
) -> str | None:
    if not device.is_randomized_mac or device.hostname is None:
        return None
    matches = names.get(device.hostname, set())
    if len(matches) != 1 or current_names.get(device.hostname) != {device.mac}:
        return None
    candidate = next(iter(matches))
    return candidate if candidate not in observed else None


def _new_device(
    device: Device,
    names: Mapping[str, set[str]],
    current_names: Mapping[str, set[str]],
    observed: set[str],
    cfg: RulesConfig,
    alerts: _Alerts,
) -> None:
    mac = device.mac
    correlated = _correlated_mac(device, names, current_names, observed)
    if correlated is None:
        severity = (
            Severity[cfg.alerts.randomized_mac_new_device_severity.upper()]
            if device.is_randomized_mac
            else Severity.MEDIUM
        )
        alerts.add(
            AlertType.NEW_DEVICE,
            severity,
            "New device",
            f"Previously unseen MAC {mac} observed at {device.last_ip}.",
            subject=mac,
            mac=mac,
        )
    if device.is_randomized_mac:
        message = f"MAC {mac} is locally administered."
        if correlated is not None:
            message += f" Its hostname matches previously seen MAC {correlated}; possible rotation."
        alerts.add(
            AlertType.RANDOMIZED_MAC_DEVICE,
            Severity.INFO,
            "Locally administered MAC",
            message,
            subject=mac,
            mac=mac,
            meta={"correlated_mac": correlated},
        )


def _notify_liveness(device: Device, cfg: RulesConfig) -> bool:
    policy = cfg.alerts.notify_on_device_offline
    return device.trust != Trust.IGNORED and (
        policy == "all" or (policy == "trusted_only" and device.trust == Trust.TRUSTED)
    )


def _liveness_alert(device: Device, online: bool, cfg: RulesConfig, alerts: _Alerts) -> None:
    if not _notify_liveness(device, cfg):
        return
    kind = AlertType.DEVICE_BACK_ONLINE if online else AlertType.DEVICE_OFFLINE
    title = "Device back online" if online else "Device offline"
    message = (
        f"MAC {device.mac} is responding again."
        if online
        else f"MAC {device.mac} missed {device.missed_scans} consecutive discovery cycles."
    )
    alerts.add(kind, Severity.LOW, title, message, subject=device.mac, mac=device.mac)


@dataclass(frozen=True, slots=True)
class _Devices:
    upserts: tuple[Device, ...]
    missed: Mapping[str, int]
    history: tuple[Host, ...]
    current: Mapping[str, Device]


def _device_rules(
    known: KnownState,
    obs: Observation,
    claims: Mapping[str, Mapping[str, Host]],
    cfg: RulesConfig,
    alerts: _Alerts,
) -> _Devices:
    names: dict[str, set[str]] = defaultdict(set)
    for known_device in known.devices.values():
        name = _name(known_device.hostname)
        if name is not None:
            names[name].add(known_device.mac)
    observed = set(claims)
    upserts: list[Device] = []
    missed: dict[str, int] = {}
    history: list[Host] = []
    current: dict[str, Device] = {}
    current_names: dict[str, set[str]] = defaultdict(set)
    for mac, hosts in sorted(claims.items()):
        prior = known.devices.get(mac)
        representative = _representative(hosts, prior)
        latest = max(h.seen_at for h in hosts.values())
        if prior is not None and latest < prior.last_seen:
            continue
        earliest = min(h.seen_at for h in hosts.values())
        device = _observed_device(
            representative, earliest, latest, prior, obs.fingerprints.get(mac)
        )
        current[mac] = device
        upserts.append(device)
        history.append(representative)
        if device.hostname is not None:
            current_names[device.hostname].add(mac)

    for mac, device in current.items():
        prior = known.devices.get(mac)
        if prior is None:
            _new_device(device, names, current_names, observed, cfg, alerts)
            continue
        if prior.missed_scans:
            missed[mac] = 0
        if not prior.online:
            _liveness_alert(device, True, cfg, alerts)
        previous_ip = _ip(known.ip_history_heads.get(mac, prior.last_ip))
        if (
            previous_ip is not None
            and previous_ip != device.last_ip
            and prior.trust != Trust.IGNORED
        ):
            alerts.add(
                AlertType.IP_CHANGED,
                Severity.INFO,
                "Device IP changed",
                f"MAC {mac} moved from {previous_ip} to {device.last_ip}.",
                subject=f"{mac}:{device.last_ip}",
                mac=mac,
                meta={"previous_ip": previous_ip, "ip": device.last_ip},
            )
    for mac, device in sorted(known.devices.items()):
        if mac in observed or obs.timestamp < device.last_seen:
            continue
        count = device.missed_scans + 1
        missed[mac] = count
        if device.online and count >= cfg.scan.offline_after_missed_scans:
            offline = replace(device, online=False, missed_scans=count)
            upserts.append(offline)
            _liveness_alert(offline, False, cfg, alerts)
    return _Devices(tuple(upserts), missed, tuple(history), current)


def _claim_summary(values: Iterable[str]) -> tuple[str, str, int]:
    """Stable bounded text and a digest for distinct sets of conflict evidence."""
    ordered = sorted(set(values))
    digest = sha256(",".join(ordered).encode("ascii")).hexdigest()
    summary = ", ".join(ordered[:8])
    if len(ordered) > 8:
        summary += f" and {len(ordered) - 8} more"
    return digest, summary, len(ordered)


def _network_rules(
    known: KnownState,
    obs: Observation,
    by_mac: Mapping[str, Mapping[str, Host]],
    by_ip: Mapping[str, set[str]],
    cfg: RulesConfig,
    alerts: _Alerts,
) -> Gateway | None:
    for ip, claimants in sorted(by_ip.items(), key=lambda item: IPv4Address(item[0])):
        if len(claimants) > 1:
            digest, summary, count = _claim_summary(claimants)
            alerts.add(
                AlertType.IP_CONFLICT,
                Severity.HIGH,
                "IP conflict",
                f"IP {ip} has {count} MAC claimants: {summary}.",
                subject=f"{ip}:{digest}",
                meta={"ip": ip, "claimants": summary, "count": count},
            )
    baseline = known.gateway_baseline
    gateway_ip = _ip(obs.gateway_ip) if obs.gateway_ip is not None else None
    if gateway_ip is None and baseline is not None:
        gateway_ip = _ip(baseline.ip)
    if gateway_ip is None:
        return None
    claimants = by_ip.get(gateway_ip, set())
    learned = (
        Gateway(gateway_ip, next(iter(claimants)))
        if baseline is None and len(claimants) == 1
        else None
    )
    expected = baseline or learned
    mismatches = claimants - {expected.mac} if expected is not None else claimants
    if len(claimants) > 1 or (baseline is not None and mismatches):
        digest, summary, count = _claim_summary(claimants)
        expected_mac = baseline.mac if baseline is not None else None
        message = f"Gateway IP {gateway_ip} has {count} MAC claimant(s): {summary}."
        if expected_mac is not None:
            message += f" Trusted-on-first-use MAC is {expected_mac}."
        alerts.add(
            AlertType.ARP_SPOOF_SUSPECTED,
            Severity.CRITICAL,
            "Gateway ARP spoofing suspected",
            message,
            subject=f"{gateway_ip}:{expected_mac or 'unknown'}:{digest}",
            mac=next(iter(mismatches)) if len(mismatches) == 1 else None,
            meta={
                "ip": gateway_ip,
                "expected_mac": expected_mac,
                "claimants": summary,
                "count": count,
            },
        )
    exceptions = set(cfg.alerts.gateway_multi_ip_exceptions)
    if expected is not None:
        exceptions.add(expected.mac)
    for mac in sorted(claimants - exceptions):
        other_ips = set(by_mac[mac]) - {gateway_ip}
        if other_ips:
            digest, summary, count = _claim_summary(other_ips)
            alerts.add(
                AlertType.MAC_CLAIMS_MULTIPLE_IPS,
                Severity.HIGH,
                "Gateway claimant uses multiple IPs",
                f"MAC {mac} claims gateway IP {gateway_ip} and {count} other IP(s): {summary}.",
                subject=f"{mac}:{gateway_ip}:{digest}",
                mac=mac,
                meta={"gateway_ip": gateway_ip, "other_ips": summary, "count": count},
            )
    return learned


def _port_subject(port: PortState) -> str:
    return f"{port.device_mac}:{port.port}:{port.proto.value}"


def _open_state(port: PortState, prior: PortState | None) -> PortState:
    return replace(
        port,
        first_seen=prior.first_seen if prior else port.first_seen,
        service_hint=_text(port.service_hint),
        banner=(
            sanitize_banner(port.banner.encode("utf-8", errors="replace")) if port.banner else None
        ),
    )


def _new_port(
    port: PortState,
    device: Device,
    obs: Observation,
    alerts: _Alerts,
) -> None:
    severity = obs.port_severities.get((port.port, port.proto), Severity.MEDIUM)
    if device.trust != Trust.TRUSTED:
        severity = Severity(min(severity.value + 1, Severity.CRITICAL.value))
    alerts.add(
        AlertType.NEW_OPEN_PORT,
        severity,
        "New open port",
        f"MAC {device.mac} has open port {port.port}/{port.proto.value}.",
        subject=_port_subject(port),
        mac=device.mac,
        meta={"port": port.port, "proto": port.proto.value},
    )


def _port_rules(
    known: KnownState,
    obs: Observation,
    devices: Mapping[str, Device],
    by_mac: Mapping[str, Mapping[str, Host]],
    by_ip: Mapping[str, set[str]],
    baseline: _Baseline,
    alerts: _Alerts,
) -> tuple[PortState, ...]:
    if obs.open_ports is None:
        return ()
    previous: dict[str, dict[PortKey, PortState]] = defaultdict(dict)
    for key, state in known.port_states.items():
        previous[state.device_mac][key] = state
    updates: list[PortState] = []
    for mac, ports in sorted(obs.open_ports.items()):
        device = devices.get(mac)
        hosts = by_mac.get(mac, {})
        if device is None or len(hosts) != 1 or len(by_ip.get(device.last_ip, set())) != 1:
            continue
        if any(
            port.device_mac != mac
            or not 1 <= port.port <= 65535
            or not isinstance(port.proto, PortProto)
            or port.state != PortStateKind.OPEN
            or port.first_seen > port.last_seen
            or (obs.port_severities and (port.port, port.proto) not in obs.port_severities)
            for port in ports
        ):
            # An invalid/inconsistent result is not evidence of a closed service.
            continue
        observed: dict[PortKey, PortState] = {}
        for port in ports:
            earlier = observed.get(port.key)
            if earlier is None or earlier.last_seen < port.last_seen:
                observed[port.key] = port
        for key, port in sorted(observed.items()):
            prior = previous[mac].get(key)
            if prior is not None and port.last_seen < prior.last_seen:
                continue
            state = _open_state(port, prior)
            updates.append(state)
            first_after_learning = (
                prior is not None
                and baseline.cutoff is not None
                and prior.last_seen < baseline.cutoff <= port.last_seen
            )
            if device.trust != Trust.IGNORED and (
                prior is None or prior.state != PortStateKind.OPEN or first_after_learning
            ):
                _new_port(state, device, obs, alerts)
        for key, prior in sorted(previous[mac].items()):
            if (
                key in observed
                or prior.state != PortStateKind.OPEN
                or obs.timestamp < prior.last_seen
                or (obs.port_severities and (prior.port, prior.proto) not in obs.port_severities)
            ):
                continue
            closed = replace(
                prior, state=PortStateKind.CLOSED, last_seen=obs.timestamp, banner=None
            )
            updates.append(closed)
            if device.trust != Trust.IGNORED:
                alerts.add(
                    AlertType.PORT_CLOSED,
                    Severity.INFO,
                    "Port no longer observed open",
                    f"MAC {mac} no longer has observed open port {prior.port}/{prior.proto.value}.",
                    subject=_port_subject(prior),
                    mac=mac,
                    meta={"port": prior.port, "proto": prior.proto.value},
                )
    return tuple(updates)


def evaluate(known: KnownState, obs: Observation, cfg: RulesConfig, now: datetime) -> RuleResult:
    """Compare a successful observation with a prior snapshot without modifying either."""
    now = utc(now)
    baseline = _baseline(known, cfg, now)
    alerts = _Alerts(known, cfg, now, baseline.learning)
    by_mac, by_ip = _claims(obs)
    devices = _device_rules(known, obs, by_mac, cfg, alerts)
    gateway = _network_rules(known, obs, by_mac, by_ip, cfg, alerts)
    ports = _port_rules(known, obs, devices.current, by_mac, by_ip, baseline, alerts)
    return RuleResult(
        tuple(alerts.items),
        StateDelta(
            device_upserts=devices.upserts,
            missed_scans=devices.missed,
            ip_history=devices.history,
            port_states=ports,
            gateway_baseline=gateway,
            baseline_complete=baseline.complete_update,
            baseline_started_at=baseline.started_update,
        ),
    )
