"""Frozen domain contracts. Use full MAC addresses as identity and UTC for all instants."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from datetime import UTC, datetime
from enum import IntEnum, StrEnum, auto
from typing import Literal, TypeAlias


class NetguardError(Exception):
    """Base for actionable monitor failures."""


class InsufficientPrivileges(NetguardError):
    """The requested operation requires additional local privileges."""


class UnsafeNetworkError(NetguardError):
    """Network selection violated the configured bounds."""


class ConfigError(NetguardError):
    """A configuration value could not be loaded or validated."""


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Trust(StrEnum):
    UNKNOWN = auto()
    TRUSTED = auto()
    IGNORED = auto()
    BLOCKED_WATCH = auto()


class AlertType(StrEnum):
    NEW_DEVICE = "NEW_DEVICE"
    RANDOMIZED_MAC_DEVICE = "RANDOMIZED_MAC_DEVICE"
    NEW_OPEN_PORT = "NEW_OPEN_PORT"
    PORT_CLOSED = "PORT_CLOSED"
    DEVICE_OFFLINE = "DEVICE_OFFLINE"
    DEVICE_BACK_ONLINE = "DEVICE_BACK_ONLINE"
    IP_CHANGED = "IP_CHANGED"
    IP_CONFLICT = "IP_CONFLICT"
    ARP_SPOOF_SUSPECTED = "ARP_SPOOF_SUSPECTED"
    MAC_CLAIMS_MULTIPLE_IPS = "MAC_CLAIMS_MULTIPLE_IPS"


class PortProto(StrEnum):
    TCP = auto()
    UDP = auto()


class PortStateKind(StrEnum):
    OPEN = auto()
    CLOSED = auto()


MacAddress: TypeAlias = str
PortKey: TypeAlias = tuple[MacAddress, int, PortProto]
ScanKind: TypeAlias = Literal["arp", "ports"]


def normalize_mac(value: str) -> MacAddress:
    """Normalize a three-octet OUI or six-octet MAC, rejecting mixed delimiters."""
    value = value.lower()
    if re.fullmatch(r"[0-9a-f]{6}\.?", value):
        value = value.removesuffix(".")
    elif re.fullmatch(r"[0-9a-f]{4}(\.[0-9a-f]{4}){2}", value):
        value = value.replace(".", "")
    elif re.fullmatch(r"[0-9a-f]{2}([:-])[0-9a-f]{2}(?:\1[0-9a-f]{2}){1,4}", value):
        value = value.replace(":", "").replace("-", "")
    if not re.fullmatch(r"[0-9a-f]{6}(?:[0-9a-f]{6})?", value):
        raise ValueError("invalid MAC or OUI")
    return ":".join(value[i : i + 2] for i in range(0, len(value), 2))


def full_mac(value: str) -> MacAddress:
    mac = normalize_mac(value)
    if len(mac) != 17:
        raise ValueError("expected a six-octet MAC")
    return mac


def utc(value: datetime) -> datetime:
    if value.utcoffset() is None:
        raise ValueError("timezone-aware timestamp required")
    return value.astimezone(UTC)


@dataclass(frozen=True, slots=True)
class _Record:
    """Canonicalize identities and timestamps at construction."""

    def __post_init__(self) -> None:
        for item in fields(self):
            value = getattr(self, item.name)
            if isinstance(value, datetime):
                object.__setattr__(self, item.name, utc(value))
            elif item.name in {"mac", "device_mac"} and value is not None:
                object.__setattr__(self, item.name, full_mac(value))


@dataclass(frozen=True, slots=True)
class Host(_Record):
    ip: str
    mac: MacAddress
    seen_at: datetime


@dataclass(frozen=True, slots=True)
class Device(_Record):
    mac: MacAddress
    first_seen: datetime
    last_seen: datetime
    last_ip: str
    vendor: str | None = None
    hostname: str | None = None
    label: str | None = None
    trust: Trust = Trust.UNKNOWN
    is_randomized_mac: bool = False
    device_type_hint: str | None = None
    online: bool = True
    missed_scans: int = 0
    notes: str | None = None


@dataclass(frozen=True, slots=True)
class PortState(_Record):
    device_mac: MacAddress
    port: int
    proto: PortProto
    state: PortStateKind
    first_seen: datetime
    last_seen: datetime
    service_hint: str | None = None
    banner: str | None = None

    @property
    def key(self) -> PortKey:
        return self.device_mac, self.port, self.proto


@dataclass(frozen=True, slots=True)
class Alert(_Record):
    type: AlertType
    severity: Severity
    title: str
    message: str
    device_mac: MacAddress | None
    dedup_key: str
    created_at: datetime
    meta: Mapping[str, str | int | bool | None] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ScanResult(_Record):
    started_at: datetime
    finished_at: datetime
    kind: ScanKind
    hosts_found: int
    duration_ms: int
    error: str | None = None


@dataclass(frozen=True, slots=True)
class Gateway(_Record):
    ip: str
    mac: MacAddress


@dataclass(frozen=True, slots=True)
class Observation(_Record):
    """Absent MAC means unscanned, an empty port tuple means scanned with no open ports."""

    hosts: tuple[Host, ...]
    timestamp: datetime
    gateway_ip: str | None = None
    open_ports: Mapping[MacAddress, tuple[PortState, ...]] | None = None
    fingerprints: Mapping[MacAddress, Device] = field(default_factory=dict)
    port_severities: Mapping[tuple[int, PortProto], Severity] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class KnownState(_Record):
    """Snapshot for pure evaluation. History heads are the latest IP per MAC."""

    devices: Mapping[MacAddress, Device] = field(default_factory=dict)
    port_states: Mapping[PortKey, PortState] = field(default_factory=dict)
    ip_history_heads: Mapping[MacAddress, str] = field(default_factory=dict)
    gateway_baseline: Gateway | None = None
    baseline_complete: bool = False
    baseline_started_at: datetime | None = None
    last_alert_at: Mapping[str, datetime] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class StateDelta(_Record):
    """Absolute values, applied atomically in field order. None leaves metadata unchanged."""

    device_upserts: tuple[Device, ...] = ()
    missed_scans: Mapping[MacAddress, int] = field(default_factory=dict)
    ip_history: tuple[Host, ...] = ()
    port_states: tuple[PortState, ...] = ()
    gateway_baseline: Gateway | None = None
    baseline_complete: bool | None = None
    baseline_started_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class RuleResult:
    alerts: tuple[Alert, ...]
    delta: StateDelta


@dataclass(frozen=True, slots=True)
class DeliveryResult:
    channel: str
    delivered: bool
    error: str | None = None
