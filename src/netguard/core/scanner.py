"""Bounded local discovery and TCP connect scans using the frozen Scanner protocol."""

from __future__ import annotations

import asyncio
import importlib
import json
import logging
import socket
import sys
import time
import unicodedata
from collections.abc import Awaitable, Callable, Iterable, Iterator, Sequence
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.resources import files
from ipaddress import IPv4Address, IPv4Network
from itertools import islice
from pathlib import Path
from typing import Annotated, Literal, ParamSpec, Protocol, TypeVar, runtime_checkable
from xml.etree import ElementTree

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from yaml.events import AliasEvent

from netguard.core.config import Config, PortsConfig, ScanConfig
from netguard.core.fingerprint import randomized_mac
from netguard.core.models import (
    ConfigError,
    Host,
    InsufficientPrivileges,
    NetguardError,
    PortProto,
    PortState,
    PortStateKind,
    Severity,
    UnsafeNetworkError,
    full_mac,
)
from netguard.core.netinfo import NetworkInfo, resolve_network, run_command

_LOG = logging.getLogger(__name__)
_ARP_BATCH = 128
_MAX_WORKERS = 256
_udp_socket = socket.socket
_MAX_PROFILE_BYTES = 64 * 1024
_MAX_XML_BYTES = 8 * 1024 * 1024
_PRIVILEGE_HELP = (
    "ARP discovery requires raw socket access. On Linux use a dedicated interpreter "
    "with CAP_NET_RAW (sudo setcap cap_net_raw+ep /path/to/dedicated/python), "
    "or use arp_table/demo."
)


_P = ParamSpec("_P")
_R = TypeVar("_R")


async def _blocking(function: Callable[_P, _R], *args: _P.args, **kwargs: _P.kwargs) -> _R:
    """Finish an in-flight blocking probe before releasing the session lock."""
    future = asyncio.get_running_loop().run_in_executor(None, lambda: function(*args, **kwargs))
    try:
        return await asyncio.shield(future)
    except asyncio.CancelledError:
        # Python cannot abort a running worker thread; wait for its bounded operation.
        with suppress(Exception):
            await asyncio.shield(future)
        raise


@runtime_checkable
class Scanner(Protocol):
    async def discover(self) -> list[Host]: ...


class BackendUnavailable(NetguardError):
    """Discovery could not be performed by this backend."""


class ProbeLimiter:
    """One-token bucket. A capacity of one prevents bursts after idle periods."""

    def __init__(
        self,
        rate: int,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        if rate < 1:
            raise ValueError("probe rate must be positive")
        self._rate = rate
        self._clock = clock
        self._sleep = sleep
        self._tokens = 1.0
        self._updated = clock()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            while True:
                now = self._clock()
                self._tokens = min(1.0, self._tokens + max(0.0, now - self._updated) * self._rate)
                self._updated = now
                if self._tokens >= 1.0 - 1e-9:
                    self._tokens = 0.0
                    return
                await self._sleep((1.0 - self._tokens) / self._rate)


def _targets(network: NetworkInfo) -> Iterator[str]:
    for address in network.subnet.hosts():
        if network.permits(address):
            yield str(address)


def _host(network: NetworkInfo, ip: object, mac: object, now: datetime) -> Host | None:
    if not isinstance(ip, str) or not isinstance(mac, str):
        return None
    try:
        address = IPv4Address(ip)
        if network.permits(address) and randomized_mac(mac).valid:
            return Host(str(address), mac, now)
    except ValueError:
        return None
    return None


def _merge(hosts: Iterable[Host]) -> list[Host]:
    """Keep distinct IP/MAC pairs so downstream conflict rules retain the evidence."""
    result: dict[tuple[str, str], Host] = {}
    for host in hosts:
        key = host.ip, host.mac
        prior = result.get(key)
        if prior is None or prior.seen_at <= host.seen_at:
            result[key] = host
    return sorted(result.values(), key=lambda host: (IPv4Address(host.ip), host.mac))


def _scapy_batch(network: NetworkInfo, targets: list[str], timeout: float, rate: int) -> list[Host]:
    try:
        scapy = importlib.import_module("scapy.all")
    except ImportError:
        raise BackendUnavailable("Scapy is unavailable; install the runtime dependencies") from None
    try:
        interface_mac = scapy.get_if_hwaddr(network.interface)
        if not isinstance(interface_mac, str) or not randomized_mac(interface_mac).valid:
            raise BackendUnavailable("selected interface has no usable Ethernet MAC")
        local_mac = full_mac(interface_mac)
        packet = scapy.Ether(src=local_mac, dst="ff:ff:ff:ff:ff:ff") / scapy.ARP(
            op=1, hwsrc=local_mac, psrc=str(network.local_ip), pdst=targets
        )
        answered, _ = scapy.srp(
            packet,
            iface=network.interface,
            timeout=timeout,
            inter=1.0 / rate,
            retry=0,
            multi=True,
            verbose=False,
        )
    except BackendUnavailable:
        raise
    except PermissionError:
        raise InsufficientPrivileges(_PRIVILEGE_HELP) from None
    except OSError as exc:
        if exc.errno in (1, 13):
            raise InsufficientPrivileges(_PRIVILEGE_HELP) from None
        raise BackendUnavailable(
            "Scapy ARP discovery failed; check interface and capabilities"
        ) from None
    except Exception as exc:
        # Scapy can report adapter/capture errors using its own exception classes.
        message = str(exc).casefold()
        if "permission denied" in message or "operation not permitted" in message:
            raise InsufficientPrivileges(_PRIVILEGE_HELP) from None
        raise BackendUnavailable(
            "Scapy ARP discovery failed; check interface and capabilities"
        ) from None
    now = datetime.now(UTC)
    allowed = set(targets)
    result: list[Host] = []
    for _, reply in answered:
        arp = reply.getlayer(scapy.ARP)
        if arp is None or arp.op != 2 or not isinstance(arp.psrc, str) or arp.psrc not in allowed:
            continue
        host = _host(network, arp.psrc, arp.hwsrc, now)
        if host is not None:
            result.append(host)
    return result


class ScapyArpScanner:
    def __init__(self, network: NetworkInfo, config: ScanConfig) -> None:
        self.network = network
        self.config = config

    def _discover(self) -> list[Host]:
        discovered: list[Host] = []
        for _ in range(self.config.arp_rounds):
            targets = _targets(self.network)
            while batch := list(islice(targets, _ARP_BATCH)):
                discovered.extend(
                    _scapy_batch(
                        self.network,
                        batch,
                        self.config.arp_timeout_seconds,
                        self.config.max_probes_per_second,
                    )
                )
                # Preserve spacing at the boundary between batches and rounds.
                time.sleep(1.0 / self.config.max_probes_per_second)
        return _merge(discovered)

    async def discover(self) -> list[Host]:
        return await _blocking(self._discover)


async def _touch_sweep(network: NetworkInfo, config: ScanConfig) -> None:
    """A single empty UDP datagram per on-link address triggers kernel ARP resolution."""
    limiter = ProbeLimiter(config.max_probes_per_second)
    targets = _targets(network)
    loop = asyncio.get_running_loop()
    sent = 0
    attempted = 0

    async def worker() -> None:
        nonlocal attempted, sent
        try:
            with _udp_socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.setblocking(False)
                sock.bind((str(network.local_ip), 0))
                for ip in targets:
                    await limiter.acquire()
                    attempted += 1
                    try:
                        await asyncio.wait_for(
                            loop.sock_sendto(sock, b"", (ip, 9)), config.arp_timeout_seconds
                        )
                        sent += 1
                    except (OSError, TimeoutError):
                        continue
        except OSError:
            return

    count = min(config.port_scan_concurrency, _MAX_WORKERS, network.subnet.num_addresses)
    async with asyncio.TaskGroup() as group:
        for _ in range(count):
            group.create_task(worker())
    if not attempted and any(_targets(network)):
        raise BackendUnavailable("cannot bind the ARP-table discovery source address")
    if attempted and not sent:
        raise BackendUnavailable("ARP-table touch sweep failed")
    await asyncio.sleep(config.arp_timeout_seconds)


def _parse_neighbours(network: NetworkInfo, payload: bytes) -> list[Host]:
    try:
        entries = json.loads(payload)
    except (ValueError, UnicodeError):
        raise BackendUnavailable("invalid neighbour table") from None
    if not isinstance(entries, list):
        raise BackendUnavailable("invalid neighbour table")
    now = datetime.now(UTC)
    result: list[Host] = []
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("dev") != network.interface:
            continue
        states = entry.get("state", [])
        if isinstance(states, str):
            states = [states]
        if not isinstance(states, list) or not any(
            state in ("REACHABLE", "DELAY", "PROBE") for state in states
        ):
            continue
        host = _host(network, entry.get("dst"), entry.get("lladdr"), now)
        if host is not None:
            result.append(host)
    return _merge(result)


def _parse_proc_arp(network: NetworkInfo, text: str) -> list[Host]:
    now = datetime.now(UTC)
    result: list[Host] = []
    for line in text.splitlines()[1:]:
        columns = line.split()
        if len(columns) != 6 or columns[5] != network.interface:
            continue
        try:
            complete = int(columns[2], 16) & 2
        except ValueError:
            continue
        if complete:
            host = _host(network, columns[0], columns[3], now)
            if host is not None:
                result.append(host)
    return _merge(result)


def _read_neighbours(network: NetworkInfo) -> list[Host]:
    try:
        output = run_command(["ip", "-j", "-4", "neigh", "show", "dev", network.interface])
        return _parse_neighbours(network, output)
    except NetguardError:
        try:
            with Path("/proc/net/arp").open("rb") as stream:
                output = stream.read(_MAX_XML_BYTES + 1)
            if len(output) > _MAX_XML_BYTES:
                raise BackendUnavailable("ARP table exceeded size limit")
            return _parse_proc_arp(network, output.decode("utf-8", errors="replace"))
        except OSError:
            raise BackendUnavailable(
                "ARP-table backend requires Linux neighbour information"
            ) from None


class ArpTableScanner:
    """Unprivileged fallback; neighbour cache state may be incomplete or stale."""

    def __init__(self, network: NetworkInfo, config: ScanConfig) -> None:
        self.network = network
        self.config = config

    async def discover(self) -> list[Host]:
        if not sys.platform.startswith("linux"):
            raise BackendUnavailable("ARP-table fallback requires Linux")
        await _touch_sweep(self.network, self.config)
        return await _blocking(_read_neighbours, self.network)


def _parse_nmap(network: NetworkInfo, payload: bytes) -> list[Host]:
    if len(payload) > _MAX_XML_BYTES:
        raise BackendUnavailable("Nmap XML exceeded size limit")
    try:
        text = payload.decode("utf-8")
        # Nmap emits an empty DOCTYPE. Reject other DTDs/entity declarations to
        # prevent expansion and external entity resolution before parsing XML.
        text = text.replace("<!DOCTYPE nmaprun>", "", 1)
        if "<!DOCTYPE" in text or "<!ENTITY" in text or "\x00" in text:
            raise BackendUnavailable("unsafe Nmap XML")
        root = ElementTree.fromstring(text)
    except (UnicodeError, ElementTree.ParseError):
        raise BackendUnavailable("invalid Nmap XML") from None
    if root.tag != "nmaprun":
        raise BackendUnavailable("invalid Nmap XML root")
    now = datetime.now(UTC)
    result: list[Host] = []
    for item in root.findall("host"):
        status = item.find("status")
        if status is None or status.get("state") != "up":
            continue
        ip = item.find("address[@addrtype='ipv4']")
        mac = item.find("address[@addrtype='mac']")
        if ip is not None and mac is not None:
            host = _host(network, ip.get("addr"), mac.get("addr"), now)
            if host is not None:
                result.append(host)
    return _merge(result)


class NmapScanner:
    """Optional discovery-only ARP backend; never invokes Nmap port scanning."""

    def __init__(self, network: NetworkInfo, config: ScanConfig) -> None:
        self.network = network
        self.config = config

    def _discover(self) -> list[Host]:
        args = [
            "nmap",
            "-sn",
            "-PR",
            "-n",
            "-e",
            self.network.interface,
            "--max-rate",
            str(self.config.max_probes_per_second),
            "--max-retries",
            "0",
            "-oX",
            "-",
            str(self.network.subnet),
        ]
        timeout = (
            15
            + self.network.subnet.num_addresses / self.config.max_probes_per_second
            + 5 * self.config.arp_timeout_seconds
        )
        try:
            payload = run_command(args, timeout=timeout)
        except NetguardError:
            raise BackendUnavailable(
                "Nmap ARP discovery failed; install Nmap and check privileges"
            ) from None
        return _parse_nmap(self.network, payload)

    async def discover(self) -> list[Host]:
        return await _blocking(self._discover)


class AutoScanner:
    def __init__(self, scapy: Scanner, arp_table: Scanner) -> None:
        self._scapy = scapy
        self._arp_table = arp_table

    async def discover(self) -> list[Host]:
        try:
            return await self._scapy.discover()
        except (InsufficientPrivileges, BackendUnavailable):
            _LOG.warning("Scapy unavailable; using less reliable ARP-table discovery")
        try:
            return await self._arp_table.discover()
        except BackendUnavailable:
            raise BackendUnavailable(
                "both discovery backends failed; check CAP_NET_RAW, iproute2 and LAN configuration "
                "or use demo"
            ) from None


_DEMO_GATEWAY = "00:00:0c:11:22:01"
_DEMO_PC = "00:00:0c:11:22:02"
_DEMO_CAMERA = "00:40:8c:11:22:03"
_DEMO_PHONE = "02:11:22:33:44:04"
_DEMO_FLIP = "00:00:0c:11:22:05"


class DemoScanner:
    """Scripted discovery and port observations. No sockets or external commands."""

    def __init__(
        self, *, max_hosts: int = 1024, clock: Callable[[], datetime] = lambda: datetime.now(UTC)
    ) -> None:
        self.network = NetworkInfo(
            "demo",
            IPv4Network("192.168.50.0/29"),
            IPv4Address("192.168.50.6"),
            IPv4Address("192.168.50.1"),
            max_hosts=max_hosts,
        )
        self._clock = clock
        self.scan_count = 0

    async def discover(self) -> list[Host]:
        self.scan_count += 1
        now = self._clock()
        gateway = _DEMO_FLIP if self.scan_count >= 6 else _DEMO_GATEWAY
        hosts = [
            Host("192.168.50.1", gateway, now),
            Host("192.168.50.2", _DEMO_PC, now),
        ]
        if self.scan_count >= 3:
            hosts.append(Host("192.168.50.3", _DEMO_CAMERA, now))
        if self.scan_count >= 4:
            hosts.append(Host("192.168.50.4", _DEMO_PHONE, now))
        return hosts

    def observed_ports(self, host: Host) -> set[int]:
        if host.mac in (_DEMO_GATEWAY, _DEMO_FLIP):
            return {53, 80}
        if host.mac == _DEMO_PC:
            return {22, 23} if self.scan_count >= 5 else {22}
        if host.mac == _DEMO_CAMERA:
            return {554}
        return set()


class DiscoverySession:
    """Retain only the latest successful discovery evidence for port scanning."""

    def __init__(self, backend: Scanner, network: NetworkInfo) -> None:
        self.backend = backend
        self.network = network
        self._lock = asyncio.Lock()
        self._hosts: tuple[Host, ...] | None = None

    @property
    def latest_hosts(self) -> tuple[Host, ...] | None:
        return self._hosts

    async def discover(self) -> list[Host]:
        async with self._lock:
            self._hosts = None
            observations = await self.backend.discover()
            hosts = _merge(
                host
                for item in observations
                if (host := _host(self.network, item.ip, item.mac, item.seen_at)) is not None
            )
            self._hosts = tuple(hosts)
            return hosts


def create_scanner(config: Config, *, allow_public: bool = False) -> DiscoverySession:
    """Resolve and validate scope before constructing any real backend."""
    backend: Scanner
    if config.scan.backend == "demo":
        demo = DemoScanner(max_hosts=config.safety.max_hosts)
        return DiscoverySession(demo, demo.network)
    network = resolve_network(config, allow_public=allow_public)
    if config.scan.backend == "scapy":
        backend = ScapyArpScanner(network, config.scan)
    elif config.scan.backend == "arp_table":
        backend = ArpTableScanner(network, config.scan)
    elif config.scan.backend == "nmap":
        backend = NmapScanner(network, config.scan)
    else:
        backend = AutoScanner(
            ScapyArpScanner(network, config.scan), ArpTableScanner(network, config.scan)
        )
    return DiscoverySession(backend, network)


@dataclass(frozen=True, slots=True)
class PortSpec:
    port: int
    proto: PortProto
    service: str
    severity: Severity
    note: str

    def __post_init__(self) -> None:
        if not 1 <= self.port <= 65535 or self.proto != PortProto.TCP:
            raise ConfigError("port profiles require valid TCP ports")


class _PortRow(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    port: Annotated[int, Field(ge=1, le=65535)]
    proto: Literal["tcp"]
    service: Annotated[str, Field(min_length=1, max_length=80)]
    severity: Literal["info", "low", "medium", "high", "critical"]
    note: Annotated[str, Field(min_length=1, max_length=253)]


def load_port_profile(config: PortsConfig, path: Path | None = None) -> tuple[PortSpec, ...]:
    """Read editable YAML data; extended adds to risky, custom uses known metadata."""
    try:
        if path is None:
            resource = files("netguard").joinpath("data", "ports.yaml")
            with resource.open("rb") as stream:
                payload = stream.read(_MAX_PROFILE_BYTES + 1)
        else:
            with path.open("rb") as stream:
                payload = stream.read(_MAX_PROFILE_BYTES + 1)
        if len(payload) > _MAX_PROFILE_BYTES:
            raise ConfigError("port profile data exceeded size limit")
        text = payload.decode("utf-8")
        if any(isinstance(event, AliasEvent) for event in yaml.parse(text, Loader=yaml.SafeLoader)):
            raise ConfigError("YAML aliases are unsupported in port profiles")
        raw = yaml.safe_load(text)
        if not isinstance(raw, dict) or set(raw) != {"risky", "extended"}:
            raise ConfigError("port profiles must define risky and extended")
        entries: dict[int, PortSpec] = {}
        risky: list[PortSpec] = []
        for group in ("risky", "extended"):
            if not isinstance(raw[group], list) or not raw[group]:
                raise ConfigError("port profiles must be non-empty lists")
            for item in raw[group]:
                row = _PortRow.model_validate(item)
                if row.port in entries:
                    raise ConfigError("duplicate port profile entry")
                spec = PortSpec(
                    row.port, PortProto.TCP, row.service, Severity[row.severity.upper()], row.note
                )
                entries[spec.port] = spec
                if group == "risky":
                    risky.append(spec)
    except (OSError, UnicodeError, yaml.YAMLError, ValidationError, RecursionError):
        raise ConfigError("invalid port profile data") from None
    if config.profile == "risky":
        return tuple(risky)
    if config.profile == "extended":
        return tuple(entries.values())
    return tuple(
        entries.get(
            port, PortSpec(port, PortProto.TCP, "custom", Severity.MEDIUM, "Configured port")
        )
        for port in config.custom
    )


def sanitize_banner(data: bytes) -> str | None:
    text = data[:128].decode("utf-8", errors="replace")
    cleaned = "".join(char for char in text if not unicodedata.category(char).startswith("C"))
    return cleaned.strip() or None


def _unambiguous_hosts(hosts: Sequence[Host]) -> list[Host]:
    ips: dict[str, set[str]] = {}
    macs: dict[str, set[str]] = {}
    for host in hosts:
        ips.setdefault(host.ip, set()).add(host.mac)
        macs.setdefault(host.mac, set()).add(host.ip)
    return [host for host in hosts if len(ips[host.ip]) == 1 and len(macs[host.mac]) == 1]


class PortScanner:
    """Scan only the session's latest ARP observations, never caller-supplied IPs."""

    def __init__(
        self,
        session: DiscoverySession,
        config: ScanConfig,
        profile: Sequence[PortSpec],
        *,
        grab_banners: bool = False,
    ) -> None:
        self.session = session
        self.config = config
        self.profile = tuple(profile)
        if not self.profile:
            raise ConfigError("port scan profile must not be empty")
        if len({spec.port for spec in self.profile}) != len(self.profile):
            raise ConfigError("duplicate port scan targets")
        self.grab_banners = grab_banners
        self._limiter = ProbeLimiter(config.max_probes_per_second)

    @property
    def severities(self) -> dict[tuple[int, PortProto], Severity]:
        return {(spec.port, spec.proto): spec.severity for spec in self.profile}

    async def _probe(self, host: Host, spec: PortSpec) -> PortState | None:
        if not self.session.network.permits(IPv4Address(host.ip)):
            raise UnsafeNetworkError("port probe outside validated LAN")
        await self._limiter.acquire()
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    host.ip,
                    spec.port,
                    family=socket.AF_INET,
                    local_addr=(str(self.session.network.local_ip), 0),
                ),
                timeout=self.config.port_connect_timeout_seconds,
            )
        except (OSError, TimeoutError):
            return None
        banner = None
        try:
            if self.grab_banners:
                with suppress(OSError, TimeoutError):
                    banner = sanitize_banner(await asyncio.wait_for(reader.read(128), timeout=1.0))
        finally:
            writer.close()
            with suppress(OSError, TimeoutError):
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
        now = datetime.now(UTC)
        return PortState(
            host.mac, spec.port, spec.proto, PortStateKind.OPEN, now, now, spec.service, banner
        )

    async def scan(self) -> dict[str, tuple[PortState, ...]]:
        async with self.session._lock:
            hosts = self.session.latest_hosts
            if hosts is None:
                raise UnsafeNetworkError("port scanning requires a successful discovery first")
            selected = _unambiguous_hosts(hosts)
            found: dict[str, list[PortState]] = {host.mac: [] for host in selected}
            jobs = ((host, spec) for host in selected for spec in self.profile)
            semaphore = asyncio.Semaphore(self.config.port_scan_concurrency)
            backend = self.session.backend

            async def worker() -> None:
                for host, spec in jobs:
                    async with semaphore:
                        if isinstance(backend, DemoScanner):
                            now = host.seen_at
                            state = (
                                PortState(
                                    host.mac,
                                    spec.port,
                                    spec.proto,
                                    PortStateKind.OPEN,
                                    now,
                                    now,
                                    spec.service,
                                )
                                if spec.port in backend.observed_ports(host)
                                else None
                            )
                        else:
                            state = await self._probe(host, spec)
                    if state is not None:
                        found[host.mac].append(state)

            count = min(
                self.config.port_scan_concurrency, _MAX_WORKERS, len(selected) * len(self.profile)
            )
            async with asyncio.TaskGroup() as group:
                for _ in range(count):
                    group.create_task(worker())
            return {
                mac: tuple(sorted(states, key=lambda state: state.port))
                for mac, states in found.items()
            }
