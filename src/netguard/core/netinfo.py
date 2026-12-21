"""Resolve a single directly connected IPv4 LAN before authorizing any probe."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Any

from netguard.core.config import Config, validate_subnet_safety
from netguard.core.models import NetguardError, UnsafeNetworkError

_INTERFACE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,63}")
_MAX_COMMAND_OUTPUT = 8 * 1024 * 1024


def validate_interface(name: str) -> str:
    if not _INTERFACE.fullmatch(name):
        raise UnsafeNetworkError("invalid interface name")
    return name


def usable_address(address: IPv4Address, subnet: IPv4Network) -> bool:
    return (
        address in subnet
        and not (
            address.is_multicast
            or address.is_unspecified
            or address.is_loopback
            or address.is_reserved
        )
        and (
            subnet.prefixlen >= 31
            or address not in (subnet.network_address, subnet.broadcast_address)
        )
    )


@dataclass(frozen=True, slots=True)
class NetworkInfo:
    """Validated scope and source address; use resolve_network for real interfaces."""

    interface: str
    subnet: IPv4Network
    local_ip: IPv4Address
    gateway_ip: IPv4Address | None
    allow_public: bool = False
    owns: bool = False
    max_hosts: int = 1024

    def __post_init__(self) -> None:
        validate_interface(self.interface)
        validate_subnet_safety(str(self.subnet), self.allow_public, self.owns, self.max_hosts)
        if not usable_address(self.local_ip, self.subnet):
            raise UnsafeNetworkError("local interface address must be usable within the subnet")
        if self.gateway_ip is not None and not self.permits(self.gateway_ip):
            raise UnsafeNetworkError(
                "gateway must be a usable remote address on the selected subnet"
            )

    def permits(self, address: IPv4Address) -> bool:
        return usable_address(address, self.subnet) and address != self.local_ip


def run_command(args: list[str], *, timeout: float = 5.0) -> bytes:
    """Execute a validated, fixed program argument list without a shell."""
    try:
        result = subprocess.run(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=timeout,
        )
    except FileNotFoundError:
        raise NetguardError(f"required command not found: {args[0]}") from None
    except (OSError, subprocess.SubprocessError):
        raise NetguardError("local network command failed") from None
    if len(result.stdout) > _MAX_COMMAND_OUTPUT:
        raise NetguardError("local network command output exceeded size limit")
    return result.stdout


def _json_command(args: list[str]) -> list[dict[str, Any]]:
    try:
        data: object = json.loads(run_command(args))
    except (ValueError, UnicodeError):
        raise NetguardError("invalid local network information") from None
    if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
        raise NetguardError("invalid local network information")
    return data


def _linux_interfaces() -> list[tuple[str, IPv4Interface]]:
    result: list[tuple[str, IPv4Interface]] = []
    for link in _json_command(["ip", "-j", "-4", "address", "show", "up"]):
        name = link.get("ifname")
        if not isinstance(name, str) or not _INTERFACE.fullmatch(name):
            continue
        flags = link.get("flags", [])
        if not isinstance(flags, list) or "LOOPBACK" in flags or "POINTOPOINT" in flags:
            continue
        entries = link.get("addr_info", [])
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict) or entry.get("family") != "inet":
                continue
            try:
                address = IPv4Interface(f"{entry['local']}/{entry['prefixlen']}")
            except (KeyError, ValueError):
                continue
            result.append((name, address))
    return result


def _linux_routes() -> list[tuple[str, IPv4Address | None]]:
    routes = _json_command(["ip", "-j", "-4", "route", "show", "default"])
    result: list[tuple[str, IPv4Address | None]] = []

    def metric(row: dict[str, Any]) -> int:
        value = row.get("metric", 0)
        return int(value) if isinstance(value, int) and value >= 0 else 2**32

    for route in sorted(routes, key=metric):
        name = route.get("dev")
        if not isinstance(name, str) or not _INTERFACE.fullmatch(name):
            continue
        try:
            gateway = IPv4Address(route["gateway"]) if "gateway" in route else None
        except (TypeError, ValueError):
            continue
        result.append((name, gateway))
    return result


def _mac_interfaces() -> list[tuple[str, IPv4Interface]]:
    output = run_command(["ifconfig", "-a"]).decode("utf-8", errors="replace")
    result: list[tuple[str, IPv4Interface]] = []
    name = ""
    for line in output.splitlines():
        if line and not line[0].isspace():
            candidate = line.partition(":")[0]
            name = (
                candidate
                if (
                    _INTERFACE.fullmatch(candidate)
                    and "LOOPBACK" not in line
                    and "POINTOPOINT" not in line
                    and ("<UP," in line or "<UP>" in line)
                )
                else ""
            )
        if name:
            match = re.search(r"\binet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-fA-F]+)", line)
            if match:
                try:
                    netmask = IPv4Address(int(match[2], 16))
                    result.append((name, IPv4Interface(f"{match[1]}/{netmask}")))
                except ValueError:
                    continue
    return result


def _mac_routes() -> list[tuple[str, IPv4Address | None]]:
    try:
        output = run_command(["route", "-n", "get", "default"]).decode("utf-8", errors="replace")
    except NetguardError:
        return []
    fields = dict(
        (key.strip(), value.strip())
        for line in output.splitlines()
        if ":" in line
        for key, _, value in [line.partition(":")]
    )
    name = fields.get("interface", "")
    if not _INTERFACE.fullmatch(name):
        return []
    try:
        gateway = IPv4Address(fields["gateway"]) if "gateway" in fields else None
    except ValueError:
        gateway = None
    return [(name, gateway)]


def _select_network(
    config: Config,
    interfaces: Sequence[tuple[str, IPv4Interface]],
    routes: Sequence[tuple[str, IPv4Address | None]],
    *,
    allow_public: bool,
) -> NetworkInfo:
    configured = config.network
    requested = (
        None
        if configured.subnet == "auto"
        else validate_subnet_safety(
            configured.subnet,
            allow_public,
            config.safety.i_own_this_network,
            config.safety.max_hosts,
        )
    )
    if configured.interface != "auto":
        validate_interface(configured.interface)
    candidates = [
        (name, addr)
        for name, addr in interfaces
        if (configured.interface == "auto" or name == configured.interface)
        and (requested is None or (requested.subnet_of(addr.network) and addr.ip in requested))
        and usable_address(addr.ip, addr.network)
    ]
    # Prefer the selected interface's lowest metric default route and on-link gateway.
    preferred = [
        (name, addr)
        for route_name, gateway in routes
        for name, addr in candidates
        if name == route_name and (gateway is None or gateway in addr.network)
    ]
    if preferred:
        candidates = [preferred[0]]
    if len(candidates) != 1:
        raise UnsafeNetworkError(
            "cannot select one directly connected LAN; configure interface/subnet"
        )
    name, address = candidates[0]
    subnet = requested if requested is not None else address.network
    if any(
        other_name != name and subnet.overlaps(other_address.network)
        for other_name, other_address in interfaces
    ):
        raise UnsafeNetworkError("selected subnet overlaps another interface")
    gateway_ip = (
        next(
            (gw for dev, gw in routes if dev == name and gw is not None and gw in subnet),
            None,
        )
        if configured.gateway_ip == "auto"
        else IPv4Address(configured.gateway_ip)
    )
    return NetworkInfo(
        name,
        subnet,
        address.ip,
        gateway_ip,
        allow_public,
        config.safety.i_own_this_network,
        config.safety.max_hosts,
    )


def resolve_network(config: Config, *, allow_public: bool = False) -> NetworkInfo:
    """Inspect local interface and route tables, without transmitting any probes."""
    if sys.platform == "linux":
        return _select_network(
            config, _linux_interfaces(), _linux_routes(), allow_public=allow_public
        )
    if sys.platform == "darwin":
        return _select_network(config, _mac_interfaces(), _mac_routes(), allow_public=allow_public)
    raise NetguardError("real LAN scanning requires Linux or macOS; use demo on Windows")
