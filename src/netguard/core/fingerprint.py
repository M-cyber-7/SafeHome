"""Offline vendor lookup and bounded hostname enrichment for discovered IPv4 hosts."""

from __future__ import annotations

import asyncio
import csv
import http.client
import io
import os
import re
import socket
import tempfile
import time
import unicodedata
import warnings
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from importlib.resources import files
from ipaddress import IPv4Address
from pathlib import Path
from typing import TextIO

from netguard.core.config import FingerprintConfig, state_directory
from netguard.core.models import Device, Host, NetguardError, full_mac, normalize_mac

IEEE_HOST = "standards-oui.ieee.org"
IEEE_PATH = "/oui/oui.csv"
MAX_OUI_BYTES = 16 * 1024 * 1024
MIN_FULL_REGISTRY = 10_000
_IEEE_HEADER = ("Registry", "Assignment", "Organization Name", "Organization Address")
_BUNDLED_HEADER = ("prefix", "vendor")
_LABEL = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")


class OUIError(NetguardError):
    """An invalid or unavailable vendor registry."""


@dataclass(frozen=True, slots=True)
class RandomizedMacResult:
    is_randomized: bool
    reason: str
    valid: bool = True


def randomized_mac(mac: str) -> RandomizedMacResult:
    """A local bit is evidence of local administration, not proof of randomization."""
    normalized = full_mac(mac)
    first = int(normalized[:2], 16)
    if first & 1:
        return RandomizedMacResult(False, "multicast source MAC", False)
    if normalized == "00:00:00:00:00:00":
        return RandomizedMacResult(False, "zero source MAC", False)
    if first & 2:
        return RandomizedMacResult(True, "locally administered")
    return RandomizedMacResult(False, "universally administered")


def _strip_controls(value: str) -> str:
    return "".join(char for char in value if not unicodedata.category(char).startswith("C"))


def sanitize_hostname(value: str) -> str | None:
    """Canonical ASCII DNS name; never accept markup, mentions, or malformed labels."""
    name = _strip_controls(value).removesuffix(".")[:253]
    if not name or not all(_LABEL.fullmatch(label) for label in name.split(".")):
        return None
    return name.lower()


def sanitize_vendor(value: str) -> str | None:
    """Keep printable organization names while rejecting embedded markup and mentions."""
    name = " ".join(_strip_controls(value).split())[:253]
    if not name or any(char in name for char in "<>[]@"):
        return None
    return name


def _load_rows(stream: TextIO, *, ieee: bool) -> dict[str, str]:
    rows = csv.reader(stream, strict=True)
    header = _IEEE_HEADER if ieee else _BUNDLED_HEADER
    if tuple(next(rows, [])) != header:
        raise OUIError("unexpected OUI registry header")
    vendors: dict[str, str] = {}
    seen: set[str] = set()
    for row in rows:
        if len(row) != len(header):
            raise OUIError("malformed OUI registry row")
        if ieee:
            if row[0] != "MA-L" or not re.fullmatch(r"[0-9A-Fa-f]{6}", row[1]):
                raise OUIError("expected a 24-bit MA-L assignment")
            prefix, vendor = row[1:3]
        else:
            prefix, vendor = row
        try:
            key = normalize_mac(prefix)
        except ValueError:
            raise OUIError("invalid OUI registry prefix") from None
        if len(key) != 8 or key in seen:
            raise OUIError("invalid or duplicate OUI registry prefix")
        seen.add(key)
        cleaned = sanitize_vendor(vendor)
        if cleaned and cleaned.casefold() != "private":
            vendors[key] = cleaned
    if not vendors:
        raise OUIError("empty OUI registry")
    return vendors


def _registry_path() -> Path:
    return state_directory() / "oui.csv"


class OUILookup:
    """Load once on startup. Explicit updates take effect at the next construction."""

    def __init__(self, path: Path | None = None) -> None:
        override = _registry_path() if path is None else path
        try:
            if path is not None or override.exists():
                if override.stat().st_size > MAX_OUI_BYTES:
                    raise OUIError("OUI registry exceeded size limit")
                with override.open(encoding="utf-8-sig", newline="") as stream:
                    self._vendors = _load_rows(stream, ieee=False)
            else:
                bundled = files("netguard").joinpath("data", "oui.csv")
                with io.StringIO(bundled.read_text(encoding="utf-8"), newline="") as stream:
                    self._vendors = _load_rows(stream, ieee=False)
        except (OSError, UnicodeError, csv.Error):
            raise OUIError("cannot read OUI registry") from None

    def __len__(self) -> int:
        return len(self._vendors)

    def lookup(self, mac_or_prefix: str) -> str | None:
        """Accept frozen MAC/OUI formats. Local and group addresses have no vendor identity."""
        prefix = normalize_mac(mac_or_prefix)[:8]
        if int(prefix[:2], 16) & 3:
            return None
        return self._vendors.get(prefix)


def _download_ieee(timeout: float) -> bytes:
    """Fetch only the fixed HTTPS registry endpoint. Never follow redirects."""
    deadline = time.monotonic() + timeout
    conn = http.client.HTTPSConnection(IEEE_HOST, timeout=timeout)
    try:
        conn.request(
            "GET", IEEE_PATH, headers={"Accept": "text/csv", "Accept-Encoding": "identity"}
        )
        with conn.getresponse() as response:
            if response.status != 200:
                raise OUIError("IEEE registry download failed")
            length = response.getheader("Content-Length")
            if length is not None and (
                not length.isascii()
                or not length.isdecimal()
                or len(length) > 10
                or int(length) > MAX_OUI_BYTES
            ):
                raise OUIError("invalid or excessive OUI download size")
            payload = bytearray()
            while True:
                if time.monotonic() >= deadline:
                    raise OUIError("IEEE registry download timed out")
                chunk = response.read1(min(65536, MAX_OUI_BYTES + 1 - len(payload)))
                if not chunk:
                    break
                payload.extend(chunk)
                if len(payload) > MAX_OUI_BYTES:
                    raise OUIError("OUI download exceeded size limit")
            if time.monotonic() >= deadline:
                raise OUIError("IEEE registry download timed out")
            if length is not None and len(payload) != int(length):
                raise OUIError("incomplete OUI registry download")
            return bytes(payload)
    except (OSError, http.client.HTTPException):
        raise OUIError("cannot download IEEE registry") from None
    finally:
        conn.close()


def update_oui(path: Path | None = None, *, timeout: float = 30.0) -> int:
    """Validate a full IEEE MA-L CSV and atomically install the compact runtime format."""
    if not 0 < timeout <= 120:
        raise ValueError("timeout must be positive and at most 120 seconds")
    destination = _registry_path() if path is None else path
    temp: Path | None = None
    try:
        payload = _download_ieee(timeout)
        with io.StringIO(payload.decode("utf-8-sig"), newline="") as stream:
            vendors = _load_rows(stream, ieee=True)
        if len(vendors) < MIN_FULL_REGISTRY:
            raise OUIError("IEEE registry appears incomplete")
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="",
            dir=destination.parent,
            prefix=".oui-",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temp = Path(stream.name)
            writer = csv.writer(stream, lineterminator="\n")
            writer.writerow(_BUNDLED_HEADER)
            writer.writerows(sorted(vendors.items()))
            stream.flush()
            os.fsync(stream.fileno())
        temp.replace(destination)
        return len(vendors)
    except (OSError, UnicodeError, csv.Error):
        raise OUIError("cannot install OUI registry") from None
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


CacheKey = tuple[str, str]
Resolver = Callable[[str], str]


def _reverse_dns(ip: str) -> str:
    return socket.gethostbyaddr(ip)[0]


class HostnameResolver:
    """One instance per event loop, with positive/negative TTLs and bounded pending work.

    System DNS calls cannot be interrupted in Python. Timeouts abandon the result,
    and the pending limit still counts the actual worker until that call returns.
    """

    def __init__(
        self,
        *,
        timeout: float = 1.0,
        ttl: float = 300.0,
        negative_ttl: float = 30.0,
        max_entries: int = 1024,
        max_pending: int = 16,
        resolver: Resolver = _reverse_dns,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not (0 < timeout <= 120 and 0 < ttl and 0 < negative_ttl):
            raise ValueError("invalid DNS cache timing")
        if max_entries < 1 or max_pending < 1:
            raise ValueError("invalid DNS cache bounds")
        self.timeout = timeout
        self.ttl = ttl
        self.negative_ttl = negative_ttl
        self.max_entries = max_entries
        self.max_pending = max_pending
        self._resolve = resolver
        self._clock = clock
        self._cache: OrderedDict[CacheKey, tuple[float, str | None]] = OrderedDict()
        self._pending: dict[CacheKey, asyncio.Future[str]] = {}

    @property
    def cache_size(self) -> int:
        return len(self._cache)

    def _remember(self, key: CacheKey, name: str | None) -> None:
        ttl = self.ttl if name else self.negative_ttl
        self._cache[key] = (self._clock() + ttl, name)
        self._cache.move_to_end(key)
        if len(self._cache) > self.max_entries:
            self._cache.popitem(last=False)

    def _finished(self, key: CacheKey, future: asyncio.Future[str]) -> None:
        self._pending.pop(key, None)
        if not future.cancelled():
            future.exception()  # Consume late errors from calls whose waiters timed out.

    async def resolve(self, ip: str, mac: str) -> str | None:
        """Look up only a discovered address; key the cache by IP and MAC for DHCP changes."""
        address = str(IPv4Address(ip))
        identity = full_mac(mac)
        if not randomized_mac(identity).valid:
            return None
        key = (address, identity)
        cached = self._cache.get(key)
        if cached is not None:
            expires, name = cached
            if self._clock() < expires:
                self._cache.move_to_end(key)
                return name
            del self._cache[key]
        future = self._pending.get(key)
        if future is None:
            if len(self._pending) >= self.max_pending:
                return None
            future = asyncio.get_running_loop().run_in_executor(None, self._resolve, address)
            self._pending[key] = future
            future.add_done_callback(lambda done: self._finished(key, done))
        try:
            result = await asyncio.wait_for(asyncio.shield(future), self.timeout)
            name = sanitize_hostname(result)
        except (OSError, TimeoutError):
            name = None
        self._remember(key, name)
        return name


_CAMERA_VENDORS = ("hikvision", "dahua", "axis communications", "vivotek", "reolink")
_PRINTER_VENDORS = ("brother", "epson", "canon", "xerox", "ricoh")


def device_type_hint(
    ip: str,
    vendor: str | None,
    open_ports: Iterable[int] = (),
    *,
    gateway_ip: str | None = None,
) -> str | None:
    """Conservative guesses based on observed services and the known gateway."""
    if ip == gateway_ip:
        return "router (guess)"
    ports = set(open_ports)
    maker = (vendor or "").casefold()
    if 554 in ports and any(v in maker for v in _CAMERA_VENDORS):
        return "camera (guess)"
    if 9100 in ports or 631 in ports:
        return "printer (guess)"
    if 554 in ports:
        return "media device (guess)"
    if any(v in maker for v in _PRINTER_VENDORS):
        return "printer (guess)"
    if "raspberry pi" in maker:
        return "single-board computer (guess)"
    if "espressif" in maker:
        return "IoT device (guess)"
    return None


class Fingerprinter:
    """Enrich the scanner's hosts without changing the frozen Device contract."""

    def __init__(
        self,
        config: FingerprintConfig,
        *,
        oui: OUILookup | None = None,
        resolver: HostnameResolver | None = None,
    ) -> None:
        self.config = config
        self.oui = oui if oui is not None else OUILookup()
        self.resolver = (
            resolver
            if resolver is not None
            else HostnameResolver(timeout=config.dns_timeout_seconds)
        )
        if config.mdns or config.netbios:
            warnings.warn(
                "Optional mDNS and NetBIOS are omitted; using configured reverse DNS.",
                stacklevel=2,
            )

    async def enrich(
        self,
        host: Host,
        *,
        gateway_ip: str | None = None,
        open_ports: Iterable[int] = (),
    ) -> Device | None:
        ip = str(IPv4Address(host.ip))
        mac = randomized_mac(host.mac)
        if not mac.valid:
            return None
        vendor = self.oui.lookup(host.mac)
        name = await self.resolver.resolve(ip, host.mac) if self.config.reverse_dns else None
        return Device(
            mac=host.mac,
            first_seen=host.seen_at,
            last_seen=host.seen_at,
            last_ip=ip,
            vendor=vendor,
            hostname=name,
            is_randomized_mac=mac.is_randomized,
            device_type_hint=device_type_hint(ip, vendor, open_ports, gateway_ip=gateway_ip),
        )

    async def enrich_hosts(
        self,
        hosts: Iterable[Host],
        *,
        gateway_ip: str | None = None,
        open_ports: Mapping[str, Iterable[int]] | None = None,
    ) -> dict[str, Device]:
        """Enrich one scan in bounded batches, discarding invalid group source MACs."""
        results: dict[str, Device] = {}
        batch: list[Host] = []
        ports = open_ports or {}
        for host in hosts:
            batch.append(host)
            if len(batch) == self.resolver.max_pending:
                await self._enrich_batch(batch, gateway_ip, ports, results)
                batch.clear()
        if batch:
            await self._enrich_batch(batch, gateway_ip, ports, results)
        return results

    async def _enrich_batch(
        self,
        hosts: list[Host],
        gateway_ip: str | None,
        ports: Mapping[str, Iterable[int]],
        results: dict[str, Device],
    ) -> None:
        devices = await asyncio.gather(
            *(
                self.enrich(host, gateway_ip=gateway_ip, open_ports=ports.get(host.mac, ()))
                for host in hosts
            )
        )
        results.update((device.mac, device) for device in devices if device is not None)
