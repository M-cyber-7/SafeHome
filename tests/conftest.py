"""Shared offline fixtures. Create a new database context inside each worker thread."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from netguard.core.models import Device, Host, Observation, PortState
from netguard.db.database import Database, database

NOW = datetime(2026, 1, 15, 12, tzinfo=UTC)
MAC = "00:11:22:33:44:55"
IP = "192.168.1.10"


@pytest.fixture
def frozen_clock() -> Callable[[], datetime]:
    return lambda: NOW


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "state" / "netguard.db"


@pytest.fixture
def db(db_path: Path) -> Iterator[Database]:
    with database(db_path) as repository:
        yield repository


def make_host(ip: str = IP, mac: str = MAC, seen_at: datetime = NOW) -> Host:
    return Host(ip, mac, seen_at)


def make_device(host: Host | None = None, *, hostname: str | None = None) -> Device:
    current = host or make_host()
    return Device(current.mac, current.seen_at, current.seen_at, current.ip, hostname=hostname)


def make_observation(
    *hosts: Host,
    timestamp: datetime = NOW,
    gateway_ip: str | None = None,
    open_ports: dict[str, tuple[PortState, ...]] | None = None,
) -> Observation:
    return Observation(hosts, timestamp, gateway_ip, open_ports)


def mock_transport(status: int = 200, body: str = "ok") -> httpx.MockTransport:
    return httpx.MockTransport(lambda request: httpx.Response(status, text=body))
