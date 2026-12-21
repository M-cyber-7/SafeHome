"""Local monitor command line; JSON output contains no markup or credential values."""

from __future__ import annotations

import asyncio
import csv
import importlib
import importlib.util
import io
import json
import os
import re
import shutil
import socket
import sqlite3
import sys
import unicodedata
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Annotated, NoReturn, Protocol, cast

import typer
import yaml
from rich.console import Console
from rich.table import Table
from rich.text import Text

from netguard.core.config import (
    AlertsConfig,
    Channels,
    Config,
    ConsoleConfig,
    DatabaseConfig,
    FingerprintConfig,
    ScanConfig,
    load_config,
)
from netguard.core.engine import Engine, build_components
from netguard.core.fingerprint import update_oui
from netguard.core.logging_setup import RedactionFilter, setup_logging
from netguard.core.models import ConfigError, NetguardError, Severity, Trust, full_mac
from netguard.core.netinfo import resolve_network
from netguard.core.notifier import create_notifier
from netguard.core.scanner import DemoScanner
from netguard.db.database import Database, Page, Row, database
from netguard.web.token import read_token_file

app = typer.Typer(no_args_is_help=True, add_completion=False, pretty_exceptions_enable=False)
config_app = typer.Typer(help="Inspect effective configuration.")
app.add_typer(config_app, name="config")
JsonOption = Annotated[bool, typer.Option("--json", help="Emit JSON to stdout.")]
_TRUST = {"trusted": "green", "ignored": "dim", "blocked_watch": "red", "unknown": "yellow"}
_SEVERITY = {
    "info": "cyan",
    "low": "green",
    "medium": "yellow",
    "high": "red",
    "critical": "bold red",
}


@dataclass(frozen=True)
class _Context:
    path: Path
    explicit: bool
    allow_public: bool

    @property
    def load_path(self) -> Path | None:
        return self.path if self.explicit or self.path.exists() else None


class _CommandError(NetguardError):
    """Safe user-facing CLI error."""


def _plain(value: str) -> str:
    return "".join(" " if unicodedata.category(c).startswith("C") else c for c in value)


def _scrub(cfg: Config) -> RedactionFilter:
    webhook = cfg.alerts.channels.discord.webhook_url.get_secret_value()
    values = (*cfg.secrets(), webhook.rsplit("/", 1)[-1])
    return RedactionFilter((*values, *(_plain(value) for value in values)))


def _clean(value: object, scrub: RedactionFilter) -> object:
    if isinstance(value, str):
        return scrub.redact(_plain(scrub.redact(value)))
    if isinstance(value, (tuple, list)):
        return [_clean(item, scrub) for item in value]
    if isinstance(value, dict):
        return {key: _clean(item, scrub) for key, item in value.items()}
    return value


def _json(value: object, cfg: Config | None = None) -> None:
    data = _clean(value, _scrub(cfg)) if cfg is not None else value
    typer.echo(json.dumps(data, ensure_ascii=True, indent=2, allow_nan=False))


def _fail(message: str, cfg: Config | None = None) -> NoReturn:
    safe = _plain(_scrub(cfg).redact(message)) if cfg is not None else _plain(message)
    typer.echo(f"FAIL {safe}", err=True)
    raise typer.Exit(code=1)


@contextmanager
def _guard(cfg: Config | None = None) -> Iterator[None]:
    try:
        yield
    except typer.Exit:
        raise
    except NetguardError as exc:
        _fail(str(exc), cfg)
    except (
        OSError,
        sqlite3.Error,
        ValueError,
        KeyError,
        ImportError,
        RuntimeError,
        ExceptionGroup,
    ):
        _fail("operation failed; check configuration, dependencies and permissions", cfg)


@app.callback()
def main(
    ctx: typer.Context,
    config: Annotated[Path | None, typer.Option("--config", help="YAML settings file.")] = None,
    allow_public: Annotated[
        bool,
        typer.Option(
            "--allow-public-range",
            "--allow-public",
            help="Also requires explicit network ownership.",
        ),
    ] = False,
) -> None:
    """Monitor and inspect a validated local IPv4 network."""
    default = Path.home() / ".config" / "netguard" / "config.yaml"
    ctx.obj = _Context(config or default, config is not None, allow_public)


def _context(ctx: typer.Context) -> _Context:
    if not isinstance(ctx.obj, _Context):
        raise _CommandError("missing command context")
    return ctx.obj


def _settings(ctx: typer.Context) -> Config:
    options = _context(ctx)
    try:
        return load_config(options.load_path, allow_public=options.allow_public)
    except ConfigError as exc:
        _fail(f"configuration: {exc}")


def _rows(fetch: Callable[[int | None], Page]) -> list[Row]:
    result: list[Row] = []
    cursor: int | None = None
    while True:
        page = fetch(cursor)
        result.extend(page.items)
        cursor = page.next_cursor
        if cursor is None:
            return result


def _devices(db: Database, trust: Trust | None = None, online: bool = False) -> list[Row]:
    return _rows(
        lambda c: db.list_devices(limit=200, cursor=c, trust=trust, online=True if online else None)
    )


def _ports(db: Database, mac: str | None = None, open_only: bool = False) -> list[Row]:
    return _rows(
        lambda c: db.list_ports(limit=200, cursor=c, mac=mac, open_only=True if open_only else None)
    )


def _alerts(
    db: Database,
    since: datetime | None = None,
    severity: Severity | None = None,
    acknowledged: bool | None = None,
    mac: str | None = None,
) -> list[Row]:
    return _rows(
        lambda c: db.list_alerts(
            limit=200, cursor=c, since=since, severity=severity, acknowledged=acknowledged, mac=mac
        )
    )


def _cell(value: object, scrub: RedactionFilter, style: str = "") -> Text:
    text = "—" if value is None else scrub.redact(_plain(scrub.redact(str(value))))
    return Text(text, style=style)


def _table(title: str, columns: Sequence[str], rows: Sequence[Sequence[Text]]) -> None:
    table = Table(title=title)
    for column in columns:
        table.add_column(column, overflow="fold")
    for row in rows:
        table.add_row(*row)
    Console().print(table)


def _show_devices(rows: list[Row], cfg: Config) -> None:
    scrub = _scrub(cfg)
    cells = []
    for row in rows:
        online = bool(row.get("online"))
        trust = str(row.get("trust"))
        cells.append(
            [
                Text("● Online" if online else "○ Offline", style="green" if online else "dim"),
                _cell(row.get("mac"), scrub),
                Text("🔀 Randomized" if row.get("is_randomized_mac") else "—"),
                _cell(row.get("last_ip"), scrub),
                _cell(row.get("label") or row.get("hostname"), scrub),
                _cell(row.get("vendor"), scrub),
                _cell(trust, scrub, _TRUST.get(trust, "")),
            ]
        )
    _table("Devices", ("Status", "MAC", "Identity", "IP", "Name", "Vendor", "Trust"), cells)


def _show_ports(rows: list[Row], cfg: Config) -> None:
    scrub = _scrub(cfg)
    _table(
        "Ports",
        ("MAC", "Port", "Protocol", "State", "Service", "Last seen"),
        [
            [
                _cell(
                    row.get(key), scrub, "yellow" if key == "state" and row[key] == "open" else ""
                )
                for key in ("device_mac", "port", "proto", "state", "service_hint", "last_seen")
            ]
            for row in rows
        ],
    )


def _show_alerts(rows: list[Row], cfg: Config) -> None:
    scrub = _scrub(cfg)
    _table(
        "Alerts",
        ("ID", "Severity", "Type", "Device", "Message", "Acknowledged"),
        [
            [
                _cell(row.get("id"), scrub),
                _cell(row.get("severity"), scrub, _SEVERITY.get(str(row.get("severity")), "")),
                _cell(row.get("type"), scrub),
                _cell(row.get("device_mac"), scrub),
                _cell(row.get("message"), scrub),
                Text("Yes" if row.get("acknowledged") else "No"),
            ]
            for row in rows
        ],
    )


def _find_device(db: Database, identifier: str) -> Row:
    try:
        key, field = full_mac(identifier), "mac"
    except ValueError:
        try:
            key, field = str(IPv4Address(identifier)), "last_ip"
        except ValueError:
            raise _CommandError("expected a full MAC or IPv4 address") from None
    found = [
        row
        for row in _rows(lambda c: db.list_devices(q=key, cursor=c, limit=200))
        if row.get(field) == key
    ]
    if not found:
        raise _CommandError("device not found")
    if len(found) > 1:
        raise _CommandError("IP belongs to multiple known devices; use a MAC address")
    return found[0]


def _since(value: str) -> datetime | None:
    if value.lower() == "all":
        return None
    match = re.fullmatch(r"([1-9][0-9]{0,5})([mhdw])", value.lower())
    try:
        if match:
            seconds = int(match[1]) * {"m": 60, "h": 3600, "d": 86400, "w": 604800}[match[2]]
            return datetime.now(UTC) - timedelta(seconds=seconds)
        stamp = datetime.fromisoformat(value)
        if stamp.tzinfo is not None:
            return stamp.astimezone(UTC)
    except (ValueError, OverflowError):
        raise _CommandError("invalid since duration or timestamp") from None
    raise _CommandError("since requires a duration such as 24h, aware ISO timestamp or all")


def _severity(value: str | None) -> Severity | None:
    if value is None:
        return None
    try:
        return Severity[value.upper()]
    except KeyError:
        raise _CommandError("severity must be info, low, medium, high or critical") from None


@app.command()
def init(
    ctx: typer.Context,
    demo_mode: Annotated[bool, typer.Option("--demo")] = False,
) -> None:
    """Create a private config from local routes, without overwriting existing files."""
    options = _context(ctx)
    with _guard():
        if options.path.exists() or options.path.is_symlink():
            raise _CommandError("configuration already exists; refusing to overwrite")
        cfg = Config()
        data = cfg.model_dump(mode="json")
        if demo_mode or sys.platform == "win32":
            data["scan"]["backend"] = "demo"
            data["fingerprint"]["reverse_dns"] = False
        else:
            network = resolve_network(cfg, allow_public=options.allow_public)
            data["network"] = {
                "interface": network.interface,
                "subnet": str(network.subnet),
                "gateway_ip": str(network.gateway_ip) if network.gateway_ip else "auto",
            }
        data["database"]["path"] = "auto"
        data["logging"]["file"] = "auto"
        data["alerts"]["channels"]["telegram"].update(bot_token="", chat_id="")
        data["alerts"]["channels"]["discord"]["webhook_url"] = ""
        data["web"]["auth_token"] = ""
        payload = yaml.safe_dump(data, sort_keys=False)
        options.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(options.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(payload)
    typer.echo("PASS configuration created")


def _raw_privilege() -> bool:
    if sys.platform.startswith("linux"):
        try:
            for line in Path("/proc/self/status").read_text(encoding="ascii").splitlines():
                if line.startswith("CapEff:"):
                    return bool(int(line.split()[1], 16) & (1 << 13))
        except (OSError, ValueError, IndexError):
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _dependency_available(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def _diagnostics(ctx: typer.Context) -> tuple[list[dict[str, str]], Config | None]:
    checks: list[dict[str, str]] = []

    def add(name: str, status: str, detail: str) -> None:
        checks.append({"name": name, "status": status, "detail": detail})

    add("Python", "PASS" if sys.version_info >= (3, 11) else "FAIL", sys.version.split()[0])
    missing = [
        name
        for name in ("httpx", "pydantic", "yaml", "rich", "scapy", "typer")
        if not _dependency_available(name)
    ]
    add("dependencies", "FAIL" if missing else "PASS", ", ".join(missing) or "runtime available")
    options = _context(ctx)
    try:
        cfg = load_config(options.load_path, allow_public=options.allow_public)
    except ConfigError as exc:
        add("configuration", "FAIL", _plain(str(exc)))
        return checks, None
    add("configuration", "PASS", "validated")
    backend = cfg.scan.backend
    if backend == "demo":
        add("privileges", "PASS", "demo needs no privileges")
        add("interface", "PASS", "scripted demo interface")
        add("subnet", "PASS", "isolated demo observations")
    else:
        if backend == "arp_table":
            add(
                "privileges",
                "PASS" if sys.platform.startswith("linux") else "FAIL",
                "ARP-table backend requires Linux",
            )
        elif backend == "nmap" and not shutil.which("nmap"):
            add("privileges", "FAIL", "Nmap command unavailable")
        elif _raw_privilege():
            add("privileges", "PASS", "raw network capability detected")
        elif backend == "auto" and sys.platform.startswith("linux"):
            add("privileges", "WARN", "no raw capability; ARP-table fallback")
        else:
            add("privileges", "FAIL", "raw capability required for selected backend")
        try:
            network = resolve_network(cfg, allow_public=options.allow_public)
            add("interface", "PASS", network.interface)
            add("subnet", "PASS", str(network.subnet))
        except (NetguardError, OSError, ValueError):
            add("interface", "FAIL", "cannot resolve selected interface")
            add("subnet", "FAIL", "cannot validate directly connected subnet")
    try:
        with database(cfg.database.path) as db:
            db.conn.execute("BEGIN IMMEDIATE")
            db.conn.execute("SELECT 1").fetchone()
        add("database", "PASS", "accessible and writable")
    except (NetguardError, OSError, sqlite3.Error):
        add("database", "FAIL", "database unavailable or not writable")
    if cfg.fingerprint.reverse_dns and backend != "demo":
        try:
            socket.getaddrinfo("localhost", None, family=socket.AF_INET)
            add("DNS", "PASS", "local resolver available; LAN reverse DNS not probed")
        except OSError:
            add("DNS", "WARN", "local resolver lookup failed")
    else:
        add("DNS", "WARN", "reverse DNS disabled for this backend")
    channels = cfg.alerts.channels
    token = channels.telegram.bot_token.get_secret_value()
    if channels.telegram.enabled and not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token):
        add("notify", "FAIL", "invalid Telegram bot token format")
    elif channels.telegram.enabled or channels.discord.enabled:
        add("notify", "WARN", "settings validated; use test-notify to check delivery")
    elif channels.console.enabled:
        add("notify", "PASS", "console enabled")
    else:
        add("notify", "WARN", "no channels enabled")
    if cfg.web.enabled:
        available = all(_dependency_available(name) for name in ("fastapi", "uvicorn"))
        add("web dependencies", "PASS" if available else "FAIL", "optional web runtime")
    return checks, cfg


@app.command()
def doctor(ctx: typer.Context, json_output: JsonOption = False) -> None:
    """Check Python, dependencies, privileges, network, DB, DNS and notifications."""
    checks, cfg = _diagnostics(ctx)
    if json_output:
        _json(checks, cfg)
    else:
        scrub = _scrub(cfg) if cfg is not None else RedactionFilter()
        for check in checks:
            status = check["status"]
            msg = f"{status} {check['name']}: {check['detail']}"
            Console().print(
                _cell(msg, scrub, {"PASS": "green", "WARN": "yellow", "FAIL": "red"}[status])
            )
    if any(check["status"] == "FAIL" for check in checks):
        raise typer.Exit(code=1)


@config_app.command("show")
def show(ctx: typer.Context, json_output: JsonOption = False) -> None:
    """Print resolved settings with credentials masked."""
    data = _settings(ctx).model_dump(mode="json")
    if json_output:
        _json(data)
    else:
        typer.echo(yaml.safe_dump(data, sort_keys=False), nl=False)


@app.command()
def devices(
    ctx: typer.Context,
    trust: Annotated[Trust | None, typer.Option("--trust", case_sensitive=False)] = None,
    online: Annotated[bool, typer.Option("--online")] = False,
    json_output: JsonOption = False,
) -> None:
    """List known devices."""
    cfg = _settings(ctx)
    with _guard(cfg), database(cfg.database.path) as db:
        db.conn.execute("BEGIN")
        rows = _devices(db, trust, online)
    if json_output:
        _json(rows, cfg)
    else:
        _show_devices(rows, cfg)


@app.command()
def device(ctx: typer.Context, identifier: str, json_output: JsonOption = False) -> None:
    """Show exact MAC/IP details, ports, IP history and recent alerts."""
    cfg = _settings(ctx)
    with _guard(cfg), database(cfg.database.path) as db:
        db.conn.execute("BEGIN")
        row = _find_device(db, identifier)
        mac = str(row["mac"])
        port_rows = _ports(db, mac)
        history = _rows(lambda c: db.list_history(mac, limit=200, cursor=c))
        alert_rows = db.list_alerts(mac=mac, limit=50).items
    if json_output:
        _json({**row, "ports": port_rows, "ip_history": history, "recent_alerts": alert_rows}, cfg)
    else:
        _show_devices([row], cfg)
        scrub = _scrub(cfg)
        _table(
            "Device details",
            ("Field", "Value"),
            [
                [Text(key), _cell(row.get(key), scrub)]
                for key in (
                    "hostname",
                    "label",
                    "device_type_hint",
                    "first_seen",
                    "last_seen",
                    "notes",
                )
            ],
        )
        _show_ports(port_rows, cfg)
        _table(
            "IP history",
            ("IP", "First seen", "Last seen"),
            [
                [_cell(item.get(key), scrub) for key in ("ip", "first_seen", "last_seen")]
                for item in history
            ],
        )
        _show_alerts(alert_rows, cfg)


def _change_device(
    ctx: typer.Context, mac: str, action: str, trust: Trust | None, name: str | None
) -> None:
    cfg = _settings(ctx)
    with _guard(cfg), database(cfg.database.path) as db:
        try:
            key = full_mac(mac)
        except ValueError:
            raise _CommandError("expected a full MAC address") from None
        db.conn.execute("BEGIN IMMEDIATE")
        prior = db.get_device(key)
        if prior is None:
            raise _CommandError("device not found")
        new_label = prior.label
        if name is not None:
            new_label = _scrub(cfg).redact(_plain(name)).strip() or None
            if new_label is not None and len(new_label) > 120:
                raise _CommandError("label must be at most 120 characters")
        updated = replace(prior, trust=trust if trust is not None else prior.trust, label=new_label)
        db.upsert_device(updated)
        detail = (
            f"trust: {prior.trust.value} -> {updated.trust.value}; "
            f"label changed: {new_label != prior.label}"
        )
        db.audit(datetime.now(UTC), "cli", action, key, detail)
    typer.echo(f"PASS {action}")


@app.command()
def approve(
    ctx: typer.Context, mac: str, name: Annotated[str | None, typer.Argument()] = None
) -> None:
    """Trust a known device and optionally label it."""
    _change_device(ctx, mac, "approve", Trust.TRUSTED, name)


@app.command()
def ignore(
    ctx: typer.Context, mac: str, name: Annotated[str | None, typer.Argument()] = None
) -> None:
    """Ignore ordinary notifications from a known device."""
    _change_device(ctx, mac, "ignore", Trust.IGNORED, name)


@app.command()
def label(ctx: typer.Context, mac: str, name: str) -> None:
    """Set a known device's label; an empty name clears it."""
    _change_device(ctx, mac, "label", None, name)


@app.command()
def alerts(
    ctx: typer.Context,
    since: Annotated[str, typer.Option("--since")] = "24h",
    severity: Annotated[str | None, typer.Option("--severity")] = None,
    ack: Annotated[bool, typer.Option("--ack", help="Show acknowledged alerts only.")] = False,
    ack_id: Annotated[int | None, typer.Option("--ack-id", min=1)] = None,
    json_output: JsonOption = False,
) -> None:
    """List alerts or explicitly acknowledge one by ID."""
    cfg = _settings(ctx)
    with _guard(cfg), database(cfg.database.path) as db:
        start, level = _since(since), _severity(severity)
        db.conn.execute("BEGIN IMMEDIATE" if ack_id is not None else "BEGIN")
        if ack_id is not None:
            try:
                db.acknowledge(ack_id, "cli", datetime.now(UTC))
            except KeyError:
                raise _CommandError("alert not found") from None
        rows = _alerts(db, start, level, True if ack else None)
    if json_output:
        _json(rows, cfg)
    else:
        _show_alerts(rows, cfg)


@app.command()
def ports(
    ctx: typer.Context,
    open_only: Annotated[bool, typer.Option("--open")] = False,
    json_output: JsonOption = False,
) -> None:
    """List observed port states."""
    cfg = _settings(ctx)
    with _guard(cfg), database(cfg.database.path) as db:
        db.conn.execute("BEGIN")
        rows = _ports(db, open_only=open_only)
    if json_output:
        _json(rows, cfg)
    else:
        _show_ports(rows, cfg)


@app.command()
def gateway(
    ctx: typer.Context,
    reset_baseline: Annotated[bool, typer.Option("--reset-baseline")] = False,
    json_output: JsonOption = False,
) -> None:
    """Show or explicitly clear the pinned gateway identity."""
    cfg = _settings(ctx)
    with _guard(cfg), database(cfg.database.path) as db:
        db.conn.execute("BEGIN IMMEDIATE" if reset_baseline else "BEGIN")
        known = db.load_known_state()
        baseline = known.gateway_baseline
        if reset_baseline:
            db.delete_meta("gateway_baseline")
            db.audit(
                datetime.now(UTC),
                "cli",
                "gateway_reset",
                "gateway",
                f"previous: {baseline.ip} / {baseline.mac}" if baseline else "no prior baseline",
            )
            baseline = None
        status = "unknown"
        if baseline is not None:
            claims = {
                item.mac
                for item in known.devices.values()
                if item.last_ip == baseline.ip and item.online and item.missed_scans == 0
            }
            if claims:
                status = "ok" if claims == {baseline.mac} else "suspect"
        data = {
            "ip": baseline.ip if baseline else None,
            "mac": baseline.mac if baseline else None,
            "status": status,
        }
    if json_output:
        _json(data, cfg)
    else:
        scrub = _scrub(cfg)
        _table(
            "Gateway baseline",
            ("IP", "MAC", "Status"),
            [[_cell(data[key], scrub) for key in ("ip", "mac", "status")]],
        )
        if reset_baseline:
            typer.echo("PASS gateway baseline reset")


def _snapshot(db: Database) -> dict[str, list[Row]]:
    device_rows = _devices(db)
    history: list[Row] = []
    for row in device_rows:
        mac = str(row["mac"])
        history.extend(
            {**entry, "device_mac": mac}
            for entry in _rows(lambda c: db.list_history(mac, limit=200, cursor=c))
        )
    return {
        "devices": device_rows,
        "ports": _ports(db),
        "alerts": _alerts(db),
        "ip_history": history,
        "scans": _rows(lambda c: db.list_scans(limit=200, cursor=c)),
        "audit": _rows(lambda c: db.list_audit(limit=200, cursor=c)),
    }


def _csv_value(value: object, scrub: RedactionFilter) -> str:
    value = _clean(value, scrub)
    if value is None:
        return ""
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=True)
    # Neutralize spreadsheet formula injection in untrusted text.
    if isinstance(value, str) and text.lstrip().startswith(("=", "+", "-", "@")):
        text = "'" + text
    return text


def _csv(snapshot: dict[str, list[Row]], cfg: Config) -> str:
    scrub = _scrub(cfg)
    records = [(kind, row) for kind, rows in snapshot.items() for row in rows]
    columns = sorted({key for _, row in records for key in row})
    stream = io.StringIO(newline="")
    writer = csv.writer(stream, lineterminator="\n")
    writer.writerow(["record_type", *columns])
    for kind, row in records:
        writer.writerow([kind, *(_csv_value(row.get(key), scrub) for key in columns)])
    return stream.getvalue()


@app.command()
def export(ctx: typer.Context, format_: Annotated[str, typer.Option("--format")] = "json") -> None:
    """Export a consistent snapshot to stdout without configuration secrets."""
    cfg = _settings(ctx)
    with _guard(cfg), database(cfg.database.path) as db:
        if format_ not in {"json", "csv"}:
            raise _CommandError("export format must be json or csv")
        db.conn.execute("BEGIN")
        snapshot = _snapshot(db)
    if format_ == "json":
        _json(snapshot, cfg)
    else:
        typer.echo(_csv(snapshot, cfg), nl=False)


@app.command("oui-update")
def oui_update(ctx: typer.Context) -> None:
    """Explicitly download and validate the IEEE vendor registry."""
    cfg = _settings(ctx)
    with _guard(cfg):
        count = update_oui()
    typer.echo(f"PASS installed {count} OUI records")


@app.command()
def prune(ctx: typer.Context, json_output: JsonOption = False) -> None:
    """Apply configured retention immediately."""
    cfg = _settings(ctx)
    with _guard(cfg), database(cfg.database.path) as db:
        db.conn.execute("BEGIN IMMEDIATE")
        counts = db.prune(cfg.retention, datetime.now(UTC))
        db.audit(datetime.now(UTC), "cli", "prune", "database", json.dumps(counts))
    if json_output:
        _json(counts, cfg)
    else:
        _table(
            "Pruned rows", ("Record", "Count"), [[Text(k), Text(str(v))] for k, v in counts.items()]
        )


@app.command("test-notify")
def test_notify(ctx: typer.Context, json_output: JsonOption = False) -> None:
    """Explicitly send one test notification to each enabled channel."""
    cfg = _settings(ctx)

    async def send() -> list[Row]:
        async with create_notifier(
            cfg.alerts, console=Console(stderr=json_output), extra_secrets=cfg.secrets()
        ) as manager:
            results = await manager.send_test()
        return [{"channel": r.channel, "delivered": r.delivered, "error": r.error} for r in results]

    with _guard(cfg):
        rows = asyncio.run(send())
    if json_output:
        _json(rows, cfg)
    else:
        scrub = _scrub(cfg)
        _table(
            "Test notifications",
            ("Channel", "Delivery", "Error"),
            [
                [
                    _cell(row["channel"], scrub),
                    Text("PASS" if row["delivered"] else "FAIL"),
                    _cell(row["error"], scrub),
                ]
                for row in rows
            ],
        )
    if not rows or any(not row["delivered"] for row in rows):
        raise typer.Exit(code=1)


def _without_console(cfg: Config) -> Config:
    channels = cfg.alerts.channels.model_copy(update={"console": ConsoleConfig(enabled=False)})
    return cfg.model_copy(update={"alerts": cfg.alerts.model_copy(update={"channels": channels})})


async def _manual_scan(cfg: Config, *, ports: bool, allow_public: bool) -> tuple[bool, list[Row]]:
    engine = Engine(cfg, allow_public=allow_public)
    results = await engine.scan_once(ports=ports)
    scans: list[Row] = [
        {
            "kind": result.kind,
            "started_at": result.started_at.isoformat(),
            "finished_at": result.finished_at.isoformat(),
            "hosts_found": result.hosts_found,
            "duration_ms": result.duration_ms,
            "error": result.error,
        }
        for result in results
    ]
    return all(result.error is None for result in results), scans


@app.command()
def scan(
    ctx: typer.Context,
    with_ports: Annotated[bool, typer.Option("--ports")] = False,
    json_output: JsonOption = False,
) -> None:
    """Perform and persist a single discovery, optionally scanning observed ports."""
    cfg = _settings(ctx)
    with _guard(cfg):
        setup_logging(cfg.logging, cfg.secrets())
        success, scans = asyncio.run(
            _manual_scan(
                _without_console(cfg) if json_output else cfg,
                ports=with_ports,
                allow_public=_context(ctx).allow_public,
            )
        )
        with database(cfg.database.path) as db:
            db.conn.execute("BEGIN")
            device_rows = _devices(db, online=True)
            port_rows = _ports(db, open_only=True) if with_ports else []
    if json_output:
        _json({"scans": scans, "devices": device_rows, "ports": port_rows}, cfg)
    else:
        scrub = _scrub(cfg)
        _table(
            "Scan results",
            ("Kind", "Hosts", "Duration (ms)", "Error"),
            [
                [
                    _cell(row.get(key), scrub)
                    for key in ("kind", "hosts_found", "duration_ms", "error")
                ]
                for row in scans
            ],
        )
        _show_devices(device_rows, cfg)
        if with_ports:
            _show_ports(port_rows, cfg)
    if not success:
        raise typer.Exit(code=1)


class _Server(Protocol):
    should_exit: bool

    async def serve(self) -> None: ...


def _web_server(cfg: Config, engine: Engine | None) -> _Server:
    module = importlib.import_module("netguard.web.app")
    factory = getattr(module, "create_app", None)
    if not callable(factory):
        raise _CommandError("web dashboard application factory unavailable")
    try:
        uvicorn = importlib.import_module("uvicorn")
        application = factory(cfg, engine=engine)
    except ImportError:
        raise _CommandError("install netguard-lan[web] to serve the dashboard") from None
    settings = uvicorn.Config(
        application,
        host=cfg.web.host,
        port=cfg.web.port,
        log_config=None,
        access_log=False,
        proxy_headers=False,
        timeout_graceful_shutdown=5,
    )
    return cast(_Server, uvicorn.Server(settings))


async def _serve_combined(engine: Engine, server: _Server) -> None:
    async with asyncio.TaskGroup() as group:
        monitor = group.create_task(engine.run(install_signals=False))
        dashboard = group.create_task(server.serve())
        await asyncio.wait((monitor, dashboard), return_when=asyncio.FIRST_COMPLETED)
        engine.request_stop()
        server.should_exit = True


@app.command()
def run(
    ctx: typer.Context,
    web_enabled: Annotated[bool, typer.Option("--web")] = False,
    require_authorized_scope: Annotated[
        bool, typer.Option(help="Require an explicit, authorized LAN scope for real scanning.")
    ] = False,
) -> None:
    """Run the daemon until SIGINT/SIGTERM."""
    cfg = _settings(ctx)
    options = _context(ctx)
    with _guard(cfg):
        if (
            require_authorized_scope
            and cfg.scan.backend != "demo"
            and (
                cfg.network.interface == "auto"
                or cfg.network.subnet == "auto"
                or not cfg.safety.i_own_this_network
            )
        ):
            raise _CommandError(
                "set network.interface, network.subnet and safety.i_own_this_network "
                "before starting LAN monitoring"
            )
        if require_authorized_scope and (web_enabled or cfg.web.enabled):
            raise _CommandError("disable integrated web when using the separate dashboard service")
        engine = Engine(cfg, config_path=options.load_path, allow_public=options.allow_public)
        server = _web_server(cfg, engine) if web_enabled or cfg.web.enabled else None
        setup_logging(cfg.logging, cfg.secrets())
        asyncio.run(engine.run() if server is None else _serve_combined(engine, server))


@app.command()
def web(
    ctx: typer.Context,
    token_file: Annotated[
        Path | None, typer.Option(help="Read the API token from this file.")
    ] = None,
) -> None:
    """Launch the dashboard without discovery."""
    cfg = _settings(ctx)
    with _guard(cfg):
        if token_file is not None:
            if cfg.web.auth_token.get_secret_value():
                raise _CommandError("remove web.auth_token when using --token-file")
            cfg = cfg.model_copy(
                update={
                    "web": cfg.web.model_copy(update={"auth_token": read_token_file(token_file)})
                }
            )
        server = _web_server(cfg, None)
        setup_logging(cfg.logging, cfg.secrets())
        asyncio.run(server.serve())


async def _demo(cfg: Config) -> dict[str, list[Row]]:
    base = datetime.now(UTC)
    elapsed = 0.0
    steps = 0

    def clock() -> datetime:
        return base + timedelta(seconds=elapsed)

    components = build_components(cfg)
    components.discovery.backend = DemoScanner(clock=clock)

    async def wait(wake: asyncio.Event, delay: float) -> None:
        nonlocal elapsed, steps
        steps += 1
        if steps == 6:
            engine.request_stop()
        else:
            elapsed += delay

    engine = Engine(
        cfg,
        components=components,
        clock=clock,
        monotonic=lambda: elapsed,
        jitter=lambda: 0.0,
        wait=wait,
    )
    await engine.run(install_signals=False)
    with database(cfg.database.path) as db:
        snapshot = _snapshot(db)
    if len(snapshot["scans"]) != 12 or any(row["error"] is not None for row in snapshot["scans"]):
        raise _CommandError("scripted demo scan failed")
    return snapshot


@app.command()
def demo(json_output: JsonOption = False) -> None:
    """Play six scripted observations without network traffic or persistent state."""
    with _guard(), TemporaryDirectory(prefix="netguard-demo-") as tmp:
        cfg = Config(
            database=DatabaseConfig(path=str(Path(tmp) / "demo.db")),
            scan=ScanConfig(backend="demo", arp_interval_seconds=300, port_scan_interval_minutes=5),
            alerts=AlertsConfig(
                baseline_learning_minutes=10,
                cooldown_minutes=0,
                channels=Channels(console=ConsoleConfig(enabled=False)),
            ),
            fingerprint=FingerprintConfig(reverse_dns=False),
        )
        snapshot = asyncio.run(_demo(cfg))
    if json_output:
        _json(snapshot, cfg)
    else:
        _show_devices(snapshot["devices"], cfg)
        _show_ports(snapshot["ports"], cfg)
        _show_alerts(snapshot["alerts"], cfg)
        typer.echo("PASS six scripted demo cycles completed; temporary state removed")
