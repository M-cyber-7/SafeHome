from __future__ import annotations

import csv
import io
import json
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
import yaml
from typer.testing import CliRunner

from conftest import make_device, make_host, make_observation, mock_transport
from netguard.cli import app
from netguard.core.models import (
    Alert,
    AlertType,
    Gateway,
    PortProto,
    PortState,
    PortStateKind,
    Severity,
    StateDelta,
    Trust,
)
from netguard.db.database import Database, database

runner = CliRunner()


def test_help_and_doctor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    help_result = runner.invoke(app, ["--help"])
    assert help_result.exit_code == 0
    assert "doctor" in help_result.output
    path = tmp_path / "config.yaml"
    path.write_text("scan: {backend: demo}\nfingerprint: {reverse_dns: false}\n", encoding="utf-8")
    result = runner.invoke(app, ["--config", str(path), "doctor"])
    assert result.exit_code == 0
    assert "PASS Python" in result.output
    assert "PASS configuration" in result.output
    result = runner.invoke(app, ["--config", str(tmp_path / "missing.yaml"), "doctor"])
    assert result.exit_code == 1
    assert "FAIL" in result.output


def test_show(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "config.yaml"
    monkeypatch.setenv("TOKEN", "private-value")
    monkeypatch.setenv("BOT_TOKEN", "bot-secret")
    monkeypatch.setenv("CHAT_ID", "chat-secret")
    monkeypatch.setenv("WEBHOOK_URL", "https://discord.com/api/webhooks/42/hook-secret")
    path.write_text(
        'web: {auth_token: "${TOKEN}"}\n'
        "alerts:\n"
        "  channels:\n"
        '    telegram: {enabled: true, bot_token: "${BOT_TOKEN}", chat_id: "${CHAT_ID}"}\n'
        '    discord: {enabled: true, webhook_url: "${WEBHOOK_URL}"}',
        encoding="utf-8",
    )
    path.chmod(0o600)
    result = runner.invoke(app, ["--config", str(path), "config", "show"])
    assert result.exit_code == 0
    for value in ("private-value", "bot-secret", "chat-secret", "hook-secret"):
        assert value not in result.output
    data = yaml.safe_load(result.stdout)
    assert data["web"]["auth_token"] == "**********"
    assert data["scan"]["arp_interval_seconds"] == 120


@pytest.mark.parametrize("args", [["config", "show"], ["doctor"]])
def test_invalid(tmp_path: Path, args: list[str]) -> None:
    path = tmp_path / "config.yaml"
    path.write_text("web: {auth_token: [do-not-echo]}", encoding="utf-8")
    result = runner.invoke(app, ["--config", str(path), *args])
    assert result.exit_code == 1
    assert "web.auth_token" in result.output
    assert "do-not-echo" not in result.output


async def test_offline_fixtures(db: Database, frozen_clock: Callable[[], datetime]) -> None:
    host = make_host(seen_at=frozen_clock())
    obs = make_observation(host)
    assert obs.timestamp == host.seen_at
    device = make_device(host)
    db.upsert_device(device)
    assert db.get_device(host.mac) == device
    async with httpx.AsyncClient(transport=mock_transport(202)) as client:
        response = await client.get("https://example.invalid/")
    assert response.status_code == 202


@pytest.fixture
def seeded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path, int]:
    cfg = tmp_path / "config.yaml"
    path = tmp_path / "state.sqlite"
    monkeypatch.setenv("NETGUARD_TEST_TOKEN", "do-not-export")
    cfg.write_text(
        yaml.safe_dump(
            {
                "database": {"path": str(path)},
                "logging": {"file": str(tmp_path / "netguard.log")},
                "scan": {"backend": "demo"},
                "fingerprint": {"reverse_dns": False},
                "web": {"auth_token": "${NETGUARD_TEST_TOKEN}"},
            }
        ),
        encoding="utf-8",
    )
    cfg.chmod(0o600)
    now = datetime.now(UTC)
    first = make_device(make_host(seen_at=now), hostname="[bold]literal[/bold]")
    second = replace(
        first,
        mac="02:11:22:33:44:66",
        last_ip="192.168.1.11",
        online=False,
        is_randomized_mac=True,
        vendor="=SUM(1,2)",
        trust=Trust.IGNORED,
    )
    with database(path) as db:
        db.upsert_device(first)
        db.upsert_device(second)
        db.record_ip(make_host(seen_at=now))
        db.upsert_port(
            PortState(first.mac, 23, PortProto.TCP, PortStateKind.OPEN, now, now, "Telnet")
        )
        db.upsert_port(
            PortState(first.mac, 22, PortProto.TCP, PortStateKind.CLOSED, now, now, "SSH")
        )
        alert_id = db.add_alert(
            Alert(
                AlertType.NEW_OPEN_PORT,
                Severity.HIGH,
                "Open port",
                "[red]literal[/red]",
                first.mac,
                "port:23",
                now,
            )
        )
        db.apply_delta(
            StateDelta(gateway_baseline=Gateway(first.last_ip, first.mac), baseline_complete=True)
        )
    return cfg, path, alert_id


def _invoke(config: Path, *args: str):
    return runner.invoke(app, ["--config", str(config), *args], terminal_width=160)


def test_devices_filters_and_literal_rich(
    seeded: tuple[Path, Path, int], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("COLUMNS", "200")
    cfg, _, _ = seeded
    result = _invoke(cfg, "devices", "--json")
    assert result.exit_code == 0, result.output
    items = json.loads(result.stdout)
    assert len(items) == 2
    result = _invoke(cfg, "devices", "--online", "--json")
    assert result.exit_code == 0
    assert len(json.loads(result.stdout)) == 1
    result = _invoke(cfg, "devices", "--trust", "ignored", "--json")
    assert json.loads(result.stdout)[0]["is_randomized_mac"] is True
    result = _invoke(cfg, "devices")
    assert result.exit_code == 0
    # The host string is literal, not interpreted as Rich markup.
    assert "[bold]" in result.output and "[/bold]" in result.output


def test_device_details_mac_ip_and_ambiguity(seeded: tuple[Path, Path, int]) -> None:
    cfg, path, _ = seeded
    for identity in ("00-11-22-33-44-55", "192.168.1.10"):
        result = _invoke(cfg, "device", identity, "--json")
        assert result.exit_code == 0, result.output
        item = json.loads(result.stdout)
        assert item["mac"] == "00:11:22:33:44:55"
        assert len(item["ports"]) == 2
        assert len(item["ip_history"]) == 1
        assert len(item["recent_alerts"]) == 1
    assert _invoke(cfg, "device", "192.168.1.99").exit_code == 1
    with database(path) as db:
        second = db.get_device("02:11:22:33:44:66")
        assert second is not None
        db.upsert_device(replace(second, last_ip="192.168.1.10"))
    result = _invoke(cfg, "device", "192.168.1.10")
    assert result.exit_code == 1
    assert "multiple" in result.output


def test_approve_ignore_label_audits(seeded: tuple[Path, Path, int]) -> None:
    cfg, path, _ = seeded
    mac = "00:11:22:33:44:55"
    for args in (("approve", mac, "PC"), ("ignore", mac), ("label", mac, "Office [bold]PC")):
        result = _invoke(cfg, *args)
        assert result.exit_code == 0, result.output
    with database(path) as db:
        item = db.get_device(mac)
        assert item is not None
        assert item.trust == Trust.IGNORED
        assert item.label == "Office [bold]PC"
        assert [row["action"] for row in db.list_audit().items] == ["label", "ignore", "approve"]
    assert _invoke(cfg, "approve", "00:00:00:00:00:01").exit_code == 1


def test_alert_filters_and_explicit_ack(seeded: tuple[Path, Path, int]) -> None:
    cfg, path, alert_id = seeded
    result = _invoke(cfg, "alerts", "--since", "24h", "--severity", "high", "--json")
    assert result.exit_code == 0
    assert [row["id"] for row in json.loads(result.stdout)] == [alert_id]
    assert json.loads(_invoke(cfg, "alerts", "--ack", "--json").stdout) == []
    result = _invoke(cfg, "alerts", "--ack-id", str(alert_id), "--ack", "--json")
    assert result.exit_code == 0
    assert json.loads(result.stdout)[0]["acknowledged"] is True
    with database(path) as db:
        assert db.list_audit().items[0]["action"] == "acknowledge"
    assert _invoke(cfg, "alerts", "--severity", "bogus").exit_code == 1
    assert _invoke(cfg, "alerts", "--since", "invalid").exit_code == 1


def test_gateway_reset_preserves_learning(seeded: tuple[Path, Path, int]) -> None:
    cfg, path, _ = seeded
    result = _invoke(cfg, "gateway", "--json")
    assert json.loads(result.stdout)["mac"] == "00:11:22:33:44:55"
    result = _invoke(cfg, "gateway", "--reset-baseline", "--json")
    assert result.exit_code == 0
    assert json.loads(result.stdout) == {"ip": None, "mac": None, "status": "unknown"}
    with database(path) as db:
        known = db.load_known_state()
        assert known.gateway_baseline is None
        assert known.baseline_complete
        assert db.list_audit().items[0]["action"] == "gateway_reset"


def test_ports_and_exports(seeded: tuple[Path, Path, int]) -> None:
    cfg, _, _ = seeded
    opened = json.loads(_invoke(cfg, "ports", "--open", "--json").stdout)
    assert [row["port"] for row in opened] == [23]
    result = _invoke(cfg, "export", "--format", "json")
    assert result.exit_code == 0
    assert "do-not-export" not in result.stdout
    snapshot = json.loads(result.stdout)
    assert len(snapshot["devices"]) == 2
    assert len(snapshot["ports"]) == 2
    assert len(snapshot["alerts"]) == 1
    result = _invoke(cfg, "export", "--format", "csv")
    assert result.exit_code == 0
    assert "do-not-export" not in result.stdout
    rows = list(csv.DictReader(io.StringIO(result.stdout)))
    assert any(row.get("vendor") == "'=SUM(1,2)" for row in rows)
    assert {"devices", "ports", "alerts", "ip_history"} <= {row["record_type"] for row in rows}
    assert _invoke(cfg, "export", "--format", "xml").exit_code == 1


def test_init_does_not_overwrite(tmp_path: Path) -> None:
    cfg = tmp_path / "new" / "netguard.yaml"
    result = _invoke(cfg, "init", "--demo")
    assert result.exit_code == 0, result.output
    original = cfg.read_bytes()
    settings = yaml.safe_load(original)
    assert settings["scan"]["backend"] == "demo"
    assert settings["web"]["auth_token"] == ""
    assert _invoke(cfg, "init", "--demo").exit_code == 1
    assert cfg.read_bytes() == original


def test_doctor_missing_dependency(
    seeded: tuple[Path, Path, int], monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg, _, _ = seeded
    monkeypatch.setattr("netguard.cli._dependency_available", lambda name: name != "scapy")
    result = _invoke(cfg, "doctor", "--json")
    assert result.exit_code == 1
    checks = {row["name"]: row["status"] for row in json.loads(result.stdout)}
    assert checks["dependencies"] == "FAIL"
    assert checks["database"] == "PASS"
    assert checks["privileges"] == "PASS"


def test_demo_isolated_and_one_shot_scan(
    seeded: tuple[Path, Path, int], monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg, path, _ = seeded
    # Logging is tested separately; avoid retaining a Windows file handler in this fixture.
    monkeypatch.setattr("netguard.cli.setup_logging", lambda *args: None)
    result = _invoke(cfg, "demo", "--json")
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert len(data["scans"]) == 12
    assert all(row["error"] is None for row in data["scans"])
    assert any(row["type"] == "ARP_SPOOF_SUSPECTED" for row in data["alerts"])
    with database(path) as db:
        assert not db.list_scans().items
    result = _invoke(cfg, "scan", "--ports", "--json")
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert [row["kind"] for row in data["scans"]] == ["arp", "ports"]
    with database(path) as db:
        assert len(db.list_scans().items) == 2


def test_notify_prune_and_oui(
    seeded: tuple[Path, Path, int], monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg, path, _ = seeded
    result = _invoke(cfg, "test-notify", "--json")
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)[0]["delivered"] is True
    assert _invoke(cfg, "prune", "--json").exit_code == 0
    with database(path) as db:
        assert db.list_audit().items[0]["action"] == "prune"
    monkeypatch.setattr("netguard.cli.update_oui", lambda: 123)
    result = _invoke(cfg, "oui-update")
    assert result.exit_code == 0
    assert "123" in result.output


def test_web_commands_dispatch_without_real_socket(
    seeded: tuple[Path, Path, int], monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg, path, _ = seeded
    calls: list[tuple[str, bool]] = []

    class Server:
        async def serve(self) -> None:
            calls.append(("serve", False))

    def server(settings, engine):
        calls.append(("factory", engine is not None))
        return Server()

    async def combined(engine, dashboard) -> None:
        calls.append(("combined", engine is not None))

    monkeypatch.setattr("netguard.cli._web_server", server)
    monkeypatch.setattr("netguard.cli._serve_combined", combined)
    monkeypatch.setattr("netguard.cli.setup_logging", lambda *args: None)
    for args in (("web",), ("run", "--web")):
        result = _invoke(cfg, *args)
        assert result.exit_code == 0, result.output
    assert calls == [("factory", False), ("serve", False), ("factory", True), ("combined", True)]
    with database(path) as db:
        assert not db.list_scans().items


def test_web_loads_token_file_for_server_and_redaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "config.yaml"
    cfg.write_text("{}\n", encoding="utf-8")
    token_path = tmp_path / "api-token"
    token = "local-token-with-at-least-32-characters"
    token_path.write_text(f"{token}\n", encoding="ascii", newline="\n")
    token_path.chmod(0o640)
    used = []

    class Server:
        async def serve(self) -> None:
            return None

    def server(settings, engine):
        used.append(settings.web.auth_token.get_secret_value())
        return Server()

    monkeypatch.setattr("netguard.cli._web_server", server)
    monkeypatch.setattr(
        "netguard.cli.setup_logging", lambda settings, secrets: used.extend(secrets)
    )
    result = _invoke(cfg, "web", "--token-file", str(token_path))
    assert result.exit_code == 0, result.output
    assert used == [token, token]
    assert token not in result.output
    missing = tmp_path / "missing-token"
    result = _invoke(cfg, "web", "--token-file", str(missing))
    assert result.exit_code == 1
    assert f"API token file not found: {missing}" in result.output


def test_service_scope_requires_explicit_authorization(tmp_path: Path) -> None:
    path = tmp_path / "netguard.yaml"
    path.write_text("network: {interface: eth0, subnet: 192.168.10.0/24}\n", encoding="utf-8")
    result = _invoke(path, "run", "--require-authorized-scope")
    assert result.exit_code == 1
    assert "safety.i_own_this_network" in result.output


def test_explicit_missing_configuration_names_path(tmp_path: Path) -> None:
    path = tmp_path / "missing-netguard.yaml"
    result = _invoke(path, "web")
    assert result.exit_code == 1
    assert f"configuration file not found: {path}" in result.output
