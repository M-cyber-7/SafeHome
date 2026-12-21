"""Offline checks for the deployment units and CI quality gates."""

from __future__ import annotations

import configparser
import json
import shlex
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def _service(name: str) -> configparser.SectionProxy:
    unit = configparser.ConfigParser(interpolation=None)
    unit.optionxform = str
    with (ROOT / "systemd" / name).open(encoding="utf-8") as stream:
        unit.read_file(stream)
    return unit["Service"]


class PackagingTests(unittest.TestCase):
    def test_debian_native_wheels_match_daemon_pins_for_both_architectures(self) -> None:
        daemon = json.loads((ROOT / "nix/python-wheels.json").read_text(encoding="utf-8"))
        debian = json.loads(
            (ROOT / "packaging/debian/native-wheels.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            debian.keys(), {name for name, entry in daemon.items() if "wheels" in entry}
        )
        for name, entry in debian.items():
            self.assertEqual(entry["version"], daemon[name]["version"])
            self.assertEqual(entry["wheels"].keys(), {"3.11", "3.13", "3.14"})
            for version, builds in entry["wheels"].items():
                self.assertEqual(builds.keys(), {"x86_64-linux", "aarch64-linux"})
                for platform, wheel in builds.items():
                    abi = "cp" + version.replace(".", "")
                    arch = platform.removesuffix("-linux")
                    self.assertIn(f"-{abi}-{abi}-", wheel["url"])
                    self.assertIn(f"_{arch}", wheel["url"])
                    self.assertRegex(wheel["sha256"], "^[a-f0-9]{64}$")

    def test_nix_ci_builds_both_architectures_with_the_committed_lock(self) -> None:
        attributes = (ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines()
        self.assertIn("*.nix text eol=lf", attributes)
        lock = json.loads((ROOT / "flake.lock").read_text(encoding="utf-8"))
        nodes = lock["nodes"]
        nixpkgs = nodes[nodes[lock["root"]]["inputs"]["nixpkgs"]]
        self.assertEqual(
            nixpkgs["original"],
            {"owner": "NixOS", "repo": "nixpkgs", "ref": "nixos-unstable", "type": "github"},
        )
        self.assertRegex(nixpkgs["locked"]["rev"], r"^[0-9a-f]{40}$")
        self.assertRegex(nixpkgs["locked"]["narHash"], r"^sha256-[A-Za-z0-9+/]{43}=$")

        workflow = yaml.load(
            (ROOT / ".github/workflows/nix.yml").read_text(encoding="utf-8"),
            Loader=yaml.BaseLoader,
        )
        job = workflow["jobs"]["build"]
        self.assertCountEqual(
            job["strategy"]["matrix"]["runner"], ["ubuntu-24.04", "ubuntu-24.04-arm"]
        )
        commands = "\n".join(step.get("run", "") for step in job["steps"])
        self.assertIn("nix flake check --no-update-lock-file", commands)
        self.assertIn("nix build .#safehome --no-update-lock-file", commands)
        self.assertNotIn("nix flake lock", commands)
        self.assertIn("test -x result/bin/safehome", commands)
        self.assertIn("result/share/icons/hicolor/512x512/apps/safehome.png", commands)
        self.assertIn("result/share/applications/com.safehome.netguard.desktop", commands)

    def test_shared_hardening_and_private_directories(self) -> None:
        expected = {
            "User": "netguard",
            "Group": "netguard",
            "StateDirectory": "netguard",
            "StateDirectoryMode": "0700",
            "ConfigurationDirectory": "netguard",
            "ConfigurationDirectoryMode": "0700",
            "WorkingDirectory": "/var/lib/netguard",
            "UMask": "0077",
            "NoNewPrivileges": "yes",
            "ProtectSystem": "strict",
            "ReadOnlyPaths": "/etc/netguard",
            "ProtectHome": "yes",
            "PrivateTmp": "yes",
            "PrivateDevices": "yes",
            "ProtectKernelTunables": "yes",
            "ProtectKernelModules": "yes",
            "ProtectControlGroups": "yes",
            "RestrictNamespaces": "yes",
            "LockPersonality": "yes",
            "MemoryDenyWriteExecute": "yes",
            "SystemCallFilter": "@system-service",
            "SystemCallArchitectures": "native",
            "Restart": "on-failure",
            "RestartSec": "10s",
        }
        for filename in ("netguard.service", "netguard-web.service"):
            service = _service(filename)
            with self.subTest(unit=filename):
                for key, value in expected.items():
                    self.assertEqual(service[key], value, key)

    def test_scanner_only_receives_packet_capability(self) -> None:
        scanner = _service("netguard.service")
        web = _service("netguard-web.service")
        self.assertEqual(scanner["AmbientCapabilities"], "CAP_NET_RAW")
        self.assertEqual(scanner["CapabilityBoundingSet"], "CAP_NET_RAW")
        self.assertEqual(
            set(scanner["RestrictAddressFamilies"].split()),
            {"AF_INET", "AF_INET6", "AF_PACKET", "AF_UNIX", "AF_NETLINK"},
        )
        self.assertEqual(web["AmbientCapabilities"], "")
        self.assertEqual(web["CapabilityBoundingSet"], "")
        self.assertEqual(
            set(web["RestrictAddressFamilies"].split()), {"AF_INET", "AF_INET6", "AF_UNIX"}
        )
        self.assertEqual(
            shlex.split(scanner["ExecStart"]),
            ["/opt/netguard/venv/bin/netguard", "--config", "/etc/netguard/config.yaml", "run"],
        )
        self.assertEqual(
            shlex.split(web["ExecStart"]),
            ["/opt/netguard/venv/bin/netguard", "--config", "/etc/netguard/web.yaml", "web"],
        )
        self.assertEqual(scanner["EnvironmentFile"], "/etc/netguard/netguard.env")
        self.assertEqual(web["EnvironmentFile"], "/etc/netguard/netguard-web.env")

    def test_ci_keeps_required_gates(self) -> None:
        workflow = yaml.load(
            (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"),
            Loader=yaml.BaseLoader,
        )
        jobs = workflow["jobs"]
        expected = {
            "test": (
                "ruff check .",
                "ruff format --check .",
                "mypy --strict src/netguard",
                "pytest",
            ),
            "frontend": ("npm ci", "npm run check", "npm test", "npm run build"),
            "rust-core": (
                "cargo fmt --check",
                "cargo clippy --locked --all-targets -- -D warnings",
                "cargo test --locked",
                "cargo audit",
            ),
            "rust-desktop": (
                "cargo fmt --check",
                "cargo clippy --locked --all-targets -- -D warnings",
                "cargo test --locked",
                "cargo audit",
                "cargo build --locked --release --features tauri/custom-protocol",
            ),
        }
        for name, commands in expected.items():
            with self.subTest(job=name):
                runs = {step.get("run", "") for step in jobs[name]["steps"]}
                self.assertTrue(set(commands).issubset(runs))
                self.assertNotIn("continue-on-error", jobs[name])
                for step in jobs[name]["steps"]:
                    self.assertNotIn("continue-on-error", step)
        self.assertEqual(jobs["rust-desktop"]["needs"], "frontend")
        self.assertEqual(workflow["permissions"]["contents"], "read")
