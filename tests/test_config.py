from __future__ import annotations

import os
import warnings
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from netguard.core.config import Config, load_config, validate_subnet_safety
from netguard.core.models import ConfigError, UnsafeNetworkError


class ConfigTests(TestCase):
    def setUp(self) -> None:
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "config.yaml"
        env = patch.dict(os.environ, {"STATE_DIRECTORY": temp.name}, clear=True)
        env.start()
        self.addCleanup(env.stop)

    def write(self, data: str) -> None:
        self.path.write_text(data, encoding="utf-8")
        self.path.chmod(0o600)

    def test_defaults(self) -> None:
        example = Path(__file__).parents[1] / "config.example.yaml"
        self.assertEqual(load_config(example), Config())
        self.write("")
        self.assertEqual(load_config(self.path), load_config())
        self.assertEqual(Path(Config().database.path), self.path.parent / "netguard.db")
        del os.environ["STATE_DIRECTORY"]
        with patch.object(Path, "home", return_value=self.path.parent):
            self.assertEqual(
                Path(Config().logging.file), self.path.parent / ".local/share/netguard/netguard.log"
            )

    def test_secret_interpolation(self) -> None:
        os.environ["BOT"] = "literal: # not yaml"
        os.environ["CHAT_ID"] = "42"
        self.write(
            'alerts: {channels: {telegram: {enabled: true, bot_token: "${BOT}", '
            'chat_id: "${CHAT_ID}"}}}\n'
            'database: {path: "${STATE_DIRECTORY}/custom.db"}\n'
            'logging: {file: "${STATE_DIRECTORY}/custom.log"}'
        )
        cfg = load_config(self.path)
        self.assertEqual(cfg.secrets(), ("literal: # not yaml", "42"))
        self.assertNotIn("literal", cfg.model_dump_json())
        self.assertNotIn("literal", repr(cfg))
        self.assertEqual(Path(cfg.database.path), self.path.parent / "custom.db")
        self.assertEqual(Path(cfg.logging.file), self.path.parent / "custom.log")

    def test_permissions(self) -> None:
        self.write("web: {auth_token: sensitive}")
        with patch("netguard.core.config.os", wraps=os) as platform_os:
            platform_os.name = "posix"
            platform_os.fstat.return_value = Mock(st_mode=0o644)
            with self.assertWarnsRegex(UserWarning, "World-readable.*chmod 600"):
                load_config(self.path)
            platform_os.fstat.return_value = Mock(st_mode=0o600)
            with warnings.catch_warnings(record=True) as caught:
                load_config(self.path)
                self.assertEqual(caught, [])

            platform_os.name = "nt"
            platform_os.fstat.reset_mock()
            with self.assertWarnsRegex(UserWarning, "plaintext secrets.*Windows file ACL"):
                load_config(self.path)
            platform_os.fstat.assert_not_called()

        os.environ["TOKEN"] = "sensitive"
        self.write('web: {auth_token: "${TOKEN}"}')
        self.path.chmod(0o644)
        with warnings.catch_warnings(record=True) as caught:
            self.assertEqual(load_config(self.path).secrets(), ("sensitive",))
            self.assertEqual(caught, [])

    def test_invalid_config(self) -> None:
        os.environ["BAD_WEBHOOK"] = "http://sensitive"
        for doc, path in [
            ("scan: {arp_interval_seconds: 29}", "scan.arp_interval_seconds"),
            ("scan: {port_scan_interval_minutes: 4}", "scan.port_scan_interval_minutes"),
            ('scan: {arp_rounds: "3"}', "scan.arp_rounds"),
            ("scan: {backend: invalid}", "scan.backend"),
            ("scan: {max_probes_per_second: 0}", "scan.max_probes_per_second"),
            ("ports: {profile: custom}", "ports.custom"),
            ("ports: {custom: [80, 80]}", "ports.custom"),
            ("ports: {custom: [1, 65536]}", "ports.custom.1"),
            ("retention: {alerts_days: -1}", "retention.alerts_days"),
            ("alerts: {quiet_hours: {start: '24:01'}}", "alerts.quiet_hours.start"),
            ("alerts: {channels: {telegram: {enabled: true}}}", "alerts.channels.telegram.chat_id"),
            (
                'alerts: {channels: {discord: {enabled: true, webhook_url: "${MISSING}"}}}',
                "alerts.channels.discord.webhook_url",
            ),
            (
                'alerts: {channels: {discord: {webhook_url: "${BAD_WEBHOOK}"}}}',
                "alerts.channels.discord.webhook_url",
            ),
            ("web: {host: 0.0.0.0}", "web.auth_token"),
            ("web: {auth_token: [sensitive]}", "web.auth_token"),
            ("network: {gateway_ip: invalid}", "network.gateway_ip"),
            ("network: {subnet: 192.0.2.0/24}", "network.subnet"),
            ('network: {interface: "${MISSING}"}', "network.interface"),
            ("unexpected: sensitive", "unexpected"),
            ("network: &nested [*nested]", "aliases"),
            ("web: [sensitive", "line"),
        ]:
            with self.subTest(doc=doc):
                self.write(doc)
                with self.assertRaises(ConfigError) as caught:
                    load_config(self.path)
                self.assertIn(path, str(caught.exception))
                self.assertNotIn("sensitive", str(caught.exception))

    def test_override(self) -> None:
        self.write("network: {subnet: 192.0.2.0/24}\nsafety: {i_own_this_network: true}")
        with self.assertRaises(ConfigError):
            load_config(self.path)
        self.assertEqual(load_config(self.path, allow_public=True).network.subnet, "192.0.2.0/24")

    def test_bounds(self) -> None:
        for addr in ("10.0.0.0/22", "172.31.0.0/24", "192.168.0.0/24", "169.254.1.0/24"):
            self.assertEqual(str(validate_subnet_safety(addr, False, False, 1024)), addr)
        for addr in ("10.0.0.0/21", "10.0.0.1/24", "invalid", "::1/128"):
            with self.assertRaises(UnsafeNetworkError):
                validate_subnet_safety(addr, True, True, 1024)
        for allow, owns in ((False, False), (True, False), (False, True)):
            for addr in ("172.32.0.0/24", "127.0.0.0/8", "192.0.2.0/24", "8.8.8.8/32"):
                with self.assertRaises(UnsafeNetworkError):
                    validate_subnet_safety(addr, allow, owns, 2**24)
