"""Focused regression tests for final-audit hardening changes."""

from __future__ import annotations

import logging
import os
import stat
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase, TestCase
from unittest.mock import patch

from pydantic import SecretStr

from netguard.core.config import AlertsConfig, Config, LoggingConfig
from netguard.core.logging_setup import RedactionFilter, setup_logging
from netguard.core.models import NetguardError
from netguard.core.notifier import create_notifier
from netguard.web.app import _check_binding


class FinalAuditTests(TestCase):
    def test_web_rejects_oversized_token_without_echoing_it(self) -> None:
        cfg = Config()
        token = "x" * 4097
        invalid = cfg.model_copy(
            update={"web": cfg.web.model_copy(update={"auth_token": SecretStr(token)})}
        )
        with self.assertRaises(NetguardError) as caught:
            _check_binding(invalid)
        self.assertNotIn(token, str(caught.exception))

    def test_webhook_path_secret_redacted_independently(self) -> None:
        url = "https://discord.com/api/webhooks/123/example-path-secret"
        scrub = RedactionFilter([url])
        self.assertNotIn("example-path-secret", scrub.redact("error example-path-secret"))

    def test_log_file_rejects_hard_links(self) -> None:
        with TemporaryDirectory() as tmp:
            directory = Path(tmp) / "logs"
            directory.mkdir(mode=0o700)
            path = directory / "monitor.log"
            existing = directory / "unrelated"
            existing.write_text("protected", encoding="utf-8")
            try:
                os.link(existing, path)
            except OSError:
                self.skipTest("hard links unavailable on test filesystem")
            with self.assertRaises(OSError):
                setup_logging(LoggingConfig(file=str(path)))
            self.assertEqual(existing.read_text(encoding="utf-8"), "protected")
            path.unlink()

    def test_private_log_rotation(self) -> None:
        with TemporaryDirectory() as tmp:
            directory = Path(tmp) / "logs"
            path = directory / "monitor.log"
            logger = setup_logging(LoggingConfig(file=str(path), max_bytes=120, backups=1))
            try:
                logger.warning("test log message")
                logger.warning("second message")
            finally:
                for handler in logger.handlers[:]:
                    handler.close()
                    logger.removeHandler(handler)
            files = [path, directory / "monitor.log.1"]
            for file in files:
                self.assertTrue(file.is_file())
                if os.name == "posix":
                    self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)

    def test_no_network_derived_credentials_in_logging_output(self) -> None:
        secret = "demo-web-bearer"
        record = logging.LogRecord("netguard", logging.INFO, "", 0, "%s", (secret,), None)
        self.assertTrue(RedactionFilter([secret]).filter(record))
        self.assertNotIn(secret, record.getMessage())


class NotificationAuditTests(IsolatedAsyncioTestCase):
    async def test_factory_passes_daemon_secrets_to_channel(self) -> None:
        secret = "demo-web-bearer"
        with patch("netguard.core.notifier.ConsoleNotifier") as console:
            manager = create_notifier(AlertsConfig(), extra_secrets=[secret])
            self.assertIn(secret, console.call_args.kwargs["secrets"])
            await manager.aclose()
