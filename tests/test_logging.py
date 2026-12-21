from __future__ import annotations

import io
import json
from contextlib import redirect_stderr
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from netguard.core.config import LoggingConfig
from netguard.core.logging_setup import RedactionFilter, setup_logging


class LoggingTests(TestCase):
    def test_redaction_preserves_field_name(self) -> None:
        scrub = RedactionFilter()
        self.assertEqual(
            scrub.redact("web.auth_token: private-value"), "web.auth_token: [REDACTED]"
        )
        self.assertEqual(
            scrub.redact('{"auth_token": "private value"}'), '{"auth_token": [REDACTED]}'
        )

    def test_patterns(self) -> None:
        scrub = RedactionFilter()
        for secret in (
            "Bearer unused",
            "bearer unused",
            "bot_token=unused",
            '{"auth_token": "unused value"}',
            "https://discord.com/api/webhooks/1234/unused",
            "https://api.telegram.org/bot12345:unused/sendMessage",
            "123456:unused_abcdefg",
        ):
            self.assertNotIn("unused", scrub.redact(secret))

    def test_both_handlers(self) -> None:
        with TemporaryDirectory() as temp, redirect_stderr(io.StringIO()) as console:
            path = Path(temp) / "logs" / "netguard.log"
            cfg = LoggingConfig(file=str(path), max_bytes=300, backups=2)
            logger = setup_logging(cfg)
            logger = setup_logging(cfg, ["private-value"])
            try:
                self.assertEqual(len(logger.handlers), 2)
                logger.debug("suppressed")
                for _ in range(6):
                    logger.info("Status %s", "private-value")
                try:
                    raise ValueError("Bearer private-value")
                except ValueError:
                    logger.exception("delivery failed", stack_info=True)
            finally:
                for handler in logger.handlers[:]:
                    handler.close()
                    logger.removeHandler(handler)
            files = list(path.parent.iterdir())
            self.assertEqual(len(files), 3)
            for text in [console.getvalue(), *(p.read_text(encoding="utf-8") for p in files)]:
                self.assertNotIn("private-value", text)
                self.assertNotIn("suppressed", text)
                self.assertIn("[REDACTED]", text)
                for line in text.splitlines():
                    self.assertEqual(json.loads(line)["logger"], "netguard")
            self.assertIn("ValueError", console.getvalue())
