"""Structured UTC logs with handler-level secret redaction before formatting."""

from __future__ import annotations

import json
import logging
import os
import re
import stat
import sys
from collections.abc import Iterable
from datetime import UTC, datetime
from io import TextIOWrapper
from logging.handlers import RotatingFileHandler
from pathlib import Path

from netguard.core.config import LoggingConfig

_MASK = "[REDACTED]"
_PATTERNS = (
    re.compile(r"(?i)https?://[^\s\"']*/(?:webhooks?|bot\d+:)[^\s\"']*"),
    re.compile(r"(?i)\bbearer\s+[^\s,;\"']+"),
    re.compile(r"\b\d{5,}:[A-Za-z0-9_-]{10,}"),
)
_KEY_VALUE = re.compile(
    r"""(?ix)(["']?\b(?:\w*token|webhook_url|chat_id|password|api_key|secret)["']?
        \s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;]+)"""
)


class RedactionFilter(logging.Filter):
    """Scrub interpolated arguments, exceptions and stack traces before either handler emits."""

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        super().__init__()
        values = {value for value in secrets if value}
        values.update(value.rsplit("/", 1)[-1] for value in tuple(values) if "/webhooks/" in value)
        self.secrets = sorted(values, key=len, reverse=True)

    def redact(self, text: str) -> str:
        for pattern in _PATTERNS:
            text = pattern.sub(_MASK, text)
        text = _KEY_VALUE.sub(r"\g<1>" + _MASK, text)
        for secret in self.secrets:
            text = text.replace(secret, _MASK)
        return text

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = self.redact(record.getMessage())
        record.args = ()
        if record.exc_info:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
            record.exc_info = None
        if record.exc_text:
            record.exc_text = self.redact(record.exc_text)
        if record.stack_info:
            record.stack_info = self.redact(record.stack_info)
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return json.dumps(
            {
                "ts": datetime.fromtimestamp(record.created, UTC).isoformat(),
                "level": record.levelname,
                "logger": record.name,
                "message": super().format(record),
            }
        )


class _PrivateRotatingFileHandler(RotatingFileHandler):
    """Keep new and rotated logs private; reject linked or non-regular files."""

    def _open(self) -> TextIOWrapper:
        path = Path(self.baseFilename)
        if path.is_symlink():
            raise OSError("log path must not be a symlink")
        fd = os.open(
            path,
            os.O_WRONLY
            | os.O_CREAT
            | os.O_APPEND
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0),
            0o600,
        )
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise OSError("expected a private regular log file")
            if sys.platform != "win32":
                os.fchmod(fd, 0o600)
            return os.fdopen(fd, "a", encoding=self.encoding, errors=self.errors)
        except BaseException:
            os.close(fd)
            raise


def setup_logging(config: LoggingConfig, secrets: Iterable[str] = ()) -> logging.Logger:
    """Replace only netguard handlers. Pass Config.secrets() to cover bare credentials."""
    logger = logging.getLogger("netguard")
    logger.setLevel(config.level)
    logger.propagate = False
    path = Path(config.file)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.parent.is_symlink() or (
        os.name == "posix" and stat.S_IMODE(path.parent.stat().st_mode) != 0o700
    ):
        raise OSError("use a private log directory with mode 0700")
    rotating = _PrivateRotatingFileHandler(
        path, maxBytes=config.max_bytes, backupCount=config.backups, encoding="utf-8"
    )
    for old in logger.handlers[:]:
        logger.removeHandler(old)
        old.close()
    scrub = RedactionFilter(secrets)
    for handler in (rotating, logging.StreamHandler()):
        handler.addFilter(scrub)
        handler.setFormatter(JsonFormatter())
        logger.addHandler(handler)
    return logger
