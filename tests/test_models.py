from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, timedelta, timezone
from inspect import iscoroutinefunction, signature
from pathlib import Path
from typing import get_args
from unittest import TestCase

from netguard.core import rules
from netguard.core.config import RulesConfig
from netguard.core.models import (
    AlertType,
    Host,
    KnownState,
    Observation,
    RuleResult,
    Severity,
    Trust,
    full_mac,
    normalize_mac,
)
from netguard.core.notifier import Notifier
from netguard.core.scanner import Scanner


class ModelTests(TestCase):
    def test_normalize(self) -> None:
        for value in ("AA:BB:CC", "AA-BB-CC", "aabbcc", "aabbcc."):
            self.assertEqual(normalize_mac(value), "aa:bb:cc")
        for value in ("aabb.ccdd.eeff", "AA-BB-CC-DD-EE-FF", "AABBCCDDEEFF"):
            self.assertEqual(full_mac(value), "aa:bb:cc:dd:ee:ff")
        for value in ("", "00:11-22", "0g:00:00", "aa:bb:cc:dd", "112233445566.", " 112233"):
            with self.assertRaises(ValueError):
                normalize_mac(value)
        with self.assertRaises(ValueError):
            full_mac("aa:bb:cc")

    def test_record(self) -> None:
        now = datetime(2026, 1, 1, 5, tzinfo=timezone(timedelta(hours=5)))
        host = Host("10.0.0.1", "AA-BB-CC-DD-EE-FF", now)
        self.assertEqual(host.seen_at.hour, 0)
        self.assertIs(host.seen_at.tzinfo, UTC)
        self.assertEqual(host.mac, "aa:bb:cc:dd:ee:ff")
        self.assertFalse(hasattr(host, "__dict__"))
        with self.assertRaises(FrozenInstanceError):
            setattr(host, "mac", "bad")
        with self.assertRaises(ValueError):
            Host(host.ip, host.mac, datetime(2026, 1, 1))

    def test_contracts(self) -> None:
        self.assertEqual([s.value for s in Severity], list(range(5)))
        self.assertEqual(set(Trust), {"unknown", "trusted", "ignored", "blocked_watch"})
        self.assertEqual(len(AlertType), 10)
        self.assertTrue(all(kind.value == kind.name for kind in AlertType))
        self.assertTrue(iscoroutinefunction(Scanner.discover))
        self.assertTrue(iscoroutinefunction(Notifier.send))
        self.assertEqual(list(signature(Notifier.send).parameters), ["self", "alert"])
        self.assertEqual(list(signature(Scanner.discover).parameters), ["self"])
        self.assertIn("name", Notifier.__annotations__)
        self.assertEqual(
            get_args(rules.Evaluate), ([KnownState, Observation, RulesConfig, datetime], RuleResult)
        )
        self.assertIn("evaluate(known: KnownState", rules.__doc__ or "")

    def test_api_contract(self) -> None:
        root = Path(__file__).parents[1]
        api = (root / "docs/API.md").read_text(encoding="utf-8")
        project = (root / "PROJECT.md").read_text(encoding="utf-8", errors="replace")
        shapes = project.split("API (`docs/API.md` must contain these shapes verbatim):")[1]
        for line in shapes.split("### 5.9")[0].splitlines():
            for shape in line.split("`")[1::2]:
                self.assertIn(f"`{shape}`", api)
        for text in ("15 s", "200", "8 KB", "Last-Event-ID", "Bearer"):
            self.assertIn(text, api)
