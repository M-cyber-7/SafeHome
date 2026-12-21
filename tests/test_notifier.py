from __future__ import annotations

import asyncio
import io
import json
import logging
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from unittest import IsolatedAsyncioTestCase, TestCase

from netguard.core.config import AlertsConfig, Channels, ConsoleConfig, QuietHours
from netguard.core.models import Alert, AlertType, DeliveryResult, Severity
from netguard.core.notifier import (
    ConsoleNotifier,
    DiscordNotifier,
    NotificationManager,
    TelegramNotifier,
    _retry_seconds,
    _truncate,
    create_notifier,
)

NOW = datetime(2026, 1, 15, 23, tzinfo=UTC)
TOKEN = "123456:example_bot_secret"
HOOK = "https://discord.com/api/webhooks/12345/example_hook_secret"
CHAT = "-987654321"


def alert(key: str = "device", severity: Severity = Severity.LOW) -> Alert:
    return Alert(AlertType.NEW_DEVICE, severity, "New device", "A device joined", None, key, NOW)


class Channel:
    def __init__(self, name: str, fail: bool = False) -> None:
        self.name = name
        self.fail = fail
        self.items: list[Alert] = []

    async def send(self, item: Alert) -> DeliveryResult:
        self.items.append(item)
        if self.fail:
            raise RuntimeError(TOKEN)
        return DeliveryResult(self.name, True)


class PolicyTests(IsolatedAsyncioTestCase):
    async def test_severity_and_quiet_hours_cross_midnight(self) -> None:
        channel = Channel("console")
        now = NOW
        manager = NotificationManager(
            AlertsConfig(
                cooldown_minutes=0,
                quiet_hours=QuietHours(enabled=True, start="23:00", end="07:00"),
            ),
            [channel],
            clock=lambda: now,
        )
        items = [alert("info", Severity.INFO), alert("low"), alert("high", Severity.HIGH)]
        results = await manager.send_many(items)
        self.assertEqual(
            [row[0].error for row in results], ["severity filter", "quiet hours", None]
        )
        self.assertEqual(channel.items, [items[2]])
        now += timedelta(hours=7)
        self.assertEqual((await manager.send(items[1]))[0].error, "quiet hours")
        now += timedelta(hours=1)
        self.assertTrue((await manager.send(items[1]))[0].delivered)

    async def test_same_day_and_all_day_quiet_hours(self) -> None:
        channel = Channel("console")
        for start, end, hour, quiet in [
            ("09:00", "17:00", 9, True),
            ("09:00", "17:00", 17, False),
            ("12:00", "12:00", 8, True),
        ]:
            with self.subTest(start=start, end=end, hour=hour):
                manager = NotificationManager(
                    AlertsConfig(quiet_hours=QuietHours(enabled=True, start=start, end=end)),
                    [channel],
                    clock=lambda: NOW.replace(hour=hour),
                )
                self.assertEqual((await manager.send(alert()))[0].delivered, not quiet)

    async def test_cooldown_per_successful_channel(self) -> None:
        first, second = Channel("console"), Channel("discord", fail=True)
        now = NOW
        manager = NotificationManager(
            AlertsConfig(cooldown_minutes=10), [first, second], clock=lambda: now
        )
        a = alert()
        results = await manager.send(a)
        self.assertEqual([r.delivered for r in results], [True, False])
        self.assertNotIn(TOKEN, str(results))
        second.fail = False
        results = await manager.send(a)
        self.assertEqual([r.error for r in results], ["cooldown", None])
        now += timedelta(minutes=10)
        self.assertTrue(all(r.delivered for r in await manager.send(a)))

    async def test_digest_prioritizes_urgent_and_aligns_results(self) -> None:
        channel = Channel("console")
        manager = NotificationManager(AlertsConfig(), [channel], clock=lambda: NOW)
        items = [replace(alert(str(i)), title=f"Device {i}", message="x" * 500) for i in range(7)]
        urgent = alert("urgent", Severity.CRITICAL)
        results = await manager.send_many([*items, urgent, items[0]])
        self.assertEqual(len(channel.items), 3)
        self.assertEqual(channel.items[0], urgent)
        self.assertEqual(channel.items[1].title, "5 alerts")
        self.assertEqual(channel.items[2].title, "2 alerts")
        self.assertEqual(channel.items[1].message.count("…"), 5)
        self.assertIn("Device 4", channel.items[1].message)
        self.assertIn("Device 6", channel.items[2].message)
        self.assertTrue(all(row[0].delivered for row in results[:-1]))
        self.assertEqual(results[-1][0].error, "cooldown")

    async def test_no_cooldown_and_no_channels(self) -> None:
        channel = Channel("console")
        config = AlertsConfig(cooldown_minutes=0)
        manager = NotificationManager(config, [channel], clock=lambda: NOW)
        results = await manager.send_many([alert(), alert()])
        self.assertTrue(all(row[0].delivered for row in results))
        empty = await NotificationManager(config, []).send_many([alert(), alert()])
        self.assertEqual(empty, ((), ()))

    async def test_send_test_bypasses_policy_and_cooldown(self) -> None:
        channel = Channel("console")
        manager = NotificationManager(
            AlertsConfig(min_severity="critical", quiet_hours=QuietHours(enabled=True)),
            [channel],
            clock=lambda: NOW,
        )
        for _ in range(2):
            self.assertTrue((await manager.send_test())[0].delivered)
        self.assertEqual(len(channel.items), 2)
        self.assertEqual(channel.items[0].title, "Netguard test notification")

    async def test_slow_channel_does_not_delay_other_channel(self) -> None:
        started, finished = asyncio.Event(), asyncio.Event()

        class Slow(Channel):
            async def send(self, item: Alert) -> DeliveryResult:
                started.set()
                await finished.wait()
                return DeliveryResult(self.name, False, "timeout")

        class Fast(Channel):
            async def send(self, item: Alert) -> DeliveryResult:
                await started.wait()
                finished.set()
                return DeliveryResult(self.name, True)

        manager = NotificationManager(AlertsConfig(), [Slow("slow"), Fast("fast")])
        results = await asyncio.wait_for(manager.send(alert()), 1)
        self.assertEqual([r.delivered for r in results], [False, True])


class FormattingTests(TestCase):
    def test_truncation_preserves_entities_and_surrogates(self) -> None:
        import html

        self.assertEqual(_truncate("&&", 6, html.escape), "&amp;…")
        self.assertEqual(_truncate("😀😀", 3), "😀…")
        self.assertEqual(_truncate("abcd", 4), "abcd")

    def test_retry_after_date_and_invalid_values(self) -> None:
        self.assertEqual(_retry_seconds("Thu, 15 Jan 2026 23:00:08 GMT", NOW), 8)
        self.assertEqual(_retry_seconds("1.5", NOW), 1.5)
        for value in (None, "-1", "NaN", True, "garbage"):
            self.assertEqual(_retry_seconds(value, NOW), 0)


class TransportTests(IsolatedAsyncioTestCase):
    async def test_telegram_retries_429_server_error_and_backoff(self) -> None:
        import httpx

        delays: list[float] = []
        requests: list[httpx.Request] = []

        async def sleep(delay: float) -> None:
            delays.append(delay)

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            if len(requests) == 1:
                return httpx.Response(
                    429,
                    headers={"Retry-After": "4"},
                    json={"ok": False, "parameters": {"retry_after": 5}},
                )
            if len(requests) == 2:
                return httpx.Response(503)
            return httpx.Response(200, json={"ok": True})

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            notifier = TelegramNotifier(client, TOKEN, CHAT, sleep=sleep, jitter=lambda: 0.2)
            self.assertTrue((await notifier.send(alert())).delivered)
        self.assertEqual(delays, [5, 2.2])
        self.assertEqual(len(requests), 3)
        self.assertEqual(requests[0].url.host, "api.telegram.org")

    async def test_discord_transport_failure_redaction_and_isolation(self) -> None:
        import httpx

        seen: list[str] = []
        delays: list[float] = []

        class Capture(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                seen.append(self.format(record))

        async def sleep(delay: float) -> None:
            delays.append(delay)

        def handler(request: httpx.Request) -> httpx.Response:
            logging.getLogger("httpcore.connection").debug("URL %s", request.url)
            if request.url.host == "discord.com":
                raise httpx.ConnectError(f"failed {HOOK}", request=request)
            return httpx.Response(200, json={"ok": True})

        handler_log = Capture()
        loggers = [logging.getLogger(name) for name in ("httpx", "httpcore.connection")]
        levels = [logger.level for logger in loggers]
        for logger in loggers:
            logger.addHandler(handler_log)
            logger.setLevel(logging.DEBUG)
        try:
            async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
                manager = NotificationManager(
                    AlertsConfig(),
                    [
                        DiscordNotifier(client, HOOK, sleep=sleep, jitter=lambda: 0.1),
                        TelegramNotifier(client, TOKEN, CHAT),
                    ],
                )
                results = await manager.send(alert())
                self.assertEqual([r.delivered for r in results], [False, True])
                self.assertEqual(delays, [1.1, 2.1])
            logging.getLogger("httpx").info("ordinary unrelated log")
            self.assertIn("ordinary unrelated log", seen)
            self.assertNotIn(TOKEN, str(seen) + str(results))
            self.assertNotIn(HOOK, str(seen) + str(results))
        finally:
            for logger, level in zip(loggers, levels, strict=True):
                logger.removeHandler(handler_log)
                logger.setLevel(level)

    async def test_escape_truncate_and_secret_redaction(self) -> None:
        import httpx

        payloads: list[dict[str, object]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            payloads.append(json.loads(request.content))
            if request.url.host == "discord.com":
                return httpx.Response(204)
            return httpx.Response(200, json={"ok": True})

        item = replace(
            alert(),
            title=f"<b>@everyone</b> {TOKEN} {HOOK}",
            message="<&😀" * 2500,
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            telegram = TelegramNotifier(client, TOKEN, CHAT, secrets=[HOOK])
            discord = DiscordNotifier(client, HOOK, secrets=[TOKEN])
            self.assertTrue((await telegram.send(item)).delivered)
            self.assertTrue((await discord.send(item)).delivered)
        tg, dc = payloads
        self.assertEqual(tg["parse_mode"], "HTML")
        self.assertEqual(dc["allowed_mentions"], {"parse": []})
        self.assertIn("&lt;b&gt;", str(tg["text"]))
        self.assertNotIn("<b>", str(tg["text"]))
        self.assertNotIn("@everyone", str(dc["content"]))
        for content, maximum in ((str(tg["text"]), 4096), (str(dc["content"]), 2000)):
            self.assertLessEqual(len(content.encode("utf-16-le")) // 2, maximum)
            self.assertTrue(content.endswith("…"))
            self.assertNotIn(TOKEN, content)
            self.assertNotIn(HOOK, content)

    async def test_no_retry_nontransient_redirect_or_long_rate_limit(self) -> None:
        import httpx

        for status, headers in [
            (401, {}),
            (302, {"Location": "https://example.invalid/"}),
            (429, {"Retry-After": "120"}),
        ]:
            calls = 0

            def handler(request: httpx.Request) -> httpx.Response:
                nonlocal calls
                calls += 1
                return httpx.Response(status, headers=headers)

            async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
                result = await DiscordNotifier(client, HOOK).send(alert())
            self.assertFalse(result.delivered)
            self.assertEqual(calls, 1)

    async def test_factory_shared_injected_client_and_digest_redaction(self) -> None:
        import httpx

        bodies: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            data = json.loads(request.content)
            bodies.append(str(data.get("text", data.get("content"))))
            return httpx.Response(200, json={"ok": True})

        config = AlertsConfig.model_validate(
            {
                "channels": {
                    "console": {"enabled": False},
                    "telegram": {"enabled": True, "bot_token": TOKEN, "chat_id": CHAT},
                    "discord": {"enabled": True, "webhook_url": HOOK},
                }
            }
        )
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            async with create_notifier(config, client=client, clock=lambda: NOW) as manager:
                items = [
                    replace(alert("a"), message="x" * 80 + TOKEN),
                    replace(alert("b"), message=HOOK),
                ]
                results = await manager.send_many(items)
                self.assertTrue(all(r.delivered for row in results for r in row))
            self.assertFalse(client.is_closed)
        self.assertEqual(len(bodies), 2)
        self.assertTrue(all("2 alerts" in body for body in bodies))
        self.assertNotIn(TOKEN, str(bodies))
        self.assertNotIn(HOOK, str(bodies))


class ConsoleTests(IsolatedAsyncioTestCase):
    async def test_rich_markup_and_control_characters_are_literal(self) -> None:
        from rich.console import Console

        stream = io.StringIO()
        console = Console(file=stream, color_system=None, width=120)
        channel = ConsoleNotifier(console, secrets=[TOKEN])
        item = replace(alert(), title="[bold]untrusted[/bold]", message=f"\x1b[31m{TOKEN}")
        self.assertTrue((await channel.send(item)).delivered)
        output = stream.getvalue()
        self.assertIn("[bold]untrusted[/bold]", output)
        self.assertNotIn(TOKEN, output)
        self.assertNotIn("\x1b", output)

    async def test_factory_no_enabled_channels(self) -> None:
        config = AlertsConfig(channels=Channels(console=ConsoleConfig(enabled=False)))
        async with create_notifier(config) as manager:
            self.assertEqual(await manager.send_test(), ())
