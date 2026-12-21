"""Notification channels and policy; no network traffic until explicitly dispatched."""

from __future__ import annotations

import asyncio
import html
import json
import logging
import math
import random
import re
import unicodedata
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Iterable, Sequence
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import TYPE_CHECKING, Protocol, runtime_checkable

from netguard.core.config import AlertsConfig
from netguard.core.logging_setup import RedactionFilter
from netguard.core.models import Alert, AlertType, DeliveryResult, Severity

if TYPE_CHECKING:
    import httpx
    from rich.console import Console

_LOG = logging.getLogger(__name__)
_IN_REQUEST = ContextVar("netguard_notification_request", default=False)
Sleep = Callable[[float], Awaitable[None]]
Clock = Callable[[], datetime]


@runtime_checkable
class Notifier(Protocol):
    name: str

    async def send(self, alert: Alert) -> DeliveryResult: ...


class _TransportFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return not _IN_REQUEST.get()


_TRANSPORT_FILTER = _TransportFilter()


def _protect_transport_logs() -> None:
    # Logger filters (unlike parent logger filters) also cover direct handlers.
    # HTTPX and HTTPcore create their module loggers when imported.
    names = {"httpx", "httpcore"}
    names.update(
        f"httpcore.{name}"
        for name in ("connection", "http11", "http2", "proxy", "socks", "connection_pool")
    )
    names.update(
        name
        for name in tuple(logging.Logger.manager.loggerDict)
        if name.startswith(("httpx.", "httpcore."))
    )
    for name in names:
        logging.getLogger(name).addFilter(_TRANSPORT_FILTER)


def _clean(text: str) -> str:
    return "".join(
        char for char in text if char == "\n" or not unicodedata.category(char).startswith("C")
    )


def _text(alert: Alert, scrub: RedactionFilter) -> str:
    return scrub.redact(_clean(f"[{alert.severity.name}] {alert.title}\n{alert.message}"))


def _units(text: str) -> int:
    return sum(2 if ord(char) > 0xFFFF else 1 for char in text)


def _truncate(text: str, limit: int, escape: Callable[[str], str] = str) -> str:
    # Count UTF-16 units conservatively, and never cut an escaped entity or character.
    parts: list[str] = []
    size = 0
    for char in text:
        part = escape(char)
        length = _units(part)
        if size + length > limit:
            while parts and size >= limit:
                size -= _units(parts.pop())
            return "".join(parts) + "…"
        parts.append(part)
        size += length
    return "".join(parts)


def _discord_escape(char: str) -> str:
    if char == "@":
        return "@\u200b"
    if char in "\\*_~|[]<>()#":
        return "\\" + char
    if char == chr(96):
        return "\\" + char
    return char


class ConsoleNotifier:
    name = "console"

    def __init__(self, console: Console | None = None, *, secrets: Iterable[str] = ()) -> None:
        from rich.console import Console

        self._console = console if console is not None else Console()
        self._scrub = RedactionFilter(secrets)

    async def send(self, alert: Alert) -> DeliveryResult:
        from rich.markup import escape

        colors = {
            Severity.INFO: "cyan",
            Severity.LOW: "green",
            Severity.MEDIUM: "yellow",
            Severity.HIGH: "red",
            Severity.CRITICAL: "bold red",
        }
        try:
            self._console.print(
                escape(_text(alert, self._scrub)),
                style=colors[alert.severity],
                highlight=False,
                emoji=False,
            )
        except Exception:
            return DeliveryResult(self.name, False, "console output failed")
        return DeliveryResult(self.name, True)


@dataclass(frozen=True)
class _Response:
    status: int
    retry_after: str | None = None
    body: object = None


def _now() -> datetime:
    return datetime.now().astimezone()


def _jitter() -> float:
    return random.uniform(0, 0.25)


def _retry_seconds(value: object, now: datetime) -> float:
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return 0.0
    try:
        seconds = float(value)
    except (ValueError, OverflowError):
        if not isinstance(value, str):
            return 0.0
        try:
            date = parsedate_to_datetime(value)
            if date.tzinfo is None:
                date = date.replace(tzinfo=UTC)
            seconds = (date - now).total_seconds()
        except (ValueError, TypeError, OverflowError):
            return 0.0
    return seconds if not math.isnan(seconds) and seconds >= 0 else 0.0


class _HTTPNotifier(ABC):
    name: str

    def __init__(
        self,
        client: httpx.AsyncClient,
        url: str,
        *,
        secrets: Iterable[str],
        valid: bool,
        sleep: Sleep = asyncio.sleep,
        jitter: Callable[[], float] = _jitter,
        clock: Clock = _now,
    ) -> None:
        self._client = client
        self._url = url
        self._valid = valid
        self._scrub = RedactionFilter(secrets)
        self._sleep = sleep
        self._jitter = jitter
        self._clock = clock

    @abstractmethod
    def _payload(self, alert: Alert) -> dict[str, object]: ...

    async def _request(self, payload: dict[str, object]) -> _Response:
        import httpx

        _protect_transport_logs()
        context = _IN_REQUEST.set(True)
        try:
            async with self._client.stream(
                "POST",
                self._url,
                json=payload,
                timeout=httpx.Timeout(10.0, connect=5.0),
                follow_redirects=False,
            ) as response:
                raw = bytearray()
                body: object = None
                # Bound untrusted response data, including decompressed bytes.
                async for chunk in response.aiter_bytes(chunk_size=4096):
                    if len(raw) + len(chunk) > 65536:
                        break
                    raw.extend(chunk)
                else:
                    try:
                        body = json.loads(raw)
                    except (ValueError, UnicodeError, RecursionError):
                        pass
                return _Response(response.status_code, response.headers.get("Retry-After"), body)
        finally:
            _IN_REQUEST.reset(context)

    async def send(self, alert: Alert) -> DeliveryResult:
        import httpx

        if not self._valid:
            return DeliveryResult(self.name, False, "invalid channel configuration")
        payload = self._payload(alert)
        error = "delivery failed"
        for attempt in range(3):
            retry_after = 0.0
            try:
                response = await asyncio.wait_for(self._request(payload), timeout=15)
                status = response.status
                body = response.body
                if self.name == "telegram" and isinstance(body, dict):
                    code = body.get("error_code")
                    if 200 <= status < 300 and isinstance(code, int) and 400 <= code <= 599:
                        status = code
                if 200 <= status < 300:
                    if self.name != "telegram" or (
                        isinstance(body, dict) and body.get("ok") is True
                    ):
                        return DeliveryResult(self.name, True)
                    return DeliveryResult(self.name, False, "invalid Telegram response")
                error = f"HTTP {status}"
                if not (status == 429 or 500 <= status <= 599):
                    return DeliveryResult(self.name, False, error)
                if status == 429:
                    now = self._clock()
                    retry_after = _retry_seconds(response.retry_after, now)
                    if isinstance(body, dict):
                        retry_after = max(retry_after, _retry_seconds(body.get("retry_after"), now))
                        params = body.get("parameters")
                        if isinstance(params, dict):
                            retry_after = max(
                                retry_after, _retry_seconds(params.get("retry_after"), now)
                            )
            except (httpx.RequestError, TimeoutError):
                error = "transport failure"
            except Exception:
                # Never render an exception or response that may contain credentials.
                return DeliveryResult(self.name, False, "notification request failed")
            if attempt == 2:
                break
            delay = max(2.0**attempt + self._jitter(), retry_after)
            if delay > 60:
                # Do not violate a long server Retry-After or stall the monitor indefinitely.
                break
            _LOG.debug("%s delivery retry %d", self.name, attempt + 1)
            await self._sleep(delay)
        return DeliveryResult(self.name, False, error)


class TelegramNotifier(_HTTPNotifier):
    name = "telegram"

    def __init__(
        self,
        client: httpx.AsyncClient,
        bot_token: str,
        chat_id: str,
        *,
        secrets: Iterable[str] = (),
        sleep: Sleep = asyncio.sleep,
        jitter: Callable[[], float] = _jitter,
        clock: Clock = _now,
    ) -> None:
        super().__init__(
            client,
            f"https://api.telegram.org/bot{bot_token}/sendMessage",
            secrets=(*secrets, bot_token, chat_id),
            valid=bool(re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", bot_token) and chat_id.strip()),
            sleep=sleep,
            jitter=jitter,
            clock=clock,
        )
        self._chat_id = chat_id

    def _payload(self, alert: Alert) -> dict[str, object]:
        return {
            "chat_id": self._chat_id,
            "text": _truncate(_text(alert, self._scrub), 4096, html.escape),
            "parse_mode": "HTML",
            "link_preview_options": {"is_disabled": True},
        }


class DiscordNotifier(_HTTPNotifier):
    name = "discord"

    def __init__(
        self,
        client: httpx.AsyncClient,
        webhook_url: str,
        *,
        secrets: Iterable[str] = (),
        sleep: Sleep = asyncio.sleep,
        jitter: Callable[[], float] = _jitter,
        clock: Clock = _now,
    ) -> None:
        super().__init__(
            client,
            webhook_url,
            secrets=(*secrets, webhook_url, webhook_url.rsplit("/", 1)[-1]),
            valid=bool(
                re.fullmatch(
                    r"https://(?:canary\.|ptb\.)?discord(?:app)?\.com"
                    r"/api(?:/v\d+)?/webhooks/\d+/[\w.-]+",
                    webhook_url,
                )
            ),
            sleep=sleep,
            jitter=jitter,
            clock=clock,
        )

    def _payload(self, alert: Alert) -> dict[str, object]:
        return {
            "content": _truncate(_text(alert, self._scrub), 2000, _discord_escape),
            "allowed_mentions": {"parse": []},
            "flags": 4,
        }


def _digest(alerts: Sequence[Alert], scrub: RedactionFilter) -> Alert:
    first = alerts[0]
    summaries = [
        _truncate(
            scrub.redact(_clean(f"[{alert.severity.name}] {alert.title}: {alert.message}")), 110
        )
        for alert in alerts
    ]
    return Alert(
        first.type,
        max(alert.severity for alert in alerts),
        f"{len(alerts)} alerts",
        "\n".join(summaries),
        None,
        "notification-digest",
        first.created_at,
    )


class NotificationManager:
    """Dispatch one scan's alerts with isolated per-channel delivery results."""

    def __init__(
        self,
        config: AlertsConfig,
        channels: Sequence[Notifier],
        *,
        clock: Clock = _now,
        owned_client: httpx.AsyncClient | None = None,
        extra_secrets: Iterable[str] = (),
    ) -> None:
        self._config = config
        self._channels = tuple(channels)
        self._clock = clock
        self._owned_client = owned_client
        self._lock = asyncio.Lock()
        self._last_sent: dict[tuple[str, str], datetime] = {}
        settings = config.channels
        webhook = settings.discord.webhook_url.get_secret_value()
        self._scrub = RedactionFilter(
            (
                settings.telegram.bot_token.get_secret_value(),
                settings.telegram.chat_id.get_secret_value(),
                webhook,
                webhook.rsplit("/", 1)[-1],
                *extra_secrets,
            )
        )

    async def __aenter__(self) -> NotificationManager:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._owned_client is not None:
            await self._owned_client.aclose()
            self._owned_client = None

    def _filtered(self, alert: Alert, now: datetime) -> str | None:
        if alert.severity < Severity[self._config.min_severity.upper()]:
            return "severity filter"
        quiet = self._config.quiet_hours
        if quiet.enabled:
            minute = now.strftime("%H:%M")
            inside = (
                quiet.start <= minute < quiet.end
                if quiet.start < quiet.end
                else minute >= quiet.start or minute < quiet.end
            )
            if inside and alert.severity < Severity[quiet.min_severity.upper()]:
                return "quiet hours"
        return None

    @staticmethod
    async def _deliver(channel: Notifier, alert: Alert) -> DeliveryResult:
        try:
            result = await channel.send(alert)
            # Only the built-in channels produce safe, static errors. Do not repeat
            # arbitrary error text from an injected channel.
            if not result.delivered and not isinstance(
                channel, (ConsoleNotifier, TelegramNotifier, DiscordNotifier)
            ):
                return DeliveryResult(channel.name, False, "delivery failed")
            return result
        except Exception:
            return DeliveryResult(channel.name, False, "channel failed")

    async def _dispatch(
        self, channel: Notifier, alerts: Sequence[Alert], now: datetime
    ) -> list[DeliveryResult]:
        results = [DeliveryResult(channel.name, False, "cooldown") for _ in alerts]
        pending: list[int] = []
        seen: set[str] = set()
        cooldown = timedelta(minutes=self._config.cooldown_minutes)
        for index, alert in enumerate(alerts):
            reason = self._filtered(alert, now)
            if reason is not None:
                results[index] = DeliveryResult(channel.name, False, reason)
                continue
            key = (channel.name, alert.dedup_key)
            if cooldown and (key in self._last_sent or alert.dedup_key in seen):
                continue
            seen.add(alert.dedup_key)
            pending.append(index)

        async def deliver(indices: Sequence[int]) -> None:
            scrub = (
                channel._scrub
                if isinstance(channel, (ConsoleNotifier, _HTTPNotifier))
                else self._scrub
            )
            item = (
                alerts[indices[0]]
                if len(indices) == 1
                else _digest([alerts[i] for i in indices], scrub)
            )
            result = await self._deliver(channel, item)
            for index in indices:
                results[index] = result
                if result.delivered and cooldown:
                    key = (channel.name, alerts[index].dedup_key)
                    self._last_sent[key] = self._clock().astimezone(UTC)
                    if len(self._last_sent) > 4096:
                        del self._last_sent[next(iter(self._last_sent))]

        for index in pending:
            if alerts[index].severity >= Severity.HIGH:
                await deliver([index])
        batch = [index for index in pending if alerts[index].severity < Severity.HIGH]
        for start in range(0, len(batch), 5):
            await deliver(batch[start : start + 5])
        return results

    async def send_many(self, alerts: Sequence[Alert]) -> tuple[tuple[DeliveryResult, ...], ...]:
        """Results aligned to input alerts (one result per enabled channel)."""
        items = tuple(alerts)
        async with self._lock:
            now = self._clock()
            cutoff = now.astimezone(UTC) - timedelta(minutes=self._config.cooldown_minutes)
            self._last_sent = {key: when for key, when in self._last_sent.items() if when > cutoff}
            columns = await asyncio.gather(
                *(self._dispatch(channel, items, now) for channel in self._channels)
            )
            return tuple(tuple(column[i] for column in columns) for i in range(len(items)))

    async def send(self, alert: Alert) -> tuple[DeliveryResult, ...]:
        return (await self.send_many([alert]))[0]

    async def send_test(self) -> tuple[DeliveryResult, ...]:
        """Explicit test delivery bypasses policy and never changes cooldown state."""
        alert = Alert(
            AlertType.NEW_DEVICE,
            Severity.INFO,
            "Netguard test notification",
            "Notification channel is working.",
            None,
            "notification-test",
            self._clock(),
        )
        return tuple(await asyncio.gather(*(self._deliver(c, alert) for c in self._channels)))


def create_notifier(
    config: AlertsConfig,
    *,
    client: httpx.AsyncClient | None = None,
    console: Console | None = None,
    clock: Clock = _now,
    sleep: Sleep = asyncio.sleep,
    jitter: Callable[[], float] = _jitter,
    extra_secrets: Iterable[str] = (),
) -> NotificationManager:
    """Build enabled channels, sharing one client; injected clients remain caller-owned."""
    settings = config.channels
    token = settings.telegram.bot_token.get_secret_value()
    chat_id = settings.telegram.chat_id.get_secret_value()
    webhook = settings.discord.webhook_url.get_secret_value()
    secrets = (token, chat_id, webhook, webhook.rsplit("/", 1)[-1], *extra_secrets)
    channels: list[Notifier] = []
    if settings.console.enabled:
        channels.append(ConsoleNotifier(console, secrets=secrets))
    owned = None
    if settings.telegram.enabled or settings.discord.enabled:
        if client is None:
            import httpx

            owned = client = httpx.AsyncClient(trust_env=False, follow_redirects=False)
        if settings.telegram.enabled:
            channels.append(
                TelegramNotifier(
                    client, token, chat_id, secrets=secrets, clock=clock, sleep=sleep, jitter=jitter
                )
            )
        if settings.discord.enabled:
            channels.append(
                DiscordNotifier(
                    client, webhook, secrets=secrets, clock=clock, sleep=sleep, jitter=jitter
                )
            )
    return NotificationManager(
        config, channels, clock=clock, owned_client=owned, extra_secrets=secrets
    )
