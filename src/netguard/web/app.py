"""Authenticated REST and SSE service; optional web runtime is imported only by the factory."""

import asyncio
import html
import json
import logging
import re
import secrets
import time
import unicodedata
from collections.abc import AsyncIterator
from contextlib import AbstractContextManager
from dataclasses import asdict, replace
from datetime import UTC, datetime
from functools import lru_cache
from importlib.metadata import PackageNotFoundError, version
from importlib.resources import files
from ipaddress import ip_address
from math import ceil
from typing import TYPE_CHECKING, Annotated, Generic, Literal, TypeVar, cast
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict

from netguard.core.config import Config, Level, PortsConfig
from netguard.core.engine import Engine, Event, EventBus
from netguard.core.logging_setup import RedactionFilter
from netguard.core.models import (
    AlertType,
    NetguardError,
    PortProto,
    PortStateKind,
    Severity,
    Trust,
    full_mac,
)
from netguard.core.scanner import load_port_profile
from netguard.db.database import Database, Row, database

if TYPE_CHECKING:
    from fastapi import FastAPI
    from starlette.types import ASGIApp, Message, Receive, Scope, Send

_LOG = logging.getLogger(__name__)
_MAX_BODY = 8192
_MAX_ID = 2**63 - 1
_HEARTBEAT = 15.0
_AUTH_WINDOW = 60
_AUTH_FAILURE_LIMIT = 5
_AUTH_PEER_LIMIT = 1024
_T = TypeVar("_T", bound=BaseModel)
BoolQuery = Literal["true", "false"]
_TEXT_FIELDS = frozenset(
    {
        "vendor",
        "hostname",
        "label",
        "device_type_hint",
        "service_hint",
        "banner",
        "title",
        "message",
        "error",
    }
)
_EVENTS = frozenset(
    {
        "scan_started",
        "scan_finished",
        "new_device",
        "device_online",
        "device_offline",
        "alert_created",
        "gateway_status",
    }
)


class APIError(NetguardError):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


class OpenPortResponse(BaseModel):
    port: int
    proto: PortProto
    service_hint: str | None
    severity: Level


class PortResponse(OpenPortResponse):
    device_mac: str
    state: PortStateKind
    banner: str | None
    first_seen: datetime
    last_seen: datetime


class DeviceResponse(BaseModel):
    mac: str
    vendor: str | None
    hostname: str | None
    label: str | None
    trust: Trust
    is_randomized_mac: bool
    device_type_hint: str | None
    first_seen: datetime
    last_seen: datetime
    last_ip: str
    online: bool
    open_ports: list[OpenPortResponse]


class AlertResponse(BaseModel):
    id: int
    created_at: datetime
    severity: Level
    type: AlertType
    device_mac: str | None
    title: str
    message: str
    acknowledged: bool


class HistoryResponse(BaseModel):
    ip: str
    first_seen: datetime
    last_seen: datetime


class DeviceDetail(DeviceResponse):
    ports: list[PortResponse]
    ip_history: list[HistoryResponse]
    recent_alerts: list[AlertResponse]


class GatewayResponse(BaseModel):
    ip: str | None
    mac: str | None
    status: Literal["ok", "suspect", "unknown"]


class StatusResponse(BaseModel):
    version: str
    last_scan_at: datetime | None
    last_port_scan_at: datetime | None
    scan_in_progress: bool
    baseline_complete: bool
    devices_total: int
    devices_online: int
    alerts_unacked: int
    gateway: GatewayResponse


class PageResponse(BaseModel, Generic[_T]):
    items: list[_T]
    next_cursor: int | None


class TrustChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    trust: Trust


def _json_bytes(data: object) -> bytes:
    """Preserve JSON values while escaping HTML-significant characters on the wire."""
    text = json.dumps(data, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
    return (
        text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026").encode("utf-8")
    )


def _safe_text(value: str, scrub: RedactionFilter) -> str:
    clean = "".join(
        c if c == "\n" or not unicodedata.category(c).startswith("C") else " "
        for c in scrub.redact(value)
    )
    return scrub.redact(clean)


def _scrub_data(data: object, scrub: RedactionFilter) -> object:
    if isinstance(data, list):
        return [_scrub_data(item, scrub) for item in data]
    if isinstance(data, dict):
        return {
            key: _safe_text(value, scrub)
            if key in _TEXT_FIELDS and isinstance(value, str)
            else _scrub_data(value, scrub)
            for key, value in data.items()
        }
    return data


def _scrub_row(row: Row, scrub: RedactionFilter) -> Row:
    return {
        key: _safe_text(value, scrub) if key in _TEXT_FIELDS and isinstance(value, str) else value
        for key, value in row.items()
    }


def _redactor(config: Config) -> RedactionFilter:
    webhook = config.alerts.channels.discord.webhook_url.get_secret_value()
    return RedactionFilter((*config.secrets(), webhook.rsplit("/", 1)[-1]))


def _check_binding(config: Config) -> bytes:
    token = config.web.auth_token.get_secret_value()
    if not ip_address(config.web.host).is_loopback and not token.strip():
        raise NetguardError("web token required for non-loopback bind")
    if len(token) < 32:
        raise NetguardError("web bearer token must be at least 32 characters")
    if len(token) > 4096 or not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token):
        raise NetguardError("web bearer token must contain valid ASCII token characters")
    return token.encode("ascii")


def _headers(scope: "Scope", name: bytes) -> list[bytes]:
    return [value for key, value in scope.get("headers", []) if key.lower() == name]


def _authorized(scope: "Scope", token: bytes) -> bool:
    values = _headers(scope, b"authorization")
    if len(values) != 1 or not token:
        return False
    scheme, separator, value = values[0].partition(b" ")
    return scheme.lower() == b"bearer" and bool(separator) and secrets.compare_digest(value, token)


def _origin(value: str) -> tuple[str, str, int] | None:
    try:
        if not value or any(c.isspace() or ord(c) < 32 or c == "\\" for c in value):
            return None
        parsed = urlsplit(value)
        if (
            parsed.scheme not in {"http", "https"}
            or parsed.hostname is None
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path
            or parsed.query
            or parsed.fragment
        ):
            return None
        port = parsed.port
        if port == 0:
            return None
        return (
            parsed.scheme,
            parsed.hostname.lower(),
            port if port is not None else (443 if parsed.scheme == "https" else 80),
        )
    except ValueError:
        return None


def _same_origin(scope: "Scope") -> bool:
    origins = _headers(scope, b"origin")
    sites = _headers(scope, b"sec-fetch-site")
    if len(origins) > 1 or len(sites) > 1:
        return False
    if sites and sites[0] != b"same-origin":
        return False
    if not origins:
        return True  # Native clients may omit browser-only headers.
    hosts = _headers(scope, b"host")
    if len(hosts) != 1:
        return False
    try:
        expected = _origin(f"{scope.get('scheme', 'http')}://{hosts[0].decode('ascii')}")
        actual = _origin(origins[0].decode("ascii"))
    except UnicodeError:
        return False
    return expected is not None and expected == actual


def _security_headers(nonce: str) -> list[tuple[bytes, bytes]]:
    policy = (
        "default-src 'none'; "
        f"script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
        "connect-src 'self'; img-src 'self'; object-src 'none'; base-uri 'none'; "
        "frame-ancestors 'none'; form-action 'self'"
    )
    return [
        (b"content-security-policy", policy.encode("ascii")),
        (b"x-content-type-options", b"nosniff"),
        (b"referrer-policy", b"no-referrer"),
        (b"x-frame-options", b"DENY"),
        (b"cache-control", b"no-store"),
    ]


class SecurityMiddleware:
    """Bound the actual ASGI body, including chunked bodies, and guard every API path."""

    def __init__(self, app: "ASGIApp", *, token: bytes, enable_docs: bool) -> None:
        self.app = app
        self.token = token
        self.enable_docs = enable_docs
        self.auth_window_end = 0.0
        self.auth_failures: dict[str, int] = {}

    def _auth_retry_after(self, peer: str) -> int:
        now = time.monotonic()
        if now >= self.auth_window_end:
            self.auth_window_end = now + _AUTH_WINDOW
            self.auth_failures.clear()
        failures = self.auth_failures.get(peer, 0)
        if failures >= _AUTH_FAILURE_LIMIT or (
            not failures and len(self.auth_failures) >= _AUTH_PEER_LIMIT
        ):
            return ceil(self.auth_window_end - now)
        return 0

    async def __call__(self, scope: "Scope", receive: "Receive", send: "Send") -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        nonce = secrets.token_urlsafe(24)
        scope.setdefault("state", {})["csp_nonce"] = nonce
        security = _security_headers(nonce)
        secured_names = {name for name, _ in security}
        started = False
        finished = False

        async def secured_send(message: "Message") -> None:
            nonlocal started, finished
            if message["type"] == "http.response.start":
                started = True
                message = {
                    **message,
                    "headers": [
                        (key, value)
                        for key, value in message.get("headers", [])
                        if key.lower() not in secured_names
                    ]
                    + security,
                }
            if message["type"] == "http.response.body" and not message.get("more_body", False):
                finished = True
            await send(message)

        async def reject(status: int, detail: str, *, retry_after: int = 0) -> None:
            payload = _json_bytes({"detail": detail})
            headers = [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(payload)).encode()),
            ]
            if status == 401:
                headers.append((b"www-authenticate", b"Bearer"))
            if retry_after:
                headers.append((b"retry-after", str(retry_after).encode("ascii")))
            await secured_send(
                {"type": "http.response.start", "status": status, "headers": headers}
            )
            await secured_send({"type": "http.response.body", "body": payload})

        path = str(scope.get("path", ""))
        root = str(scope.get("root_path", ""))
        if root and (path == root or path.startswith(root + "/")):
            path = path[len(root) :] or "/"
        api = path == "/api" or path.startswith("/api/")
        docs = self.enable_docs and path.rstrip("/") in {"/docs", "/openapi.json"}
        if api or docs:
            if not _headers(scope, b"authorization"):
                await reject(401, "authentication required")
                return
            client = scope.get("client")
            peer = client[0] if client else ""
            retry_after = self._auth_retry_after(peer)
            if retry_after:
                await reject(429, "too many authentication failures", retry_after=retry_after)
                return
            if not _authorized(scope, self.token):
                self.auth_failures[peer] = self.auth_failures.get(peer, 0) + 1
                await reject(401, "authentication required")
                return
        if (
            api
            and scope.get("method") not in {"GET", "HEAD", "OPTIONS"}
            and not _same_origin(scope)
        ):
            await reject(403, "origin rejected")
            return
        lengths = _headers(scope, b"content-length")
        if len(lengths) > 1 or lengths and not re.fullmatch(rb"[0-9]{1,20}", lengths[0]):
            await reject(422, "invalid content length")
            return
        if lengths and int(lengths[0]) > _MAX_BODY:
            await reject(413, "request body too large")
            return
        collected = bytearray()
        try:
            async with asyncio.timeout(10):
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    if message["type"] != "http.request":
                        await reject(422, "invalid request body")
                        return
                    chunk = message.get("body", b"")
                    if len(chunk) + len(collected) > _MAX_BODY:
                        await reject(413, "request body too large")
                        return
                    collected.extend(chunk)
                    if not message.get("more_body", False):
                        break
        except TimeoutError:
            await reject(422, "request body timeout")
            return
        if lengths and int(lengths[0]) != len(collected):
            await reject(422, "invalid content length")
            return
        delivered = False

        async def replay_receive() -> "Message":
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": bytes(collected), "more_body": False}
            return await receive()

        try:
            await self.app(scope, replay_receive, secured_send)
        except Exception:
            _LOG.warning("web request failed")
            if not started:
                await reject(500, "internal server error")
            elif not finished:
                try:
                    await secured_send(
                        {"type": "http.response.body", "body": b"", "more_body": False}
                    )
                except OSError:
                    return  # The peer already disconnected.


@lru_cache(maxsize=16)
def _profile_levels(
    profile: Literal["risky", "extended", "custom"], custom: tuple[int, ...]
) -> dict[tuple[int, PortProto], Level]:
    cfg = PortsConfig(profile=profile, custom=list(custom))
    return {
        (item.port, item.proto): cast(Level, item.severity.name.lower())
        for item in load_port_profile(cfg)
    }


def _port_response(
    row: Row, levels: dict[tuple[int, PortProto], Level], scrub: RedactionFilter
) -> PortResponse:
    port = PortResponse.model_validate(
        {
            **_scrub_row(row, scrub),
            "severity": levels.get((int(str(row["port"])), PortProto(str(row["proto"]))), "info"),
        }
    )
    return port


def _open_port(port: PortResponse) -> OpenPortResponse:
    return OpenPortResponse(
        port=port.port, proto=port.proto, service_hint=port.service_hint, severity=port.severity
    )


def _device_response(
    db: Database, row: Row, levels: dict[tuple[int, PortProto], Level], scrub: RedactionFilter
) -> DeviceResponse:
    ports = db.list_ports(mac=str(row["mac"]), open_only=True, limit=200).items
    return DeviceResponse.model_validate(
        {
            **_scrub_row(row, scrub),
            "open_ports": [_open_port(_port_response(p, levels, scrub)) for p in ports],
        }
    )


def _version() -> str:
    try:
        return version("netguard-lan")
    except PackageNotFoundError:
        return "0.1.0"


class APIData:
    """Each read/mutation owns a single SQLite context on its calling worker."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self.scrub = _redactor(config)

    def _levels(self) -> dict[tuple[int, PortProto], Level]:
        profile = self.config.ports
        return _profile_levels(profile.profile, tuple(profile.custom))

    def devices(
        self, *, limit: int, cursor: int | None, online: bool | None, trust: Trust | None, q: str
    ) -> PageResponse[DeviceResponse]:
        levels = self._levels()
        with database(self.config.database.path) as db:
            db.conn.execute("BEGIN")
            page = db.list_devices(limit=limit, cursor=cursor, online=online, trust=trust, q=q)
            return PageResponse[DeviceResponse](
                items=[_device_response(db, row, levels, self.scrub) for row in page.items],
                next_cursor=page.next_cursor,
            )

    def device(self, mac: str) -> DeviceDetail:
        mac = _mac(mac)
        levels = self._levels()
        with database(self.config.database.path) as db:
            db.conn.execute("BEGIN")
            item = db.get_device(mac)
            if item is None:
                raise APIError(404, "device not found")
            basic = _device_response(db, asdict(item), levels, self.scrub)
            ports = db.list_ports(mac=mac, limit=200).items
            history = db.list_history(mac, limit=200).items
            alerts = db.list_alerts(mac=mac, limit=200).items
            return DeviceDetail(
                **basic.model_dump(),
                ports=[_port_response(row, levels, self.scrub) for row in ports],
                ip_history=[HistoryResponse.model_validate(row) for row in history],
                recent_alerts=[
                    AlertResponse.model_validate(_scrub_row(row, self.scrub)) for row in alerts
                ],
            )

    def alerts(
        self,
        *,
        limit: int,
        cursor: int | None,
        since: datetime | None,
        severity: Level | None,
        acknowledged: bool | None,
    ) -> PageResponse[AlertResponse]:
        with database(self.config.database.path) as db:
            page = db.list_alerts(
                limit=limit,
                cursor=cursor,
                since=since,
                severity=Severity[severity.upper()] if severity else None,
                acknowledged=acknowledged,
            )
            return PageResponse[AlertResponse](
                items=[
                    AlertResponse.model_validate(_scrub_row(row, self.scrub)) for row in page.items
                ],
                next_cursor=page.next_cursor,
            )

    def ports(
        self, *, limit: int, cursor: int | None, opened: bool | None
    ) -> PageResponse[PortResponse]:
        levels = self._levels()
        with database(self.config.database.path) as db:
            page = db.list_ports(limit=limit, cursor=cursor, open_only=opened)
            return PageResponse[PortResponse](
                items=[_port_response(row, levels, self.scrub) for row in page.items],
                next_cursor=page.next_cursor,
            )

    def status(
        self, scan_in_progress: bool, live_gateway: dict[str, object] | None
    ) -> StatusResponse:
        with database(self.config.database.path) as db:
            db.conn.execute("BEGIN")
            counts = db.conn.execute(
                "SELECT count(*), coalesce(sum(online),0) FROM devices"
            ).fetchone()
            unacked = db.conn.execute(
                "SELECT count(*) FROM alerts WHERE acknowledged=0"
            ).fetchone()[0]

            def last_scan(kind: str) -> datetime | None:
                row = db.conn.execute(
                    "SELECT finished_at FROM scans WHERE kind=? AND error IS NULL ORDER BY id DESC LIMIT 1",
                    (kind,),
                ).fetchone()
                return datetime.fromisoformat(row[0]) if row else None

            raw = db.get_meta("gateway_baseline")
            gateway = GatewayResponse(ip=None, mac=None, status="unknown")
            if raw:
                baseline = json.loads(raw)
                claims = {
                    row[0]
                    for row in db.conn.execute(
                        "SELECT mac FROM devices WHERE last_ip=? AND online=1 AND missed_scans=0",
                        (baseline["ip"],),
                    )
                }
                status: Literal["ok", "suspect", "unknown"] = "unknown"
                if claims:
                    status = "ok" if claims == {baseline["mac"]} else "suspect"
                gateway = GatewayResponse(ip=baseline["ip"], mac=baseline["mac"], status=status)
            if live_gateway is not None and live_gateway.get("mac") == gateway.mac:
                gateway = GatewayResponse.model_validate(live_gateway)
            return StatusResponse(
                version=_version(),
                last_scan_at=last_scan("arp"),
                last_port_scan_at=last_scan("ports"),
                scan_in_progress=scan_in_progress,
                baseline_complete=db.get_meta("baseline_complete") == "true",
                devices_total=int(counts[0]),
                devices_online=int(counts[1]),
                alerts_unacked=int(unacked),
                gateway=gateway,
            )

    def trust(self, mac: str, trust: Trust) -> None:
        mac = _mac(mac)
        with database(self.config.database.path) as db:
            db.conn.execute("BEGIN IMMEDIATE")
            previous = db.get_device(mac)
            if previous is None:
                raise APIError(404, "device not found")
            db.upsert_device(replace(previous, trust=trust))
            db.audit(
                datetime.now(UTC), "web", "trust", mac, f"{previous.trust.value} -> {trust.value}"
            )

    def ack(self, alert_id: int) -> None:
        with database(self.config.database.path) as db:
            db.conn.execute("BEGIN IMMEDIATE")
            try:
                db.acknowledge(alert_id, "web", datetime.now(UTC))
            except KeyError:
                raise APIError(404, "alert not found") from None


def _mac(mac: str) -> str:
    try:
        return full_mac(mac)
    except ValueError:
        raise APIError(422, "invalid MAC address") from None


def _since(value: str | None) -> datetime | None:
    if value is None:
        return None
    try:
        stamp = datetime.fromisoformat(value)
        if stamp.tzinfo is not None:
            return stamp.astimezone(UTC)
    except (ValueError, OverflowError):
        raise APIError(422, "invalid timestamp") from None
    raise APIError(422, "timestamp must include a timezone")


class StreamLease:
    def __init__(
        self,
        pool: "StreamPool",
        context: AbstractContextManager[asyncio.Queue[Event]],
        queue: asyncio.Queue[Event],
    ) -> None:
        self.pool = pool
        self.context = context
        self.queue = queue
        self.closed = False

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            self.context.__exit__(None, None, None)
            self.pool.clients -= 1


class StreamPool:
    """Reserve a slot before sending SSE headers; release on normal exit or disconnect."""

    def __init__(self, bus: EventBus, max_clients: int = 32) -> None:
        if not 1 <= max_clients <= 128:
            raise ValueError("invalid SSE client cap")
        self.bus = bus
        self.max_clients = max_clients
        self.clients = 0

    def open(self, after_id: int | None) -> StreamLease:
        if self.clients >= self.max_clients:
            raise APIError(429, "too many event clients")
        context = self.bus.subscribe(after_id)
        try:
            queue = context.__enter__()
        except NetguardError:
            raise APIError(429, "too many event clients") from None
        self.clients += 1
        return StreamLease(self, context, queue)


def _last_event_id(values: list[str]) -> int | None:
    if not values:
        return None
    if len(values) != 1 or not re.fullmatch(r"[0-9]{1,19}", values[0]):
        raise APIError(422, "invalid Last-Event-ID")
    after_id = int(values[0])
    if after_id > _MAX_ID:
        raise APIError(422, "invalid Last-Event-ID")
    return after_id


async def event_stream(
    lease: StreamLease, scrub: RedactionFilter, heartbeat: float = _HEARTBEAT
) -> AsyncIterator[bytes]:
    try:
        while True:
            try:
                event = await asyncio.wait_for(lease.queue.get(), timeout=heartbeat)
            except TimeoutError:
                yield b": heartbeat\n\n"
                continue
            lease.queue.task_done()
            if event.name not in _EVENTS:
                continue
            try:
                data = _json_bytes(_scrub_data(json.loads(event.data), scrub))
            except (ValueError, TypeError, RecursionError):
                _LOG.warning("invalid event discarded")
                continue
            yield f"id: {event.id}\nevent: {event.name}\ndata: ".encode("ascii") + data + b"\n\n"
    finally:
        lease.close()


def create_app(
    config: Config,
    *,
    engine: Engine | None = None,
    events: EventBus | None = None,
    max_sse_clients: int = 32,
    heartbeat_seconds: float = _HEARTBEAT,
) -> "FastAPI":
    """Create the optional runtime, sharing the engine's event bus when supplied."""
    token = _check_binding(config)
    if heartbeat_seconds <= 0:
        raise ValueError("heartbeat interval must be positive")
    from fastapi import FastAPI, Path, Query, Request
    from fastapi.exceptions import RequestValidationError
    from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
    from starlette.exceptions import HTTPException as StarletteHTTPException

    class SafeJSONResponse(JSONResponse):
        def render(self, content: object) -> bytes:
            return _json_bytes(content)

    class EventResponse(StreamingResponse):
        def __init__(self, lease: StreamLease) -> None:
            self.lease = lease
            super().__init__(
                event_stream(lease, _redactor(config), heartbeat_seconds),
                media_type="text/event-stream",
                headers={"X-Accel-Buffering": "no"},
            )

        async def __call__(self, scope: "Scope", receive: "Receive", send: "Send") -> None:
            try:
                await super().__call__(scope, receive, send)
            finally:
                self.lease.close()

    if events is not None and engine is not None and events is not engine.events:
        raise ValueError("SSE bus must be the engine's bus")
    bus = engine.events if engine is not None else (events if events is not None else EventBus())
    pool = StreamPool(bus, max_sse_clients)
    app = FastAPI(
        title="netguard-lan",
        version=_version(),
        docs_url=None,
        redoc_url=None,
        swagger_ui_oauth2_redirect_url=None,
        openapi_url="/openapi.json" if config.web.enable_docs else None,
        default_response_class=SafeJSONResponse,
        redirect_slashes=False,
    )
    app.add_middleware(SecurityMiddleware, token=token, enable_docs=config.web.enable_docs)
    app.state.events = bus
    app.state.sse_pool = pool

    def data() -> APIData:
        return APIData(engine.config if engine is not None else config)

    @app.exception_handler(APIError)
    async def api_error(request: Request, exc: APIError) -> JSONResponse:
        return SafeJSONResponse({"detail": exc.detail}, status_code=exc.status)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        return SafeJSONResponse({"detail": "invalid request parameters or body"}, status_code=422)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        details = {404: "not found", 405: "method not allowed", 422: "invalid request"}
        return SafeJSONResponse(
            {"detail": details.get(exc.status_code, "request failed")},
            status_code=exc.status_code,
            headers=exc.headers,
        )

    @app.get("/healthz", include_in_schema=False)
    def health() -> dict[str, str]:
        return {"status": "ok"}

    template = files("netguard.web").joinpath("templates", "index.html").read_text(encoding="utf-8")

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def dashboard(request: Request) -> HTMLResponse:
        return HTMLResponse(template.replace("__CSP_NONCE__", request.state.csp_nonce))

    if config.web.enable_docs:

        @app.get("/docs", response_class=HTMLResponse, include_in_schema=False)
        def docs() -> HTMLResponse:
            # The default Swagger UI uses remote assets. Serve an offline schema only.
            schema = html.escape(json.dumps(app.openapi(), ensure_ascii=True, indent=2))
            return HTMLResponse(
                '<!doctype html><html lang="en"><meta charset="utf-8">'
                "<title>netguard API schema</title><h1>netguard API schema</h1>"
                f"<pre>{schema}</pre></html>"
            )

    def boolean(value: Literal["true", "false"] | None) -> bool | None:
        return None if value is None else value == "true"

    @app.get("/api/status", response_model=StatusResponse)
    async def status() -> StatusResponse:
        scanning = engine is not None and engine.scan_in_progress is not None
        live = (
            dict(engine.gateway) if engine is not None and engine.last_scan_at is not None else None
        )
        return await asyncio.to_thread(data().status, scanning, live)

    @app.get("/api/devices", response_model=PageResponse[DeviceResponse])
    def devices(
        online: BoolQuery | None = None,
        trust: Trust | None = None,
        q: Annotated[str, Query(max_length=256)] = "",
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        cursor: Annotated[int | None, Query(ge=1, le=_MAX_ID)] = None,
    ) -> PageResponse[DeviceResponse]:
        return data().devices(limit=limit, cursor=cursor, online=boolean(online), trust=trust, q=q)

    @app.get("/api/devices/{mac}", response_model=DeviceDetail)
    def device(mac: str) -> DeviceDetail:
        return data().device(mac)

    @app.get("/api/alerts", response_model=PageResponse[AlertResponse])
    def alerts(
        since: str | None = None,
        severity: Level | None = None,
        acknowledged: BoolQuery | None = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        cursor: Annotated[int | None, Query(ge=1, le=_MAX_ID)] = None,
    ) -> PageResponse[AlertResponse]:
        return data().alerts(
            limit=limit,
            cursor=cursor,
            since=_since(since),
            severity=severity,
            acknowledged=boolean(acknowledged),
        )

    @app.get("/api/ports", response_model=PageResponse[PortResponse])
    def ports(
        open: BoolQuery | None = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        cursor: Annotated[int | None, Query(ge=1, le=_MAX_ID)] = None,
    ) -> PageResponse[PortResponse]:
        return data().ports(limit=limit, cursor=cursor, opened=boolean(open))

    @app.post("/api/devices/{mac}/trust", status_code=204, response_class=Response)
    def change_trust(mac: str, body: TrustChange) -> Response:
        data().trust(mac, body.trust)
        return Response(status_code=204)

    @app.post("/api/alerts/{id}/ack", status_code=204, response_class=Response)
    async def acknowledge(id: Annotated[int, Path(ge=1, le=_MAX_ID)], request: Request) -> Response:
        if await request.body():
            raise APIError(422, "acknowledgement does not accept a body")
        await asyncio.to_thread(data().ack, id)
        return Response(status_code=204)

    @app.get("/api/events", response_class=StreamingResponse)
    async def stream(request: Request) -> StreamingResponse:
        after_id = _last_event_id(request.headers.getlist("last-event-id"))
        return EventResponse(pool.open(after_id))

    return app
