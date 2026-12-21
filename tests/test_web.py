from __future__ import annotations

import asyncio
import json
from dataclasses import replace
from datetime import UTC, datetime
from importlib.resources import files
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase, TestCase
from unittest.mock import patch

from pydantic import SecretStr

from netguard.core.config import Config, DatabaseConfig, WebConfig
from netguard.core.engine import EventBus
from netguard.core.models import (
    Alert,
    AlertType,
    Device,
    Gateway,
    Host,
    NetguardError,
    PortProto,
    PortState,
    PortStateKind,
    ScanResult,
    Severity,
    StateDelta,
    Trust,
)
from netguard.db.database import database
from netguard.web.app import (
    APIData,
    APIError,
    SecurityMiddleware,
    StreamPool,
    _check_binding,
    _json_bytes,
    _last_event_id,
    _redactor,
    create_app,
    event_stream,
)

TOKEN = "api-test-secret-long-enough-for-api"
MAC = "00:11:22:33:44:55"
OTHER = "02:11:22:33:44:66"
IP = "192.168.50.2"
XSS = "<img src=x onerror=alert(1)>"
NOW = datetime(2026, 1, 15, tzinfo=UTC)


def config(path: Path, *, docs: bool = False) -> Config:
    return Config(
        database=DatabaseConfig(path=str(path)),
        web=WebConfig(auth_token=SecretStr(TOKEN), enable_docs=docs),
    )


def seed(cfg: Config) -> int:
    with database(cfg.database.path) as db:
        first = Device(MAC, NOW, NOW, IP, hostname=XSS, label="Workstation")
        second = replace(
            first,
            mac=OTHER,
            last_ip="192.168.50.3",
            trust=Trust.IGNORED,
            online=False,
            is_randomized_mac=True,
            hostname="sensor",
        )
        db.upsert_device(first)
        db.upsert_device(second)
        db.record_ip(Host(IP, MAC, NOW))
        db.upsert_port(
            PortState(MAC, 23, PortProto.TCP, PortStateKind.OPEN, NOW, NOW, "Telnet", XSS)
        )
        db.upsert_port(PortState(MAC, 22, PortProto.TCP, PortStateKind.CLOSED, NOW, NOW, "SSH"))
        db.apply_delta(StateDelta(gateway_baseline=Gateway(IP, MAC), baseline_complete=True))
        db.save_scan(ScanResult(NOW, NOW, "arp", 2, 10))
        return db.add_alert(
            Alert(AlertType.NEW_OPEN_PORT, Severity.HIGH, XSS, TOKEN, MAC, "port", NOW)
        )


class RepositoryTests(TestCase):
    def test_models_pagination_filters_and_mutations(self) -> None:
        with TemporaryDirectory() as tmp:
            cfg = config(Path(tmp) / "private" / "netguard.db")
            alert_id = seed(cfg)
            api = APIData(cfg)
            first = api.devices(limit=1, cursor=None, online=None, trust=None, q="")
            self.assertEqual(first.items[0].mac, OTHER)
            second = api.devices(limit=1, cursor=first.next_cursor, online=None, trust=None, q="")
            self.assertEqual(second.items[0].mac, MAC)
            self.assertIsNone(second.next_cursor)
            filtered = api.devices(
                limit=200, cursor=None, online=True, trust=Trust.UNKNOWN, q="work"
            )
            self.assertEqual([item.mac for item in filtered.items], [MAC])
            detail = api.device(MAC)
            self.assertEqual(detail.hostname, XSS)
            self.assertEqual(len(detail.open_ports), 1)
            self.assertEqual(detail.open_ports[0].severity, "high")
            self.assertEqual(len(detail.ports), 2)
            self.assertEqual(len(detail.ip_history), 1)
            self.assertNotIn(TOKEN, detail.recent_alerts[0].message)
            encoded = _json_bytes(detail.model_dump(mode="json"))
            self.assertNotIn(b"<img", encoded)
            self.assertEqual(json.loads(encoded)["hostname"], XSS)
            state = api.status(False, None)
            self.assertEqual(
                (state.devices_total, state.devices_online, state.alerts_unacked), (2, 1, 1)
            )
            self.assertTrue(state.baseline_complete)
            self.assertEqual(state.gateway.status, "ok")
            self.assertEqual(state.last_scan_at, NOW)
            api.trust(MAC, Trust.TRUSTED)
            api.ack(alert_id)
            with database(cfg.database.path) as db:
                device = db.get_device(MAC)
                assert device is not None
                self.assertEqual(device.trust, Trust.TRUSTED)
                self.assertEqual(
                    [row["action"] for row in db.list_audit().items], ["acknowledge", "trust"]
                )
            self.assertEqual(api.status(False, None).alerts_unacked, 0)
            with self.assertRaises(APIError) as missing:
                api.device("00:00:00:00:00:00")
            self.assertEqual(missing.exception.status, 404)

    def test_blank_token_nonloopback_and_dashboard_static_safety(self) -> None:
        cfg = Config()
        invalid = cfg.model_copy(update={"web": cfg.web.model_copy(update={"host": "0.0.0.0"})})
        with self.assertRaises(NetguardError):
            _check_binding(invalid)
        for value in ("", "a" * 31):
            short = cfg.model_copy(
                update={"web": cfg.web.model_copy(update={"auth_token": SecretStr(value)})}
            )
            with self.assertRaisesRegex(NetguardError, "at least 32 characters"):
                _check_binding(short)
        valid = Config(web=WebConfig(auth_token=SecretStr("a" * 32)))
        self.assertEqual(_check_binding(valid), b"a" * 32)
        template = (
            files("netguard.web").joinpath("templates", "index.html").read_text(encoding="utf-8")
        )
        self.assertNotIn(XSS, template)
        self.assertNotIn("innerHTML", template)
        self.assertNotIn("localStorage", template)
        self.assertNotIn("sessionStorage", template)
        self.assertIn("textContent", template)
        self.assertIn('nonce="__CSP_NONCE__"', template)
        self.assertNotIn("https://", template)


def scope(
    path: str, *, method: str = "GET", headers: list[tuple[bytes, bytes]] | None = None
) -> dict:
    return {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [(b"host", b"127.0.0.1:8080"), *(headers or [])],
        "client": ("127.0.0.1", 12345),
        "server": ("127.0.0.1", 8080),
    }


AUTH = [(b"authorization", b"Bearer " + TOKEN.encode())]


class MiddlewareTests(IsolatedAsyncioTestCase):
    async def call(
        self,
        path: str = "/api/status",
        *,
        method: str = "GET",
        headers: list[tuple[bytes, bytes]] | None = None,
        chunks: tuple[bytes, ...] = (b"",),
        token: bytes = TOKEN.encode(),
    ) -> tuple[int, dict[bytes, bytes], bytes, bool]:
        received = False
        messages = []
        payloads = iter(chunks)

        async def downstream(s, receive, send):
            nonlocal received
            received = True
            body = await receive()
            self.assertEqual(body["body"], b"".join(chunks))
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"{}", "more_body": False})

        count = 0

        async def receive():
            nonlocal count
            chunk = next(payloads)
            count += 1
            return {"type": "http.request", "body": chunk, "more_body": count < len(chunks)}

        async def send(message):
            messages.append(message)

        middleware = SecurityMiddleware(downstream, token=token, enable_docs=False)
        await middleware(scope(path, method=method, headers=headers), receive, send)
        return messages[0]["status"], dict(messages[0]["headers"]), messages[1]["body"], received

    async def test_auth_applies_to_api_and_empty_token_fails_closed(self) -> None:
        for path in ("/api", "/api/status", "/api/events", "/api/not-found"):
            status, headers, _, reached = await self.call(path)
            self.assertEqual(status, 401)
            self.assertEqual(headers[b"www-authenticate"], b"Bearer")
            self.assertFalse(reached)
        self.assertEqual((await self.call(headers=AUTH))[0], 200)
        self.assertEqual((await self.call(headers=AUTH, token=b""))[0], 401)
        self.assertEqual((await self.call(headers=AUTH + AUTH))[0], 401)
        self.assertEqual((await self.call("/healthz"))[0], 200)

    async def test_origin_and_fetch_site(self) -> None:
        for headers in (
            [(b"origin", b"http://evil.invalid")],
            [(b"sec-fetch-site", b"cross-site")],
            [(b"origin", b"http://127.0.0.1:8080"), (b"sec-fetch-site", b"same-site")],
            [(b"origin", b"null")],
        ):
            status, _, _, reached = await self.call(method="POST", headers=AUTH + headers)
            self.assertEqual(status, 403)
            self.assertFalse(reached)
        self.assertEqual((await self.call(method="POST", headers=AUTH))[0], 200)
        self.assertEqual(
            (
                await self.call(
                    method="POST",
                    headers=AUTH
                    + [(b"origin", b"http://127.0.0.1:8080"), (b"sec-fetch-site", b"same-origin")],
                )
            )[0],
            200,
        )

    async def test_body_cap_actual_chunks_and_security_headers(self) -> None:
        for headers, chunks in (
            (AUTH + [(b"content-length", b"8193")], (b"",)),
            (AUTH, (b"x" * 4096, b"x" * 4097)),
        ):
            status, protected, _, reached = await self.call(
                method="POST", headers=headers, chunks=chunks
            )
            self.assertEqual(status, 413)
            self.assertFalse(reached)
            self.assertEqual(protected[b"x-content-type-options"], b"nosniff")
            self.assertEqual(protected[b"x-frame-options"], b"DENY")
            self.assertEqual(protected[b"referrer-policy"], b"no-referrer")
            self.assertIn(b"default-src 'none'", protected[b"content-security-policy"])
        self.assertEqual(
            (await self.call(method="POST", headers=AUTH, chunks=(b"x" * 8192,)))[0], 200
        )


class StreamTests(IsolatedAsyncioTestCase):
    async def test_resume_heartbeat_client_cap_and_queue_overflow(self) -> None:
        bus = EventBus(replay_size=5, queue_size=2)
        for index in range(4):
            bus.publish("alert_created", {"title": XSS, "message": TOKEN, "index": index})
        pool = StreamPool(bus, max_clients=1)
        lease = pool.open(after_id=1)
        scrub = _redactor(Config(web=WebConfig(auth_token=SecretStr(TOKEN))))
        stream = event_stream(lease, scrub, heartbeat=0.01)
        try:
            with self.assertRaises(APIError) as cap:
                pool.open(None)
            self.assertEqual(cap.exception.status, 429)
            first = await anext(stream)
            second = await anext(stream)
            self.assertTrue(first.startswith(b"id: 3\n"))
            self.assertTrue(second.startswith(b"id: 4\n"))
            self.assertNotIn(b"<img", first)
            self.assertNotIn(TOKEN.encode(), first)
            self.assertEqual(await anext(stream), b": heartbeat\n\n")
            bus.publish("scan_started", {"kind": "arp"})
            self.assertTrue((await anext(stream)).startswith(b"id: 5\n"))
        finally:
            await stream.aclose()
        self.assertEqual(pool.clients, 0)
        pool.open(None).close()
        for value in (["-1"], ["1", "2"], ["9223372036854775808"], ["bad"]):
            with self.assertRaises(APIError):
                _last_event_id(value)
        self.assertEqual(_last_event_id(["0"]), 0)


class HTTPTests(IsolatedAsyncioTestCase):
    async def test_failed_auth_is_throttled_by_peer_and_window(self) -> None:
        import httpx

        with TemporaryDirectory() as tmp:
            cfg = config(Path(tmp) / "private" / "netguard.db")
            app = create_app(cfg)
            url = "http://127.0.0.1:8080"
            with patch("netguard.web.app.time") as clock:
                clock.monotonic.return_value = 100.0
                async with (
                    httpx.AsyncClient(
                        transport=httpx.ASGITransport(app=app), base_url=url
                    ) as client,
                    httpx.AsyncClient(
                        transport=httpx.ASGITransport(app=app, client=("127.0.0.2", 9999)),
                        base_url=url,
                    ) as other,
                ):
                    invalid = {"Authorization": "Bearer wrong-token"}
                    for i in range(5):
                        response = await client.get(
                            "/api/status", headers=invalid | {"X-Forwarded-For": str(i)}
                        )
                        self.assertEqual(response.status_code, 401)
                    headers = {"Authorization": f"Bearer {TOKEN}"}
                    response = await client.get("/api/events", headers=headers)
                    self.assertEqual(response.status_code, 429)
                    self.assertEqual(response.headers["Retry-After"], "60")
                    self.assertNotIn(TOKEN, response.text)
                    self.assertEqual((await other.get("/api/status")).status_code, 401)
                    self.assertEqual(
                        (await other.get("/api/status", headers=headers)).status_code, 200
                    )
                    clock.monotonic.return_value = 160.0
                    self.assertEqual(
                        (await client.get("/api/status", headers=headers)).status_code, 200
                    )

    async def test_rest_contract_auth_csp_and_errors(self) -> None:
        import httpx

        with TemporaryDirectory() as tmp:
            cfg = config(Path(tmp) / "private" / "netguard.db")
            alert_id = seed(cfg)
            app = create_app(cfg)
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://127.0.0.1:8080"
            ) as client:
                self.assertEqual((await client.get("/healthz")).json(), {"status": "ok"})
                for path in (
                    "/api/status",
                    "/api/devices",
                    "/api/alerts",
                    "/api/events",
                    "/api/ports",
                ):
                    self.assertEqual((await client.get(path)).status_code, 401)
                self.assertEqual((await client.get("/docs")).status_code, 404)
                self.assertEqual((await client.get("/openapi.json")).status_code, 404)
                root = await client.get("/")
                self.assertEqual(root.status_code, 200)
                self.assertNotIn(TOKEN, root.text)
                self.assertNotIn(XSS, root.text)
                self.assertNotIn("innerHTML", root.text)
                nonce = root.text.split('nonce="', 1)[1].split('"', 1)[0]
                self.assertIn(f"'nonce-{nonce}'", root.headers["content-security-policy"])
                second_nonce = (await client.get("/")).text.split('nonce="', 1)[1].split('"', 1)[0]
                self.assertNotEqual(nonce, second_nonce)
                auth = {"Authorization": f"Bearer {TOKEN}"}
                status = (await client.get("/api/status", headers=auth)).json()
                self.assertEqual(status["devices_total"], 2)
                page = (await client.get("/api/devices?limit=1", headers=auth)).json()
                next_page = (
                    await client.get(f"/api/devices?cursor={page['next_cursor']}", headers=auth)
                ).json()
                self.assertEqual(next_page["items"][0]["mac"], MAC)
                detail = await client.get(f"/api/devices/{MAC}", headers=auth)
                self.assertEqual(detail.status_code, 200)
                self.assertEqual(detail.json()["hostname"], XSS)
                self.assertNotIn(XSS, detail.text)
                self.assertEqual(len(detail.json()["ports"]), 2)
                self.assertEqual(
                    len((await client.get("/api/ports?open=true", headers=auth)).json()["items"]), 1
                )
                self.assertEqual(
                    len(
                        (await client.get("/api/alerts?severity=high", headers=auth)).json()[
                            "items"
                        ]
                    ),
                    1,
                )
                for query in ("limit=201", "limit=0", "cursor=0", "online=yes", "trust=BAD"):
                    invalid = await client.get("/api/devices?" + query, headers=auth)
                    self.assertEqual(invalid.status_code, 422, invalid.text)
                    self.assertEqual(set(invalid.json()), {"detail"})
                self.assertEqual(
                    (await client.get("/api/devices/notamac", headers=auth)).status_code, 422
                )
                self.assertEqual(
                    (await client.get("/api/devices/00:00:00:00:00:00", headers=auth)).status_code,
                    404,
                )
                target = f"/api/devices/{MAC}/trust"
                self.assertEqual(
                    (
                        await client.post(
                            target,
                            json={"trust": "trusted"},
                            headers={**auth, "Origin": "http://evil.invalid"},
                        )
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    (
                        await client.post(
                            target, json={"trust": "trusted", "bad": TOKEN}, headers=auth
                        )
                    ).status_code,
                    422,
                )
                self.assertEqual(
                    (
                        await client.post(
                            target,
                            json={"trust": "trusted"},
                            headers={
                                **auth,
                                "Origin": "http://127.0.0.1:8080",
                                "Sec-Fetch-Site": "same-origin",
                            },
                        )
                    ).status_code,
                    204,
                )
                self.assertEqual(
                    (
                        await client.post(f"/api/alerts/{alert_id}/ack", content=b"x", headers=auth)
                    ).status_code,
                    422,
                )
                ack = await client.post(f"/api/alerts/{alert_id}/ack", headers=auth)
                self.assertEqual((ack.status_code, ack.content), (204, b""))
                self.assertEqual(
                    (await client.post(target, content=b"x" * 8193, headers=auth)).status_code, 413
                )
            with database(cfg.database.path) as db:
                item = db.get_device(MAC)
                assert item is not None
                self.assertEqual(item.trust, Trust.TRUSTED)
                self.assertEqual(
                    [row["action"] for row in db.list_audit().items], ["acknowledge", "trust"]
                )

    async def test_docs_opt_in_and_blank_token(self) -> None:
        import httpx

        with TemporaryDirectory() as tmp:
            cfg = config(Path(tmp) / "private" / "netguard.db", docs=True)
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=create_app(cfg)), base_url="http://127.0.0.1:8080"
            ) as client:
                self.assertEqual((await client.get("/docs")).status_code, 401)
                docs = await client.get("/docs", headers={"Authorization": f"Bearer {TOKEN}"})
                self.assertEqual(docs.status_code, 200)
                self.assertNotIn("cdn", docs.text.lower())
                self.assertEqual(
                    (
                        await client.get(
                            "/openapi.json", headers={"Authorization": f"Bearer {TOKEN}"}
                        )
                    ).status_code,
                    200,
                )
            invalid = cfg.model_copy(
                update={
                    "web": cfg.web.model_copy(
                        update={"host": "0.0.0.0", "auth_token": SecretStr("")}
                    )
                }
            )
            with self.assertRaises(NetguardError):
                create_app(invalid)

    async def test_sse_route_resume_heartbeat_and_client_cap(self) -> None:
        import httpx

        with TemporaryDirectory() as tmp:
            cfg = config(Path(tmp) / "private" / "netguard.db")
            bus = EventBus()
            bus.publish("scan_started", {"kind": "arp"})
            bus.publish("scan_finished", {"kind": "arp"})
            app = create_app(cfg, events=bus, max_sse_clients=1, heartbeat_seconds=0.01)
            messages = []
            release = asyncio.Event()
            heartbeat = asyncio.Event()
            first = True

            async def receive():
                nonlocal first
                if first:
                    first = False
                    return {"type": "http.request", "body": b"", "more_body": False}
                await release.wait()
                return {"type": "http.disconnect"}

            async def send(message):
                messages.append(message)
                if message.get("body") == b": heartbeat\n\n":
                    heartbeat.set()

            task = asyncio.create_task(
                app(scope("/api/events", headers=AUTH + [(b"last-event-id", b"1")]), receive, send)
            )
            try:
                await asyncio.wait_for(heartbeat.wait(), 2)
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8080"
                ) as client:
                    capped = await client.get(
                        "/api/events", headers={"Authorization": f"Bearer {TOKEN}"}
                    )
                    self.assertEqual(capped.status_code, 429)
            finally:
                release.set()
                await asyncio.wait_for(task, 2)
            self.assertEqual(messages[0]["status"], 200)
            self.assertIn(b"text/event-stream", dict(messages[0]["headers"])[b"content-type"])
            frames = b"".join(msg.get("body", b"") for msg in messages)
            self.assertIn(b"id: 2\n", frames)
            self.assertNotIn(b"id: 1\n", frames)
            self.assertIn(b": heartbeat\n\n", frames)
            self.assertEqual(app.state.sse_pool.clients, 0)
