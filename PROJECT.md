# netguard-lan — Master Project File

> One file that drives the whole build. The human starts the agent with **Phase 0** on the strongest model, then switches to the cheaper model and runs **one task per message** (T1 → T11).

---

## 0. HOW TO USE THIS FILE

### 0.1 Execution plan (who runs what)

| Part | Model | Effort | Scope |
|---|---|---|---|
| **Phase 0 — Foundation** | **6.4 Astra** | **high** | Repo, tooling, contracts, config, models, DB, logging, test infra, CI, API contract |
| **T1 – T11** | **6.2 Sol** | **medium** | One task per message, in order |

Human prompts (copy as-is):

- Phase 0 (Astra, high): `Read PROJECT.md completely. Execute Phase 0 only (section 3). Stop when its acceptance checklist passes.`
- Each later task (Sol, medium): `Read PROJECT.md section 0.2 and section 4 → T<N> only. Execute T<N>. Stop when its acceptance checklist passes.`

### 0.2 Agent operating rules (apply to EVERY phase/task)

1. Work autonomously. Do NOT ask questions. Where this file is silent, choose the most secure and simplest option and record it in `README.md` → "Assumptions".
2. **Scope discipline:** do only the task you were given. Do not start the next task.
3. **Token discipline:** locate sections with `grep -n "^## \|^### " PROJECT.md` and read only what the task names. Do not cat large files, do not re-read the whole repo, run checks scoped to touched modules first, full suite at the end.
4. **Contracts are frozen after Phase 0:** `models.py`, `docs/API.md`, the `evaluate()` signature, the `Scanner`/`Notifier` protocols, the DB schema. If a change is truly unavoidable, make the smallest change, add a "Decision" entry in `PROGRESS.md`, and update every affected test/doc.
5. No TODO stubs, fake implementations, dead code, or `pass` bodies in delivered code. Optional features are implemented fully or omitted and documented.
6. Everything must be testable **without root and without a real network** (`DemoScanner`, mocked sockets, `httpx.MockTransport`, temp DB).
7. After every task: `ruff check .`, `ruff format --check .`, `mypy --strict src/netguard`, `pytest` (scoped, then full) must be green. Then commit (`<task-id>: <summary>`), append an entry to `PROGRESS.md`, and **stop**.
8. If checks cannot be made green after two honest attempts, stop and write the blocker and what you tried in `PROGRESS.md` (do not hack tests to pass).
9. Never use `shell=True`, `eval`, `exec`, `pickle`. Subprocess args are validated lists. Parameterized SQL only.
10. Every network-derived string (hostname, banner, vendor, mDNS name) is hostile: sanitize on ingestion AND escape on output.

### 0.3 `PROGRESS.md` entry format

```
## <task-id> — <title> — <date>
Status: done | blocked
Model/effort: <as run>
Done: <bullets>
Decisions: <bullets or none>
Checks: ruff ✔ mypy ✔ pytest ✔ (N tests, coverage X%)
Next: <next task id>
```

---

## 1. PROJECT OVERVIEW

**netguard-lan** is a production-quality, **defensive** home-network monitor for Python 3.11+ (target: Linux such as Raspberry Pi/Ubuntu; macOS best-effort; Windows only in demo mode).

It discovers devices on the user's own LAN via ARP, fingerprints them (vendor OUI, hostname, randomized-MAC detection, device-type hints), scans a short list of risky ports on a schedule, detects anomalies (new device, newly opened risky port, IP conflict, gateway ARP spoofing, offline/online), stores history in SQLite, sends alerts (Console/Telegram/Discord), and offers:

- a CLI (`typer` + `rich`),
- a lightweight offline dark-mode web dashboard (FastAPI),
- a fast animated desktop GUI in **Rust (Tauri 2)** that is a client of the daemon.

**Architecture decision:** the daemon (scanning, rules, alerts) stays in Python because it is network-IO-bound. Only the GUI is Rust, because UI responsiveness is the part users feel. Do not rewrite the core in Rust.

```
            ┌──────────────── netguard daemon (Python, asyncio) ────────────────┐
 LAN ◄─ARP─►│ Scanner → Fingerprint → DB(SQLite) → Rules → Notifier(Console/TG/DC)│
            │                 ▲                                │                  │
            │                 └───────── Engine loop ──────────┘                  │
            │                         FastAPI: REST + SSE (127.0.0.1, bearer)     │
            └──────────────┬─────────────────────────────┬──────────────────────┘
                           │                             │
                   Web dashboard (HTML)        Desktop GUI (Rust/Tauri 2)
```

**Non-goals (v1):** IPv6/NDP, packet-capture storage, intrusion prevention/blocking, exploitation, internet scanning, multi-subnet/VLAN.

**Safety guardrails (mandatory):**
- Refuse any subnet that is not RFC1918 (10/8, 172.16/12, 192.168/16) or link-local unless `--allow-public-range` AND `safety.i_own_this_network: true`.
- Refuse subnets larger than `safety.max_hosts` (default 1024, i.e. /22).
- Port scans only target hosts discovered via ARP on the local subnet — never arbitrary IPs.
- Rate-limit all probes. No exploit, brute-force, or credential-guessing code anywhere.

---

## 2. TECH STACK, LAYOUT, CONVENTIONS

### 2.1 Stack

- Python 3.11+, full type hints, `from __future__ import annotations`, `mypy --strict`, `ruff` (lint + format).
- Discovery: `scapy` (ARP) behind a `Scanner` protocol. Port scan: **native asyncio TCP connect scan** (no root, no nmap needed). Optional `nmap` backend via argument list only.
- DB: stdlib `sqlite3` only. CLI: `typer` + `rich`. Config: `pyyaml` + `pydantic` v2. Notifications: `httpx` (async). Web: `fastapi` + `uvicorn`, **zero CDN/external requests**.
- Optional extras (feature-detected, never required): `zeroconf` (mDNS), `defusedxml`.
- Scheduling: a single asyncio main loop. No APScheduler.
- GUI: Tauri 2 (Rust stable), Svelte 5 + Vite + TypeScript, bundled locally.
- Packaging: `pyproject.toml` (console script `netguard`; extras `[web]`, `[mdns]`, `[dev]`), pinned `requirements.txt` / `requirements-dev.txt`.

### 2.2 Repository layout (single `src/` layout — do not deviate)

```text
netguard-lan/
├── PROJECT.md   AGENTS.md   PROGRESS.md   README.md
├── pyproject.toml  requirements.txt  requirements-dev.txt  config.example.yaml
├── main.py                       # thin: from netguard.cli import app; app()
├── src/netguard/
│   ├── __init__.py  cli.py
│   ├── core/
│   │   ├── config.py  models.py  netinfo.py  scanner.py  fingerprint.py
│   │   ├── rules.py   notifier.py  engine.py  logging_setup.py
│   ├── db/        database.py  migrations.py
│   ├── data/      oui.csv  ports.yaml        # package data (declare in pyproject)
│   └── web/       app.py  templates/index.html
├── tests/        conftest.py  test_*.py
├── docs/API.md                   # REST + SSE contract (written in Phase 0)
├── gui/                          # Tauri 2 project (T8–T9)
├── systemd/netguard.service
└── .github/workflows/ci.yml
```

Runtime state (DB, logs, lock file) is NOT inside the package: default `database.path: auto` → `$STATE_DIRECTORY` (systemd) else `~/.local/share/netguard/`.

### 2.3 Conventions

- All timestamps: **UTC ISO-8601 strings** in DB/API; `datetime` (tz-aware UTC) in code.
- MACs normalized to lowercase `aa:bb:cc:dd:ee:ff` at the boundary; everything internal uses the normalized form.
- Dataclasses are `frozen=True, slots=True` unless mutation is required.
- Blocking work (scapy, DNS, sqlite) never runs on the event loop: use `run_in_executor`. One SQLite connection per thread/task, never shared.
- Logging: structured, leveled, rotating file + console, secret-redaction filter. Never log tokens/webhook URLs.

---

## 3. PHASE 0 — FOUNDATION (6.4 Astra, high)

Goal: after Phase 0, the repo is a fully working, green, empty-but-correct skeleton with **all contracts frozen**, so cheaper-model tasks only fill in well-specified modules. Spend the thinking budget on contracts and correctness here.

### 3.1 Deliverables

**A. Repo & tooling**
- Full tree from 2.2 (empty modules only where later tasks own the content, each with a real module docstring stating its contract — no `pass` stubs in delivered code; unimplemented public functions are simply absent until their task).
- `pyproject.toml`: metadata, `src` layout, package-data for `data/*`, console script, ruff/mypy(strict)/pytest(asyncio_mode=auto, coverage) config, extras. Pinned `requirements*.txt`.
- `.gitignore`, `.editorconfig`, `LICENSE` (MIT), `.github/workflows/ci.yml` (ruff + mypy + pytest on 3.11 and 3.12; Rust job added later in T10).
- `AGENTS.md` (≤ 30 lines): the rules of 0.2 in compressed form + "read PROJECT.md section for your task only".
- `PROGRESS.md` initialized. `README.md` skeleton with an **Assumptions** section.

**B. Domain models — `core/models.py` (frozen contract)**
- Enums: `Severity(IntEnum)` INFO=0, LOW, MEDIUM, HIGH, CRITICAL; `Trust(StrEnum)` unknown/trusted/ignored/blocked_watch; `AlertType(StrEnum)` NEW_DEVICE, RANDOMIZED_MAC_DEVICE, NEW_OPEN_PORT, PORT_CLOSED, DEVICE_OFFLINE, DEVICE_BACK_ONLINE, IP_CHANGED, IP_CONFLICT, ARP_SPOOF_SUSPECTED, MAC_CLAIMS_MULTIPLE_IPS; `PortProto`, `PortStateKind`.
- Dataclasses: `Host(ip, mac, seen_at)`, `Device`, `PortState`, `Alert(type, severity, title, message, device_mac, dedup_key, created_at, meta)`, `ScanResult`, `Observation` (hosts seen this scan, open ports per host if a port scan ran, timestamp, gateway ip), `KnownState` (devices, port states, ip history heads, gateway baseline, baseline_complete flag), `StateDelta` (device upserts, missed_scans changes, ip history changes, port state changes, gateway baseline change), `RuleResult(alerts, delta)`.
- Exceptions: `NetguardError`, `InsufficientPrivileges`, `UnsafeNetworkError`, `ConfigError`.
- `MacAddress` helpers: `normalize_mac(str) -> str` (accepts `aa:bb:cc`, `AA-BB-CC`, `aabbcc…`; raises on invalid).

**C. Protocol contracts (declared in their modules, implemented in tasks)**
- `class Scanner(Protocol): async def discover(self) -> list[Host]`
- `class Notifier(Protocol): name: str; async def send(self, alert: Alert) -> DeliveryResult`
- Rules entry point (declared in `rules.py` docstring + type alias, implemented in T3):
  `evaluate(known: KnownState, obs: Observation, cfg: RulesConfig, now: datetime) -> RuleResult` — **pure, no I/O**.

**D. Config — `core/config.py` + `config.example.yaml`** (full detail in 5.1)
- Pydantic v2 models, strict validation, errors show the YAML path of the bad field, `${ENV_VAR}` interpolation, warn on world-readable config containing secrets, subnet safety validation hook (calls into `netinfo` in T2; in Phase 0 implement the pure validation function `validate_subnet_safety(subnet, allow_public, owns, max_hosts)` here with tests).
- `database.path: auto` resolution.

**E. Database — `db/` (complete, not a stub)** (schema in 5.2)
- `migrations.py` with `PRAGMA user_version` ordered migrations, idempotent.
- `database.py`: connection context manager (WAL, foreign_keys, busy_timeout, 0600 file / 0700 dir), typed CRUD for every table, `load_known_state() -> KnownState`, `apply_delta(StateDelta)`, audit-log helper, retention pruning, pagination helpers (cursor-based, hard max limit), JSON-friendly row mappers.
- Tests: migrations from empty, idempotency, constraints (CHECKs/UNIQUE/FK), pruning, pagination, concurrent access from threads.

**F. Logging — `core/logging_setup.py`**: rotating file + console, redaction filter (tokens, webhook URLs, bearer values) with tests.

**G. API contract — `docs/API.md`** (frozen, section 5.8 has the shapes). Used later by T7 (server) and T8/T9 (GUI).

**H. Test infrastructure — `tests/conftest.py`**: temp-DB fixture, frozen-clock fixture, factory helpers (`make_device`, `make_host`, `make_observation`), `httpx.MockTransport` helper. Plus `test_config.py`, `test_database.py`, `test_logging.py`, `test_models.py`.

**I. `netguard doctor` skeleton and `netguard config show` (secrets masked)** in `cli.py`, with `CliRunner` tests. (Other commands come in T6.)

### 3.2 Phase 0 acceptance checklist

- [ ] Tree matches 2.2; `pip install -e .[dev]` works; `netguard --help`, `python main.py --help` both work.
- [ ] `ruff check .`, `ruff format --check .`, `mypy --strict src/netguard`, `pytest` all green; coverage ≥ 90% on what exists.
- [ ] `models.py`, `docs/API.md`, config schema, DB schema, protocols are written, documented, and tested.
- [ ] `PROGRESS.md` has a Phase 0 entry that ends with: **"Next: T1. Switch to 6.2 Sol (medium)."**
- [ ] Committed (`phase0: foundation`). Then STOP.

---

## 4. TASKS (6.2 Sol, medium — one task per message)

Common acceptance for every task: rules 0.2 #7 (ruff, format, mypy strict, pytest, commit, PROGRESS entry, stop).

### T1 — Fingerprinting
**Read:** 0.2, section 5.3, 6.
**Build:** `core/fingerprint.py`, `data/oui.csv`, `tests/test_fingerprint.py`.
- OUI lookup from bundled CSV loaded into a dict at startup; normalization for all MAC formats; unknown vendor → `None`.
- Bundle a real, reliably-written subset of IEEE MA-L entries (~300 common vendors). `netguard oui-update` (wired in T6) downloads the full list; the function lives here: timeout, size cap, atomic replace, sanity validation. Runtime never needs the network.
- Randomized MAC: locally-administered bit (`first_octet & 0b10`); multicast bit (`& 0b01`) → invalid source MAC, ignored; returns structured `RandomizedMacResult(is_randomized, reason)`.
- Hostname: reverse DNS with strict per-lookup timeout (executor + `asyncio.wait_for`), optional mDNS (`zeroconf`, feature-detected), optional NetBIOS; TTL cache with size cap; sanitize (strip control chars, truncate 253, charset validation).
- Device-type hint (labelled "guess"): camera (RTSP + vendor list), printer (9100/631), router (gateway IP), etc.
**Tests:** randomized/non-randomized, all MAC formats, multicast edge, invalid input, unknown vendor, hostname sanitizing incl. `<img src=x onerror=alert(1)>` and `@everyone`, cache TTL/size cap, timeout behavior.

### T2 — Scanners and safety guard
**Read:** 0.2, section 1 (guardrails), 5.4, 6.
**Build:** `core/netinfo.py`, `core/scanner.py`, `data/ports.yaml`, `tests/test_scanner.py`.
- `netinfo`: interface/subnet/gateway autodetect; safety guard raising `UnsafeNetworkError`.
- `ScapyArpScanner`: broadcast `Ether/ARP` via `srp`, N rounds merged, in executor; missing privileges → `InsufficientPrivileges` with actionable `setcap`/sudo message.
- `ArpTableScanner`: unprivileged fallback (concurrent touch sweep, then `ip neigh` via list args or `/proc/net/arp`); marked less reliable.
- `NmapScanner` (optional): `nmap -sn -PR <subnet> -oX -`, validated args, safe XML parsing.
- `DemoScanner`: deterministic scripted scenarios — stable devices, new device appears, randomized-MAC phone, device opens Telnet, gateway MAC flip — driven by a scan counter.
- Backend `auto` order: Scapy → ArpTable → error with guidance.
- `PortScanner`: asyncio connect scan with semaphore + token-bucket limiter, per-connection timeout, optional banner grab (≤128 bytes, 1s, `errors="replace"`, control chars stripped). Profiles/severity loaded from `data/ports.yaml` (editable data, no if-chains), see 5.4. Only scans discovered hosts (including the gateway).
**Tests:** mocked sockets/subprocess only; DemoScanner scenarios; safety guard cases; rate limiter; banner sanitizing; privilege-error path.

### T3 — Rules engine
**Read:** 0.2, section 5.5, models in `core/models.py`.
**Build:** `core/rules.py`, `tests/test_rules.py` (+ README rule table content in a docs comment block to be moved in T10).
- Implement `evaluate()` as **pure functions**, covering every rule in 5.5, baseline learning suppression, dedup keys, cooldown awareness via `dedup_key`, severity escalation for untrusted devices.
- Think hard about false positives and record each rule's false-positive sources.
**Tests (all required):** new device; baseline suppression; randomized-MAC handling and hostname correlation; new open port + escalation; unchanged state → no alerts; offline/online hysteresis; IP changed; IP conflict; gateway MAC change → critical; multiple MACs for gateway IP → critical; multi-IP claim with exclusions; router replacement via baseline reset; dedup/cooldown.
**Note:** if tests cannot be made green after two attempts, stop and report (do not weaken tests).

### T4 — Notifier
**Read:** 0.2, section 5.6, 6.
**Build:** `core/notifier.py`, `tests/test_notifier.py`.
- Console (rich, severity colors, `rich.markup.escape`), Telegram (`parse_mode=HTML`, HTML-escaped, never log URL), Discord (`allowed_mentions: {"parse": []}`).
- Shared `httpx.AsyncClient`, timeouts, retry with exponential backoff + jitter (max 3), honor 429 `Retry-After`. A failing channel never crashes the loop or blocks other channels.
- Truncation (Telegram 4096, Discord 2000), severity filter, quiet hours, cooldown, digest batching, `send_test()` used by `netguard test-notify`.
**Tests:** `httpx.MockTransport` for retry/backoff, 429, escaping (`@everyone`, HTML), secret redaction, channel isolation, quiet hours, digest.

### T5 — Engine
**Read:** 0.2, section 5.7.
**Build:** `core/engine.py`, `tests/test_engine.py`.
- Loop: scheduled ARP scan → fingerprint (concurrent, timeouts) → persist → rules → notify; separate port-scan schedule.
- Graceful shutdown on SIGINT/SIGTERM (finish in-flight scan, flush, close DB), `flock` single-instance lock, schedule jitter, per-cycle exception isolation with exponential backoff, `time.monotonic()` timing, SIGHUP config reload, audit-log daemon start/stop, daily retention pruning, publishes events to an in-process bus consumed by the SSE endpoint (T7).
**Tests:** end-to-end with `DemoScanner` + temp DB + mocked notifier: baseline period silent, then scripted events produce **exactly** the expected alerts; shutdown; single-instance lock; failure backoff.

### T6 — CLI
**Read:** 0.2, section 5.8.
**Build:** complete `cli.py`, `tests/test_cli.py`.
- All commands in 5.8 with rich tables and badges (🟢 online / ⚪ offline, 🔶 randomized MAC, trust colors), `--json` on read commands, `--config PATH`, proper exit codes, `doctor` PASS/WARN/FAIL (non-zero on FAIL), `init` with autodetect, `demo` (no root), `gateway --reset-baseline` (audit-logged), `oui-update`, `prune`, `test-notify`, `export`.
- Reuse existing modules; do not rewrite them.
**Tests:** `CliRunner` for devices, device, alerts, approve/ignore/label, gateway reset, export, doctor.

### T7 — Web API, SSE and dashboard
**Read:** 0.2, section 5.9, 6, and `docs/API.md`.
**Build:** `web/app.py`, `web/templates/index.html`, `tests/test_web.py`.
- Endpoints per `docs/API.md`, Pydantic response models, cursor pagination with hard caps.
- Auth: bearer token with `secrets.compare_digest` on all `/api` routes; mutating routes also require same-origin check (`Origin` / `Sec-Fetch-Site`). Default bind `127.0.0.1`; **refuse to start on non-loopback without a token**. `/docs` and `/openapi.json` disabled unless `web.enable_docs`.
- Security headers: strict CSP, `X-Content-Type-Options`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`.
- SSE `GET /api/events`: bearer auth, heartbeat 15s, `Last-Event-ID` resume from a bounded ring buffer, bounded per-client queue (drop oldest), max-clients cap.
- Dashboard: single offline `index.html`, theme slate `#0f172a` / cards `#1e293b` / amber `#f59e0b`, responsive, accessible, device table (sort/filter/search), alert feed, device drawer, trust actions, auto-refresh with "last updated" and disconnect banner. **All dynamic data via `textContent`/DOM APIs, never `innerHTML`.**
**Tests:** auth required; CSRF/origin; XSS payload `<img src=x onerror=alert(1)>` never rendered raw; pagination caps; refuse non-loopback without token; SSE auth, heartbeat, resume, client cap.

### T8 — GUI foundation (Rust / Tauri 2)
**Read:** 0.2, section 6 (GUI spec), `docs/API.md`.
**Build:** `gui/` project; **no visual polish yet**.
- Tauri 2 + Svelte 5 + Vite + TS, all assets local, strict CSP, no remote requests.
- Rust side: settings (daemon URL default `http://127.0.0.1:8080`), token in OS keyring (never in plain files/logs), `reqwest` (rustls) client, one SSE task with exponential-backoff reconnect + jitter and snapshot-on-connect, in-memory cache, typed `invoke` commands with input validation, no `unwrap` on network data, tray with alert-count badge, native notifications for high/critical only.
- Frontend: app shell, typed stores, plain unstyled Overview + Devices list wired to live data, disconnected state.
**Tests:** `cargo test` (SSE parser, reconnect logic against a mock server, command validation), `vitest` for stores/formatters. `cargo clippy -- -D warnings`, `npm run check` green.

### T9 — GUI views, animations, performance
**Read:** 0.2, section 6 (GUI spec).
**Build:** all views on top of T8 stores.
- Views: Overview (status bar, animated gateway-integrity shield, live counters), Devices (virtualized table, sort/filter/search, badges), Device drawer (ports, IP history, alerts, trust actions), Alerts feed, Settings, disconnected banner (non-blocking, auto-retry, stale data marked).
- Animations (transform/opacity only, 150–300 ms, ease-out): row enter/leave, pulse ring on new device, alert slide-in with severity glow, number tweening, skeleton loaders, drawer and view transitions, optional radar sweep during an active scan. Honor `prefers-reduced-motion`.
- Theme: slate/amber as in T7; accessible contrast and focus rings. Render all dynamic data via text bindings only (no `{@html}`).
- Measure and fix against budgets: cold start < 1 s, idle CPU < 2%, RAM < 150 MB, 60 fps with 500 simulated devices. Record the measured numbers in `PROGRESS.md`.
**Tests:** vitest for formatters/stores/virtualization math; clippy, svelte-check green.

### T10 — Packaging, systemd, README, CI
**Read:** 0.2, sections 7, 8.
**Build:** `systemd/netguard.service`, full `README.md`, CI Rust jobs, `pip-audit`/`cargo audit` instructions.
- systemd per section 7. README per section 8 including the GUI section (install, SSH-tunnel usage for a remote Pi, measured performance numbers from `PROGRESS.md`) and the Assumptions list.
- CI: add Rust job (`cargo fmt --check`, `clippy -D warnings`, `cargo test`, `cargo audit`) and frontend job (`npm ci`, `npm run check`, `vitest`).

### T11 — Final audit
**Read:** 0.2, sections 6, 9.
**Do:**
- Run the full suite + `pip-audit` + `cargo audit` + a `netguard demo` smoke run + GUI against the demo daemon.
- Verify Section 9 (Definition of Done) item by item and the security checklist in 5.10.
- Fix every gap found; list anything intentionally omitted in README → Assumptions; commit `t11: final audit`.

---

## 5. DETAILED SPECIFICATIONS (reference sections — read only what your task names)

### 5.1 Configuration (`config.example.yaml`)

```yaml
network:
  interface: auto            # or "eth0"
  subnet: auto               # or "192.168.1.0/24"
  gateway_ip: auto
scan:
  arp_interval_seconds: 120  # min 30
  arp_rounds: 3              # retries per scan to cut false "offline"
  arp_timeout_seconds: 2
  offline_after_missed_scans: 3
  port_scan_interval_minutes: 60   # min 5
  port_scan_concurrency: 100
  port_connect_timeout_seconds: 1.0
  max_probes_per_second: 200
  backend: auto              # auto | scapy | arp_table | nmap | demo
ports:
  profile: risky             # risky | extended | custom
  custom: []
alerts:
  baseline_learning_minutes: 10   # first run: record everything, alert on nothing
  min_severity: low
  cooldown_minutes: 60
  quiet_hours: {enabled: false, start: "23:00", end: "07:00", min_severity: high}
  notify_on_device_offline: trusted_only   # none | trusted_only | all
  randomized_mac_new_device_severity: low
  gateway_multi_ip_exceptions: []          # MACs allowed to claim several IPs (APs, mesh nodes)
  channels:
    console: {enabled: true}
    telegram: {enabled: false, bot_token: "${TELEGRAM_BOT_TOKEN}", chat_id: "${TELEGRAM_CHAT_ID}"}
    discord:  {enabled: false, webhook_url: "${DISCORD_WEBHOOK_URL}"}
fingerprint:
  reverse_dns: true
  mdns: false
  netbios: false
  dns_timeout_seconds: 1.0
database: {path: auto}
retention: {alerts_days: 90, ip_history_days: 180, scans_days: 30}
logging: {level: INFO, file: auto, max_bytes: 5000000, backups: 3}
web:
  enabled: false
  host: 127.0.0.1            # non-loopback REQUIRES auth_token
  port: 8080
  auth_token: "${NETGUARD_WEB_TOKEN}"
  enable_docs: false
safety: {i_own_this_network: false, max_hosts: 1024}
```

Rules: strict validation with YAML-path errors; `${ENV}` interpolation; enabled channel with a missing secret is a config error; warn if the file is world-readable and contains secrets (advice: `chmod 600`).

### 5.2 Data model (SQLite)

Per-connection: `PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;`. Timestamps are UTC ISO-8601 strings. Parameterized SQL only. Schema version via `PRAGMA user_version`.

- `devices(id PK, mac UNIQUE NOT NULL, vendor, hostname, label, trust TEXT CHECK IN ('unknown','trusted','ignored','blocked_watch'), is_randomized_mac INT, device_type_hint, first_seen, last_seen, last_ip, online INT, missed_scans INT, notes)`
- `ip_history(id, device_id FK, ip, first_seen, last_seen)`
- `port_states(id, device_id FK, port, proto, state CHECK IN ('open','closed'), service_hint, banner, first_seen, last_seen, UNIQUE(device_id, port, proto))`
- `scans(id, started_at, finished_at, kind CHECK IN ('arp','ports'), hosts_found, duration_ms, error)`
- `alerts(id, created_at, severity CHECK IN ('info','low','medium','high','critical'), type, device_id NULL FK, title, message, dedup_key, delivered_channels, acknowledged INT)`
- `audit_log(id, ts, actor, action, target, detail)` — every user action (approve, label, ignore, config reload, acknowledge, mutating API calls, baseline reset) and every daemon start/stop.
- `meta(key PK, value)` — gateway baseline (IP+MAC), `baseline_complete`, `baseline_started_at`.
- Indexes: `devices(mac)`, `devices(last_seen)`, `alerts(created_at)`, `alerts(dedup_key)`, `port_states(device_id)`.
- Retention: `alerts_days`, `ip_history_days`, `scans_days`; pruning runs daily and via `netguard prune`.
- DB file `0600`, data dir `0700`.

### 5.3 Fingerprinting rules

OUI normalization accepts `aa:bb:cc`, `AA-BB-CC`, `aabbcc`; randomized = locally-administered bit set; multicast source MAC = invalid; hostnames are untrusted (strip control chars, truncate 253, validate charset, escape on output); device-type hints are heuristics and labelled as guesses.

### 5.4 Port profiles (`data/ports.yaml`, editable data)

`risky`: 21 FTP, 22 SSH, 23 Telnet, 25 SMTP, 53 DNS, 80 HTTP, 110 POP3, 135 RPC, 139 NetBIOS, 143 IMAP, 445 SMB, 554 RTSP, 1883 MQTT, 2323 Telnet-alt, 3306 MySQL, 3389 RDP, 5432 Postgres, 5900 VNC, 6379 Redis, 8080 HTTP-alt, 8443 HTTPS-alt, 9100 JetDirect, 27017 MongoDB, 37215 and 52869 (common IoT-botnet targets). `extended` adds more; `custom` comes from config.

Severity map: Telnet/RDP/VNC/SMB/Redis/MongoDB → high; FTP/RTSP/MQTT → medium; SSH/HTTP(S) → low/info. Each entry: `port, proto, service, severity, note`.

### 5.5 Rules reference (pure functions)

1. `NEW_DEVICE`: MAC never seen → medium (low if randomized, per config); suppressed during baseline learning.
2. `RANDOMIZED_MAC_DEVICE`: info; correlate by hostname/mDNS with a known device to reduce "new device" noise when a phone rotates its private address.
3. `NEW_OPEN_PORT`: open now, not previously open (or first scan after baseline); severity from the port map, +1 level for untrusted devices.
4. `PORT_CLOSED`: info, optional.
5. `DEVICE_OFFLINE` / `DEVICE_BACK_ONLINE`: only after `offline_after_missed_scans`; honors `notify_on_device_offline`.
6. `IP_CHANGED` (info); `IP_CONFLICT`: one IP claimed by ≥ 2 MACs in the same scan → high.
7. Gateway ARP spoofing: trust-on-first-use baseline of gateway IP+MAC in `meta`; different MAC on gateway IP → `ARP_SPOOF_SUSPECTED` critical; multiple MACs answering for the gateway IP in one scan → critical; same MAC claiming gateway IP and other IPs → `MAC_CLAIMS_MULTIPLE_IPS` high (exclude gateway itself and configured exceptions); `netguard gateway --reset-baseline` accepts a new router (audit-logged); optional passive ARP sniff mode if scapy is available.
8. Every alert has a `dedup_key` (e.g. `NEW_OPEN_PORT:{mac}:{port}`) so repeats are suppressed within `cooldown_minutes` while state is still stored.

Each rule documents its false-positive sources in the README (T10).

### 5.6 Notifier rules

Escape untrusted content per channel; truncate to channel limits; redact tokens/webhook URLs in all logs and exceptions; failures are isolated per channel; retries with backoff + jitter; quiet hours, cooldown, severity filter, digest batching.

### 5.7 Engine rules

See T5. Skew-resistant timing with `time.monotonic()`; per-cycle exception isolation; SIGINT/SIGTERM graceful shutdown; SIGHUP reload; single-instance `flock`.

### 5.8 CLI and API contract

CLI:

```
netguard init                      # config with autodetected network
netguard doctor                    # python, deps, privileges/capabilities, interface, subnet, DB, DNS, notify → PASS/WARN/FAIL
netguard scan [--ports] [--json]
netguard run [--web]
netguard demo                      # DemoScanner, no root
netguard devices [--trust X] [--online] [--json]
netguard device <mac|ip>
netguard approve|ignore|label <mac> [name]   # audit-logged
netguard alerts [--since 24h] [--severity X] [--ack]
netguard ports [--open]
netguard gateway [--reset-baseline]
netguard export --format json|csv
netguard config show               # secrets masked
netguard oui-update | prune | test-notify
netguard web                       # dashboard only
```
Global `--config PATH`. `--json` on read commands. Non-zero exit on errors; `doctor` non-zero on FAIL.

API (`docs/API.md` must contain these shapes verbatim):

- `GET /healthz`, `GET /` (dashboard).
- `GET /api/status` → `{version, last_scan_at, last_port_scan_at, scan_in_progress, baseline_complete, devices_total, devices_online, alerts_unacked, gateway:{ip, mac, status:"ok"|"suspect"|"unknown"}}`
- `GET /api/devices?online=&trust=&q=&limit=&cursor=` → `{items:[Device], next_cursor}`
- `GET /api/devices/{mac}` → `Device` + `ports`, `ip_history`, `recent_alerts`
- `Device` = `{mac, vendor, hostname, label, trust, is_randomized_mac, device_type_hint, first_seen, last_seen, last_ip, online, open_ports:[{port, proto, service_hint, severity}]}`
- `GET /api/alerts?since=&severity=&acknowledged=&limit=&cursor=` → `{items:[Alert], next_cursor}`; `Alert` = `{id, created_at, severity, type, device_mac|null, title, message, acknowledged}`
- `GET /api/ports?open=&limit=&cursor=`
- `POST /api/devices/{mac}/trust` body `{trust}`; `POST /api/alerts/{id}/ack`
- `GET /api/events` (SSE): events `scan_started`, `scan_finished`, `device_online`, `device_offline`, `new_device`, `alert_created`, `gateway_status`; each with monotonic integer `id:` and JSON `data:`; heartbeat comment every 15 s.
- Hard caps: `limit` ≤ 200, request body ≤ 8 KB.

### 5.9 Web security

Bearer auth (constant-time compare), same-origin check on mutations, security headers + strict CSP (no inline script without nonce, no external origins), no `innerHTML` with untrusted data, docs disabled by default, refuse non-loopback bind without token.

### 5.10 Security checklist (verified in T11)

- [ ] No `shell=True`, `eval`, `exec`, `pickle`; all subprocess args are validated lists.
- [ ] All SQL parameterized; DB `0600`, data dir `0700`.
- [ ] No secrets in logs, CLI output, errors, or GUI storage (token only in OS keyring).
- [ ] Hostile hostnames/banners/vendors sanitized on ingestion and escaped on output (console, Telegram HTML, Discord mentions, web, GUI).
- [ ] Bounded resources: banner size, DNS cache, request bodies, API pagination, SSE clients/queues.
- [ ] Safety guardrails of section 1 enforced and tested.
- [ ] Dependencies pinned; `pip-audit` and `cargo audit` clean or documented.
- [ ] Dashboard and GUI make zero external requests.

---

## 6. DESKTOP GUI SPEC (Rust / Tauri 2) — referenced by T8 and T9

Goal: fast, animated, native-feeling desktop client. The GUI **never scans and never needs root**; it is a pure client of the daemon's REST + SSE API. The Python web dashboard remains as the headless/remote fallback.

- **Stack:** Tauri 2, Rust stable, `reqwest` (rustls), `tokio`, `serde`, `keyring`, `tauri-plugin-notification`; Svelte 5 + Vite + TypeScript; no CDN, no remote requests, strict CSP.
- **Connectivity:** daemon URL + token in Settings; snapshot on connect, then SSE with exponential backoff + jitter and `Last-Event-ID` resume; stale data clearly marked while disconnected. For a remote Pi use `ssh -L 8080:127.0.0.1:8080 <pi>` rather than exposing the port.
- **Views:** Overview (status bar, animated gateway-integrity shield, live counters), Devices (virtualized table, sort/filter/search, badges), Device drawer (ports, IP history, alerts, trust actions), Alerts feed, Settings.
- **System integration:** tray icon with alert-count badge; native notification for high/critical only; click opens the alert.
- **Animations:** GPU-friendly only (transform/opacity), 150–300 ms, ease-out: row enter/leave, pulse ring on new device, alert slide-in with severity glow, number tweening, skeleton loaders, smooth drawer and view transitions, optional radar sweep during scans. Always honor `prefers-reduced-motion`.
- **Theme:** slate `#0f172a` background, `#1e293b` cards, amber `#f59e0b` accent; system font stack; accessible contrast and visible focus rings.
- **XSS rule:** render all dynamic data through text bindings only; never `{@html}` or `innerHTML` with network-derived data.
- **Performance budgets (measure and report):** cold start < 1 s, idle CPU < 2%, RAM < 150 MB, 60 fps with 500 devices.
- **Quality gates:** `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`, `cargo audit`, `npm run check`, `vitest`.

---

## 7. SYSTEMD (`systemd/netguard.service`) — used by T10

Dedicated user `netguard`; `StateDirectory=netguard`, `ConfigurationDirectory=netguard`, `AmbientCapabilities=CAP_NET_RAW`, `CapabilityBoundingSet=CAP_NET_RAW`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_PACKET AF_UNIX`, `RestrictNamespaces=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`, `SystemCallFilter=@system-service`, `Restart=on-failure`, `RestartSec=10`, `EnvironmentFile=/etc/netguard/netguard.env`. Include install steps and a note to verify with `systemd-analyze security netguard`. Document the trade-off of running the web dashboard in the same privileged process and the safer pattern of running `netguard web` as a separate unprivileged service reading the same WAL DB.

## 8. README REQUIREMENTS — used by T10

Overview + architecture diagram; threat model and limitations (switch isolation, Wi-Fi client isolation, MAC spoofing, randomized MACs, ARP sees only the local L2 segment, TOFU baseline caveat); quickstart (venv → `netguard init` → `netguard doctor` → `netguard demo` → `netguard run`); Linux/Raspberry Pi/macOS notes; `CAP_NET_RAW` instructions (`setcap cap_net_raw+eip $(readlink -f $(which python3))` and the systemd ambient-capability alternative); Telegram (BotFather) and Discord webhook setup; rule reference table with false-positive notes; port-profile table; dashboard and GUI security notes; GUI install and SSH-tunnel usage with measured performance; systemd install; DB backup/restore; troubleshooting (no devices found, permission denied, Docker `--network host --cap-add NET_RAW`); legal/ethical notice (monitor only networks you own or are authorized to monitor); `pip-audit`/`cargo audit` instructions; **Assumptions** list.

## 9. DEFINITION OF DONE

- `ruff check`, `ruff format --check`, `mypy --strict`, `pytest` (coverage ≥ 85% on `core/` and `db/`), Rust gates, and frontend gates are all green.
- `netguard demo` shows the full alert story without root; the GUI connected to a demo daemon shows live devices, alerts and animations within the performance budgets.
- On a real LAN with the capability set: `netguard scan` lists devices with vendor and randomized-MAC flags; `netguard run` detects a new device, a newly opened port, and a simulated gateway MAC change.
- No secrets in logs; dashboard and GUI safe against hostile hostnames; non-loopback web bind refused without a token.
- No placeholders, dead code, or unimplemented stubs.
