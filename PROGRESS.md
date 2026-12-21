# Progress

## Phase 0 - Foundation - 2026-12-21

Status: blocked

Model/effort: GPT-6 Codex / effort setting unavailable

Done:

- Created the src layout, packaging, dependency pins, development settings, CI and project docs.
- Implemented domain and protocol contracts, strict configuration, subnet validation, SQLite
  migrations and storage, redacted logging, doctor and masked config display.
- Added the REST and SSE specification, offline fixtures and tests. No T1 work started.

Decisions:

- See README.md under Assumptions for paths, permissions, subnet counting and state semantics.
- Keep Phase 0 uncommitted until the acceptance checks pass.

Checks:

- Python 3.12.14 compiled the sources. The wheel built and contained the data files, template
  and console entry point. An editable install without dependencies succeeded using bundled
  setuptools and a workspace temporary directory.
- Offline unittest run with bundled Pydantic 2.14.3 and cached PyYAML 6.0.3: 22 passed,
  1 POSIX permissions test skipped on Windows. This did not test the pinned Pydantic version.
- Ruff lint/format, strict mypy and pytest unavailable. CLI tests and 90% coverage unverified.
  Both help commands failed on the missing Typer import.

Blocker and attempts:

1. The normal editable dev install could not resolve PyPI to fetch the build requirements.
2. An offline editable dev install using local build tools and cached wheels stopped at missing
   httpx 0.28.1. Typer, Rich, Scapy and the development tools are also absent.
   Resume Phase 0 with access to the pinned packages, run the scoped and full checks,
   and commit `phase0: foundation` only after acceptance. The next-task handoff applies
   only once those checks and the commit are complete.

Next: T1. Switch to 6.2 Sol (medium).


## T1 - Fingerprinting - 2026-12-21

Status: blocked

Model/effort: GPT-6.2 / effort setting unavailable

Done:

- Implemented startup OUI lookup, 290 bundled IEEE-derived MA-L prefix assignments,
  and explicit HTTPS full-registry refresh with size, timeout, schema, and count checks
  and atomic replacement.
- Added local/multicast MAC classification, sanitized DNS and vendor names, bounded
  TTL/LRU DNS cache, bounded concurrent resolver work, and labeled device type guesses.
- Added asynchronous Host-to-Device enrichment for the existing frozen contracts.
- Added 13 offline fingerprint tests, including hostile names, DNS cache and timeouts,
  download validation, atomic replacement, and group MAC rejection.

Decisions:

- No frozen contract changed. OUI data is kept in the package and refreshed into the
  state directory on explicit request. See README.md for provenance and integration.
- Optional mDNS and NetBIOS omitted, with warnings when requested. The OS resolver may
  continue in a worker after its caller times out, so the worker remains counted.

Checks: Ruff lint/format blocked; strict mypy blocked; pytest and coverage blocked.
Scoped unittest: 13 passed. Combined offline unittest: 35 passed, 1 POSIX-permissions
test skipped on Windows (36 total); CLI/pytest-only tests not run. Python 3.11 grammar
and git diff whitespace checks passed.

Blocker and attempts:

1. Normal editable dev install using the available build tools failed to resolve
   httpx==0.28.1 from the package index.
2. Offline editable dev install using cached wheels also failed at the missing
   httpx dependency. Ruff, mypy, pytest and coverage are unavailable.

The T1 acceptance checklist has not passed. No T1 commit created. Resume verification
once the pinned packages are available.

Next: T2 (only after T1 checks pass and the T1 commit is created).


## T2 - Scanners and safety guard - 2026-12-21

Status: blocked

Model/effort: GPT-6.2 / effort setting unavailable

Done:

- Implemented single-interface IPv4 autodetection, direct-LAN scope validation,
  gateway selection, and private/link-local, ownership and size guards.
- Implemented paced Scapy ARP rounds with privilege guidance, Linux ARP-table
  fallback and optional discovery-only Nmap with bounded, safe XML handling.
- Implemented deterministic six-stage DemoScanner with offline scripted ports.
- Added DiscoverySession and TCP PortScanner with latest-discovery target
  restriction, bounded asynchronous concurrency, token-bucket pacing, timeouts,
  optional sanitized 128-byte banners and data-driven port severities.
- Added 17 offline regression tests with mocked sockets, subprocesses and Scapy.

Decisions:

- Frozen Scanner protocol, models, configuration, API and schema unchanged.
- Reject overlapping interface scope and skip ambiguous IP/MAC assignments during
  port scans while retaining conflict evidence in discovery results.
- Linux iproute2 is required for real Linux autodetection. The ARP-table fallback
  is Linux-only and less reliable. macOS detection is best-effort, Windows demo-only.
- Documented the port scan integration, profiles, demo timeline, and limitations
  in README.md. No live network scans performed.

Checks: Ruff lint/format blocked; strict mypy blocked; pytest and coverage blocked.
Scoped unittest: 17 passed. Combined offline unittest: 52 passed, 1 POSIX-permissions
test skipped on Windows (53 total). CLI/pytest-only tests not run. Python 3.11 grammar,
compileall and git diff whitespace checks passed.

Blocker and attempts:

1. Normal editable dev install using available build tools failed at unavailable
   httpx==0.28.1 from the package index.
2. Offline editable dev install from cached wheels also failed at that dependency.
   Ruff, mypy, pytest, coverage and Scapy are unavailable in the environment.

The T2 acceptance checklist has not passed. No T2 commit created. Resume verification
when the pinned dependencies are available.

Next: T3 (only after T2 checks pass and the T2 commit is created).


## T3 - Rules engine - 2026-12-21

Status: blocked

Model/effort: GPT-6.2 / effort setting unavailable

Done:

- Implemented pure evaluate(known, obs, cfg, now) covering all ten AlertType
  variants, learning state, deterministic deduplication and persisted cooldown.
- Implemented hostname correlation for locally administered MAC rotation without
  transferring trust, normalized/sanitized observations and preserved user metadata.
- Implemented device miss hysteresis, IP history and conflict detection, TOFU gateway
  integrity rules, multi-IP exclusions and scoped port state transitions with
  severity escalation.
- Added 16 offline tests including frozen-clock rule cases, SQLite state persistence
  and a complete six-stage demo alert story.

Decisions:

- Frozen contracts and DB schema unchanged. Learning suppresses all alerts while
  storing state; first post-learning open-port observations report the baseline
  service inventory once. Ignored devices still participate in critical network
  integrity alerts. Delivery severity/quiet-hours filters remain T4 work.
- Hostname correlation is a noise-reduction heuristic only. Ambiguous or malformed
  port observations cannot close a previously known service. Optional passive ARP
  sniffing is omitted. Integration assumptions and the rule-by-rule false-positive
  table for T10 are documented in README.md.

Checks: Ruff lint/format blocked; strict mypy blocked; pytest and coverage blocked.
Scoped unittest: 16 passed. Combined offline unittest: 68 passed, 1 POSIX-permissions
test skipped on Windows (69 total). CLI/pytest-only tests not run. Python 3.11 grammar,
compileall and git diff whitespace checks passed.

Blocker and attempts:

1. Normal editable dev install using available build tools failed because the
   package index has no accessible httpx==0.28.1 distribution.
2. Offline editable dev install from cached wheels failed at the same dependency.
   Ruff, mypy, pytest and coverage tools remain unavailable.

The T3 acceptance checklist has not passed. No T3 commit created. Resume verification
once the pinned dependencies are available.

Next: T4 (only after T3 checks pass and the T3 commit is created).

## T4 - Notifier - 2026-12-21

Status: blocked

Model/effort: GPT-6.2 / effort setting unavailable

Done:

- Implemented Console, Telegram and Discord notifiers, a shared HTTPX client
  factory and lifecycle, explicit test delivery, bounded request deadlines and
  three-attempt transient retry logic with jitter and rate-limit handling.
- Implemented per-channel error isolation, credential-safe errors and transport
  logging, output escaping/truncation, severity filtering, local quiet hours,
  per-channel success cooldown and scan-batch digests.
- Added 16 offline tests covering notification policy and formatting, async
  channel isolation, HTTPX mock transport retries and rate limits, redaction,
  client ownership, escaping and Rich output.

Decisions:

- Preserved frozen Notifier protocol, models, config, API and database schema.
  Digests group up to five non-urgent alerts per supplied scan batch; urgent
  alerts are delivered separately. Cooldown is in memory per successful
  channel and dedup key. Retry-After above 60 seconds terminates the attempt
  rather than retrying earlier than the server requested.
- Documented notifier policies, ownership and integration assumptions in README.
  Engine and CLI wiring remain T5/T6 respectively. No live messages were sent.

Checks: Ruff lint/format blocked; strict mypy blocked; pytest and coverage blocked.
Scoped offline unittest: 10 passed. Combined offline unittest: 78 passed,
1 POSIX-permissions test skipped on Windows (79 total). Six required HTTPX/Rich
tests could not start due to missing dependencies. Python 3.11 grammar,
compileall and git diff whitespace checks passed.

Blocker and attempts:

1. Normal editable dev install with available build tools failed: no accessible
   distribution for httpx==0.28.1.
2. Offline editable dev install from cached wheels failed at the same dependency.
   HTTPX, Rich, Ruff, mypy, pytest and coverage remain unavailable.

The T4 acceptance checklist has not passed. No T4 commit created. Resume
verification once the pinned dependencies are available.

Next: T5 (only after T4 checks pass and the T4 commit is created).

## T5 - Engine - 2026-12-21

Status: blocked

Model/effort: GPT-6.2 / effort setting unavailable

Done:

- Implemented monotonic, jittered ARP and independent port schedules with
  exponential failure backoff and protection against stale discovery.
- Integrated concurrent fingerprinting, transactional rules/scan/alert
  persistence on SQLite worker threads, isolated notification and successful
  channel recording.
- Implemented lifecycle locking (POSIX flock, Windows demo byte locking),
  SIGINT/SIGTERM shutdown, cancellation draining, SIGHUP configuration reload,
  daemon start/stop audit and daily retention.
- Added a bounded JSON event bus with monotonic IDs, replay and overflow
  handling, publishing API-conformant scan, device, alert and gateway events.
- Added 13 offline tests, including the exact six-stage demo story (silent
  learning, eight subsequent alerts), lock contention, independent port
  scheduling, notification failure, shutdown, signals, cancellation, reload,
  retention, backoff and event replay.

Decisions:

- Frozen contracts, config schema, database schema and API unchanged.
  Port-only evaluation persists only port transitions and matching device
  type hints, never additional ARP liveness or IP-history observations.
- Demo mode disables real DNS and remote notifications. Network/safety,
  database, demo/live mode, logging and web changes require restart. Invalid
  reloads keep the old configuration. Lock files are retained to avoid
  unlink races; lock scope is one configured DB.
- Scan deadlines are completion-relative and monotonic. Successful alerts
  commit before notify, and delivery channels are recorded separately.
  Event bus and scheduling assumptions are documented in README.
  CLI and authenticated SSE integration remain T6 and T7.

Checks: Ruff lint/format blocked; strict mypy blocked; scoped/full pytest
and coverage blocked. Scoped offline unittest: 13 passed. Combined offline
unittest: 91 passed, 1 POSIX-permissions test skipped on Windows (92 total).
The HTTPX/Rich/CLI dependency-bound tests were not run. Python 3.11 grammar,
compileall and git diff whitespace checks passed.

Blocker and attempts:

1. Normal editable dev install with available build tools failed: no accessible
   distribution for httpx==0.28.1.
2. Offline editable dev install from cached wheels failed at the same dependency.
   HTTPX, Rich, Ruff, mypy, pytest and coverage remain unavailable.

The T5 acceptance checklist has not passed. No T5 commit created. Resume
verification once the pinned dependencies are available.

Next: T6 (only after T5 checks pass and the T5 commit is created).

## T6 - CLI - 2026-12-21

Status: blocked

Model/effort: GPT-6.2 / effort setting unavailable

Done:

- Implemented all specified CLI command entry points with a global config path,
  JSON read output, Rich literal tables and trust/severity/online badges,
  safe diagnostics, private config initialization, filtering and device detail.
- Implemented audited trust/label changes, explicit alert acknowledgement,
  gateway baseline reset, retention pruning, redacted JSON/CSV export
  (including CSV formula neutralization), OUI update and test notifications.
- Integrated run with the existing engine and added a small public scan_once
  method to reuse the same lock, rules, transaction and notification pipeline
  for manual scans. Added a finite, isolated six-cycle demo.
- Added web and run --web launch boundaries; T7's real app factory is not yet
  present, so both commands fail clearly without binding a socket.
- Added 11 CLI tests with CliRunner covering device views/filtering, mutation
  audits, alert filters, gateway reset, export, init, doctor, demo/manual scan,
  prune/OUI/test-notify and the T7 launch boundary; extended the existing
  doctor test to use a real offline demo configuration. Added one offline
  engine test for the manual-scan entry point.

Decisions:

- Frozen contracts, config, DB schema, API and Scanner/Notifier protocols
  unchanged. The only supporting engine change is returning ScanResult from
  its private scan cycle and exposing the locked, bounded one-shot operation.
- --ack filters acknowledged alerts; --ack-id ID performs explicit acknowledgement.
  Demo uses independent temporary settings and no real network/notification
  traffic. JSON scan suppresses only console notifications. Export includes
  retained operational and audit records, with no config credentials.
- Doctor validates local prerequisites without remote delivery. Gateway status
  is based on stored evidence. README documents these choices and the T7
  application-factory boundary.

Checks: Ruff lint/format blocked; strict mypy blocked; scoped/full pytest and
coverage blocked. Scoped offline engine unittest: 14 passed (including the new
manual-scan test). Combined offline unittest: 92 passed, 1 POSIX-permissions
test skipped on Windows (93 total). CLI import and CliRunner tests blocked by
missing Typer/Rich/HTTPX. Python 3.11 grammar, compileall and git diff whitespace
checks passed. No live network scans or notification tests were performed.

Blocker and attempts:

1. Normal editable dev install with available build tools failed: no accessible
   distribution for httpx==0.28.1.
2. Offline editable dev install from cached wheels failed at the same dependency.
   HTTPX, Typer, Rich, Ruff, mypy, pytest and coverage remain unavailable.

The T6 acceptance checklist has not passed. No T6 commit created. Resume
verification once the pinned dependencies are available.

Next: T7 (only after T6 checks pass and the T6 commit is created).

## T7 - Web API, SSE and dashboard - 2026-12-21

Status: blocked

Model/effort: GPT-6.2 / effort setting unavailable

Done:

- Implemented FastAPI application factory and all frozen REST endpoints with
  Pydantic response models, bounded cursor pages, thread-local SQLite reads,
  transactionally audited trust/ack mutations and static JSON errors.
- Implemented constant-time bearer authentication, fail-closed loopback
  behavior without a token, non-loopback startup refusal, browser origin and
  fetch-site validation, actual streamed-body size checks, per-request nonce
  CSP and other required security headers. JSON escapes HTML-significant
  characters while preserving decoded data.
- Integrated engine EventBus with bounded client admission, replay/resume,
  15-second heartbeat and subscription cleanup on cancellation/disconnect.
- Implemented a self-contained responsive slate/amber dashboard with memory-only
  token entry, status metrics, paginated/filterable/sortable device table, alert
  feed, device detail/trust actions, acknowledge actions, snapshot auto-refresh,
  stale status and SSE reconnect/backoff. Dynamic values use DOM/textContent.
- Connected T6 web command dispatch to the real factory, bounded Uvicorn stream
  shutdown and updated its obsolete missing-T7 test to test dispatch offline.
- Added nine web tests: six dependency-independent repository, middleware and
  stream tests; three FastAPI/HTTPX endpoint, docs and SSE integration tests.

Decisions:

- Frozen models, config, database, Scanner/Notifier and docs/API.md unchanged.
  A missing loopback token permits only the public shell and health endpoint;
  no empty-token bypass. Docs, if explicitly enabled, are authenticated and
  show the offline schema (no CDN assets). SSE defaults to 32 clients.
- Standalone dashboard cannot consume another process's in-memory bus, so it
  uses heartbeat/polling snapshots; integrated mode uses real engine events.
  Dashboard sorts the current server-filtered page, with explicit pagination.
  The README records auth, stream, UI and shutdown assumptions.

Checks: Ruff lint/format blocked; strict mypy blocked; scoped/full pytest and
coverage blocked. Scoped offline unittest: 6 passed. Combined offline unittest:
98 passed, 1 POSIX-permissions test skipped on Windows (99 total). Three
FastAPI/HTTPX integration tests could not start because HTTPX is unavailable;
FastAPI/Starlette/Uvicorn and CLI runtime dependencies are also missing.
Python 3.11 grammar, compileall, Node JavaScript syntax and git diff whitespace
checks passed. No live server/browser end-to-end rendering was verified.

Blocker and attempts:

1. Normal editable install with dev and web extras failed: no accessible
   distribution for httpx==0.28.1.
2. Offline editable install from cached wheels with both extras failed at the
   same dependency. HTTPX, FastAPI, Starlette, Uvicorn, Typer, Rich, Ruff, mypy,
   pytest and coverage remain unavailable.

The T7 acceptance checklist has not passed. No T7 commit created. Resume
verification once the pinned dependencies are available.

Next: T8 (only after T7 checks pass and the T7 commit is created).


## T8 - GUI foundation - 2026-12-21

Status: blocked

Model/effort: GPT-6.2 / effort setting unavailable

Done:

- Added the Tauri 2 / Svelte 5 / Vite / TypeScript desktop project under gui/,
  local assets, strict production CSP, and minimal local IPC capabilities.
- Added typed protocol DTOs, bounded incremental SSE parsing, validated
  command inputs, rustls API client, OS keyring storage, URL-only settings,
  one reconnecting SSE task, in-memory snapshots, and native tray/notifications.
- Added plain Overview and Devices views, connection settings, stale/disconnected
  state and typed stores; no T9 views, animations or performance work started.
- Added four core Rust tests, a loopback HTTP/SSE reconnect and resnapshot
  test, and two Vitest store/formatter tests.

Decisions:

- Frozen Python models, config, interfaces, SQL schema, and docs/API.md unchanged.
- Explicit connection; HTTP loopback only, HTTPS validated; no redirects,
  proxies or plaintext keyring fallback. The README records cache limits,
  connection behavior, and the desktop notification click-to-alert omission.
- The core Rust package resolves separately so protocol tests can be run
  without the desktop WebView. Desktop and npm lockfiles remain unavailable
  until dependency resolution succeeds.

Checks:

- Rust formatting: both crates passed cargo fmt --check.
- Core cargo test: blocked by missing MinGW linker libraries lgcc and lgcc_eh.
- Desktop cargo test and clippy -D warnings: blocked by dependency resolution.
  cargo audit: cargo-audit not installed.
- npm run check and npm test: blocked by missing svelte-check and vitest.
- Ruff lint/format, strict mypy, pytest and coverage: blocked (missing tools).
  Existing offline Python unittest subset: 98 passed, 1 Windows-specific skip
  (99 total). No desktop runtime/demo, actual credential store or notifications
  were verified. Rust and frontend tests have not executed.

Blocker and attempts:

1. Online Cargo and npm dependency installation failed DNS resolution for
   index.crates.io and registry.npmjs.org. Core offline compilation reached
   the MinGW linker but failed because lgcc and lgcc_eh are unavailable.
   Normal Python dev/web extras install failed at httpx==0.28.1.
2. Offline Cargo desktop dependency resolution failed at keyring; npm offline
   install failed at uncached @sveltejs/vite-plugin-svelte. Alternate installed
   Rust gnullvm target still required the broken host linker for build scripts.
   Offline Python dev/web extras install failed at the same HTTPX dependency.

The T8 acceptance checklist has not passed. No T8 commit created. Resume
verification when registry access and a functioning Rust desktop toolchain
are available.

Next: T9 (only after T8 checks pass and the T8 commit is created).


## T9 - GUI views, animations, performance - 2026-12-21

Status: blocked

Model/effort: GPT-6.2 / effort setting unavailable

Done:

- Replaced the plain T8 shell with a slate/amber desktop interface, navigation,
  connection status and non-blocking stale/disconnected banner.
- Added animated gateway integrity and counters, scan/baseline status and
  recent alerts; virtualized Devices with natural sorting, text search,
  presence/trust filters, row entry/exit and new-device pulse.
- Added modal device drawer with ports, IP history, recent alerts, validated
  trust invocation, loading/error states and focus return. Added alerts
  feed with severity filter and acknowledgement, and connection Settings.
- Added view/drawer/alert/skeleton animations and reduced-motion handling,
  typed frontend transport and detail DTOs, snapshot-delta tracking, and
  Vitest coverage for virtualization, formatting, and snapshot changes.
- Added a development-only renderer fixture with 500 devices and frame-pacing
  instrumentation, a read-only loopback mock daemon, offline model assertions
  and a Windows process-tree idle sampler. Instructions are in
  gui/benchmarks/README.md. No T10 work started.

Decisions:

- Frozen daemon models, configuration, SQL schema, API contract and Rust
  IPC interface unchanged. Only the GUI and benchmark/test tooling changed.
- Fixed 64 px rows, five-row overscan, 280 ms transient change markers;
  sort/filter apply to the cached snapshot and the recent alerts feed.
- Tools do not simulate successful production requests; the renderer fixture
  is explicit and not bundled into the production entry point. Optional
  radar sweep and desktop notification click-to-alert routing omitted as
  documented in README.md.

Performance results:

| Budget / metric | Target | Observed |
| --- | --- | --- |
| Native cold startup | < 1 s | Not measured (native build unavailable) |
| Native idle CPU | < 2% | Not measured |
| Native working set | < 150 MB | Not measured |
| Native 500-device scroll | 60 fps | Not measured |
| Offline model, 500 devices at 384 px viewport | Bounded visible rows | 17 maximum (6–7 visible + overscan) |
| Offline virtualization range calculations | Informational | 1,685 checks in 1.22 ms |

The last two measurements are model-only observations from Node 24.18.0
on the current Windows workspace; they are not native frame pacing or
other desktop performance measurements. No native budget is verified.

Checks:

- Cargo fmt --check passed for both Rust crates. Clippy, Cargo test and
  cargo audit blocked (dependency resolution and missing cargo-audit).
- npm run check, Vitest and npm run build blocked (svelte-check, vitest
  and Vite not installed). The eight Vitest cases remain unexecuted.
- Dependency-free Node model and benchmark fixture assertions passed.
  Local authenticated mock-daemon status, pagination over all 500 devices
  and SSE heartbeat checks passed. All TypeScript files and the Svelte
  script blocks passed Node syntax checking; PowerShell sampler parsed.
  These checks are not Svelte compilation, frontend type checking, or
  native rendering verification.
- Ruff lint/format, strict mypy, pytest and coverage blocked (missing
  tools). Offline Python unittest regression: 98 passed, 1 Windows-specific
  skip (99 total). Git whitespace check passed.

Blocker and attempts:

1. Online npm installation and Cargo resolution failed DNS for
   registry.npmjs.org and index.crates.io. Normal Python dev/web extras
   installation failed at httpx==0.28.1.
2. Offline npm installation failed at uncached @sveltejs/vite-plugin-svelte;
   Cargo failed at uncached keyring. Offline Python dev/web extras
   installation failed at the same HTTPX dependency.

The T9 acceptance checklist has not passed; visual rendering and native
performance budgets cannot be verified until the real packages and
functional desktop toolchain are available. No T9 commit created.

Next: T10 (only after T9 checks pass and the T9 commit is created).


## T10 - Packaging, systemd, README, CI - 2026-12-21

Status: blocked

Model/effort: GPT-6.2 / effort setting unavailable

Done:

- Replaced the systemd placeholder with a dedicated non-login scanner service,
  private state/config directories, raw-capability bounding, mandatory
  environment file, restart policy and process/filesystem hardening.
- Added the separate unprivileged dashboard service sharing the private WAL
  DB, with no raw capabilities, separate environment/configuration and log.
- Expanded README into the full architecture, threat model, quickstart,
  platform and privilege guidance, Telegram/Discord setup, rule and port
  tables, dashboard/desktop setup and SSH tunnel, performance results,
  systemd deployment/hardening checks, backup/restore, troubleshooting,
  legal notice, dependency audit instructions and assumptions.
- Added frontend, Rust core and Rust desktop CI jobs, real frontend build
  artifact transfer for native build, required lint/test/audit gates,
  and Python wheel/Linux desktop release build artifacts. Python CI now
  installs web extras for the existing integration tests.
- Added three offline tests for service hardening, capability separation,
  and CI quality-gate configuration. No T11 work started.

Decisions:

- Frozen daemon models, config, Scanner/Notifier, evaluate(), API and SQL
  schema unchanged. The scanner unit allows AF_NETLINK in addition to
  the prescribed address families, necessary for existing iproute2
  interface/route/neighbor validation (rtnetlink). It still has only
  CAP_NET_RAW, not CAP_NET_ADMIN. The web unit has neither AF_PACKET nor
  AF_NETLINK and no capabilities. Shared service UID is capability
  separation, not full filesystem/UID isolation.
- Deploy from a root-installed /opt/netguard/venv, with explicit private
  config paths and state via StateDirectory. Use separate log files for
  the two processes. Native release binary (no bundle) and Python wheel
  are packaging targets; signed installers and actual systemd runtime
  hardening were not verified in this Windows environment.
- Do not synthesize desktop Cargo.lock or package-lock.json or silently
  resolve fresh dependencies in CI. Both lockfile guards fail explicitly
  with recovery commands. The genuine core Cargo.lock is unchanged.
- T9 native performance budgets remain unmeasured; the README preserves
  the observed offline model metrics and clearly labels them as such.

Checks:

- Three scoped offline packaging tests passed. Combined existing offline
  Python unittest subset: 101 passed, 1 POSIX-permissions skip on Windows
  (102 total). Ruff lint/format, strict mypy, full pytest/coverage and
  pip-audit blocked (missing tools).
- Built netguard_lan-0.1.0-py3-none-any.whl offline with the installed
  build backend, 104858 bytes; inspected 26 archive entries, verified
  ZIP integrity, packaged port data, web templates and console entry
  point. Runtime dependency installation was not verified.
- SQLite live WAL backup smoke passed: the CLI .backup included committed
  WAL data; integrity_check returned ok and restored test row matched.
  No real network data or actual service state used.
- Both Rust fmt --check passed. Offline Node model/fixture assertions
  passed. CI YAML parsed and gate tests passed. Git whitespace check passed.
- npm ci/check/test, Cargo clippy/test and cargo audit blocked. No CI
  runner or Linux/systemd host available; systemd-analyze verify/security
  and actual installation/startup were not executed. WSL not installed.

Blocker and attempts:

1. Normal npm package-lock-only install and Cargo generate-lockfile failed
   DNS resolution for registry.npmjs.org and index.crates.io. Python
   normal editable dev/web extras install failed at httpx==0.28.1.
2. Offline npm package-lock-only install failed at uncached
   @sveltejs/vite-plugin-svelte; Cargo generate-lockfile failed at uncached
   keyring. npm ci reports missing package-lock.json. Offline Python
   editable dev/web install failed at the same HTTPX dependency.
   The RustSec and Python audit tools are missing as well.

T10 implementation is present but its acceptance checklist has not passed.
No T10 commit created. Resume after genuine lockfile resolution, clean
toolchain installation, full test/audit gates and Linux service verification.

Next: T11 (only after T10 checks pass and the T10 commit is created).

## T11 - Final audit - 2026-12-21

Status: blocked

Model/effort: GPT-6.2 / effort setting unavailable

Done:

- Reviewed the security checklist (5.10), GUI specification (6) and each
  Definition of Done item (9). Audited subprocess, SQL, file permissions,
  sanitization/redaction, authentication, resource caps, network scope,
  dependency locks and frontend network paths.
- Added private rotating log creation, with POSIX 0600 files and 0700 parent
  validation; reject linked/non-regular targets. Include bare Discord webhook
  suffixes and all configured secrets in logging/notification redaction;
  require restart when credentials change to preserve redactor consistency.
- Added documented --allow-public-range alias without relaxing ownership or
  scope checks. Limit web bearer credentials to 4096 ASCII characters.
- Added Rust wire validation before renderer IPC, including bounded text and
  arrays, control/bidi stripping, MAC/IPv4/port validation, safe alert IDs,
  bearer redaction, duplicate snapshot identity rejection and detail MAC
  verification. Added Python and Rust regression tests for the audit changes.
- Documented remaining omissions and release limitations in README.

Decisions:

- Frozen models, config, API contract, SQL schema, evaluate(), Scanner and
  Notifier protocols remain unchanged. The notifier factory/manager accept
  optional additional secrets without altering the Notifier protocol.
- Credential changes require a restart rather than hot-swapping the
  credentials across existing log, API and notification redactors. The new
  CLI spelling is an alias, not a bypass. POSIX log privacy parallels the
  database privacy policy; Windows uses a private user-managed ACL.
- Validate untrusted desktop JSON in Rust before IPC without changing the
  wire shape; markup remains literal and Svelte text binding escapes it.
  Do not fabricate desktop locks, substitute a mock as a native GUI smoke
  run, weaken quality gates, or send live LAN probes without authorization.

Section 5.10 security audit (evidence and status):

| Item | Status | Evidence / remaining work |
| --- | --- | --- |
| No shell=True, eval, exec, pickle; validated subprocess lists | Static review + scoped tests pass | Tracked Python/Rust sources reviewed; commands are fixed argument lists for local route/interface inspection and validated Nmap scope. Scanner guard tests pass. |
| Parameterized SQL; DB 0600, data directory 0700 | Partial | Parameterized user values, fixed SQL fragments, private DB path and link checks reviewed; DB tests pass except POSIX-only mode test on Windows. Verify actual modes on Linux. |
| No secrets in logs, CLI errors, or GUI persistence | Partial | Redaction/notification/reload tests pass; keyring-only persisted credentials and static errors reviewed; private log rotation passes; filesystem hard-link test skipped. CLI and OS keyring integration require real builds. |
| Hostile hostnames/banners/vendors sanitized and escaped | Partial | Fingerprint ingestion, console/remote formatting, web row scrubbing and DOM text bindings reviewed; scoped Python tests pass. Desktop wire validation added with regression tests, but Rust tests and browser/native render checks remain blocked. |
| Bounded banners, DNS, request bodies, API pagination, SSE | Partial | Banner 128, DNS cache 1024/pending 16, 8 KiB web request body, page 200, SSE replay 256/queue 64/clients 32, desktop 2 MiB HTTP body and 4096-device snapshot caps reviewed; scoped repository/middleware/stream tests pass. Full HTTP and native suites blocked. |
| Section 1 safety guardrails | Partial | Private/link-local default, 1024-host default cap, dual opt-in and ownership, discovery-only port targets, bounded/rate-limited probes reviewed; offline scanner tests pass. Real capability/LAN verification blocked. |
| Pinned dependencies, pip-audit and cargo audit | Blocked | Python requirements and core Cargo.lock present; genuine desktop Cargo.lock and package-lock.json absent. Neither scanner is installed; no clean advisory result can be claimed. |
| Dashboard and GUI make zero external requests | Partial | Static review: all assets local, CSP and text binding, no CDN; daemon client uses explicit configured origin, no proxy or redirects. Desktop/web runtime network observation blocked. Explicit opt-in daemon notifications and OUI updates are separate from frontend requests. |

Section 9 Definition of Done (item-by-item):

| Item | Status | Evidence / remaining work |
| --- | --- | --- |
| Ruff lint/format, strict mypy, full pytest/coverage, Rust and frontend gates | Blocked | Offline subset 107 passed, 2 skipped (109 total); both cargo fmt checks and offline Node model checks pass. Missing Python tools, npm dependencies and native linker block all other gates; no coverage claim. |
| netguard demo, GUI demo daemon, live animation and performance | Blocked | Exact scripted engine demo test passes independently. Actual netguard demo command fails importing typer. No native GUI build, live demo connection, notification click routing or native performance measurement. Offline model maximum 17 rows at 384 px; not FPS. |
| Real authorized LAN: scan vendor/randomized MAC, new device/port and simulated gateway change | Blocked | Linux capabilities and deliberately authorized test LAN not available; no live probes sent. Offline scanner and scripted rule/engine tests pass. |
| Secrets, hostile hostname, non-loopback bind without token | Partial | Focused redaction, malformed/oversize bearer and binding/middleware tests pass; static HTML/CSP review. Runtime CLI, native renderer/keyring and full HTTP integration checks blocked. |
| No placeholders, dead code, unimplemented stubs | Partial | No intentionally fake implementations added, static forbidden-call/stub review completed; optional omissions documented. Section 6 required desktop notification click-to-alert routing is still unimplemented; full lint/build cannot confirm absence of dead code. |

Checks:

- Focused audit/engine/logging/web/notification checks passed with one
  filesystem-specific skip before splitting the hard-link and rotation tests.
  Final combined offline unittest run: 109 tests, 107 passed, two skips
  (POSIX permissions on Windows and unavailable hard-link creation).
- Independently reran the exact scripted demo alert/delivery/event test:
  passed (temporary DB, deterministic clock, no real probes).
- Both Rust cargo fmt --check commands and Node offline model/fixture checks
  passed (1685 range assertions, 17 mounted rows at 384 px). Git diff --check
  passed. No native execution or UI FPS claim.
- Attempted ruff check ., ruff format --check ., mypy --strict src/netguard,
  pytest, netguard demo, pip-audit, Cargo test/clippy/audit, npm ci/check/test
  and native build; missing tools/packages/linker prevent completion, rather
  than successful test results. No actual demo GUI could be launched.

Blockers and attempts:

1. Normal Python editable dev/web (and audit tool) installation, npm
   package-lock-only install and Cargo lock generation: HTTPX/pip-audit
   unavailable, registry.npmjs.org and index.crates.io DNS resolution failed.
   Rust core test failed at GNU linker (missing lgcc/lgcc_eh).
2. Offline retry: missing HTTPX 0.28.1, npm plugin
   @sveltejs/vite-plugin-svelte and Rust keyring; genuine desktop lockfiles
   still unavailable. Alternate x86_64-pc-windows-gnullvm Rust test also failed
   at missing host GNU linker libraries. npm ci requires the real npm lock;
   pip-audit and Cargo audit commands are absent. Linux/runtime acceptance
   checks remain unavailable on this Windows workspace.

T11 acceptance has not passed. No t11: final audit commit created. Resume
only after resolving the dependency/toolchain blockers and completing every
remaining release check, including the required notification click behavior.
## T11 - Rust GUI compilation and locked gates - 2026-12-21

Status: blocked (all requested Rust gates passed; Git commit denied)

Model/effort: GPT-6.2 / effort setting unavailable

Done:

- Verified rustc 1.100.1 host x86_64-pc-windows-msvc in every Cargo shell.
  Used the user-prepared lockfiles/cache with --locked --offline; both
  Cargo.lock SHA-256 hashes are unchanged from the start of this task.
- Fixed the E0599 error by decoding the API's alert_created SSE event as
  the existing Event::AlertCreated(Alert), preserving the distinct SSE and
  alert IDs, notification severity policy and high-water deduplication.
  Added a regression test with a real alert_created frame.
- Fixed the core wire-validation collapsible_match Clippy diagnostic using
  a match guard; no lint suppression or test weakening.
- The locked notification plugin 2.8.1 exposes a desktop on_action callback.
  Notification taps now open the main window and send a validated alert ID
  and daemon origin to the Svelte Alerts view. The feed resets filters for
  the notification, focuses/scrolls to the matching alert when its snapshot
  arrives, and reports if the alert is not available in the recent feed.
  Added a callback test for valid taps, dismissal, wrong origin, zero ID,
  and unsafe JavaScript integer IDs. No network-derived text or credentials
  are placed in the notification payload.
- Ignore Tauri generated schema artifacts; updated README assumptions.

Decisions:

- Frozen daemon API, config, models, SQL schema and protocols unchanged.
  No dependencies changed. The genuine Cargo/npm locks were present before
  this task; Cargo.lock contents were not regenerated or edited.
- Scope limited to the requested Rust GUI gates and related frontend build.
  No real LAN, production credentials, or live notifications used in tests.
  Windows notification plugin reports taps on visible toasts, not after they
  move to the Action Center. Manual OS click/visual verification remains
  outstanding. The frozen API has no single-alert endpoint; routing uses
  the existing recent feed rather than creating an API or fake alert.

Checks (all Cargo commands use MSVC and --locked --offline where applicable):

| Gate | gui/core | gui/src-tauri |
| --- | --- | --- |
| cargo fmt --check | Passed | Passed |
| cargo clippy --locked --all-targets -- -D warnings | Passed | Passed |
| cargo test --locked | 7 passed | 2 passed |
| cargo build --locked --release | Not requested | Passed (2m 14s) |

- Verified release executable gui/src-tauri/target/release/netguard-desktop.exe
  exists (12,913,152 bytes). Frontend was rebuilt before the release build.
- npm run check: 0 errors, 19 legacy Svelte deprecation warnings; npm test:
  8 passed; npm run build: passed. Git diff --check passed.
- Both Cargo.lock SHA-256 hashes match the starting hashes:
  core A930D9278B2762A15C87BA80C05A4FFF171D9061339761A4619273EC5C509CA9;
  desktop 3D13F4281EF1F72BFEAE33CA0DB9BA1D3234A010251A19CC2E9340B0250BA249.
- Broader Python gates are outside this repair: first attempt found commands
  absent from PATH; with existing .venv Scripts, Ruff found a pre-existing
  import ordering issue in tests/test_web.py and seven files needing format;
  mypy/pytest launchers could not start their configured Windows Python 3.11.
  Unrelated Python changes left intact. Dependency advisory audits, native
  performance and real LAN acceptance were not run in this Rust-only repair.

Commit blocker: Git add of the GUI files, documentation and pre-existing
lockfiles failed with `fatal: Unable to create .../.git/index.lock: Permission
denied`. This sandbox permits reading but not writing .git. No index or commit
was created. The working-tree changes are ready for the requested commit
`t11: make Rust GUI compile and pass gates` from a shell with Git write access.
Pre-existing unrelated Python audit changes are left unstaged.

## T11 repair - Python gates, dependency audit, and demo verification - 2026-12-21

Status: blocked (source/gates repaired, fresh dependency verification and npm bump blocked)

Model/effort: GPT-6.2 / effort setting unavailable

Done:

- Ran Ruff's import fix and formatter across all tracked Python sources/tests.
  Fixed network dispatch to return from each platform branch (no undefined
  locals on Windows) and added a mocked Linux, single-interface/no-default-route
  regression test. Narrowed optional discovery hosts before the independent
  port scan. Explicitly guard Windows byte locking vs POSIX flock/fchmod;
  guard database and log fchmod, and return TextIOWrapper from append-mode
  rotating log open. Load bundled OUI CSV with Traversable.read_text/StringIO.
- Redact the credential value, retaining the key/field path in diagnostics.
  Existing invalid-config doctor/show assertions still require `web.auth_token`
  and forbid `do-not-echo`; added a redaction-format regression test. Rich CLI
  test sets COLUMNS=200; its original markup-literal assertion is unchanged.
- Updated base requirements and project dependency pins for anyio 4.16.0,
  certifi 2026.11.20, idna 3.22, Pygments 2.21.0 and scapy 2.8.0. Updated
  web extra to fastapi 0.168.3 and starlette 1.11.2, mdns extra to zeroconf
  0.154.1. Published versions verified on PyPI. No claims of successful
  resolution or advisory clearance for these new pins. Static grep confirms
  Scapy access only via scapy.all, get_if_hwaddr, Ether, ARP, srp and getlayer;
  no Scapy session/pickle features. Mocked ARP regression suite passes.
- Explicit coverage source is netguard, matching the existing --cov=netguard
  default. Bare `pytest --cov` otherwise overrides that target with every
  dependency/test; preserves the original 90% application coverage gate.
- README gives isolated Windows demo steps, a generated bearer token through
  the environment, an explicit demo config/state path and ACL limitations.
  Added audit upgrade/recovery commands and documented RustSec warnings.
  Both CI cargo audit steps already run without --deny warnings; no CI edit.

Decisions:

- No frozen API, config schema, SQL schema, models, evaluate() or protocol
  changes. No tests deleted/weakened. Windows file modes cannot set equivalent
  POSIX ACLs; use a user-only directory, no untrusted junctions, and byte-range
  lock retained until descriptor close. No live LAN scans or external alerts.
- Project .venv launchers point to inaccessible Microsoft Store Python 3.11.9.
  All exact requested .venv\Scripts\python.exe -m invocations failed with
  `Unable to create process using ...PythonSoftwareFoundation.Python.3.11...`.
  Fallback used the bundled Python 3.12.14 with PYTHONPATH pointed to src,
  bundled site-packages (Pydantic 2.14.3), and project .venv/Lib/site-packages
  (old pinned packages, including Scapy 2.6.1, pytest 8.4.2, mypy 1.18.2).
  Ruff used the project's native ruff.exe (0.14.6). This is not verification
  of the requested interpreter or upgraded dependencies; no existing venv
  was overwritten. Coverage used the Python tracer, not the unavailable
  cp311 C extension.

Checks (actual observed output):

| Check | Result |
| --- | --- |
| Ruff check . --fix / Ruff format . | 1 import issue fixed, 9 files formatted initially |
| Ruff check . / Ruff format --check . | All checks passed; 32 files already formatted |
| mypy --strict src/netguard | Success: no issues found in 17 source files (Windows) |
| mypy --strict --platform linux src/netguard | Success: no issues found in 17 source files |
| Scoped Python tests | 65 passed (CLI, scanner, logging, engine, fingerprint) |
| Final pytest --cov | 134 passed, 2 skipped, 13 warnings; 91.93% coverage, 90% gate reached |
| Core/db coverage from statements | core 94.54%, db 97.58% |
| npm ci --offline with original user cache | 83 packages installed; old lockfile unchanged |
| npm run check | 0 errors, 19 Svelte deprecation warnings, exit 0 |
| npm test | 8 passed in 2 files (Vitest 3.2.4) |
| npm run build | 125 modules transformed, exit 0 |
| cargo fmt --check (both) | Passed |
| cargo clippy --locked --offline --all-targets -- -D warnings (both) | Passed |
| cargo test --locked --offline | core 7 passed, desktop 2 passed |
| cargo build --locked --offline --release (desktop) | Passed |
| cargo audit --no-fetch (both) | Local database 1667 advisories; no vulnerability reported; desktop 6 allowed unmaintained warnings, core none |
| git diff --check | Passed |

Full pytest initially collected dependencies/tests as coverage source due to
bare --cov (45.17% including unrelated files); fixed scope to match existing
source target without changing the threshold. First application-only run
reached 91.93% but the DNS 20 ms timeout recovery assertion failed once under
fallback tracer. Repeated unchanged suite serially: 134 passed, 2 skipped
(POSIX permissions, unavailable hard-link creation), 91.93%, exit 0.
The 13 warnings are the missing C coverage tracer and Windows conservative
config mode warnings. Existing DNS timeout test unchanged except formatting.

Demo smoke (same CLI callable through `python main.py`, since netguard.exe's
Python launcher is inaccessible; temporary config/STATE_DIRECTORY, loopback
only, test bearer token, free local port): `init --demo` exit 0, `doctor`
exit 0, `demo` exit 0, `run --web` started successfully; GET /healthz 200,
GET /api/status without token 401, with bearer token 200 and expected status
keys. Stopped child and removed temporary state. Linux deployment and actual
GUI OS notification/performance behavior not executed on Windows.

RustSec: MSVC rustc 1.100.1 confirmed; no changes to either Cargo.lock. Core
41 dependencies, desktop 517. Local advisory cache warns crates.io index
lock unavailable; no refresh. The six warnings are zbus_names 3.0.0 and
4.3.5 (RUSTSEC-2026-0371), zvariant 4.2.0 and 5.15.1 (RUSTSEC-2026-0370),
and zvariant_derive 4.2.0 and 5.15.1 (RUSTSEC-2026-0372); no known
vulnerability or fixed upgrade reported. CI already allows warnings while
failing known vulnerabilities.

Remaining blockers and attempts:

1. Fresh audit venv: project interpreter inaccessible. Created a new isolated
   Python 3.12 venv using bundled runtime, ran `python -m pip install -U pip
   setuptools` (no matching setuptools), `python -m pip install '.[web,mdns]'
   pip-audit` (PyPI DNS getaddrinfo 11001; build dependency setuptools>=77
   not found), then `python -m pip_audit` (module not installed). Second fresh
   venv offline with user wheel cache also lacked setuptools>=77; audit
   cannot start. No post-upgrade audit result or residual advisory list can
   be claimed. Recreate the project venv with an accessible Python on the
   host, install requirements/extras and rerun the exact requested gates.
2. npm: registry.npmjs.org DNS ENOTFOUND; offline package-lock-only install
   of vitest@5.0.3 failed ENOTCACHED; checked user cache for vitest@5.1.2,
   also ENOTCACHED (only old 3.2.4 tarball). Both `npm audit` and `npm audit
   --omit=dev` failed at the advisory endpoint (ENOTFOUND). The `npm ci`
   offline success does not establish advisory clearance. Manifest and lock
   unchanged deliberately to keep npm ci reproducible; don't fabricate lock
   or force upgrades. On a connected host run `npm install --save-dev
   --save-exact vitest@5.1.2`, review lock diff, then both audits and all
   frontend gates. Vitest 5 requires Vite >=6.4 (existing lock 6.4.6) and
   Node >=22.12; consult migration guide. Remaining old dev advisories
   include tinypool GHSA-5gmw-xhrv-c9v3 / GHSA-85c8-ppgw-ccpr and
   @vitest/mocker GHSA-82fw-gwwq-j7x9 / GHSA-qxg6-89mg-rqv8. Production
   audit zero cannot be re-confirmed without registry access.

Reference checks: https://pypi.org/project/anyio/ ; https://pypi.org/project/certifi/ ;
https://pypi.org/project/idna/ ; https://pypi.org/project/Pygments/ ;
https://pypi.org/project/fastapi/ ; https://pypi.org/project/starlette/ ;
https://pypi.org/project/zeroconf/ ; https://pypi.org/project/scapy/ ;
https://github.com/advisories/GHSA-cq46-m9x9-j8w2 ;
https://main.vitest.dev/guide/migration/ ; https://www.npmjs.com/package/vitest .

All requested changes left uncommitted per user instruction. No Git write
operation attempted. Stop after documenting blockers; no next task begun.

## R1 - SafeHome branding and desktop release - 2026-12-21

Status: blocked (Windows release complete; remaining platforms and Python gates blocked)

Model/effort: GPT-6.2 / as requested

Done:
- Renamed desktop product, executable package, window, tray, notifications,
  renderer and web dashboard branding to SafeHome; updated both package locks
  without dependency changes and adjusted the existing CI artifact path.
- Built a fresh Windows x64 release using native MSVC; copied it to the ignored
  `release/windows-x64/SafeHome.exe`. Verified executable product/file
  description SafeHome and version 0.1.0. SHA-256:
  `6BB74C8D4129039414936FA207DC5B43304782E24D903AEC53EF62052760D4EF`.
- Added tracked `docs/release.md`, copied to `release/release.md`, and a manual
  GitHub Actions workflow for Windows x64, Linux x64, Apple Silicon and Intel
  macOS artifacts. Unix tarballs preserve executable permissions.

Decisions:
- Retain existing daemon/CLI name, storage, credentials, application identifier
  and API contracts. Ship unsigned standalone desktop binaries; backend is
  installed/run separately. No stale binaries or placeholders for other OSes.

Checks:
- Ruff check and format check passed (32 files formatted). Svelte check passed
  with existing deprecation warnings, Vitest 8 tests passed, Vite build passed.
- Rust desktop fmt, Clippy with warnings denied, locked offline tests (2 passed),
  and locked offline MSVC release build passed. Git diff check passed; release
  paths confirmed ignored. Native interactive GUI smoke not performed.
- Python scoped web tests, mypy and full pytest could not start. Attempt 1:
  existing `.venv` launchers reference an inaccessible Store Python 3.11.
  Attempt 2: system `python` alias also cannot be accessed; alternative
  interpreter lookup did not find an accessible runtime. No test changes.
- Linux/macOS native build unavailable on this Windows host (WSL not installed;
  no native macOS SDK). Network is disabled; workflow not executed remotely.
  Commit not made: checks incomplete and `.git` is read-only in this session.

Next: run remaining native build jobs and Python gates on configured hosts.

## R2 - Owner documentation, GPL licensing and icon - 2026-12-21

Status: blocked (documentation and license complete; icon source inaccessible)

Model/effort: GPT-6.2 / as run

Done:
- Wrote a private Arabic owner guide: architecture, demo/Windows setup, native
  Linux/Pi deployment, interface, alerts, settings, CLI, privacy, recovery,
  builds, tests, licensing and limitations. Verified the guide and its separate
  local Python venv are ignored. No owner content in public docs/artifacts.
- Installed the verbatim GPLv3 text from Git for Windows' GCC COPYING3, verified
  matching SHA-256, preserved prior MIT copyright/permission notice in
  `LICENSE-MIT`, and updated Python, Rust and npm package metadata to
  GPL-3.0-only. Added both license files to local release and native artifact
  workflow, with source/third-party distribution obligations in public docs.

Decisions:
- GPL version 3 only for new project releases; original MIT notices and
  previously granted rights retained. Dependency licenses unchanged. No public
  binary release authorized or dependency-license compliance claimed.
- No icon recreation from a chat preview. Attachment reader failed reserving
  a workspace directory; explicit materialization returned HTTP 409 workspace
  unavailable. Requested the original WebP in the local ignored input folder.
  Old icon and Windows binary left intact, not falsely labeled as rebuilt.

Checks: Ruff and format passed, Svelte check 0 errors (19 existing warnings),
Vitest 8 passed, locked offline Cargo metadata confirms GPL-3.0-only on both
packages, and Git diff check passed. Python mypy and pytest could not start:
attempt 1 existing venv launchers reference inaccessible Store Python; attempt
2 system Python alias inaccessible. No tests weakened, no commit (incomplete
checks and read-only Git metadata).

Next: once original image is locally available, generate native app icons and
rebuild the Windows release; rerun Python gates with an accessible interpreter.

## R3 - Transparent SafeHome application icon - 2026-12-21

Status: blocked (icon and Windows release complete; Python gates unavailable)

Model/effort: GPT-6.2 / as run

Done:
- Read the original PNG from the ignored release input folder. Removed the
  gray backdrop using image editing and centered the blue house-and-lock art
  on a transparent square. Original preserved; the edited art has small
  generative detail/color differences. Verified alpha at image corners is 0.
- Used Tauri icon generation for native PNG, ICO (6 entries) and ICNS; kept
  the transparent master `gui/src-tauri/icons/source.png` and local copy
  `release/SafeHome-icon.png`. Integrated the icon into the desktop brand,
  OS window and idle tray while preserving the numeric alert badge.
- Rebuilt and copied the Windows x64 executable. Extracted its associated
  Windows icon and inspected it visually; SafeHome version 0.1.0 confirmed.
  SHA-256: `2DEB38C198D6A056085F8DE073421C01F1D185F8AB503F03851457A894D627B3`.

Decisions:
- Keep the original input in ignored local storage; use the transparent
  edited artwork as the regeneration source. Do not change API, backend,
  notification behavior or alert-count semantics. Native Linux/macOS icon
  assets ready; native executables still need their target build environments.

Checks:
- Ruff check and formatting passed (32 files); Svelte check 0 errors with
  19 existing warnings; Vitest 8 passed; production renderer built with local
  PNG. Rust fmt, locked offline Clippy, tests (3 passed including new tray
  behavior test), and native Windows locked offline release build passed.
  Extracted executable icon verified. Git diff check passed.
- Attempt 1 mypy/pytest existing virtual environment launchers could not start
  inaccessible Store Python. Attempt 2 system Python alias also inaccessible.
  No tests weakened. No interactive GUI smoke or native Linux/macOS build.
  No commit: Python checks remain incomplete and Git metadata is read-only.

Next: verify Python gates and native Linux/macOS releases on configured hosts.

## R4 - Windows icon cache workaround and Nix flake - 2026-12-21

Status: blocked (Windows workaround and Nix source complete; native Nix build unverified)

Model/effort: GPT-6.2 / as run

Done:
- Confirmed the current Windows executable matches the latest built binary.
  Created `release/windows-x64/SafeHome-0.1.0-windows-x64.exe` with a fresh
  filename; extracted and visually verified the new house icon from it. Both
  executable names have identical SHA-256 from R3. Updated release workflow
  to stage a versioned Windows executable and documented shortcut/cache workaround.
- Added `flake.nix`, `nix/desktop.nix` for x86_64/aarch64 Linux desktop, local
  launcher/icon, GTK/WebKit runtime, locked npm and Cargo dependencies, tests
  and development shell for the pinned separate Python daemon. Added GitHub
  Linux Nix build workflow and documented local/remote profile installation.

Decisions:
- No system-wide Explorer cache deletion; a fresh executable path avoids old
  path-based cache entries. No changes to the app binary or runtime contracts.
- Nix package is desktop only; preserve existing exact Python pins via a
  separate venv in `nix develop`. Avoid fake hashes or unverified lockfile.
  First connected Linux `nix flake lock` resolves Nixpkgs; review/commit lock.
  Do not use a raw path flake that can copy ignored private files to Nix store.

Checks:
- Verified all referenced GUI source paths exist, 143 npm dependency entries
  have integrity metadata, Cargo.lock has no git-based dependency, Git diff
  check, Vitest 8 passed, Ruff check and format passed (32 files).
- Nix CLI absent and WSL reports not installed. Native Linux/ARM64 flake
  evaluation, build, runtime and lockfile generation not executed; added
  Linux CI for actual build and installed-file checks. No remote run claimed.
- Attempt 1 mypy/pytest launchers in existing venv failed due to inaccessible
  Windows Store Python; attempt 2 system Python alias also inaccessible.
  No test weakening and no commit due to incomplete gates/read-only Git metadata.

Next: generate/review Nix lockfile and run the Linux CI build; verify on target
Linux desktop and rerun Python gates using an accessible interpreter.

## R5 - Public release-readiness audit - 2026-12-21

Status: blocked (not approved for a public production release)

Model/effort: GPT-6.2 / as run

Done:
- Verified rebuilt Windows x64 release matches local native build, version 0.1.0,
  SHA-256 `2DEB38C198D6A056085F8DE073421C01F1D185F8AB503F03851457A894D627B3`;
  unsigned as documented. No publication or visibility change.
- Found 869 tracked files in a prior audit virtual environment. Moved the
  original directory to an ignored local name, preserving its contents;
  the working tree now contains their deletions pending commit. Added wider
  ignore rules and CI/release hygiene gates. The old environment is still in
  one historical commit; use a clean public repository or review/sanitize
  history before exposing it. No history rewrite was performed.
- Checked 16 local commits for high-confidence credential patterns within
  project source/docs; no matches. Private owner README and release files
  are ignored, and no matching private/runtime paths were found in history
  (apart from the tracked audit environment). This is not a complete secret
  scanner or a guarantee that every historical value is safe to publish.
- Confirmed Scapy 2.8.0 is GPL-2.0-only via its PyPI and source metadata.
  Desktop remains GPL-3.0-only; separate daemon is GPL-2.0-or-later (v2 when
  combined with Scapy). Added canonical GPLv2 text, component license map,
  preserved MIT notice, and updated package/release metadata. The included
  Nmap-derived OUI set and artwork redistribution provenance require review;
  a full dependency-license review is still outstanding.
- Added `SECURITY.md`, public checklist, strict Python/npm dependency-audit
  steps in CI, exact project source archive, source commit ID, and artifact
  checksums to the manual release workflow. No automatic release publication.

Checks:
- Ruff check and format passed (32 files); Rust core fmt/Clippy/test (7),
  desktop fmt/Clippy/test (3), release build all passed. Offline RustSec audit
  exit 0 on both, with the previously documented six unmaintained-desktop
  warnings and stale advisory/index limitations. Not a refreshed clearance.
- Svelte check 0 errors/19 deprecation warnings, Vitest 8 passed, offline
  model benchmark passed (max 17 rows, 1,685 checks in 1.16 ms), Vite build
  passed. No actual GUI performance or notification smoke was possible.
- Python scoped and full pytest, mypy, pip-audit and demo could not start:
  attempt 1 inaccessible Windows Store interpreter referenced by `.venv`;
  attempt 2 system Python alias also inaccessible. No tests weakened.
- npm audit (production/full) failed registry DNS. Vitest 3.2.4 and its
  dev-only dependencies still require security upgrade (tinypool 1.1.1 is
  within GHSA-5gmw-xhrv-c9v3 affected versions). Attempt 1 offline patched
  Vitest metadata absent; attempt 2 online registry DNS unavailable. No
  lockfile fabricated. Both production and dev audit clearance unknown.
- No Nix, WSL, macOS build tools or target Linux desktop here; flake.lock,
  native Linux/macOS/Nix builds, desktop demo connection, performance budgets,
  real authorized LAN validation and wheel packaging remain unverified.
- Source hygiene and scoped prohibited-construct pattern checks passed on
  application code; Git diff check passed. Git index/history changes remain
  to be committed by the user (metadata read-only; incomplete gates).

Decisions:
- Keep release marked pre-release until the checklist is completed. Use
  the already documented OS-appropriate deployment and security defaults;
  no changes to the frozen API, model, scanner, notifier, or database schema.
- Do not publish binaries or make the old repository public just because
  the Windows build works. License/notice and source distribution review
  remains a separate prerequisite.

Next: stage/review the cleanup, choose a private-history-safe publication path,
resolve the dev dependency upgrade and fresh Python/npm audits, generate Nix
lock and run native CI, complete authorized target smoke tests and third-party
license review. Only then publish reviewed source and candidate artifacts.

## T1 repair - Stabilize reverse DNS timeout test - 2026-12-21

Status: done

Model/effort: GPT-6 / as run

Done:
- Synchronized the offline test with worker startup and pending-future
  completion. It checks the pending limit, duplicate suppression, negative
  caching of the timed-out lookup, and recovery for the exact second address.
- Verified the existing pytest 9.0.3, pytest-asyncio 1.5.0, pytest-cov 7.0.0 and
  Vitest 5.1.2 pins. The npm lockfile has no Tinypool entry.

Decisions:
- Keep the 20 ms deadline for the blocked lookup and use one second for
  recovery. In the resolver, the pending slot stays occupied until the
  shared future completes. The completion callback clears the slot and
  consumes late errors. A waiter can cache its own result or timeout.
  The review found no production defect explaining the reported failure.

Checks:
- Python 3.12.10. Fingerprint suite 13 passed and 5 subtests passed. The DNS
  test passed 50/50 isolated runs. Full pytest passed 5/5 with hard-link
  support, each with 135 passed, 63 subtests passed, 1 POSIX-only skip, 14
  warnings, and 92.04% coverage against the existing 90% gate.
- Ruff lint and format, strict mypy, and pip check passed. pip-audit found
  no known vulnerabilities in audited dependencies and skipped the local
  netguard-lan package because it is absent from PyPI.
- The editable reinstall was unverified. The isolated build could not
  resolve PyPI for setuptools. The offline, non-isolated retry failed in
  setuptools while expanding a sandbox path. Checks used the existing
  Python 3.12 virtual environment with the pinned dependencies.

Next: handoff section 3, warning cleanup.

## T11 repair - Python and Svelte warning cleanup - 2026-12-21

Status: done

Model/effort: GPT-6 / as run

Done:
- Updated Typer to 0.29.5, which vendors Click, and aligned the runtime
  requirements file. Matched typing-extensions to the existing AnyIO pin
  after the documented requirements-file install exposed a resolver conflict.
- Replaced the Windows POSIX-mode warning with guidance to verify the file
  ACL or use environment variable references for plaintext secrets. Retained
  the world-readable warning on POSIX and exercised both platform branches.
- Migrated six affected Svelte components to typed props, runes, and class
  expressions while preserving their existing callbacks, bindings and classes.

Decisions:
- Keep the Windows warning for plaintext config secrets because the loader
  does not verify ACLs. Use environment references in unrelated test fixtures.
- Leave the npm esbuild script approval unchanged. The frontend build works
  with the current script policy.

Checks:
- Focused Python tests passed with warnings as errors (22 passed).
  The full suite also passed with warnings as errors (135 passed, 63 subtests
  passed, 1 POSIX-only skip, 92.05% coverage). Ruff lint and format, strict
  mypy, editable installation, and pip check passed.
- pip-audit found no known vulnerabilities in the audited dependencies.
  The local package was skipped because it is absent from PyPI.
- npm ci, both npm audits, svelte-check (0 errors, 0 warnings), Vitest (8
  passed), and the Vite build passed. npm ci still reported the esbuild
  approval notice. The editable install reported a setuptools discovery
  warning for package data.
- The documented requirements-file install resolved in a pip dry run after
  aligning typing-extensions with AnyIO.

Next: handoff section 4, release validation, when requested.

## R6 - Native release validation - 2026-12-21

Status: blocked for public release

Model/effort: GPT-6 / as run

Done:
- Reproduced a Windows launch failure with the documented bare Cargo release
  build. WebView2 tried the Vite development URL and showed connection
  refused. Added `tauri/custom-protocol` to the release workflow, Linux CI
  build, Nix package, and local build instructions. Rebuilt with native
  x86_64 MSVC and confirmed the current Vite entry is embedded.
- Staged the unsigned PE x64 SafeHome 0.1.0 executable and checksum under the
  ignored `release/validation-5733aac/` directory. Verified the blue
  house-and-padlock icon and launched Overview, Settings, Devices and Alerts.
  SHA-256: `D6DC403F3037EA35BE42A2ED63E348A399BDE6AA0ED07165B851A3EB262E1398`.
- Reviewed README, SECURITY.md, LICENSES.md and release instructions. The
  private Arabic README exists locally and is ignored. Confirmed Scapy
  2.8.0 is GPL-2.0-only. The Python daemon can use its GPLv2 option when
  combined with Scapy. The GPLv3-only desktop communicates over HTTP/SSE.
- Inspected 108 current tracked paths and 977 distinct historical paths.
  No current tracked virtualenv, generated artifact, or private-file candidate.
  The 869 paths from the old audit virtualenv remain in history. A focused
  review of 211 project text blobs found no high-confidence credential
  patterns. It excluded the historical virtualenv and is limited to the
  selected patterns.

Decisions:
- Keep the build local as a validation candidate. It uses the working-tree
  renderer lockfile and pre-existing dependency changes. Release validation
  did not change or stage those dependency edits.
- Treat redistribution of the Nmap-derived OUI subset and the supplied icon
  as unresolved. The included license files preserve first-party terms and
  the prior MIT notice. A complete third-party notice and corresponding-source
  review is still outstanding.

Checks:
- Native Rust formatting, strict Clippy, locked tests and release builds
  passed for core (7 tests) and desktop (3 tests). The desktop gates also
  passed with the production renderer enabled. Refreshed Cargo audit found
  zero known vulnerabilities and six unmaintained warnings in the desktop
  lockfile for `zbus_names`, `zvariant` and `zvariant_derive`.
- Svelte check (zero errors/warnings), Vitest (8), Vite build, offline
  model assertions, Ruff lint and format, strict mypy and pytest passed.
  Python reported 135 passed, 1 POSIX-only skip, zero warnings and 92.05%
  coverage. The six-cycle offline CLI demo passed with UTF-8 stdout.
- A reachable native loopback fixture returned 500 simulated devices, but
  the desktop reported "Cannot store token in OS credential store" both
  from the computer-use launch and a native Windows launch. Live GUI data and
  OS toast delivery remain unverified. The notification policy and click
  routing passed Rust tests. The test fixture was stopped and no fixture
  credential or SafeHome settings file remained.
- Native Linux and macOS builds and the Nix build could not run on this
  Windows host. Reviewed the CI matrix and Nix job. No `flake.lock` exists,
  and there are no native runner results for this candidate.

Next: validate the connected GUI and OS notifications on a Windows host with
a working credential store, run native Linux/macOS and Nix, and resolve
redistribution and corresponding-source obligations before any public release.

## T8 repair - Windows session-only credentials and demo toast - 2026-12-21

Status: done

Model/effort: GPT-6 / as run

Done:
- Reproduced the credential failure outside the app with a unique synthetic
  credential. Windows returned error 8 for enterprise, local-machine and
  session persistence even though the session advertised generic credential
  support. The check did not establish why the Windows store returned it.
- A Windows keyring platform or storage-access failure now lets the client
  use a freshly entered, validated token in memory for the connection. The
  renderer receives only a storage status and explains when a token was not
  saved. Working keyrings still save and load tokens as before.
- Updated the CI packaging regression to require the production renderer
  feature added in R6. The first full run caught the outdated expectation.

Decisions:
- No alternate credential persistence. Disconnecting ends session-only
  access, and a blank-token manual reconnect still requires a saved token.
- Built the Windows candidate locally under the ignored
  `release/credential-smoke-9b0d8b3/` directory. No remote release action.

Checks:
- Native MSVC Rust format, strict Clippy, 4 desktop tests and the locked
  production build passed. Svelte check passed with zero diagnostics,
  8 frontend tests passed, and Vite built successfully.
- Scoped packaging tests, Ruff, strict mypy, and full Python tests passed
  (135 passed, 63 subtests, 1 POSIX-only skip, no warnings, 92.05% coverage).
- Connected the rebuilt GUI to the real authenticated loopback web API with
  `DemoScanner` and a controlled demo clock. Verified Live status and the
  session-only notice, then advanced six scripted cycles. The Alerts view
  showed the gateway alert. Windows notification history went from zero
  matching SafeHome toasts to three (one high and two critical).
- Disconnected, verified a blank-token reconnect asked for a token, closed
  the GUI and shut down the demo. Removed the test-only URL settings and
  confirmed there was no saved fixture credential.
- SHA-256: `fdced2e7102398908ad5954f35fc2d3a8937b41646cc6802056a0515bf7824fa`.

Next: the remaining native Linux/macOS, Nix and redistribution checks in R6.

## R6 follow-up - Cross-platform and redistribution checks - 2026-12-21

Status: blocked for public release

Model/effort: GPT-6 / as run

Done:
- Checked the release runner labels, CI and Nix build steps, Nix fileset
  paths, native icons, and contents of an in-memory source archive of HEAD.
  Its 108 files included the project licenses and build lockfiles and
  excluded the private README, local environments and release outputs.
- Built a temporary Python wheel. It declares GPL-2.0-or-later and contains
  the three license texts, project license map and bundled OUI CSV. Scapy
  remains a separately installed GPL-2.0-only dependency. Setuptools still
  issued package-data discovery notices for data and web templates.
- Built a temporary renderer with source maps and identified Svelte,
  esm-env and the Tauri JavaScript API in the bundle. Their upstream
  license files are available locally. Reviewed the locked Rust metadata
  for Linux x64 and ARM64, macOS Intel and ARM64, and Windows x64. All
  registry crates in the inspected normal/build graphs declare license
  metadata. This does not identify every component distributed in a
  binary or satisfy the notice and corresponding-source requirements.
- Checked provenance of the 290-row Nmap-derived OUI table and verified
  that the tracked artwork source matches the retained transparent input.
  Documented the unresolved grants and artifact notice gaps in LICENSES.md.

Decisions:
- Leave distribution blocked pending OUI and artwork clearance and a
  per-artifact third-party notice and corresponding-source review.
  Current project license files are present. The release recipes do not
  assemble a complete third-party notice or source package.
- Use local cross-target type checks as evidence only for compilation in
  check mode. No workflow was dispatched and no source or binaries were
  published.

Checks:
- Rust core locked cross-target `cargo check` passed for Linux x64 and
  macOS Intel/ARM64 after retrying with an MSVC host toolchain. The first
  GNU-host attempt could not link its own build scripts. The Tauri
  desktop first lacked cached target dependencies and was retried online.
  Linux then stopped at GLib cross-`pkg-config`; both macOS checks stopped
  at missing Apple SDK `TargetConditionals.h` in ring. Native builds and
  GUI smoke tests remain unverified.
- Both Nix files passed a standalone syntax parse. No Nix executable or
  native Linux runner was available, and `flake.lock` is absent. Evaluation,
  a locked build and launcher checks remain unverified. The existing Nix
  workflow uses an x64 runner while the flake also declares ARM64.
- GitHub Actions read-only requests for the exact commit returned HTTP
  404 for CI, release and Nix. No runner logs for this commit were available.
- Scoped packaging tests, Ruff lint and format, strict mypy, and the full
  Python suite passed (135 passed, 63 subtests passed, 1 POSIX-only skip,
  zero warnings and 92.05% coverage).

Next: run the desktop release builds and demo smoke checks on native
Linux and macOS, generate and validate the Nix lock on Linux, and resolve
the redistribution gates before public release.

## R6 Nix - Verify and pin the package inputs - 2026-12-21

Status: lock and CI checks done; native Nix validation blocked

Model/effort: GPT-6 / as run

Done:
- Pinned Nixpkgs to
  `23bf3288d87fd6d46b0f2ef6e7050b770839f5d6`, the revision reported by
  both the official `nixos-unstable` branch and channel on December 21.
  Computed the hash of the official GitHub archive in Nix archive format
  and matched the hash and timestamp in the public nixpkgs-wayland lock.
  NAR SHA-256: `sha256-NxW4dvb9hbBje56jymYsBWiG0ychvcbDJknuLDnO7zE=`.
- Configured the Nix workflow to use the checked-in lock on Linux x64
  and ARM64. Both jobs test readability of the launcher and icon and
  executability of the installed program. Removed per-run lock generation
  and upload.

Decisions:
- Keep updates explicit. Both CI Nix commands disallow lockfile updates.
  Package inputs and source stay local. No workflow was dispatched.

Checks:
- Compared the archive's revision, timestamp, and NAR hash with upstream
  records. Actionlint 1.7.12 and the four offline packaging tests passed.
- Ruff lint and format, strict mypy and pytest passed (136 passed,
  63 subtests, 1 POSIX-only skip, no warnings, 92.05% coverage).
- This host has no Nix executable. Actual flake evaluation, Nix package
  builds and launcher verification still require the Linux Nix runners.

Next: run the Nix jobs on authorized Linux runners; proceed with the
redistribution rights and notice review while native platform builds remain
deferred.

## R6 Nix - Validate the locked x64 package - 2026-12-22

Status: x64 build and checks passed; ARM64 package build outstanding

Model/effort: GPT-6 / as run

Done:
- Ran Nix 2.18.1 in a disposable Ubuntu 24.04 x64 VirtualBox guest. The
  Ubuntu daemon socket could not start, so the guest used a local Nix store.
- Both Linux package definitions evaluated with lockfile updates disabled.
  The initial Windows source archive contained CRLF in Nix's inline shell
  phases, and the renderer check failed with `$'\r': command not found`.
  Commit `8d7be42` preserves LF in Nix files and checks the Git attribute.
  Confirmed both Nix files have LF in a Windows archive of that commit.
- Built the locked x64 package using the LF source. The renderer passed
  its checks and all four Rust desktop tests passed. Resumed the same
  guest after it was saved during Rust compilation.

Checks:
- `nix build .#safehome --no-update-lock-file --print-build-logs` and
  `nix flake check --no-update-lock-file --print-build-logs` passed on x64.
  The executable, icon and desktop launcher were present at the specified
  install paths. The guest reported `SAFEHOME_NIX_RESULT=0`. The local log
  is at `release/nix-validation-8d7be42/nix-x64.log`.
- Packaging tests, Ruff lint and format, strict mypy and pytest passed
  (136 passed, 63 subtests, 1 POSIX-only skip, no warnings, 92.05% coverage).

Decisions:
- Removed the temporary VM and its disks after shutdown. No workflow ran
  and no source or package was published during this validation.
- ARM64 evaluation passed. The build and installed-file checks still need
  an ARM64 Nix runner. The x64 checks verified file installation paths.

Next: ARM64 Nix build and installed-file checks on its runner. Continue
the remaining redistribution work independently of the deferred native GUI
smoke tests.

## R6 - Replace assets with documented redistribution terms - 2026-12-22

Status: asset replacements and renderer notices done; native runner and
full third-party distribution checks outstanding

Done:
- Rebuilt the bundled OUI table from Debian's IEEE registry snapshot
  `ieee-data` 20260625 after checking the archive's data notice. Retained
  all 290 prefixes. Updated the tests to check the registry's exact Cisco
  and Espressif labels.
- Drew an original blue house-and-lock icon in SVG and regenerated the PNG,
  ICO and ICNS from it. The previously staged executables predate the
  replacement.
- Added the MIT notices for the bundled Svelte, esm-env and Tauri API
  renderer code to the Windows, Unix and Nix packaging paths.

Checks:
- Scoped fingerprint and packaging tests, Ruff, strict mypy and full pytest
  passed (136 passed, one POSIX-only skip, 92.05% coverage). Svelte check,
  eight frontend tests, Vite build and the locked Windows MSVC release build
  passed with the new artwork.
- No usable ARM64 or macOS runner was found. Read-only GitHub Actions
  requests returned 404. The existing x64 Nix build and ARM64 evaluation
  predate these asset and packaging changes. Native desktop demo smoke tests
  and the ARM64 package build remain outstanding.

Next: run the updated packages on suitable native runners, and finish the
Rust and per-artifact corresponding-source and notice review.

## R6 — Windows x64 candidate and restored artwork — 2026-12-22
Status: done
Model/effort: Codex, local release validation
Done:
- Restored the owner's AI-generated PNG and original ICO, PNG and ICNS
  byte-for-byte from 4b411a9. Verified all six ICO entries in the locked
  MSVC production executable, SHA-256
  f3a6198d9686284f43a87f49eb73422a8c94233640fdfa94c09bbe60dad14fa2.
- Staged an unsigned Windows-only candidate under ignored release/final.
  Included the renderer and Rust notices, WebView2 SDK notices, build
  instructions and lock-verified dependency archives. Compared 11,485 Cargo
  files and 1,779 npm files against 276 crate and 65 npm archives.
- Matched the dev requirements to pyproject after the 3.11 audit found
  PYSEC-2026-1845 in the older pytest pin. Both fresh CI installs passed.
Decisions:
- Linux, macOS and Nix excluded for this candidate. Leave Git publication
  and history handling to the owner. No signing or publishing.
- Defer six RustSec maintenance warnings for zbus_names, zvariant and
  zvariant_derive. None of these packages appeared in the Windows build.
Checks:
- Ruff lint and format, strict mypy, Python 3.11 and 3.12 with web extras
  (136 passed each, one POSIX skip, 92.02% and 92.05%), Svelte check,
  8 frontend tests, Vite, 7 Rust core and 4 desktop tests passed.
- Both Python dependency audits (editable project excluded), npm production
  and full audits and both Cargo lockfile audits found no known vulnerabilities.
- Staged GUI connected and reconnected to an authenticated loopback demo.
  The default ten-minute learning period suppressed alerts during a short
  run. Repeated with learning disabled in the disposable demo only.
  Confirmed a new critical SafeHome toast in Windows notification history
  when DemoScanner changed the gateway MAC on scan six.
Next: owner review of the unsigned candidate and clean source publication.

## LNX1 — Standard Linux installation with Nix and systemd — 2026-12-21 (UTC)
Status: blocked (native Linux acceptance check)
Model/effort: Codex, local implementation and verification
Done:
- Added a Python 3.12 daemon package with SHA-256-locked wheels for both
  Linux architectures, and a system installation package that reuses the
  existing SafeHome desktop derivation and hardened systemd units.
- Added an idempotent installer, generated service credentials, loopback
  authenticated API, credential attempt throttling and specific missing
  command/configuration diagnostics. Added offline tests and a Linux desktop
  smoke check. Documented installation, group access and scanner setup.
Decisions:
- Keep the web service free of raw socket capabilities. Enable it by default
  and require explicit authorized scope before the separate scanner starts.
  Keep the local API token outside the Nix store in a mode-0640 file owned by
  `netguard:netguard-admin`. Desktop connection uses manual entry in Phase 1.
- Use PyPI wheels at the existing runtime pins. Lock the unpinned web
  transitive dependencies Click and OpenTelemetry API, and omit optional mDNS.
- Update the frozen API documentation for the required 32-character token and
  HTTP 429 with Retry-After after five failed credential attempts per peer in a
  60-second window. Keep endpoint payload shapes and the configuration schema.
Checks:
- Ruff lint and format passed. Strict mypy passed for Windows and the Linux
  platform type-check target. Standard Windows pytest passed (140 passed,
  4 skipped, 91.28% coverage). Windows pytest with all exact runtime pins
  from the Nix wheel lock passed (141 passed, 3 skipped, 91.39% coverage).
- npm test passed (8 tests). The Windows GNU linker lacked `libgcc` and
  `libgcc_eh`. Retried with MSVC and both locked Cargo suites passed (7 core,
  4 desktop).
- Verified all 28 downloaded wheel hashes and dependency metadata for both
  Linux architectures. Bash and Nix syntax checks passed.
- `nix flake check` could not start because Nix is absent from the Windows
  host. Checked WSL as a fallback and found it unavailable. Clean Linux
  builds, systemd startup/reboot, and a native desktop connection remain
  unverified.
Next: Phase 1 owner review and acceptance check on a clean Linux system.

## LNX2 — Local desktop setup and Debian packaging — 2026-12-21 (UTC)
Status: blocked (native package output and acceptance deferred)
Model/effort: Codex, implementation and local verification
Done:
- Added a native Linux local connection action that reads the protected file
  and saves the token to the keyring for the fixed loopback origin. Retained
  the manually entered token and URL for remote connections.
- Added first-run interface and CIDR selection with an unchecked authorization
  control. The separate administrator-authenticated helper validates the
  directly attached scope, preserves existing configuration, and enables the
  scanner only after authorization. The desktop and web service stay unprivileged.
- Added the native Debian build and a manual amd64/arm64 workflow. The package
  stages the desktop, daemon, credential provisioning, helper and shared
  systemd units. Updated README installation and verification steps.
Decisions:
- Use the distribution's polkit agent with a fixed system helper for initial
  setup. The configuration writer accepts identical retries after a failed
  service start, while other existing configurations require administrator review.
- Build the desktop on Debian Bookworm and bundle the same pinned runtime
  dependencies for system Python 3.11 through 3.14. The package preserves
  state and credentials on removal. Native acceptance runs on isolated Linux.
Checks:
- Ruff lint and format passed, and mypy strict passed for both Windows and
  the Linux target. Pytest passed on Windows (149 passed, 5 skipped, 90.64% coverage).
- Svelte check, npm test (10 tests), Vite build and Cargo format passed. On
  Windows MSVC, Rust core passed 7 tests and Tauri passed 5. The Linux-specific
  Rust module and its tests also type-checked for x86_64 Linux.
- Staged the Python wheel payload for all eight architecture/Python pairs,
  verified 40 dependency hashes and inspected the native ELF architectures.
  Shell syntax, generated systemd unit commands and Nix syntax passed.
- `nix flake check` failed to launch because Nix is unavailable. Docker is
  absent and WSL is unavailable, so the amd64/arm64 `.deb` files and Linux
  desktop/systemd end-to-end behavior could not be built and tested on this host.
Next: owner testing on Linux and native Debian package builds.
