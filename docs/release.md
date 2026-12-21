# SafeHome 0.1.0 — desktop release

SafeHome is a desktop client for the separate `netguard` Python monitoring
daemon. It does not include Python, launch the daemon or perform scans itself.
These are unsigned native executables, not installers. Run only trusted builds
on the matching operating system and CPU architecture.

The current local candidate is **Windows x64 only**. Linux, macOS and Nix
are deferred. The multi-platform instructions below describe future builds.
Keep the executable together with the project source, dependency archives,
notices, build instructions and checksums in the candidate folder. The
manual CI workflow does not reproduce this local dependency bundle.
Regenerate these materials when rebuilding from a different source tree.

## Public release checklist

Treat 0.1.0 as a pre-release until these gates have been completed:

- Verify clean tracked source and review Git history for previously committed
  environments, personal paths, secrets and runtime data. An ignore rule does
  not remove existing Git history. If historical privacy is a concern, publish
  a clean new source repository rather than exposing the old history.
- Run all quality and dependency audit jobs on the exact commit: Python
  3.11/3.12 with web extras, frontend production/development audits, both Rust
  crates, and locked release builds. Resolve known vulnerabilities or document
  an evidence-based decision for non-vulnerability warnings.
- Review the committed `flake.lock`. Pass the locked Nix build and verify the
  launcher on Linux x64 and ARM64. Test native builds on all claimed platforms.
- Smoke-test the actual Windows, Linux and macOS GUI against the demo daemon,
  including reconnect, credentials, alerts and notifications. Validate live
  discovery only on a network you own or are authorized to monitor.
- Verify component licenses, third-party notices and corresponding-source
  obligations. See `LICENSES.md` for the registry and artwork provenance.
  Keep the exact source archive and build instructions with the
  binaries. The release workflow produces a tracked project source archive,
  commit identifier and SHA-256 checksums; review any additional dependency
  source/notice obligations before distribution.
- Confirm the actual executable hashes and publish clear unsigned/pre-release
  status. Do not claim a security certification or platform support not tested.

No public repository visibility change or release publication is performed by
the build workflow. Its artifacts are candidates, not an automatic public release.

The SafeHome app icon uses the owner's AI-generated house-and-lock image on a
transparent background. Native Windows ICO, Linux PNG and macOS ICNS assets
are included in the desktop source. The idle tray shows the brand; a numeric
badge remains visible when unacknowledged alerts are present.

## License and public distribution

The SafeHome desktop is GPL-3.0-only; the separate Python daemon is
GPL-2.0-or-later (GPLv2 when combined with Scapy). See `LICENSES.md`.
Keep `LICENSE`, `LICENSE-GPL-2.0`, `LICENSE-MIT`, `LICENSES.md` and
`LICENSE-THIRD-PARTY-RENDERER` with
the release; the MIT file preserves the original copyright and permission
notice. Third-party components keep their own licenses. Before public binary
distribution, provide the corresponding source for the exact build and all
required third-party notices and source under their applicable terms. These
build artifacts alone are not a completed public distribution package.

## Release layout

| Platform | Executable after extraction |
| --- | --- |
| Windows x64 | `windows-x64/SafeHome.exe` |
| Linux x64 (Ubuntu 24.04 build) | `linux-x64/SafeHome` |
| macOS Apple Silicon | `macos-arm64/SafeHome` |
| macOS Intel | `macos-x64/SafeHome` |

Windows builds also provide `windows-x64/SafeHome-0.1.0-windows-x64.exe`
(versioned name) to avoid stale Explorer icon cache entries. Recreate any
shortcut pointing to an older build. The versioned and unversioned files are
identical.

Only platforms whose artifacts have actually been built will be present.
The manual **Build SafeHome desktop releases** GitHub Actions workflow builds
and tests each platform on its native runner. Download the successful artifacts
from the workflow run and extract into the local `release/` directory. Unix
artifacts contain a `.tar.gz` to preserve executable permissions.

On Linux with Nix flakes enabled, install the source checkout and its pinned
inputs via `nix profile install .#safehome`. Run `nix run .` to try it
without installing. See the README's Nix section for backend setup and
validation status. The Nix package is the desktop client, not the daemon.

## Run with the demo daemon

From the source checkout, using an accessible Python 3.11 or newer, create a
virtual environment and install the backend with web support. For Windows:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e '.[web]'
$demoDir = Join-Path $env:TEMP ("safehome-demo-" + [guid]::NewGuid().ToString("N"))
$demoConfig = Join-Path $demoDir "config.yaml"
$env:STATE_DIRECTORY = Join-Path $demoDir "state"
.\.venv\Scripts\netguard.exe --config $demoConfig init --demo
$env:NETGUARD_WEB_TOKEN = [guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N")
$configText = Get-Content -LiteralPath $demoConfig -Raw
$configText.Replace("  auth_token: ''", '  auth_token: "${NETGUARD_WEB_TOKEN}"') | Set-Content -LiteralPath $demoConfig -Encoding utf8
.\.venv\Scripts\netguard.exe --config $demoConfig run --web
```

For Linux/macOS:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[web]'
demo_dir=$(mktemp -d)
export STATE_DIRECTORY="$demo_dir/state"
.venv/bin/netguard --config "$demo_dir/config.yaml" init --demo
export NETGUARD_WEB_TOKEN=$(.venv/bin/python -c 'import secrets; print(secrets.token_hex(32))')
# In an editor set web.auth_token in "$demo_dir/config.yaml" to '${NETGUARD_WEB_TOKEN}'.
.venv/bin/netguard --config "$demo_dir/config.yaml" run --web
```

Use an unused config path or back up an existing config first; do not overwrite
existing monitoring settings. Keep the daemon terminal open. Start SafeHome
from the release directory, open Settings, enter the daemon's loopback URL
(default `http://127.0.0.1:8080`) and the value of `NETGUARD_WEB_TOKEN`
(not the literal environment-variable reference in the config).
Windows supports demo monitoring and connecting to a remote daemon; real LAN
scanning requires Linux or macOS. See the project README for remote SSH tunnel
setup and authorized-network monitoring.

## Runtime requirements

- Windows: WebView2 Runtime. Windows Credential Manager is required to reuse
  saved tokens. If Windows cannot save an entered token, SafeHome can connect
  with it for the current connection.
- Linux: WebKitGTK 4.1, GTK/tray runtime libraries, a working desktop Secret
  Service keyring and session D-Bus. The binary requires compatible system libraries.
- macOS: a working Keychain and a compatible macOS version/architecture.
  Run the extracted executable from Terminal; this is not a notarized `.app`.

Native builds are not signed or notarized and have not been certified for all
OS versions. Native GUI interaction and OS notification delivery require manual
verification. Existing dependency-audit limitations are recorded in PROGRESS.md.

## Build locally on the target OS

From `gui/` run `npm ci`, `npm run check`, `npm test`, `npm run build`, then
from `gui/src-tauri/` run `cargo test --locked` and
`cargo build --locked --release --features tauri/custom-protocol`. The feature
embeds the production renderer so the executable can launch without a development
server. Copy the resulting `target/release/safehome`
(`safehome.exe` on Windows) to the platform folder listed above. See the project
README for native toolchain prerequisites.
