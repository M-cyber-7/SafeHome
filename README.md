# SafeHome (netguard-lan)

A defensive home-network monitor for an IPv4 LAN you own or are authorized to
monitor. SafeHome discovers local devices, fingerprints their identities,
checks a bounded set of known risky TCP services and records changes and
alerts. It is not an intrusion prevention system and does not block devices.

## Architecture

```text
Authorized IPv4 LAN
        |
   ARP discovery + bounded TCP connect checks
        |
   Python daemon: fingerprint -> rules -> SQLite (WAL)
        |                         |          |
        |                         |          +-- CLI / retained history
        |                         +-- Console / Telegram / Discord alerts
        +-- REST + SSE (loopback, bearer token)
                    |                      |
              Web dashboard       Rust / Tauri desktop client
```

The daemon is the only component that discovers devices or checks ports. The
desktop client needs no elevated privileges. The Python web dashboard provides
a browser-based fallback for a headless Raspberry Pi. See the
[REST/SSE contract](docs/API.md).

## Threat model and limitations

- Detect changes in observations compared with past state (new MAC, service,
  gateway changes, duplicate IP, liveness); these are signals for investigation,
  not proof of a compromise. The first ten minutes of learning suppress alerts.
- ARP observes a directly connected IPv4 Layer-2 broadcast domain, not all of
  the internet, other VLANs, routed subnets or IPv6. Switch isolation, guest
  networks and Wi-Fi client isolation can hide devices. Sleeping or firewalled
  devices can be missed. Passive sniffing and packet capture storage are omitted.
- MAC addresses can be spoofed or randomized. An OUI vendor and hostname are
  hints, not authenticated identities. A randomized address may represent a
  VM, guest or the same phone under a new identity. Do not automatically trust
  a device due to a familiar hostname.
- Gateway trust-on-first-use (TOFU) can learn an already-compromised gateway.
  Establish the first baseline on a known-good network; verify an unexpected
  router change independently before resetting it.
- TCP success means a connection was accepted, not that a service is exploitable.
  A timeout does not prove that a port is closed. No exploitation, brute force,
  credentials testing, arbitrary-IP port targets or intrusion prevention.
- The default scope is private or link-local IPv4, with a 1,024-address cap.
  Discovery is rate-limited, and port checks target only recently discovered
  hosts. Use the default safety restrictions rather than widening them.
- Keep the daemon, database, API token and notification credentials private.
  Alert destinations receive network metadata; enable them only if authorized.

## Quickstart

**Prerequisites:** Python 3.11+, Git (for the source checkout), and a private
working directory. Linux/Raspberry Pi OS and Ubuntu are the intended live
deployment platforms.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt -e '.[web]'
netguard init
netguard doctor
netguard demo
# After reviewing the configured scope and privileges:
netguard run
```

The virtual environment isolates Python dependencies. `init` writes the default
configuration at `~/.config/netguard/config.yaml` using the local interface and
route; it refuses to overwrite an existing file. Review the configuration
before starting real discovery. `doctor` reports configuration, network,
dependency and permission diagnostics; `demo` uses a temporary database and
scripted observations without real traffic, root or notification delivery.
Use `netguard --config PATH doctor` to inspect an explicit config and
`netguard --config PATH config show` for redacted settings.

For a single authorized scan and stored observations:

```sh
netguard scan
netguard scan --ports
netguard devices --online
netguard alerts --since 24h
netguard ports
```

Run only one scanning daemon or manual scanner per database. Stop it with
Ctrl+C or SIGTERM. For help with trust, device labels, acknowledgements,
exports, retention and gateway reset use `netguard --help` and each
subcommand's `--help`.

### Linux, Raspberry Pi, macOS and Windows

On Debian/Ubuntu/Raspberry Pi OS install the base dependencies:

```sh
sudo apt-get update
sudo apt-get install python3 python3-venv iproute2 libcap2-bin sqlite3
```

Nmap is optional, and only used if explicitly configured; use the built-in
Scapy or ARP-table fallback in normal deployments. On macOS use a supported
Python, a venv and the built-in route and ifconfig utilities; live discovery
is best-effort and raw BPF privileges may be necessary. macOS does not have
Linux file capabilities. Avoid running the dashboard or desktop as root.
Use a Linux scanner on the LAN where feasible and connect remotely via SSH.

Windows supports demo/offline development only for the scanner. Use an
isolated demo configuration and state directory so this sequence cannot reuse
a real scanner's configuration. Run from a private directory in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt -e ".[web]"
$demoDir = Join-Path $env:TEMP ("netguard-demo-" + [guid]::NewGuid().ToString("N"))
$demoConfig = Join-Path $demoDir "config.yaml"
$env:STATE_DIRECTORY = Join-Path $demoDir "state"
netguard --config "$demoConfig" init --demo
$env:NETGUARD_WEB_TOKEN = [guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N")
$configText = Get-Content -LiteralPath $demoConfig -Raw
$configText.Replace("  auth_token: ''", '  auth_token: "${NETGUARD_WEB_TOKEN}"') | Set-Content -LiteralPath $demoConfig -Encoding utf8
netguard --config "$demoConfig" doctor
netguard demo
netguard --config "$demoConfig" run --web
```

The last command runs the demo backend, not a real LAN scan. Open
http://127.0.0.1:8080 and use the value of `NETGUARD_WEB_TOKEN` in the dashboard
or desktop Settings. Stop with Ctrl+C; remove the temporary demo directory
when finished. If port 8080 is already in use, set a different `web.port`
in the demo YAML. The Windows desktop app can also connect to a Linux daemon.
`python main.py` from the checkout invokes the same CLI if the console-script
launcher is unavailable (a functioning Python environment is still required).

### Raw packet privileges on Linux

Prefer the systemd unit below, which grants only the scanner process
`CAP_NET_RAW` through service-scoped ambient and bounding capabilities.
Avoid granting capabilities to the system-wide Python interpreter.

For a temporary interactive scan, if necessary, create a **dedicated copied
interpreter** in your private project directory, not the system Python:

```sh
python3 -m venv --copies .venv-cap
. .venv-cap/bin/activate
python -m pip install -r requirements.txt -e .
dedicated_python=$(readlink -f "$(which python3)")
case "$dedicated_python" in
  "$(pwd -P)"/.venv-cap/bin/*)
    sudo setcap cap_net_raw+eip "$dedicated_python"
    getcap "$dedicated_python"
    ;;
  *) printf '%s\n' 'Refusing to modify a shared Python interpreter' ;;
esac
netguard doctor
# When finished, revoke the file capability on the verified dedicated path:
case "$dedicated_python" in
  "$(pwd -P)"/.venv-cap/bin/*) sudo setcap -r "$dedicated_python" ;;
esac
deactivate
```

File capabilities apply to anyone who can run the granted interpreter and
therefore expand its attack surface. Keep that environment private and remove
the capability after use. Never apply `setcap` to a symlink resolving outside
the dedicated environment. A capability may be lost on upgrades. Without raw
privilege, `auto` can use the less reliable ARP-table backend.

## Configure notifications

Console output is enabled by default. The example YAML shows all channel
settings. Minimum severity, cooldown, quiet hours, and liveness notification
policy are configurable. Store secrets in environment variables referenced
by the YAML, not in a source-controlled configuration. On systemd place them
in the mode-0600 environment file described below. A local interactive shell
can read a token without echoing it; don't pass tokens as command-line
arguments or paste them into a URL/browser history.

### Telegram

1. Message official [@BotFather](https://core.telegram.org/bots/features#botfather)
   with `/newbot`, choose a name and a unique bot username.
2. Protect the resulting bot token. Start a conversation with the bot or add
   it to an authorized group and send a message so the chat is known to it.
3. Obtain the chat identifier from the Bot API `getUpdates` response. In
   the activated venv use the following local helper with a newly created
   bot; it requests the token without echoing and prints IDs only:

   ```sh
   python - <<'PY'
   from getpass import getpass
   import re

   import httpx

   token = getpass("Bot token: ")
   if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token):
       raise SystemExit("Invalid bot token format")
   try:
       with httpx.Client(timeout=10, follow_redirects=False, trust_env=False) as client:
           response = client.get(
               "https://api.telegram.org/bot" + token + "/getUpdates"
           )
           response.raise_for_status()
           data = response.json()
           ids = {update["message"]["chat"]["id"] for update in data.get("result", [])
                  if "message" in update and "chat" in update["message"]}
       print("Chat IDs:", sorted(ids))
   except (httpx.HTTPError, ValueError, KeyError, TypeError):
       print("Could not retrieve chat IDs; check bot setup.")
   PY
   ```

4. Set `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` in the private
   environment; configure the existing `alerts.channels.telegram` fields:

   ```yaml
   alerts:
     channels:
       telegram:
         enabled: true
         bot_token: "${TELEGRAM_BOT_TOKEN}"
         chat_id: "${TELEGRAM_CHAT_ID}"
   ```

5. Run `netguard test-notify` to deliberately send a test notification.
   Rotate the token through BotFather if compromised.

### Discord

1. In the intended server, open Server Settings → Integrations → Webhooks,
   create a webhook for the intended private alert channel and copy its URL.
   See the [official webhook guide](https://support.discord.com/hc/en-us/articles/228383668).
2. Save the full HTTPS URL as `DISCORD_WEBHOOK_URL` in a protected
   environment. Edit only these existing config fields:

   ```yaml
   alerts:
     channels:
       discord:
         enabled: true
         webhook_url: "${DISCORD_WEBHOOK_URL}"
   ```

3. Run `netguard test-notify` after confirming the destination. Revoke or
   rotate a leaked webhook. Disable notification channels you don't use.
   Both providers use the existing HTTPS client with bounded retries and
   sanitized messages; Discord mentions are disabled.

## Rule reference

Severity describes a heuristic risk signal. Learning, cooldown and per-device
trust influence alerts; notification policy is separate from observation
storage. Review false positives before responding.

| Rule | Severity and trigger | False-positive sources and limitations |
| --- | --- | --- |
| NEW_DEVICE | Medium for an unseen MAC; configured severity for a locally administered MAC | A guest, new router, replacement adapter, VM or newly rotated private address is often legitimate. Hostname correlation is heuristic and never transfers trust. |
| RANDOMIZED_MAC_DEVICE | Info for a newly seen locally administered MAC; records a unique hostname correlation | VMs, containers, manually assigned addresses and vendor firmware may set the local bit without randomizing. DNS names can collide, change, or be spoofed. |
| NEW_OPEN_PORT | Profile severity, increased one level for unknown or blocked-watch trust, capped at critical | Software updates, maintenance, temporary listeners or a profile expansion may expose a legitimate service. The first post-learning scan can report existing services. |
| PORT_CLOSED | Info when a previously open port is absent from a scanned profile | Packet loss, filtering, temporary overload and timeouts can appear as closure; a connection scan does not prove the listener stopped. |
| DEVICE_OFFLINE | Low after the configured count of consecutive missed discovery cycles | Sleeping phones, Wi-Fi client isolation and intermittent ARP responses may hide a live device. Failed discovery never counts as a miss. |
| DEVICE_BACK_ONLINE | Low when a previously offline device responds; the same notification policy applies | Roaming, waking from sleep and intermittent connectivity may cause normal reconnects. |
| IP_CHANGED | Info when the selected assignment changes | DHCP renewal, static-address edits and address migration are common. Simultaneous addresses from one MAC are represented consistently instead of flipping on every reply. |
| IP_CONFLICT | High for two or more distinct MACs claiming the same IP in one observation | DHCP handover, proxy ARP, stale neighbour tables and redundancy may create transient duplicate claims. |
| ARP_SPOOF_SUSPECTED | Critical for an unexpected MAC at the gateway or multiple gateway claimants | Router replacement, failover/mesh, or a changed gateway can be legitimate. Trust-on-first-use can pin a compromised first observation; resolve the baseline through an audited reset. |
| MAC_CLAIMS_MULTIPLE_IPS | High when a non-baseline gateway claimant also claims other IPs, excluding configured exceptions | Proxy ARP, access points and mesh nodes can legitimately answer for several addresses. Gateway and configured exception MACs are exempt from this rule only. |

Rule results are indications for investigation; they do not establish that an attack occurred.
Alert messages contain validated addresses and port numbers rather than network names/banners.
Escape all dynamic values when producing notifier, console, web or desktop output.

## Port profiles

The default profiles in [ports.yaml](src/netguard/data/ports.yaml) are TCP-only.
Each category below shows the base severity; the new-open-port rule increases
severity by one level for non-trusted devices, capped at critical.

| Profile | Base severity | TCP ports / services |
| --- | --- | --- |
| Risky | Low | 22 SSH, 53 DNS, 80 HTTP, 8080 HTTP-alt, 8443 HTTPS-alt |
| Risky | Medium | 21 FTP, 25 SMTP, 110 POP3, 135 RPC, 139 NetBIOS, 143 IMAP, 554 RTSP, 1883 MQTT, 9100 printer |
| Risky | High | 23/2323 Telnet, 445 SMB, 3306 MySQL, 3389 RDP, 5432 PostgreSQL, 5900 VNC, 6379 Redis, 27017 MongoDB, 37215/52869 embedded services |
| Extended additions | Info | 443 HTTPS |
| Extended additions | Low | 465 SMTPS, 587 Submission, 631 IPP, 993 IMAPS, 995 POP3S, 5000/8000/8888 alternate web, 8883 MQTTS |
| Extended additions | High | 1433 MSSQL, 2049 NFS, 9200 Elasticsearch, 11211 Memcached |
| Custom | Known service severity, otherwise medium | Explicit user-configured TCP port numbers |

Extended includes the entire Risky profile (39 ports total vs 25).
Custom is bounded by configuration; never supply arbitrary target hosts.
Use an appropriate profile for your own LAN and interpret listening services
in context. TLS ports alone do not guarantee secure configuration.

## Web dashboard

Install the optional web dependencies (`.[web]`). Configure the existing
fields (a random ASCII bearer token of at least 32 characters in your private environment):

```yaml
web:
  enabled: false
  host: 127.0.0.1
  port: 8080
  auth_token: "${NETGUARD_WEB_TOKEN}"
  enable_docs: false
```

Start the integrated server with `netguard run --web` (or enable the web
setting), then visit http://127.0.0.1:8080 and enter the token. For a scanner
already running with web disabled, `netguard web` serves the same WAL DB
without scanning. Do not use both listeners on the same port.

The offline HTML shell and health endpoint are public; REST and SSE require
the bearer token. The client keeps the web token only in session memory.
After five invalid credential attempts in a 60-second window, requests
with credentials from that socket peer receive HTTP 429 with `Retry-After`
until the window ends. Local clients share the loopback peer address.
The API rejects different-origin browser mutations, limits request sizes
and pages, uses a strict CSP and renders hostile network names as text.
API docs are off by default. Standalone web mode refreshes stored snapshots
on a 30-second interval rather than relaying engine SSE; integrated mode
has live engine events. Always leave the server bound to loopback. A token on
plaintext LAN HTTP is not encryption; use SSH tunneling (below).

## Desktop GUI

The Tauri 2 desktop application is a pure client. It includes Overview,
virtualized Devices, device details/trust, recent Alerts/acknowledgement, and
Settings. Native high/critical notifications and alert badges are supplied
by the desktop shell. No scanning or elevation is performed by the app.

Install Rust stable, Node.js 24 LTS, and
[Tauri platform prerequisites](https://v2.tauri.app/start/prerequisites/).
On Debian/Ubuntu, for example:

```sh
sudo apt-get install build-essential pkg-config libwebkit2gtk-4.1-dev libayatana-appindicator3-dev libxdo-dev libssl-dev librsvg2-dev libdbus-1-dev
```

Linux needs a working desktop Secret Service keyring and session D-Bus;
Windows needs WebView2 and the native Rust MSVC toolchain/build tools;
macOS needs Xcode command-line tools and Keychain. The credentials are
stored by the OS keyring per validated daemon origin, with no plaintext
fallback. The renderer uses only local assets, strict CSP and typed IPC.
The Rust client rejects redirects and unencrypted non-loopback endpoints.

The desktop has reviewed npm and Cargo lockfiles. Use locked builds:

```sh
cd gui
npm ci
npm run tauri -- dev
npm run tauri -- build --no-bundle
```

The no-bundle release binary is under `gui/src-tauri/target/release/`
(`safehome.exe` on Windows, `safehome` on Linux/macOS). Install OS runtime libraries on the
destination host; copy the binary only to a matching operating system and
architecture. Signed/distributable OS-specific installers are not verified
in this environment; the no-bundle binary is the documented packaging
target. Run the native build on its target OS, not through cross-compiling.
See [release instructions](docs/release.md) for the ignored `release/` folder
and native Windows, Linux and macOS GitHub Actions build workflow.
The original SafeHome house-and-lock artwork has a transparent background.
Generate the desktop icon formats from `gui/` with
`npm run tauri -- icon src-tauri/icons/source.png`. The branded tray image is used when no alerts are pending, while
the numeric badge remains for unacknowledged alerts.

### Install on Linux with Nix and systemd

Use a standard `x86_64` or `aarch64` Linux distribution with systemd, a
system-wide Nix store, and the `nix-command` and `flakes` features enabled.
The desktop session needs D-Bus and a working Secret Service keyring. From
a clean, reviewed checkout, build as your desktop user and give only the
installer administrative privileges:

```sh
nix build .#linux-installation --no-update-lock-file --out-link result-safehome &&
  sudo "$(readlink -f result-safehome)/bin/safehome-install"
```

The installer registers the daemon and desktop closures in the system Nix
profile `/nix/var/nix/profiles/safehome`, registers the desktop launcher
and starts `netguard-web.service`. This service starts on boot, runs as
`netguard` without raw socket privileges, and listens on `127.0.0.1:8080`.
Check it with `systemctl status netguard-web.service`. Re-running the
installer preserves existing settings and the generated token. Use the
manual [systemd deployment](#systemd-deployment-linux) instructions for
existing units installed outside Nix. The installer reports a conflict
if an installation path is already in use.

On first start the service creates `/var/lib/netguard-credentials/api-token`
with mode `0640`, owned by `netguard:netguard-admin`. Grant access explicitly
to the desktop account you want to authorize:

```sh
sudo usermod -aG netguard-admin "$USER"
```

Sign out and back in to apply the group membership. Open SafeHome as your
desktop user and select **Connect to local service** in Settings. The native
client reads the protected token file, saves the token in the OS keyring,
and connects to `http://127.0.0.1:8080`. The daemon URL and manual token field
in Settings also support remote daemons, including connections over an SSH
tunnel. Use **Forget saved token** to remove the saved credential.

#### Enable LAN monitoring

The initial dashboard can connect with an empty database. On a fresh local
installation, SafeHome opens **Set up local monitoring**. Choose the interface
and enter an aligned, directly connected private IPv4 CIDR, such as
`192.168.1.0/24`. Check the authorization box only if you are authorized to
monitor that network. The action requires the distribution's `pkexec` and a
polkit authentication agent. After administrator approval, the setup helper
saves the scope and enables `netguard.service`. An existing configuration
requires administrator review. You can open connection settings and connect
to a remote daemon without authorizing local monitoring.

For headless or manually installed systems, create the scanner configuration
from the template if it is missing, then edit it:

```sh
sudo test ! -e /etc/netguard/config.yaml && sudo install -m 0640 -o root -g netguard \
  /nix/var/nix/profiles/safehome/share/netguard/config.example.yaml /etc/netguard/config.yaml
sudoedit /etc/netguard/config.yaml
```

Set `network.interface` and `network.subnet` to the authorized, directly
connected LAN. Set `safety.i_own_this_network: true` only after confirming
your authorization. Keep `web.enabled: false` and `database.path: auto`.
Then run `sudo systemctl enable --now netguard.service`. Verify both units
with `systemctl status netguard.service netguard-web.service`.

#### Verify the Nix installation

On Linux run `nix flake check --no-update-lock-file` for builds and a
scripted daemon demo. In a disposable desktop VM, test the installation
above with the scanner disabled. Run `python3 nix/check-install.py` as
the authorized desktop user after installation, after reinstalling, and
after a reboot. It checks the launcher, the protected token file and the
local authenticated API. Open SafeHome and confirm **Connect to local
service** works. In an isolated LAN, confirm the setup screen initially has
authorization unchecked, rejects an invalid scope, and starts the scanner
after you select an authorized scope and approve the system prompt.

`nix build .#netguard` builds the daemon alone, and `nix run .` launches the
desktop alone. The flake uses the checked-in Nixpkgs, Cargo and npm locks.
The daemon uses Python 3.12 and hash-verified PyPI wheels pinned to the
versions in `requirements.txt` and the `web` extra. The remaining web
dependencies, Click and OpenTelemetry API, are locked in
`nix/python-wheels.json`. The optional `mdns` extra is omitted. Nix uses
tracked source files from a Git checkout. Keep local credentials and
configuration outside the checkout.

### Install a Debian package

The native `.deb` build targets Ubuntu 24.04/26.04 LTS and 64-bit Raspberry
Pi OS Bookworm/Trixie on their applicable architectures. It packages the
desktop, Python daemon, first-run helper and both systemd units. Ubuntu and
Raspberry Pi OS provide the system Python used by the package, with locked
daemon dependencies bundled for Python 3.11 through 3.14. Nix is optional for
this installation method. [Ubuntu Python versions](https://ubuntu.com/developers/docs/reference/availability/python/) · [Raspberry Pi OS releases](https://www.raspberrypi.com/software/operating-systems/)

Build on a native Linux host of the desired architecture with Docker, using
the Bookworm builder as a normal user:

```sh
docker build --build-arg "BUILDER_UID=$(id -u)" -t safehome-debian-builder packaging/debian
docker run --rm --mount "type=bind,src=$PWD,dst=/work" safehome-debian-builder
```

The build produces `release/debian/safehome_<version>_<arch>.deb`. The
repository's manually triggered **Build SafeHome Debian packages** workflow
builds `amd64` and `arm64` separately. Install the matching package with APT:

```sh
safehome_arch=$(dpkg --print-architecture)
sudo apt install "./release/debian/safehome_0.1.0_${safehome_arch}.deb"
sudo usermod -aG netguard-admin "$USER"
```

Sign out and back in, open SafeHome from the desktop menu, and follow the
same local connection and setup steps above. The package automatically
enables the loopback web service. The authorization screen enables the
scanner. Upgrades preserve the token, configuration, database and service
enablement. Package removal preserves the local token, settings and data.
Run `python3 nix/check-install.py` to check the native installation as a
member of `netguard-admin`. On Debian installations, `safehome` and its
launcher are installed under `/usr`.

On Windows, Explorer may cache an older icon for an existing executable.
If `release/windows-x64/SafeHome.exe` still shows the previous artwork, launch
the freshly named `release/windows-x64/SafeHome-0.1.0-windows-x64.exe` instead
and recreate any old shortcut to that path. Both files contain the new icon.
In Settings connect to http://127.0.0.1:8080 and enter the daemon's token.
Choose Disconnect to stop retries; forgetting the token removes it from
the keyring.

For a remote Raspberry Pi, start the daemon or separate dashboard on its
loopback only. On your desktop, keep this SSH session open:

```sh
ssh -N -L 127.0.0.1:8080:127.0.0.1:8080 user@pi
```

Then enter http://127.0.0.1:8080 in the desktop Settings (or browser). Use
the Pi's API token. If local 8080 is occupied, change the first port to
8081 and connect to 8081 instead. Do not expose the Pi daemon's port publicly.

### Performance results

T9 recorded these observations in [PROGRESS.md](PROGRESS.md). The Windows
workspace could not resolve native/frontend dependencies, so the actual
desktop budgets remain unverified:

| Metric | Budget | Observed |
| --- | --- | --- |
| Native cold startup | < 1 s | Not measured |
| Native idle CPU | < 2% | Not measured |
| Native working set | < 150 MB | Not measured |
| Native 500-device scrolling | 60 fps | Not measured |
| Offline 500-device virtualization, 384 px viewport | Bounded rows | Maximum 17 rendered rows in model |
| Offline range calculations (Node 24.18.0) | Informational | 1,685 checks in 1.22 ms |

See [benchmark procedure](gui/benchmarks/README.md) to reproduce the native
measurements on a functioning desktop toolchain. Model results do not
establish actual rendering FPS, CPU, startup or RAM.

## systemd deployment (Linux)

The recommended production layout uses a root-installed venv and dedicated
non-login service account. The scanner service alone receives
`CAP_NET_RAW`. State is stored in `/var/lib/netguard` (private 0700) and
its config in `/etc/netguard` (private 0700). Fresh install from this
checkout; **do not overwrite existing configurations or credentials**:

```sh
getent passwd netguard >/dev/null || sudo useradd --system --user-group --home-dir /var/lib/netguard --shell /usr/sbin/nologin netguard
sudo install -d -o root -g root -m 0755 /opt/netguard
sudo python3 -m venv /opt/netguard/venv
sudo /opt/netguard/venv/bin/python -m pip install -r requirements.txt '.[web]'
sudo install -d -o netguard -g netguard -m 0700 /etc/netguard /var/lib/netguard
sudo test ! -e /etc/netguard/config.yaml && sudo install -o netguard -g netguard -m 0600 config.example.yaml /etc/netguard/config.yaml
sudo test ! -e /etc/netguard/netguard.env && sudo install -o root -g root -m 0600 /dev/null /etc/netguard/netguard.env
sudoedit /etc/netguard/config.yaml
sudoedit /etc/netguard/netguard.env
```

Review the selected interface/subnet and authorized scope. In the environment
file add only the enabled channel secrets as KEY=value lines; add
`NETGUARD_WEB_TOKEN` if using integrated web. Generate that token locally
with a password manager or `openssl rand -hex 32` and paste it into the
private file; do not put secrets into command arguments, source control or
logs. The systemd manager reads the root-owned environment file. Keep
`database.path: auto` and `logging.file: auto` so state and log paths agree
with the service directory. The service starts headless by default.

```sh
sudo install -m 0644 systemd/netguard.service /etc/systemd/system/netguard.service
sudo systemctl daemon-reload
sudo systemd-analyze verify /etc/systemd/system/netguard.service
sudo systemd-analyze security netguard
sudo systemctl enable --now netguard.service
sudo systemctl status netguard.service
sudo journalctl -u netguard.service -n 100 --no-pager
```

The service restricts filesystem writes to its state, locks privileges and
namespaces, and permits raw IPv4 LAN access. `AF_NETLINK` is additionally
allowed for Linux interface/route/neighbor validation by iproute2; without
it the existing scanner cannot validate a scope even when manually set.
No NET_ADMIN capability is granted. Verify hardening on the target host;
a static security score is not a substitute for a runtime check.
After configuration edits restart the service (SIGHUP can reload supported
settings but cannot change all startup choices). Stop/disable with
`sudo systemctl disable --now netguard.service`.

### Recommended: separate unprivileged dashboard

Running `netguard run --web` offers real-time events, but a web vulnerability
would run in the same process that holds the scanner's raw capability.
The included [netguard-web.service](systemd/netguard-web.service) has no
ambient/bounding capabilities and cannot create packet sockets. Keep
`web.enabled: false` in the scanner config. It shares the same private
SQLite WAL DB and dedicated service UID (the application rejects a
group/world-accessible DB directory); it is capability isolation, not
full filesystem or UID isolation. The web process can legitimately write
trust/acknowledgement records. The separate listener has only heartbeat
SSE and polling of persisted state.

```sh
sudo test ! -e /etc/netguard/web.yaml && sudo install -o netguard -g netguard -m 0600 config.example.yaml /etc/netguard/web.yaml
sudo test ! -e /etc/netguard/netguard-web.env && sudo install -o root -g root -m 0600 /dev/null /etc/netguard/netguard-web.env
sudoedit /etc/netguard/web.yaml
sudoedit /etc/netguard/netguard-web.env
```

In web.yaml keep database.path auto, change logging.file to
`/var/lib/netguard/netguard-web.log` (avoids competing log rotation),
disable Telegram/Discord, and keep web.host 127.0.0.1, port 8080 and
auth_token `${NETGUARD_WEB_TOKEN}`. The web environment file needs only
the dashboard token, not notification secrets. Restart the scanner if its
integrated web listener was previously enabled.

```sh
sudo install -m 0644 systemd/netguard-web.service /etc/systemd/system/netguard-web.service
sudo systemctl daemon-reload
sudo systemd-analyze verify /etc/systemd/system/netguard-web.service
sudo systemd-analyze security netguard-web
sudo systemctl enable --now netguard-web.service
sudo journalctl -u netguard-web.service -n 100 --no-pager
```

Use the tunnel instructions above. A different service UID would require a
reviewed DB ownership/permission design; do not loosen the private DB
directory or enable a privileged dashboard to bypass permission errors.

## Database backup and restore

SQLite uses WAL mode; copying only the live main database file risks missing
committed transactions. Use SQLite's [online backup mechanism](https://sqlite.org/backup.html)
through the CLI. On the systemd deployment, choose a new backup filename
each time and use the dedicated service user:

```sh
sudo -u netguard sqlite3 /var/lib/netguard/netguard.db ".backup '/var/lib/netguard/netguard-backup-01.db'"
sudo chmod 0600 /var/lib/netguard/netguard-backup-01.db
sudo -u netguard sqlite3 /var/lib/netguard/netguard-backup-01.db "PRAGMA integrity_check;"
```

Expect `ok`. Transfer backups to secure storage (they contain MAC/IP and
alert history); separately back up encrypted/protected configuration and
environment files. Keep multiple versions, and test restore before depending
on them.

To restore, stop **every** database writer and reader (including web if
installed and any manual CLI/daemon), select an integrity-checked backup,
and preserve the replaced database and any sidecars under a new unique
private recovery directory. For the default systemd paths:

```sh
# Stop web first if installed, then the scanner.
sudo systemctl stop netguard-web.service
sudo systemctl stop netguard.service
# Create a NEW recovery directory; if it exists, select a different name.
sudo -u netguard mkdir -m 0700 /var/lib/netguard/pre-restore-01
for file in netguard.db netguard.db-wal netguard.db-shm; do
  if sudo test -e "/var/lib/netguard/$file"; then
    sudo -u netguard mv "/var/lib/netguard/$file" /var/lib/netguard/pre-restore-01/
  fi
done
sudo install -o netguard -g netguard -m 0600 /var/lib/netguard/netguard-backup-01.db /var/lib/netguard/netguard.db
sudo -u netguard sqlite3 /var/lib/netguard/netguard.db "PRAGMA integrity_check;"
```

Proceed only if each step succeeds and integrity is `ok`, then start the
scanner and (if installed) web service. Otherwise keep both stopped and
recover the preserved original database and corresponding sidecars as a
matching set. Never move/delete sidecars while SQLite is open. Adjust paths
for a custom configuration and retain file mode 0600 / directory mode 0700.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| No devices found | Run doctor, inspect selected interface/subnet and gateway, ensure clients share a directly connected L2 segment. Wireless isolation or a sleeping device may prevent discovery. On Linux inspect interfaces with iproute2. Check demo first. |
| Permission denied | Verify service capability and directory ownership. Prefer systemd; use the ARP-table fallback or a dedicated copied interpreter for interactive scans. Avoid running the GUI as root. |
| Too-large/unsafe subnet | Narrow to the authorized directly attached private IPv4 segment. The address ceiling counts network and broadcast. Never disable safety just to scan a larger range. |
| Empty web/desktop UI or 401 | Install web extras, set the token in the daemon service environment and client Settings, confirm the loopback listener and SSH tunnel. A public HTML shell doesn't imply authenticated API access. |
| Desktop build or keyring problem | Follow platform prerequisites; ensure native keyring / D-Bus/Secret Service is working. Review and generate missing lockfiles; no plaintext fallback. |
| Docker no neighbours | Linux Docker bridge is a separate network namespace. For explicitly authorized LAN monitoring a Linux-host container may require `--network host --cap-drop ALL --cap-add NET_RAW`, mounted private state, and correct scope. Host networking removes network namespace isolation; avoid `--privileged`, public binding and Docker Desktop LAN discovery assumptions. |
| Duplicate IP/gateway alert | Verify router replacement, mesh/proxy ARP or DHCP handoff before marking trusted or changing the baseline. Do not reset a baseline solely to silence a warning. |

## Legal / ethical use

Monitor only networks and devices you own or have explicit authorization to
monitor. Obtain appropriate consent for storing device metadata or sending
alerts to outside services. Limit retention and protect exports/backups.
SafeHome is a defensive monitor, not an authorization to probe third-party
networks.

## License

The SafeHome desktop client is distributed under the GNU General Public
License version 3 only (`GPL-3.0-only`); see [LICENSE](LICENSE). The separate
Python daemon is `GPL-2.0-or-later` because its Scapy dependency is
`GPL-2.0-only`; use the GPLv2 option for a combined daemon/Scapy distribution.
See [component licensing](LICENSES.md) and [GPLv2](LICENSE-GPL-2.0).
Earlier MIT-licensed portions retain their original copyright and permission
notice in [LICENSE-MIT](LICENSE-MIT).
Third-party dependencies retain their own licenses and notices. Previously
published MIT copies remain available under their original terms.

When distributing binaries, provide the corresponding source and applicable
license and copyright notices as required by the GPL and dependency licenses.
The build artifacts are not a substitute for that distribution review; verify
dependency obligations and access to the exact build source before publication.

## Dependency audits and CI

See [public release checklist](docs/release.md#public-release-checklist) and
[security policy](SECURITY.md). Version 0.1.0 is pre-release software until
the tracked-source hygiene, dependency audits, native builds and target-platform
smoke tests are completed.

Run checks on an internet-connected build machine with reviewed dependencies.
The Python workflow tests 3.11 and 3.12 with web extras and the configured
coverage gate, then builds a Python wheel. Frontend CI uses npm ci, Svelte
checking, Vitest and a real production renderer build. The Rust core is
checked independently; the desktop job consumes that renderer artifact and
runs rustfmt, Clippy (warnings are errors), tests, RustSec audit and creates
the release executable. All jobs fail on errors; missing lockfiles are not
silently regenerated in CI.

```sh
# In the activated Python dev venv:
python -m pip install -r requirements-dev.txt -e '.[dev,web]'
ruff check .
ruff format --check .
mypy --strict src/netguard
pytest
python -m pip wheel --no-deps --wheel-dir dist .
```

Audit the actual installed Python environment using
[pip-audit](https://github.com/pypa/pip-audit). A fresh audit venv keeps
audit tooling separate from the deployment environment:

```sh
python3 -m venv .venv-audit
. .venv-audit/bin/activate
python -m pip install -U pip setuptools
python -m pip install -r requirements.txt '.[web,mdns]' pip-audit
python -m pip_audit
deactivate
```

Auditing only requirements.txt does not cover optional web and mDNS
dependencies. Install any other extras used in your actual deployment
before auditing. Advisory lookup requires network connectivity. Review
findings and update dependency pins deliberately, rerunning tests; do not
ignore advisories or automatically apply fixes to a production system.

For the GUI, once the real lockfiles are present:

```sh
cd gui
npm ci
npm audit
npm audit --omit=dev
npm run check
npm test
npm run build
cargo install cargo-audit --locked
cd core
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo audit
cd ../src-tauri
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo audit
cargo build --locked --release --features tauri/custom-protocol
```

[RustSec cargo-audit](https://github.com/RustSec/rustsec/tree/main/cargo-audit)
checks the resolved Cargo.lock. Both crates have independent manifests;
run both audits, and don't use generated or placeholder lockfiles.

## Development

Use Python 3.11 or newer in a virtual environment. Activate it before installing.

```sh
python -m venv .venv
# Linux or macOS
. .venv/bin/activate
# PowerShell users can instead run .\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt -e ".[dev,web]"
netguard --help
python main.py --help
netguard --config config.example.yaml doctor
netguard --config config.example.yaml config show
```

Doctor checks Python, validated settings, local routes, dependencies and permissions. A configuration error
produces an error path and exit status 1. Use the example for the complete schema.
Set secrets in the environment and restrict any file with literal secrets to mode 0600.

```sh
ruff check .
ruff format --check .
mypy --strict src/netguard
mypy --strict --platform linux src/netguard
pytest --cov
```

Tests use local temporary directories, a fixed UTC clock and mocked HTTP responses.
CI runs on Linux with Python 3.11 and 3.12. The Phase 0 coverage gate is 90%.

## Contracts

- `core/models.py` defines observations, snapshots, state updates and events.
  Construct full identities with `full_mac`. Only `normalize_mac` also accepts OUI prefixes.
  Supply timezone-aware timestamps. Treat collections inside frozen dataclasses as read-only.
- `Scanner.discover()` returns a list of hosts asynchronously. `Notifier.send(alert)`
  returns a DeliveryResult asynchronously for its named channel. Pass observed hosts,
  per-MAC fingerprints, optional port observations and profile severities to the pure
  `Evaluate` callable in `core/rules.py`. A missing port result preserves previous state.
  The root Config extends RulesConfig with the remaining daemon settings.
- Open `with database(cfg.database.path) as db` inside the worker that owns the
  connection. Use an executor for async callers. The context commits on success and
  rolls back on exception. Read `db.load_known_state()`, apply `db.apply_delta(delta)`
  and store alerts with `db.add_alert(alert)`. Log user actions with `db.audit(...)`
  in the same transaction. Acknowledgement already does this. Delta counts are absolute.
- Schema version 1 in `db/migrations.py` stores devices by unique MAC, IP assignment
  intervals, latest protocol/port states, scan results, alerts, audit records and metadata.
  Device removal clears dependent port and IP rows and detaches historical alerts.
  List methods use exclusive ID cursors. UTC timestamps have fixed microsecond precision.
- `setup_logging(cfg.logging, cfg.secrets())` configures the netguard logger and its
  children. Pass the secret list so unlabeled credentials are also redacted.
- [REST and event stream contract](docs/API.md) defines the interface used by the web and desktop clients.

## Assumptions

- The 0.1.0 release candidate covers Windows x64 desktop demo use.
  Linux, macOS and Nix packages are outside this candidate. The owner
  authorized reuse of the supplied AI-generated icon (see [LICENSES.md](LICENSES.md)).

- Linux is the deployment target. Windows supports offline development and demo use.
  POSIX mode 0600/0700 is enforced on POSIX; Windows file creation inherits
  directory ACLs, and `chmod` cannot enforce equivalent ACL privacy. Choose a
  private user-only directory for configuration, database, lock and logs;
  do not share it or use an untrusted junction. On Windows, SafeHome warns
  about plaintext config secrets and asks you to verify the file ACL or use
  environment variable references. On POSIX, it checks the file's world-read
  bit and recommends mode 0600 when it finds exposed plaintext secrets.
  Single-instance locking uses
  non-blocking `msvcrt.locking` on byte zero on Windows and `fcntl.flock` on
  POSIX; descriptor close releases the lock and the lock file remains in place.
- The CLI reads an explicit global `--config PATH`, otherwise
  `~/.config/netguard/config.yaml` if present, then built-in defaults.
  Explicit relative database and log paths use the process working directory.
  Automatic paths use `STATE_DIRECTORY` or `~/.local/share/netguard` with filenames
  `netguard.db` and `netguard.log`. Use a dedicated mode 0700 database directory.
  An existing shared directory is rejected to avoid changing its permissions.
- YAML interpolation operates on strings after parsing. Enter numeric and boolean
  settings as YAML scalars. Unset credentials are empty for disabled channels.
  YAML aliases are rejected to keep expansion bounded. Web hosts are IP literals.
  Non-loopback hosts require a token even before web startup.
- IPv4 subnets must be aligned. The limit counts all addresses, including network and
  broadcast. Validate automatic selections after resolution. The public-range override
  requires both caller opt-in and explicit configuration ownership.
- A gateway baseline is one JSON object under `gateway_baseline`. Baseline timing and
  completion use `baseline_started_at` and `baseline_complete`. Alert metadata is transient.
  IP history records consecutive assignments. Alert cooldown uses retained alert times.
- Optional mDNS and web packages are extras. The supported systemd paths are the ones
  documented in the deployment section.

- The bundled table contains 290 factual MA-L prefix assignments selected for
  common LAN equipment. The vendor names come from Debian's IEEE registry
  snapshot, documented in [LICENSES.md](LICENSES.md).
  Only 24-bit prefixes
  are supported, and the runtime never downloads vendor data automatically.
- An explicit `update_oui()` downloads the full
  [IEEE MA-L CSV](https://standards-oui.ieee.org/oui/oui.csv) over HTTPS, validates the
  schema and at least 10,000 usable assignments, then atomically replaces
  `STATE_DIRECTORY/oui.csv` (or `~/.local/share/netguard/oui.csv`). The 16 MiB
  download cap, 30 s default network timeout and no redirects bound the fetch.
  New lookup instances use the installed file; existing ones retain their snapshot.
- `Fingerprinter.enrich_hosts()` returns Devices keyed by normalized full MAC. Rules
  merge these observation snapshots with prior device identity and user metadata.
  The optional open-port mapping contains integers for observed open ports only.
  Multicast and all-zero source addresses are discarded. The local bit is evidence of
  local administration, which may be intentional rather than random.
- DNS lookups are cached by IP and MAC to reduce stale results after DHCP changes.
  Defaults are 300 s for successful lookups, 30 s for failures, 1,024 cache entries and
  16 outstanding system resolver calls. A timeout returns no name, but a blocking OS
  lookup can continue in its worker until the OS finishes. Hostnames use canonical
  lowercase ASCII DNS labels; unsupported names are discarded. Optional mDNS and
  NetBIOS are omitted in T1 and requesting either emits a warning.
- The reverse DNS timeout test uses a local worker held by a thread event.
  It uses a 20 ms deadline for the blocked call and allows one second for the
  recovery lookup after the pending slot clears, to account for thread scheduling.
- Device type hints are explicitly labeled guesses. Port and vendor evidence can
  be misleading. Vendor names and hostnames are sanitized on ingestion and must
  still be escaped by future console, notifier, web and desktop output code.

- T2 real discovery resolves a single active, directly connected IPv4 subnet via
  Linux iproute2 (`ip`) or best-effort macOS route/ifconfig inspection. The source
  address must be inside the selected scope; overlapping interface networks are
  rejected. An automatic gateway outside the selected range is omitted. Explicit
  public-range opt-in must be supplied again to `create_scanner(cfg, allow_public=True)`
  and ownership must be enabled in configuration. No real scanning on Windows.
- `create_scanner(cfg)` returns a DiscoverySession with resolved `network` and
  async `discover()`. Each successful discovery retains distinct IP/MAC pairs and
  replaces its previous immutable snapshot; failure clears it. Scapy performs
  configured rounds of paced Ethernet ARP requests. Auto falls back only on backend
  availability or privilege failures, never on an unsafe scope or a valid empty scan.
- The Linux ARP-table fallback sends one paced empty UDP datagram to the discard
  service (port 9) per usable remote LAN address, waits for neighbour resolution,
  then reads the selected interface's neighbour table or /proc/net/arp. This is
  less reliable than direct ARP replies because the kernel cache may be incomplete or
  stale. Explicit Nmap backend requires an installed Nmap with ARP privileges. It uses
  discovery-only ARP, numeric targets, the selected interface, disabled DNS and a
  configured rate cap. Its bounded XML parser rejects DTDs and entity declarations.
- Construct `PortScanner(session, cfg.scan, load_port_profile(cfg.ports))` and call
  async `scan()` only after successful discovery. No independent target list is
  accepted. The result matches Observation.open_ports and severities are available
  from `PortScanner.severities`. For an ambiguous IP or MAC assignment, omit that
  device from the scan instead of attributing a service to the wrong identity.
  A gateway is scanned only if discovered. A connection timeout is a failed
  observation of an open port and does not distinguish a firewall from a closed port.
- Port profiles are TCP-only. Extended includes risky and additional entries; custom
  ports reuse known data or default to medium severity. `load_port_profile()` accepts
  an optional local YAML path for edits. Optional passive banner reads are off by
  default and bounded to 128 bytes and one second. Escape banners at output.
- Both discovery and TCP scanning serialize through their session and use pacing at
  the configured maximum attempt rate. Async workers are capped at 256 even if a
  larger concurrency is requested. The OS can retransmit ARP/TCP packets. Cancellation
  waits for a running blocking discovery operation to complete before releasing the
  session lock.
- Demo uses a fixed 192.168.50.0/29 fictional LAN and scripted open ports. Scans 1–2
  are stable; scans 3–6 introduce a camera, a locally administered phone, Telnet on
  the workstation, and a gateway MAC change. Demo never opens a socket or needs a
  real route. Use the same DiscoverySession/PortScanner integration to consume it.

- T3 evaluates exactly one successful discovery observation against the prior
  snapshot. A scheduled port scan must accompany fresh discovery evidence rather
  than count an old discovery again. Apply the returned StateDelta before storing
  alerts, ideally in the same database transaction. A failed discovery is not a
  successful empty observation. The clock supplied to evaluate() is aware UTC.
- Learning suppresses every alert while recording devices, IPs, ports, liveness
  and a first unambiguous gateway baseline. Duration zero enables immediate
  alerts. Learning starts once and completion persists across restarts. The first
  open-port observation after the learning cutoff reports the baseline service
  inventory once as well as previously unknown or reopened ports. The cutoff
  uses the stored start and configured learning duration; keep that duration
  stable while learning (changing it afterward does not restart learning).
- An unscanned MAC leaves its ports unchanged. If port_severities is supplied, its
  keys identify the scanned profile and absent out-of-profile ports remain
  unchanged. Without a map, a present MAC's tuple represents a full port scan and
  an unknown service has medium base severity. An empty tuple can close known
  open ports. Skip ambiguous identities and malformed per-device port results.
- A hostname correlation requires a unique prior matching name and a unique
  current match with the old MAC absent. The new locally administered MAC remains
  a separate unknown-trust device and generates an informational event even if
  the extra new-device alert is suppressed. No label, trust or notes are inherited.
- Multiple claims by one MAC preserve its previous IP while still claimed;
  otherwise select its most recently observed IP (ties use the lowest numeric
  address). Keep all claims for conflict detection. The IP history has one
  representative assignment per device, consistent with the frozen DB schema.
- Offline and return notifications are low severity and both follow the configured
  offline notification policy. Ignored devices suppress ordinary device-specific
  events but still receive state updates and do not suppress network-wide IP or
  gateway integrity alerts. Minimum severity and quiet hours govern delivery in T4.
- Port dedup keys include protocol. IP change keys include the destination address.
  Persistent conflicts and spoof suspicions use stable digests of the claimant sets
  so changed evidence is not silently deduplicated. State changes continue during
  cooldown. Passive ARP sniffing is an omitted optional feature.
- Gateway trust-on-first-use requires exactly one claimant. A mismatch never
  replaces an existing baseline; resetting that metadata is a T6 audited user action.
  The current gateway IP is used if supplied, otherwise the pinned IP is checked.
  A new gateway IP/MAC pairing can require an explicit reset after legitimate changes.



### Notifier assumptions (T4)

- Build enabled channels with `create_notifier(config.alerts)`, and close the returned manager with
  `async with` or `aclose()`. Both remote channels share an HTTPX client. A
  supplied client is caller-owned. The T5 engine should call `send_many()`
  once per scan; `send()` handles individual alerts and T6's command can use
  `send_test()` to bypass policy without updating cooldown.
- Minimum severity and quiet hours apply to all enabled channels. Quiet hours
  use the host's local time, start inclusive/end exclusive; equal times mean
  all-day quiet hours. The configured quiet-hours minimum still permits urgent
  alerts. The explicit test operation bypasses severity and quiet-hours checks.
- Cooldown is per successful channel and dedup key, in memory (up to 4096
  entries); it does not replace the rules engine's persistent alert cooldown.
  Repeated keys within a batch are suppressed when cooldown is enabled.
  Delivery outcomes are aligned to the original alerts and enabled channel
  order; policy-suppressed entries have delivered=False and a static reason.
- Digest batching requires no new config: each submitted scan batch sends
  high/critical alerts individually first; other eligible alerts are summarized
  in groups of up to five with up to 110 UTF-16 units per summary. No delayed
  background digest queue or cross-scan timer is needed.
- HTTP notifications use HTTPS, no redirects, and no environment proxies when
  the client is owned by netguard. At most three attempts use 1/2-second
  backoff plus jitter, respecting server Retry-After headers/body hints.
  Retry-After above 60 seconds ends delivery without retrying early. Each
  attempt has a 15-second total deadline. A timed-out request might already
  have reached the provider, so duplicate delivery after retries is possible.
  Sensitive HTTPX/HTTPcore log records are suppressed in the request context;
  errors never include remote bodies, credential URLs or exception text.
- Message truncation counts UTF-16 units conservatively and never splits HTML
  entities or escaped Discord characters. Provider delivery is not tested
  against live endpoints; mock transports are used for offline verification.

### Engine assumptions (T5)

- The daemon entry point is Engine(config, config_path=...).run(); T6 will
  wire it to the CLI. Each instance owns its notifier client and holds a
  nonblocking OS lock next to the configured database (netguard.db.lock for
  netguard.db). The lock file is deliberately retained after shutdown. POSIX
  uses flock; Windows demo mode uses byte-range locking.
- ARP and port scans have independent monotonic deadlines, both initially due.
  Scans are serialized to avoid racing discovery evidence. The next deadline
  is calculated from completion, with up to 5% positive jitter; failures use
  exponential backoff from 1 second to a 300-second base cap plus jitter.
  Ports can use the most recent committed ARP observation, but are skipped
  after a failed discovery until it recovers. Port-only observations persist
  port transitions and service-based device hints, never another liveness
  sample or IP-history entry.
- Every scan's state delta, alert inserts and scan history are committed
  atomically before notification. SQLite connections are opened and closed
  on their worker thread; successful delivery channels are recorded in a
  separate transaction. Notification failure does not roll back a scan or
  automatically replay committed alerts. A failed scan is recorded with a
  static error and does not advance device miss counts.
- SIGINT/SIGTERM, or an explicit stop request, finish the in-flight scan and
  delivery before the daemon-stop audit, client close and lock release.
  Retention is pruned at startup and every 24 monotonic hours thereafter.
- SIGHUP rebuilds scanner, fingerprint and notifier components from the
  original configuration file at the next cycle boundary, then forces a
  fresh discovery. Invalid changes retain the previous configuration.
  DB path, network/safety scope (including newly resolved network), switching
  between demo and live backend, logging, web settings and credential changes require a restart.
  Demo mode retains its scripted position on reload, disables reverse DNS,
  and suppresses remote notifications (console remains configurable).
- EventBus is confined to the engine's asyncio loop. Each immutable Event
  contains an increasing integer id, a contract event name and a JSON data
  string; subscribe(after_id=...) replays newer buffered events. The default
  replay buffer is 256 events, per-client queue is 64, and subscriber cap is
  128; overflow drops the oldest queued event. Consumers should resnapshot on
  gaps or reconnect. Device and gateway events reflect committed observations,
  including during baseline learning; learning suppresses alerts, not state.
  T7 will provide the authenticated SSE endpoint and heartbeat.

### CLI assumptions (T6)

- Global options precede the command: netguard --config PATH COMMAND.
  --allow-public-range (alias --allow-public) is opt-in and still requires explicit ownership in config.
  init inspects local routes without sending probes, writes a new private file
  exclusively, and never overwrites a config. On Windows or with init --demo,
  it writes offline demo settings. Doctor checks local runtime/capabilities,
  validated scope, DB writability and local resolver availability; it does not
  scan the LAN or send a remote notification. Use test-notify explicitly to
  check remote delivery. A FAIL returns exit code 1.
- scan uses the same engine pipeline and single-instance lock as the daemon;
  --ports adds a port cycle after successful discovery. --json returns scan
  summaries and the currently known online devices (and open ports if
  requested); it omits console notification delivery to keep stdout valid
  JSON. Configured remote notifications still follow normal delivery rules.
  Manual scans do not write daemon start/stop audit records.
- demo runs six accelerated, scripted observations in a temporary DB with
  independent demo defaults, no DNS or remote delivery, and no writes to the
  configured LAN database. Its displayed/exported alerts use the default
  risky port profile, including router services.
- List commands paginate internally; devices --online selects online records.
  Device lookup matches exact normalized MAC or IPv4 and rejects ambiguous
  IPs. approve/ignore optionally set a label; label MAC "" clears it. Labels
  are limited to 120 characters and control characters are sanitized.
  Trust, label, gateway-reset, explicit acknowledgement and prune changes
  are audit-logged in the same DB transaction.
- alerts defaults to the past 24 hours; --since all selects all retained
  records, and duration/aware ISO timestamps are supported. --ack is a
  read-only acknowledged filter; --ack-id ID explicitly acknowledges one
  alert. gateway --reset-baseline deletes only the pinned gateway metadata,
  not the general learning state. Gateway status is an estimate from stored
  discovery evidence, not a fresh probe.
- export emits a consistent snapshot to stdout, including device, port, alert,
  IP-history, scan and audit records. JSON has named collections; CSV has a
  record_type column and a union of data columns. Secrets are redacted and
  potentially formula-evaluated text in CSV is neutralized. Exports still
  contain private network metadata; choose a private destination.
- run --web and web use the optional T7 create_app(config, engine=...) factory
  and Uvicorn; the engine argument is None for dashboard-only mode. Missing web
  dependencies fail explicitly without opening a socket or running an unintended daemon.

### Web API and dashboard assumptions (T7)

- Install the optional web dependencies before using `netguard web` or
  `netguard run --web`. Set `web.auth_token` to an ASCII bearer token of at
  least 32 characters, or pass the credential file path to `netguard web
  --token-file`. The Nix service uses the file option. The default bind is
  127.0.0.1 and the token is required at startup on every bind address.
  The dashboard holds the token only in memory. Prefer an SSH tunnel for
  a remote daemon.
- All API requests use bearer auth and bounded request bodies (8192 actual
  bytes, including chunked bodies, with a 10-second assembly timeout).
  Mutations require a matching browser Origin when present and reject
  non-same-origin Sec-Fetch-Site values. Native clients may omit both browser
  headers. Errors use static JSON details. All HTTP responses use no-store
  caching, per-request nonce CSP, nosniff, no-referrer and frame denial.
  HTML-significant characters are escaped on the JSON wire (decoded values
  are unchanged), and network text is rendered with textContent/DOM APIs.
- REST pages use the frozen API response shapes and a maximum of 200 rows
  per page/nested list. Search is capped at 256 characters. DB work uses
  individual thread-local SQLite transactions; trust/ack changes and audit
  rows commit together. Current port profile determines response severities,
  with info as the fallback for ports no longer in the profile.
- The integrated server shares the engine's bounded bus (256 replay records,
  64 queued events/client) and allows up to 32 simultaneous SSE clients.
  Heartbeats are comments every 15 seconds; replay uses Last-Event-ID.
  Client reconnects and event notifications refresh snapshots, and queued
  overflow drops the oldest item. The standalone dashboard uses an independent
  bus (heartbeats only) and polls stored snapshots every 30 seconds; it does
  not start discovery or communicate with another daemon process's memory.
  The standalone gateway status is an estimate from stored device evidence.
- The dashboard has responsive overview, server-filtered/paginated devices
  with sorting within the displayed page, alert feed/acknowledgement and a
  device drawer with trust actions. Disconnected snapshots are visibly marked
  stale. The token and event cursor are session-memory only. No external
  resources or JavaScript libraries are used.
- Documentation is disabled by default. When enabled, /docs and /openapi.json
  also require the configured bearer token. /docs displays an escaped,
  offline OpenAPI schema rather than loading a CDN-based Swagger UI. Uvicorn
  access logging is disabled and its stream shutdown grace period is bounded.

- T8 desktop foundation: the client never scans or requests elevation. Start
  development with `cd gui`, `npm install`, then `npm run tauri -- dev`
  (requires a supported Tauri Rust/WebView toolchain and the platform keyring).
  Start the daemon separately and enter its URL and bearer token in Connection
  settings. The default is http://127.0.0.1:8080; plain HTTP is accepted only for
  loopback, and HTTPS uses rustls certificate validation. Prefer
  `ssh -L 8080:127.0.0.1:8080 <pi>` for remote access. HTTP redirects and
  system proxies are disabled; the renderer has no direct daemon/network access.
- Only the validated daemon origin is saved in the per-user app configuration
  directory. Tokens are stored per origin in Windows Credential Manager,
  macOS Keychain, or the Linux native persistent keyring. If Windows cannot
  save an entered token, SafeHome uses it in memory for the current connection
  and shows a notice. Automatic retries can use it until you disconnect or
  exit. A manual connection with a blank token requires an accessible saved
  credential. SafeHome clears submitted tokens from the input and keeps them
  out of plaintext files and logs.
- A single Rust task subscribes to SSE before fetching snapshots, resumes with
  Last-Event-ID, refreshes after gaps/reconnects, and polls every 30 seconds for
  heartbeat-only daemons. It marks cached data stale on disconnection and
  retries with 1–30 second exponential backoff plus up to 250 ms jitter.
  The bounded cache holds at most 4096 devices and 200 recent alerts; response
  bodies and event frames are limited to 2 MiB and 256 KiB, respectively.
  Switching origins clears the old cache. The tray badge uses the server's
  total unacknowledged count, capped visually at 99+.
- Only new, unacknowledged high/critical events trigger native notifications;
  historical snapshot/replayed alert IDs are suppressed. Notification bodies
  deliberately omit network text. Desktop notification clicks use the locked
  plugin action handler (see T11 below). The tray menu opens the application.
  The T9 views and T10 build pipeline build on that foundation; signed installers are not part of the verified build.
- T8 verification requires installed Rust and npm dependencies. The
  core Cargo.lock was independently resolved; desktop Cargo.lock and npm
  package-lock.json are now available from the user-prepared dependency cache.

- T9 desktop views use the slate/amber system-font theme, a fixed-height
  64 px device row and five-row overscan on either side. Filtering and
  natural sorting are local to the bounded cached snapshot; removed rows
  are retained for at most 280 ms for exit animation. Device detail is
  loaded on demand, refreshed explicitly or after a trust change, and
  mutations are disabled while disconnected. Alert filters apply to the
  cached recent feed only. Acknowledgement is reflected by the daemon's
  next snapshot, not by fabricating a successful local state.
- View, gateway, row, alert and drawer motion uses local CSS transform and
  opacity transitions (180–280 ms); counter tweens use requestAnimationFrame
  only while the displayed number changes. Reduced-motion preferences
  disable motion and counter tweening. The optional scan radar sweep is
  omitted; the scan status remains text. The Alerts view is available from
  the sidebar and through the desktop notification click handler.
- T9 includes development-only 500-device renderer and loopback-daemon
  benchmark fixtures, plus a Windows process-tree idle sampler. See
  `gui/benchmarks/README.md` for reproducible measurement steps. These are
  not production daemon interfaces. Native cold start, idle CPU, RAM and
  frame pacing were not measured because the GUI dependencies and linker
  were unavailable; no performance budget is asserted as passing.

- T10 keeps service installation rooted in /opt/netguard and uses systemd
  state/config directories, mode 0700, and private root-managed environment
  files. Linux route validation requires AF_NETLINK in addition to the
  project-listed socket families; the unprivileged web unit omits AF_PACKET
  and AF_NETLINK. Both units share the same UID/database but only the scanner
  receives CAP_NET_RAW. Runtime hardening must be verified on the target Linux
  host.
- CI requires reviewed desktop lockfiles instead of resolving fresh versions
  on every run. The blocked registry requests prevented their generation;
  no synthetic locks or skipped quality gates are substituted. Linux release
  binaries and Python wheels are the packaging targets; platform installers
  and native performance budgets are not verified.

### Final audit assumptions (T11)

- Credential rotation requires a process restart: the log/event redaction filters
  and notification channels must all use the same credential set. Use a private
  log directory (0700 on POSIX); new and rotated logs are 0600. Linked and
  non-regular log targets are rejected. On Windows, restrict the directory ACL
  yourself; POSIX-mode enforcement is not verified on Windows.
- Web bearer tokens are limited to 4096 ASCII characters. The desktop validates
  daemon-supplied identities and limits display strings before IPC, treats markup
  as text, rejects duplicate snapshot identities, and rejects alert IDs outside
  JavaScript's safe integer range. Its credential is kept in process memory
  while connected and persists only via the operating-system keyring.
- Optional mDNS/NetBIOS and passive sniffing, scan radar animation, and platform
  installers/signing remain omitted as previously documented. The desktop
  click handler is implemented using notification plugin 2.8.1; it carries only
  the alert ID and daemon origin, opens the Alerts view and focuses the matching
  recent alert after the next snapshot if needed. Older alerts outside the
  recent feed are reported as unavailable. On Windows click callbacks are
  supported for on-screen toasts, not ones already in the Action Center;
  actual OS notification activation has not been manually verified.
- The T11 repair reran RustSec against the local advisory database. The core
  lockfile had no reported vulnerabilities or unmaintained advisories. Desktop
  has six allowed **unmaintained** warnings: two versions each of `zbus_names`
  ([RUSTSEC-2026-0371](https://rustsec.org/advisories/RUSTSEC-2026-0371)), `zvariant`
  ([RUSTSEC-2026-0370](https://rustsec.org/advisories/RUSTSEC-2026-0370)), and
  `zvariant_derive` ([RUSTSEC-2026-0372](https://rustsec.org/advisories/RUSTSEC-2026-0372)).
  No known vulnerability or fixed upgrade was reported for these warnings;
  monitor upstream. CI uses `cargo audit` without `--deny warnings` and still
  fails on vulnerabilities. The local index could not be locked and the
  advisory database was not refreshed in this sandbox.
- Python security pins were updated to published versions; they must still
  be resolved, installed and audited in a fresh functioning venv. Scapy's
  interactive session-loading feature is not used: the scanner constructs
  Ether/ARP packets and calls `srp` only. The mocked ARP tests are offline.
- The npm registry was unreachable and the cached tarballs are for Vitest
  3.2.4, not the patched Vitest 5 line. Do not hand-edit an inconsistent lock.
  On a connected machine, from `gui`, run
  `npm install --save-dev --save-exact vitest@5.1.2`, review the resulting
  manifest and lock diff, then run `npm ci`, `npm audit`,
  `npm audit --omit=dev`, `npm run check`, `npm test`, and `npm run build`.
  Do not use `--force` to bypass dependency resolution. A clean online npm
  audit has not been established in this environment.
- The isolated Windows CLI demo and combined demo/web loopback smoke passed
  using the accessible fallback runtime and installed old packages. New pins,
  fresh pip-audit, native GUI demo/performance measurements and authorized
  real LAN tests remain unverified. No live LAN probes were sent in this
  audit. See [PROGRESS.md](PROGRESS.md) for precise results and limitations.

### Release and branding assumptions

- SafeHome is the public desktop and web dashboard name. The `netguard`
  daemon/CLI, Python package, API/event contracts, Tauri application identifier,
  OS keyring service and existing configuration paths remain compatible.
- Releases are unsigned, OS- and architecture-specific desktop binaries, not
  installers or bundled Python daemons. The ignored `release/` directory holds
  actual builds only, plus a copy of `docs/release.md`. Native Linux x64 and
  macOS Intel/Apple Silicon builds use the manual GitHub Actions workflow;
  those runners and their native GUI behavior have not been verified locally.
- The desktop license is GPL-3.0-only; the separate Python daemon is
  GPL-2.0-or-later to accommodate Scapy's GPL-2.0-only license. Earlier MIT notices are retained;
  third-party licensing and corresponding-source obligations must be reviewed
  before distribution. Private owner documentation is excluded from Git and
  release artifacts.
- The Nix flake packages the Linux desktop client only, with an optional
  development shell for the existing pinned backend installation. Its
  `nixos-unstable` input is pinned in `flake.lock`. CI disallows lockfile
  updates during validation.
