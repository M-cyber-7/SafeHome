"""Smoke-test an installed SafeHome on an isolated standard Linux desktop."""

import grp
import json
import os
import pwd
import stat
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def check() -> None:
    if os.geteuid() == 0:
        raise SystemExit("Run this check as an authorized desktop user in netguard-admin.")

    token_file = Path("/var/lib/netguard-credentials/api-token")
    mode = token_file.lstat()
    if (
        not stat.S_ISREG(mode.st_mode)
        or stat.S_IMODE(mode.st_mode) != 0o640
        or mode.st_uid != pwd.getpwnam("netguard").pw_uid
        or mode.st_gid != grp.getgrnam("netguard-admin").gr_gid
    ):
        raise SystemExit("Unexpected API token file permissions or owner.")
    token = token_file.read_text(encoding="ascii").removesuffix("\n")
    if len(token) < 32:
        raise SystemExit("The local API token is too short.")

    installed = any(
        (prefix / "share/applications/com.safehome.netguard.desktop").is_file()
        and os.access(prefix / "bin/safehome", os.X_OK)
        for prefix in (Path("/usr/local"), Path("/usr"))
    )
    if not installed:
        raise SystemExit("Desktop launcher or program is missing.")

    http = build_opener(ProxyHandler({}), NoRedirects())
    base = "http://127.0.0.1:8080"
    with http.open(f"{base}/healthz", timeout=5) as response:
        if json.load(response) != {"status": "ok"}:
            raise SystemExit("Unexpected daemon health response.")
    try:
        with http.open(f"{base}/api/status", timeout=5):
            raise SystemExit("The daemon accepted a request without a token.")
    except HTTPError as error:
        if error.code != 401:
            raise SystemExit(f"Unexpected unauthenticated HTTP status: {error.code}") from None
    request = Request(f"{base}/api/status", headers={"Authorization": f"Bearer {token}"})
    with http.open(request, timeout=5) as response:
        if "devices_total" not in json.load(response):
            raise SystemExit("Unexpected authenticated daemon response.")
    print("SafeHome launcher, token permissions and authenticated loopback API passed.")


if __name__ == "__main__":
    check()
