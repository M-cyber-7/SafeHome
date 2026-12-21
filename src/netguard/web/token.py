"""Read and provision the local service's bearer credential."""

import os
import secrets
import stat
import sys
from contextlib import suppress
from pathlib import Path
from tempfile import NamedTemporaryFile

from pydantic import SecretStr

from netguard.core.models import NetguardError


def read_token_file(path: Path) -> SecretStr:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        with os.fdopen(os.open(path, flags), "rb") as stream:
            mode = os.fstat(stream.fileno()).st_mode
            if not stat.S_ISREG(mode) or (os.name == "posix" and mode & 0o7137):
                raise NetguardError(
                    "API token file must be a regular file with mode 0640 or stricter"
                )
            raw = stream.read(4098)
    except FileNotFoundError:
        raise NetguardError(f"API token file not found: {path}") from None
    except OSError:
        raise NetguardError(f"cannot read API token file: {path}") from None
    try:
        return SecretStr(raw.removesuffix(b"\n").decode("ascii"))
    except UnicodeError:
        raise NetguardError("API token file must contain an ASCII bearer token") from None


def initialize_token_file(path: Path) -> None:
    """Publish a complete token atomically in a private, service-owned setgid directory."""
    if sys.platform == "win32":
        raise NetguardError("API token provisioning requires POSIX permissions")
    directory = path.parent.lstat()
    if (
        not stat.S_ISDIR(directory.st_mode)
        or stat.S_IMODE(directory.st_mode) != 0o2750
        or directory.st_uid != os.getuid()
    ):
        raise NetguardError("API token directory must be service-owned with mode 2750")
    if not path.exists() and not path.is_symlink():
        with NamedTemporaryFile(dir=path.parent, prefix=".token-", delete=False) as stream:
            pending = Path(stream.name)
            try:
                stream.write(f"{secrets.token_urlsafe(32)}\n".encode("ascii"))
                stream.flush()
                os.fchmod(stream.fileno(), 0o640)
                os.fsync(stream.fileno())
                # A concurrent startup may already have published a complete credential.
                with suppress(FileExistsError):
                    os.link(pending, path)
            finally:
                pending.unlink()
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or stat.S_IMODE(info.st_mode) != 0o640
        or info.st_uid != directory.st_uid
        or info.st_gid != directory.st_gid
    ):
        raise NetguardError("API token file has unexpected ownership or permissions")


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("provide the API token file path")
    try:
        initialize_token_file(Path(sys.argv[1]))
    except NetguardError as exc:
        raise SystemExit(str(exc)) from None
    except OSError:
        raise SystemExit("cannot initialize API token file") from None


if __name__ == "__main__":
    main()
