"""Install the first scanner configuration after an interactive admin confirms its scope."""

import argparse
import os
import stat
import subprocess
import sys
from contextlib import suppress
from pathlib import Path
from tempfile import NamedTemporaryFile

import yaml

from netguard.core.config import Config, NetworkConfig, SafetyConfig, validate_subnet_safety
from netguard.core.models import NetguardError
from netguard.core.netinfo import resolve_network, validate_interface

_CONFIG_FILE = Path("/etc/netguard/config.yaml")


class ExistingScopeError(NetguardError):
    """Keep administrator-managed configurations intact."""


def authorized_scope(interface: str, subnet: str, *, confirmed: bool) -> Config:
    if not confirmed:
        raise NetguardError("confirm your authorization to monitor this network")
    if (
        interface in {"auto", "lo"}
        or subnet.count("/") != 1
        or not subnet.rsplit("/", 1)[1].isdigit()
    ):
        raise NetguardError("choose a local interface and an explicit IPv4 subnet in CIDR notation")
    validate_interface(interface)
    safety = SafetyConfig(i_own_this_network=True)
    network = validate_subnet_safety(subnet, False, True, safety.max_hosts)
    config = Config(network=NetworkConfig(interface=interface, subnet=str(network)), safety=safety)
    resolve_network(config)
    return config


def _initial_config(config: Config) -> bytes:
    return yaml.safe_dump(
        {
            "network": {"interface": config.network.interface, "subnet": config.network.subnet},
            "safety": {"i_own_this_network": config.safety.i_own_this_network},
        }
    ).encode("utf-8")


def install_scope(path: Path, config: Config) -> None:
    if sys.platform != "linux":
        raise NetguardError("local scanner setup requires Linux")
    directory = path.parent.lstat()
    if (
        not stat.S_ISDIR(directory.st_mode)
        or directory.st_uid != os.geteuid()
        or stat.S_IMODE(directory.st_mode) != 0o750
    ):
        raise NetguardError(
            "scanner configuration directory must be owner-controlled with mode 0750"
        )

    content = _initial_config(config)
    if not path.exists() and not path.is_symlink():
        with NamedTemporaryFile(dir=path.parent, prefix=".scope-", delete=False) as stream:
            pending = Path(stream.name)
            try:
                stream.write(content)
                stream.flush()
                os.fchown(stream.fileno(), directory.st_uid, directory.st_gid)
                os.fchmod(stream.fileno(), 0o640)
                os.fsync(stream.fileno())
                with suppress(FileExistsError):
                    os.link(pending, path)
            finally:
                pending.unlink()

    # A retry may enable an identical configuration after an earlier service failure.
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or stat.S_IMODE(info.st_mode) != 0o640
        or info.st_uid != directory.st_uid
        or info.st_gid != directory.st_gid
    ):
        raise ExistingScopeError("existing scanner configuration requires administrator review")
    with path.open("rb") as stream:
        if stream.read(len(content) + 1) != content:
            raise ExistingScopeError("existing scanner configuration requires administrator review")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("interface")
    parser.add_argument("subnet")
    parser.add_argument("--authorized", action="store_true", required=True)
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() != 0:
        parser.error("an administrator must authorize local scanner setup")
    try:
        config = authorized_scope(args.interface, args.subnet, confirmed=args.authorized)
        install_scope(_CONFIG_FILE, config)
    except ExistingScopeError as exc:
        print(str(exc), file=sys.stderr)
        return 3
    except (NetguardError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    try:
        subprocess.run(
            ["/usr/bin/systemctl", "enable", "--now", "netguard.service"],
            check=True,
            timeout=45,
        )
    except (OSError, subprocess.SubprocessError):
        print("scanner configuration saved; could not enable netguard.service", file=sys.stderr)
        return 4
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
