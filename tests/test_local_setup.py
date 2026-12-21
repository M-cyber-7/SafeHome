import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from netguard.core.config import load_config
from netguard.core.models import NetguardError
from netguard.local_setup import ExistingScopeError, authorized_scope, install_scope, main


def test_setup_requires_confirmation_before_inspecting_network() -> None:
    with patch("netguard.local_setup.resolve_network") as resolve:
        with pytest.raises(NetguardError, match="confirm your authorization"):
            authorized_scope("eth0", "192.168.1.0/24", confirmed=False)
        resolve.assert_not_called()
        config = authorized_scope("eth0", "192.168.1.0/24", confirmed=True)
        resolve.assert_called_once_with(config)
    assert config.network.interface == "eth0"
    assert config.network.subnet == "192.168.1.0/24"
    assert config.safety.i_own_this_network is True
    assert config.web.enabled is False


@pytest.mark.parametrize(
    ("interface", "subnet"),
    [
        ("auto", "192.168.1.0/24"),
        ("--user=root", "192.168.1.0/24"),
        ("eth0", "192.168.1.0/255.255.255.0"),
        ("eth0", "192.168.1.1/24"),
        ("eth0", "192.168.0.0/16"),
        ("eth0", "203.0.113.0/24"),
    ],
)
def test_setup_rejects_invalid_or_unsafe_scope(interface: str, subnet: str) -> None:
    with patch("netguard.local_setup.resolve_network") as resolve:
        with pytest.raises(NetguardError):
            authorized_scope(interface, subnet, confirmed=True)
        resolve.assert_not_called()


def test_admin_launcher_requires_confirmation_and_installs_before_service_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    command = ["safehome-configure", "eth0", "192.168.1.0/24"]
    monkeypatch.setattr(sys, "argv", command)
    with (
        patch("netguard.local_setup.sys", wraps=sys) as platform_sys,
        patch("netguard.local_setup.os", wraps=os) as platform_os,
        patch("netguard.local_setup.resolve_network") as resolve,
        patch("netguard.local_setup.install_scope") as install,
        patch("netguard.local_setup.subprocess.run") as start,
    ):
        platform_sys.platform = "linux"
        platform_os.geteuid = Mock(return_value=0)
        with pytest.raises(SystemExit, match="2"):
            main()
        resolve.assert_not_called()
        install.assert_not_called()
        start.assert_not_called()

        monkeypatch.setattr(sys, "argv", [*command, "--authorized"])
        install.side_effect = ExistingScopeError("configuration already exists")
        assert main() == 3
        start.assert_not_called()

        install.side_effect = None
        start.side_effect = subprocess.TimeoutExpired("systemctl", 45)
        assert main() == 4
        start.assert_called_once_with(
            ["/usr/bin/systemctl", "enable", "--now", "netguard.service"],
            check=True,
            timeout=45,
        )
        start.side_effect = None
        assert main() == 0


@pytest.mark.skipif(sys.platform != "linux", reason="systemd configuration ownership on Linux")
def test_setup_keeps_existing_configuration_and_allows_identical_retry(tmp_path: Path) -> None:
    tmp_path.chmod(0o750)
    path = tmp_path / "config.yaml"
    with patch("netguard.local_setup.resolve_network"):
        config = authorized_scope("eth0", "192.168.1.0/24", confirmed=True)
        other = authorized_scope("eth0", "192.168.2.0/24", confirmed=True)
    install_scope(path, config)
    saved = path.stat()
    assert saved.st_mode & 0o777 == 0o640
    assert load_config(path).network == config.network
    install_scope(path, config)
    assert path.stat().st_ino == saved.st_ino
    with pytest.raises(ExistingScopeError):
        install_scope(path, other)
    assert load_config(path).network == config.network
