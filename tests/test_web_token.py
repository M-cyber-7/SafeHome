import os
import stat
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from netguard.core.models import NetguardError
from netguard.web.token import initialize_token_file, read_token_file


@pytest.mark.skipif(os.name != "posix", reason="POSIX service permissions")
def test_first_start_token_is_private_and_survives_restarts(tmp_path: Path) -> None:
    directory = tmp_path / "credentials"
    directory.mkdir()
    directory.chmod(0o2750)
    path = directory / "api-token"
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(initialize_token_file, [path] * 4))
    info = path.stat()
    assert stat.S_IMODE(info.st_mode) == 0o640
    assert info.st_uid == directory.stat().st_uid
    assert info.st_gid == directory.stat().st_gid
    token = read_token_file(path).get_secret_value()
    assert len(token) >= 32
    assert list(directory.iterdir()) == [path]
    initialize_token_file(path)
    assert read_token_file(path).get_secret_value() == token
    path.chmod(0o644)
    with pytest.raises(NetguardError, match="unexpected ownership or permissions"):
        initialize_token_file(path)
    with pytest.raises(NetguardError, match="mode 0640 or stricter"):
        read_token_file(path)


def test_token_file_invalid_encoding_and_missing_file(tmp_path: Path) -> None:
    path = tmp_path / "api-token"
    with pytest.raises(NetguardError, match="API token file not found"):
        read_token_file(path)
    path.write_bytes(b"\xff\n")
    path.chmod(0o600)
    with pytest.raises(NetguardError, match="ASCII bearer token"):
        read_token_file(path)


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink permissions")
def test_token_file_symlinks_are_rejected(tmp_path: Path) -> None:
    directory = tmp_path / "credentials"
    directory.mkdir()
    directory.chmod(0o2750)
    path = directory / "api-token"
    path.symlink_to(tmp_path / "missing")
    with pytest.raises(NetguardError, match="unexpected ownership or permissions"):
        initialize_token_file(path)
    with pytest.raises(NetguardError, match="cannot read API token file"):
        read_token_file(path)
