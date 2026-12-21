"""Build a native SafeHome .deb on Debian Bookworm with Python, Node and Rust."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import urlopen

SOURCES = Path(__file__).resolve().parents[2]
DEBIAN = Path(__file__).resolve().parent
ARCHES = {"amd64": "x86_64", "arm64": "aarch64"}
PYTHON_VERSIONS = ("3.11", "3.12", "3.13", "3.14")
DEPENDENCIES = (
    "python3 (>= 3.11), python3 (<< 3.15), libc6 (>= 2.36), libgcc-s1, "
    "libgtk-3-0t64 | libgtk-3-0, libglib2.0-0t64 | libglib2.0-0, libwebkit2gtk-4.1-0, "
    "libayatana-appindicator3-1, librsvg2-2, libdbus-1-3, libssl3t64 | libssl3, "
    "ca-certificates, iproute2, nmap, passwd, pkexec, systemd, init-system-helpers"
)


def run(*args: str, cwd: Path = SOURCES) -> None:
    subprocess.run(args, cwd=cwd, check=True)


def install(source: Path, destination: Path, mode: int = 0o644) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    destination.chmod(mode)


def fetch_wheel(wheel: dict[str, str], cache: Path) -> Path:
    url = urlsplit(wheel["url"])
    name = Path(url.path).name
    if (
        url.scheme != "https"
        or url.netloc != "files.pythonhosted.org"
        or not re.fullmatch(r"[a-zA-Z0-9_.+-]+\.whl", name)
    ):
        raise ValueError("invalid wheel URL in the lock")
    destination = cache / name
    if not destination.exists():
        with urlopen(url.geturl(), timeout=60) as source, destination.open("wb") as target:
            shutil.copyfileobj(source, target)
    with destination.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if actual != wheel["sha256"]:
        raise ValueError(f"wheel checksum mismatch: {name}")
    return destination


def wheel_plan(
    arch: str, project: dict
) -> tuple[list[dict[str, str]], dict[str, list[dict[str, str]]]]:
    lock = json.loads((SOURCES / "nix/python-wheels.json").read_text(encoding="utf-8"))
    extras = json.loads((DEBIAN / "native-wheels.json").read_text(encoding="utf-8"))
    dependency_lines = (SOURCES / "requirements.txt").read_text(encoding="utf-8").splitlines()
    pins = {line for line in dependency_lines if line and 'sys_platform == "win32"' not in line}
    pins.update(project["dependencies"])
    pins.update(project["optional-dependencies"]["web"])
    missing = pins - {f"{name}=={entry['version']}" for name, entry in lock.items()}
    if missing:
        raise ValueError(f"daemon wheel lock is missing pins: {', '.join(sorted(missing))}")

    common = []
    by_python: dict[str, list[dict[str, str]]] = {version: [] for version in PYTHON_VERSIONS}
    platform = f"{ARCHES[arch]}-linux"
    for name, entry in lock.items():
        if "wheel" in entry:
            common.append(entry["wheel"])
            continue
        native = extras[name]
        if native["version"] != entry["version"]:
            raise ValueError(f"Debian wheel lock disagrees with the daemon pin for {name}")
        for version, wheels in by_python.items():
            resolved = entry["wheels"] if version == "3.12" else native["wheels"][version]
            wheels.append(resolved[platform])
    return common, by_python


def install_python(stage: Path, wheelhouse: Path, arch: str, project: dict) -> None:
    common, by_python = wheel_plan(arch, project)
    pip = (sys.executable, "-m", "pip", "--isolated", "--disable-pip-version-check")
    run(
        *pip,
        "wheel",
        "--no-index",
        "--no-build-isolation",
        "--no-deps",
        "--wheel-dir",
        str(wheelhouse),
        ".",
    )
    app_wheel = wheelhouse / f"netguard_lan-{project['version']}-py3-none-any.whl"
    root = stage / "usr/lib/safehome/python"
    base_install = (
        *pip,
        "install",
        "--no-index",
        "--no-deps",
        "--no-compile",
        "--no-warn-script-location",
    )
    run(
        *base_install,
        "--target",
        str(root / "common"),
        str(app_wheel),
        *(str(fetch_wheel(wheel, wheelhouse)) for wheel in common),
    )
    for version, wheels in by_python.items():
        digits = version.replace(".", "")
        run(
            *base_install,
            "--target",
            str(root / version),
            "--only-binary=:all:",
            "--platform",
            f"manylinux2014_{ARCHES[arch]}",
            "--platform",
            f"manylinux_2_17_{ARCHES[arch]}",
            "--python-version",
            version,
            "--implementation",
            "cp",
            "--abi",
            f"cp{digits}",
            *(str(fetch_wheel(wheel, wheelhouse)) for wheel in wheels),
        )
    # The package provides system entry points, independent of build-environment shebangs.
    for name in ("bin", "Scripts"):
        scripts = root / "common" / name
        if scripts.is_dir():
            shutil.rmtree(scripts)


def stage_services(stage: Path) -> None:
    usr = stage / "usr"
    install(DEBIAN / "launch.py", usr / "lib/safehome/launch.py", 0o755)
    install(SOURCES / "systemd/provision.sh", usr / "libexec/safehome-provision", 0o755)
    for name in ("netguard", "netguard-init-token", "safehome-configure"):
        (usr / "libexec" / name).symlink_to("../lib/safehome/launch.py")
    (usr / "bin/netguard").symlink_to("../lib/safehome/launch.py")
    install(SOURCES / "systemd/web-default.yaml", usr / "share/safehome/web-default.yaml")
    install(SOURCES / "config.example.yaml", usr / "share/safehome/config.example.yaml")
    run(
        "sh",
        str(SOURCES / "systemd/render-units.sh"),
        str(SOURCES / "systemd"),
        str(usr / "lib/systemd/system"),
        "/usr/libexec",
    )
    for script in ("preinst", "postinst", "prerm", "postrm"):
        install(DEBIAN / script, stage / "DEBIAN" / script, 0o755)


def stage_desktop(stage: Path) -> None:
    gui = SOURCES / "gui"
    run("npm", "ci", cwd=gui)
    for script in ("check", "test", "build"):
        run("npm", "run", script, cwd=gui)
    tauri = gui / "src-tauri"
    run("cargo", "test", "--locked", cwd=tauri)
    run("cargo", "build", "--locked", "--release", "--features", "tauri/custom-protocol", cwd=tauri)
    install(tauri / "target/release/safehome", stage / "usr/bin/safehome", 0o755)
    install(
        DEBIAN / "safehome.desktop", stage / "usr/share/applications/com.safehome.netguard.desktop"
    )
    install(tauri / "icons/icon.png", stage / "usr/share/icons/hicolor/512x512/apps/safehome.png")


def main() -> None:
    if sys.platform != "linux" or os.geteuid() == 0:
        raise SystemExit("Build this package as an unprivileged user on native Debian Linux")
    arch = subprocess.check_output(["dpkg", "--print-architecture"], text=True).strip()
    if arch not in ARCHES:
        raise SystemExit(f"Unsupported Debian architecture: {arch}")
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python packaging/debian/build.py OUTPUT_DIRECTORY")
    if sys.version_info[:2] != (3, 11):
        raise SystemExit("Use the Debian Bookworm Python 3.11 build environment")
    os.umask(0o022)
    output = Path(sys.argv[1]).resolve()
    output.mkdir(parents=True, exist_ok=True)
    project = tomllib.loads((SOURCES / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    version = project["version"]
    with tempfile.TemporaryDirectory(prefix="safehome-deb-") as directory:
        stage = Path(directory) / "package"
        wheelhouse = Path(directory) / "wheels"
        wheelhouse.mkdir()
        stage_desktop(stage)
        stage_services(stage)
        install_python(stage, wheelhouse, arch, project)
        run(str(stage / "usr/bin/netguard"), "demo", "--json")
        for license_file in (
            "LICENSE",
            "LICENSE-MIT",
            "LICENSE-GPL-2.0",
            "LICENSES.md",
            "LICENSE-THIRD-PARTY-RENDERER",
        ):
            install(SOURCES / license_file, stage / "usr/share/doc/safehome" / license_file)
        install(SOURCES / "LICENSES.md", stage / "usr/share/doc/safehome/copyright")
        (stage / "DEBIAN/control").write_text(
            f"Package: safehome\nVersion: {version}\nArchitecture: {arch}\n"
            "Section: net\nPriority: optional\n"
            "Maintainer: SafeHome contributors <M-cyber-7@users.noreply.github.com>\n"
            f"Depends: {DEPENDENCIES}\n"
            "Recommends: gnome-keyring, dbus-user-session\n"
            "Homepage: https://github.com/M-cyber-7/SafeHome\n"
            "Description: SafeHome LAN monitoring daemon and desktop application\n"
            " Includes systemd services and a desktop client for authorized local monitoring.\n",
            encoding="utf-8",
        )
        artifact = output / f"safehome_{version}_{arch}.deb"
        run("dpkg-deb", "--root-owner-group", "--build", str(stage), str(artifact))
        run("dpkg-deb", "--info", str(artifact))


if __name__ == "__main__":
    main()
