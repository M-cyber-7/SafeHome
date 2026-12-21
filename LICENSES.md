# SafeHome licensing by component

SafeHome consists of separate programs that communicate through a documented
HTTP REST/SSE protocol. Their licensing is specified below.

| Component | License |
| --- | --- |
| Desktop application, renderer and Rust protocol client (`gui/`, except the artwork below) | GPL-3.0-only, see [LICENSE](LICENSE) |
| Owner-supplied house-and-lock image and its PNG, ICO and ICNS derivatives (`gui/src-tauri/icons/`) | Included with the GPL-3.0-only desktop to the extent rights apply. The project owner reports creating the image with AI and authorizes reuse. The supplied source is `source.png`. |
| Python monitoring daemon and web dashboard (`src/`, except the OUI data below; `main.py`, `tests/`, `pyproject.toml`, `requirements*.txt`, `config.example.yaml`, `systemd/`) | GPL-2.0-or-later, see [LICENSE-GPL-2.0](LICENSE-GPL-2.0) and [LICENSE](LICENSE) |
| `src/netguard/data/oui.csv` | 290 IEEE MA-L assignments from Debian's `ieee-data` 20260625 snapshot. The package's data notice describes the public listing as unrestricted for redistribution. |
| Shared documentation, build scripts, and packaging files | GPL-2.0-or-later, so they may accompany either program |

The daemon imports Scapy, whose 2.8.0 package is GPL-2.0-only. When distributing
the daemon combined with Scapy, use the GPL version 2 option. The desktop
client is separately built and communicates through the API; it does not
import or link Scapy. This preserves GPLv3 for the desktop without purporting
to relicense Scapy. See [Scapy license metadata](https://pypi.org/project/scapy/2.8.0/)
and [GNU's compatibility guide](https://www.gnu.org/licenses/license-list.html).

Earlier MIT-licensed portions retain their original notice in
[LICENSE-MIT](LICENSE-MIT); rights granted on previously distributed MIT
versions are unaffected. Dependencies and other third-party materials retain
their own licenses and notices. Review those licenses and provide the exact
corresponding source and required notices before distributing binaries.

## Data provenance and release notices

- **OUI data.** The vendor names come from `oui.csv` in Debian's
  `ieee-data_20260625.tar.xz`. SafeHome retains its existing 290 selected
  prefixes and applies its usual vendor-name sanitation. The source archive's
  SHA-256 is `f466a4faf4eacba71340196d1ee7063c37b8ea574d5b9b75d247b8b4b1af8a35`.
  See `debian/copyright` in the [Debian source archive](https://deb.debian.org/debian/pool/main/i/ieee-data/ieee-data_20260625.tar.xz).
- **Dependency notices and source.** The desktop release and Nix package
  include [renderer notices](LICENSE-THIRD-PARTY-RENDERER) for Svelte,
  esm-env and the Tauri JavaScript API. The Rust dependency graph also includes
  third-party code with its own notices, such as ring. For each target artifact, identify
  which dependencies are distributed with it, include their required notices,
  and review corresponding-source coverage. A lockfile or package license
  field alone does not establish that the release includes those materials.
