#!/usr/bin/python3 -I
"""Load the packaged daemon from a root-owned Python path."""

import sys
from pathlib import Path

library = Path(__file__).resolve().parent / "python"
abi = f"{sys.version_info.major}.{sys.version_info.minor}"
if not (library / abi).is_dir():
    raise SystemExit(f"SafeHome has no packaged dependencies for Python {abi}")
sys.path[:0] = [str(library / abi), str(library / "common")]

match Path(sys.argv[0]).name:
    case "netguard":
        from netguard.cli import app

        app()
    case "netguard-init-token":
        from netguard.web.token import main

        main()
    case "safehome-configure":
        from netguard.local_setup import main

        raise SystemExit(main())
    case _:
        raise SystemExit("Run an installed SafeHome command")
