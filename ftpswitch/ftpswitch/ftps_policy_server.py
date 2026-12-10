"""Launcher entry for the multi-endpoint FTPS policy rotation station.

Usage via the workspace trusted shim (``python -I``)::

    python -I tests/_launch.py ftpswitch.ftps_policy_server --config station.json

Or directly (with /workspace on sys.path)::

    python -m ftps_policy.server --config station.json
"""

from __future__ import annotations

import os
import sys

_WORKSPACE = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
if _WORKSPACE not in sys.path:
    sys.path.insert(0, _WORKSPACE)

from ftps_policy.station import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
