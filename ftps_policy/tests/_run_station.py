"""Trusted entry shim for the FTPS policy acceptance station.

Runs under ``python -I`` (isolated mode ignores PYTHONPATH); this shim lives
in the trusted tests directory and inserts the workspace root so both the
``ftps_policy`` package and the ``pyftpdlib`` source checkout are importable.
"""

import os
import sys

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PACKAGE_DIR = os.path.dirname(TESTS_DIR)        # /workspace/ftps_policy
WORKSPACE_DIR = os.path.dirname(PACKAGE_DIR)    # /workspace

for path in (WORKSPACE_DIR, PACKAGE_DIR):
    if path not in sys.path:
        sys.path.insert(0, path)

from ftps_policy.station import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
