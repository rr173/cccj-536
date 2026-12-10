#!/usr/bin/env python3
"""Workspace-convention wrapper for the FTPS policy acceptance suite.

The authoritative suite lives in ``/workspace/ftps_policy/tests`` and is
fully self-contained (it launches its own station subprocess).  This wrapper
makes it runnable from the ``ftpswitch/tests`` tree exactly like the other
standalone acceptance scripts::

    cd /workspace/ftpswitch/tests
    python3 -I test_ftps_policy.py
"""

from __future__ import annotations

import os
import sys

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
FTPSWITCH_DIR = os.path.dirname(TESTS_DIR)          # /workspace/ftpswitch
WORKSPACE_DIR = os.path.dirname(FTPSWITCH_DIR)      # /workspace
POLICY_TESTS_DIR = os.path.join(WORKSPACE_DIR, "ftps_policy", "tests")

for path in (WORKSPACE_DIR, POLICY_TESTS_DIR):
    if path not in sys.path:
        sys.path.insert(0, path)

import test_acceptance  # noqa: E402


def main() -> int:
    return test_acceptance.run_acceptance()


if __name__ == "__main__":
    raise SystemExit(main())
