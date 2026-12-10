"""Compatibility re-export of the canonical FTPS policy package.

The implementation lives in the top-level ``ftps_policy`` package next to the
``pyftpdlib`` source checkout (``/workspace/ftps_policy``).  This module lets
the workspace's ``ftpswitch`` test launcher import it as
``ftpswitch.ftps_policy`` as well.
"""

import os
import sys

_WORKSPACE = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
if _WORKSPACE not in sys.path:
    sys.path.insert(0, _WORKSPACE)

from ftps_policy import (  # noqa: E402
    AdminServer,
    ApplyResult,
    FtpsPolicy,
    PolicyControlHandler,
    PolicyDataHandler,
    PolicyError,
    PolicyFTPServer,
    PolicyRegistry,
    PolicySpec,
    PolicyStation,
    build_authorizer,
    load_config,
)

__all__ = [
    "AdminServer",
    "ApplyResult",
    "FtpsPolicy",
    "PolicyControlHandler",
    "PolicyDataHandler",
    "PolicyError",
    "PolicyFTPServer",
    "PolicyRegistry",
    "PolicySpec",
    "PolicyStation",
    "build_authorizer",
    "load_config",
]
