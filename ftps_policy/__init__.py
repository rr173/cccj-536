"""ftps_policy: independently manageable FTPS mTLS policy rotation.

Public API:

* :class:`PolicySpec` / :class:`FtpsPolicy` / :class:`PolicyRegistry`
  — validated, atomically swappable per-endpoint TLS policies.
* :class:`PolicyStation` — one process, many listening endpoints, one shared
  pyftpdlib I/O loop, optional HTTP admin rotation API.
* :class:`PolicyControlHandler` / :class:`PolicyDataHandler` — the pyftpdlib
  handlers implementing per-AUTH policy selection and control↔data device
  certificate binding.
* :mod:`ftps_policy.certlab` — openssl-backed PKI minting for tests/ops.

Typical programmatic use::

    from ftps_policy import PolicyStation, PolicyRegistry, PolicySpec

    station = PolicyStation(config, config_dir=...)
    station.start_in_thread()
    station.registry.apply_spec("ep-a", PolicySpec(
        endpoint_id="ep-a",
        cert_chain="/etc/ftps/a/new-chain.pem",
        private_key="/etc/ftps/a/new-key.pem",
        trusted_ca="/etc/ftps/a/dev-ca-new.pem",
    ))
"""

from .admin import AdminServer
from .handlers import PolicyControlHandler, PolicyDataHandler
from .policy import (
    ApplyResult,
    FtpsPolicy,
    PolicyError,
    PolicyRegistry,
    PolicySpec,
)
from .station import PolicyFTPServer, PolicyStation, build_authorizer, load_config

__version__ = "1.0.0"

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
