"""Multi-endpoint FTPS policy station.

A single :class:`PolicyStation` hosts several listening endpoints in one
process and one pyftpdlib I/O loop.  Each endpoint has:

* its own listen address/port and storage root,
* its own FTP account database (the existing USER/PASS login flow),
* its own :class:`~ftps_policy.policy.PolicyRegistry` slot with an initial
  validated policy (server chain/key + trusted device CA),
* optionally the HTTP admin API used to rotate that endpoint's policy without
  touching the process or the other endpoints.

The CLI entry point is ``python -m ftps_policy.server --config station.json``
(see :func:`main`).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import threading
from typing import Any, Dict, List, Optional

from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.log import config_logging
from pyftpdlib.log import logger
from pyftpdlib.servers import FTPServer

from .admin import AdminServer
from .handlers import PolicyControlHandler
from .policy import FtpsPolicy, PolicyRegistry, PolicySpec

__all__ = ["PolicyStation", "build_authorizer", "load_config", "main"]


class PolicyFTPServer(FTPServer):
    """FTPServer carrying its endpoint id and the shared policy registry."""

    def __init__(self, address, handler, ioloop, endpoint_id: str,
                 registry: PolicyRegistry,
                 require_control_tls: bool = True,
                 require_data_tls: bool = True):
        self.endpoint_id = endpoint_id
        self.policy_registry = registry
        self.require_control_tls = require_control_tls
        self.require_data_tls = require_data_tls
        super().__init__(address, handler, ioloop=ioloop)


def build_authorizer(users: List[Dict[str, str]], root: str) -> DummyAuthorizer:
    """Create the per-endpoint FTP account database.

    Users are configured as ``{"name": ..., "password": ...}``; each account
    gets its own home directory ``<root>/<name>`` (created on demand).  The
    mTLS device identity is *additional* to this existing account login; the
    policy layer never replaces USER/PASS.
    """
    authorizer = DummyAuthorizer()
    if not users:
        raise ValueError("at least one FTP user must be configured per endpoint")
    for user in users:
        name = user["name"]
        password = user.get("password", "")
        home = os.path.join(root, name)
        os.makedirs(home, exist_ok=True)
        # Full ordinary file permissions (read/write/rename/delete-ish); the
        # acceptance only needs STOR/RETR but keeping the stock permission set
        # matches a normal file station.
        perm = user.get("perm", "elradfmwMT")
        authorizer.add_user(name, password, home, perm=perm)
    return authorizer


def load_config(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    if not isinstance(cfg, dict):
        raise ValueError("station config must be a JSON object")
    endpoints = cfg.get("endpoints")
    if not isinstance(endpoints, list) or not endpoints:
        raise ValueError("station config must define at least one endpoint")
    ids = set()
    for ep in endpoints:
        eid = ep.get("id")
        if not eid:
            raise ValueError("every endpoint needs an 'id'")
        if eid in ids:
            raise ValueError(f"duplicate endpoint id {eid!r}")
        ids.add(eid)
        if "policy" not in ep:
            raise ValueError(f"endpoint {eid!r} needs an initial 'policy'")
    return cfg


class PolicyStation:
    """Owns the shared I/O loop, all endpoint servers and the admin API."""

    def __init__(self, config: Dict[str, Any], *,
                 config_dir: Optional[str] = None,
                 start_admin: bool = True) -> None:
        self.config = config
        self.config_dir = config_dir or os.getcwd()
        self.registry = PolicyRegistry()
        # One IOLoop shared by every endpoint: all listeners and sessions live
        # in the same process and the same event-loop thread.
        from pyftpdlib.ioloop import IOLoop

        self.ioloop = IOLoop()
        self.servers: List[PolicyFTPServer] = []
        self.endpoint_meta: Dict[str, Dict[str, Any]] = {}
        self.admin: Optional[AdminServer] = None
        self._loop_thread: Optional[threading.Thread] = None
        self._stopped = False

        for ep_cfg in config["endpoints"]:
            self._build_endpoint(ep_cfg)

        admin_cfg = config.get("admin")
        if start_admin and isinstance(admin_cfg, dict):
            self.admin = AdminServer(
                registry=self.registry,
                host=admin_cfg.get("host", "127.0.0.1"),
                port=int(admin_cfg.get("port", 8091)),
                token=admin_cfg.get("token"),
                base_dir=self.config_dir,
                describe=self.describe_endpoint,
            )

    # ------------------------------------------------------------------
    # construction
    # ------------------------------------------------------------------

    def _resolve(self, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        if not os.path.isabs(value):
            return os.path.abspath(os.path.join(self.config_dir, value))
        return os.path.abspath(value)

    def _build_endpoint(self, ep_cfg: Dict[str, Any]) -> PolicyFTPServer:
        eid = ep_cfg["id"]
        host = ep_cfg.get("host", "127.0.0.1")
        port = int(ep_cfg["port"])
        root = self._resolve(ep_cfg.get("root", f"storage/{eid}")) or os.path.abspath(
            f"storage/{eid}"
        )
        os.makedirs(root, exist_ok=True)

        # Validate + build the initial policy BEFORE binding/serving so a bad
        # initial configuration fails the whole station loudly.
        spec = PolicySpec.from_config(eid, ep_cfg["policy"], base_dir=self.config_dir)
        policy = FtpsPolicy.build(eid, spec, generation=1)
        self.registry.add(policy)

        authorizer = build_authorizer(ep_cfg.get("users", []), root)

        handler_cls = type(
            f"PolicyHandler_{eid}",
            (PolicyControlHandler,),
            {
                "authorizer": authorizer,
                "banner": ep_cfg.get(
                    "banner", f"ftpswitch policy FTPS endpoint {eid} ready."
                ),
                "timeout": int(ep_cfg.get("timeout", 300)),
            },
        )
        passive_ports = ep_cfg.get("passive_ports")
        if passive_ports:
            handler_cls.passive_ports = [int(p) for p in passive_ports]
        else:
            lo = ep_cfg.get("passive_lo")
            hi = ep_cfg.get("passive_hi")
            if lo is not None and hi is not None:
                handler_cls.passive_ports = list(range(int(lo), int(hi) + 1))
        if ep_cfg.get("masquerade_address"):
            handler_cls.masquerade_address = ep_cfg["masquerade_address"]
        if ep_cfg.get("permit_foreign_addresses"):
            handler_cls.permit_foreign_addresses = True

        require_ctrl = bool(ep_cfg.get("require_control_tls", True))
        require_data = bool(ep_cfg.get("require_data_tls", True))

        server = PolicyFTPServer(
            (host, port),
            handler_cls,
            self.ioloop,
            endpoint_id=eid,
            registry=self.registry,
            require_control_tls=require_ctrl,
            require_data_tls=require_data,
        )
        self.servers.append(server)
        self.endpoint_meta[eid] = {
            "id": eid,
            "host": host,
            "port": server.address[1],
            "root": root,
            "users": [u["name"] for u in ep_cfg.get("users", [])],
            "passive_ports": getattr(handler_cls, "passive_ports", None),
            "require_control_tls": require_ctrl,
            "require_data_tls": require_data,
        }
        logger.info(
            "endpoint %s listening on %s:%s root=%s policy gen=1 cert=%s",
            eid,
            host,
            server.address[1],
            root,
            policy.server_cert_fingerprint[:12],
        )
        return server

    # ------------------------------------------------------------------
    # runtime
    # ------------------------------------------------------------------

    def describe_endpoint(self, eid: str) -> Dict[str, Any]:
        status = self.registry.status(eid)
        meta = self.endpoint_meta.get(eid, {})
        status.update(
            {
                "listen_host": meta.get("host"),
                "listen_port": meta.get("port"),
                "root": meta.get("root"),
                "ftp_users": meta.get("users", []),
                "passive_ports": meta.get("passive_ports"),
                "require_control_tls": meta.get("require_control_tls", True),
                "require_data_tls": meta.get("require_data_tls", True),
            }
        )
        return status

    def start_admin(self) -> None:
        if self.admin is not None:
            self.admin.start()
            logger.info(
                "policy admin API on %s:%s",
                self.admin.address[0],
                self.admin.address[1],
            )

    def serve_forever(self) -> None:
        """Run the shared I/O loop on the calling (main) thread."""
        self.start_admin()
        logger.info(
            "PolicyStation online with %d endpoint(s), pid=%d",
            len(self.servers),
            os.getpid(),
        )
        try:
            self.ioloop.loop()
        except KeyboardInterrupt:
            logger.info("interrupt received; shutting down")
        finally:
            self.stop()

    def start_in_thread(self) -> threading.Thread:
        """Start the I/O loop in a daemon thread (for in-process tests)."""
        self.start_admin()
        self._loop_thread = threading.Thread(
            target=self.ioloop.loop,
            name="ftps-policy-ioloop",
            daemon=True,
        )
        self._loop_thread.start()
        return self._loop_thread

    def stop(self) -> None:
        if self._stopped:
            return
        self._stopped = True
        if self.admin is not None:
            self.admin.stop()
        try:
            self.ioloop.close()
        except Exception:  # noqa: BLE001
            logger.exception("error closing I/O loop")
        if self._loop_thread is not None:
            self._loop_thread.join(timeout=10)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m ftps_policy.server",
        description="Run a multi-endpoint FTPS policy rotation station.",
    )
    parser.add_argument("--config", required=True, help="station JSON config")
    parser.add_argument(
        "--log-level", default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
    )
    args = parser.parse_args(argv)

    config_path = os.path.abspath(args.config)
    config_dir = os.path.dirname(config_path)
    config = load_config(config_path)

    config_logging(level=getattr(logging, args.log_level))
    station = PolicyStation(config, config_dir=config_dir)
    station.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
