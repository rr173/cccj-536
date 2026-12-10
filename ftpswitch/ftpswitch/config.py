"""Configuration loading for the switching FTP gateway.

The configuration is a JSON document.  Example::

    {
      "listen": {"host": "0.0.0.0", "port": 2121,
                 "passive_ports": [21100, 21200],
                 "masquerade_address": null},
      "admin": {"host": "127.0.0.1", "port": 8021, "token": "changeme"},
      "work_dir": "/var/lib/ftpswitch",
      "backends": {
        "old": {"host": "10.0.0.11", "port": 21, "timeout": 30},
        "new": {"host": "10.0.0.12", "port": 21, "timeout": 30}
      },
      "accounts": {
        "long":  {"password": "pw-long",  "backend": "old",
                  "backend_user": "long",  "backend_password": "pw-long"},
        "short": {"password": "pw-short", "backend": "new",
                  "backend_user": "short", "backend_password": "pw-short"}
      }
    }

Only the per-account ``backend`` mapping is reloaded on SIGHUP / admin
``reload``; the rest of the document is read at process start.
"""

from __future__ import annotations

import json
import os


class ConfigError(Exception):
    """Raised when the on-disk configuration is invalid."""


class Config:
    def __init__(self, path):
        self.path = path
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        self.raw = raw

        listen = raw.get("listen", {})
        self.listen_host = listen.get("host", "0.0.0.0")
        self.listen_port = int(listen.get("port", 2121))
        ports = listen.get("passive_ports")
        if ports:
            lo, hi = int(ports[0]), int(ports[1])
            if hi < lo:
                raise ConfigError("passive_ports: upper bound < lower bound")
            self.passive_ports = list(range(lo, hi + 1))
        else:
            self.passive_ports = None
        self.masquerade_address = listen.get("masquerade_address")
        # How long an idle data connection may stay open.  Instruments are
        # allowed to pause mid-segment across a station switch, so this is
        # deliberately generous (default 1 hour).
        self.data_timeout = float(listen.get("data_timeout", 3600))
        # Idle timeout between control-channel commands.
        self.control_timeout = float(listen.get("control_timeout", 300))

        admin = raw.get("admin", {})
        self.admin_host = admin.get("host", "127.0.0.1")
        self.admin_port = int(admin.get("port", 8021))
        self.admin_token = admin.get("token", "")
        self.admin_poll_timeout = float(admin.get("poll_timeout", 300.0))

        self.work_dir = os.path.abspath(raw["work_dir"])

        backends = raw.get("backends", {})
        if not backends:
            raise ConfigError("no backends configured")
        self.backends = {}
        for name, spec in backends.items():
            self.backends[name] = BackendConfig(name, spec)

        accounts = raw.get("accounts", {})
        if not accounts:
            raise ConfigError("no accounts configured")
        self.accounts = {}
        for name, spec in accounts.items():
            if spec["backend"] not in self.backends:
                raise ConfigError(
                    f"account {name!r} references unknown backend "
                    f"{spec['backend']!r}"
                )
            self.accounts[name] = AccountConfig(name, spec)

    def snapshot_routes(self):
        """Return the currently configured {account: backend_name} map."""
        return {name: acc.backend for name, acc in self.accounts.items()}

    def reload_routes(self):
        """Re-read only the routing portion of the document.

        Structural changes (new accounts / backends, new credentials) are
        intentionally not supported at runtime: those require a restart.
        """
        with open(self.path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        routes = {}
        for name, spec in raw.get("accounts", {}).items():
            if name not in self.accounts:
                raise ConfigError(
                    f"cannot hot-add account {name!r}; restart required"
                )
            backend = spec.get("backend")
            if backend not in self.backends:
                raise ConfigError(
                    f"account {name!r} references unknown backend {backend!r}"
                )
            routes[name] = backend
        if set(routes) != set(self.accounts):
            raise ConfigError("account set changed; restart required")
        return routes


class BackendConfig:
    def __init__(self, name, spec):
        self.name = name
        self.host = spec["host"]
        self.port = int(spec.get("port", 21))
        self.timeout = float(spec.get("timeout", 30.0))


class AccountConfig:
    def __init__(self, name, spec):
        self.name = name
        self.password = spec["password"]
        self.backend = spec["backend"]
        # Credentials used when the gateway logs in to a backend.  They
        # default to the client-facing credentials, which matches the
        # acceptance deployment.
        self.backend_user = spec.get("backend_user", name)
        self.backend_password = spec.get("backend_password", spec["password"])
