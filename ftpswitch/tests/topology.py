"""Spin up the full topology for the acceptance tests.

Layout (all processes, independent storage):

    backend "old"  : long (seeded run.part, 4 confirmed bytes) + short
    backend "new"  : long (empty pre-provisioned home) + short
    gateway        : long -> old, short -> new
"""

from __future__ import annotations

import json
import os
import tempfile

from harness import (free_port, seed_file, start_backend, start_gateway,
                     write_gateway_config)

PREFIX = b"PRE!"  # the 4-byte confirmed prefix on the old station


class Topology:
    def __init__(self):
        self.tmp = tempfile.mkdtemp(prefix="ftpsw-topo-")
        self.old_root = os.path.join(self.tmp, "old-store")
        self.new_root = os.path.join(self.tmp, "new-store")
        self.work_dir = os.path.join(self.tmp, "gateway-work")
        os.makedirs(self.old_root)
        os.makedirs(self.new_root)
        os.makedirs(self.work_dir)

        self.old_port = free_port()
        self.new_port = free_port()
        self.gw_port = free_port()
        self.admin_port = free_port()
        self.old_pasv = (free_port(), free_port())
        self.new_pasv = (free_port(), free_port())
        self.gw_pasv = (free_port(), free_port())
        # normalize passive ranges
        self.old_pasv = tuple(sorted(self.old_pasv))
        self.new_pasv = tuple(sorted(self.new_pasv))
        self.gw_pasv = tuple(sorted(self.gw_pasv))

        self.users = [("long", "pw-long"), ("short", "pw-short")]

        # Seed the old station, including the exact field scenario:
        # long's run.part already holds a 4-byte confirmed prefix.
        seed_file(self.old_root, "long", "run.part", PREFIX)
        seed_file(self.old_root, "long", "legacy.dat", b"old-product")
        # The new station already has short's own independent file.
        seed_file(self.new_root, "short", "run.part", b"SHORT-PREFIX-7")
        # long's empty home is pre-provisioned by the backend launcher.

    def start(self):
        self.old_proc = start_backend(
            "old", self.old_root, self.users, self.old_port,
            self.old_pasv[0], self.old_pasv[1],
        )
        self.new_proc = start_backend(
            "new", self.new_root, self.users, self.new_port,
            self.new_pasv[0], self.new_pasv[1],
        )
        self.config_path = os.path.join(self.tmp, "gateway.json")
        self.config = {
            "listen": {
                "host": "127.0.0.1", "port": self.gw_port,
                "passive_ports": list(self.gw_pasv),
            },
            "admin": {
                "host": "127.0.0.1", "port": self.admin_port,
                "token": "test-token", "poll_timeout": 120,
            },
            "work_dir": self.work_dir,
            "backends": {
                "old": {"host": "127.0.0.1", "port": self.old_port},
                "new": {"host": "127.0.0.1", "port": self.new_port},
            },
            "accounts": {
                "long": {"password": "pw-long", "backend": "old"},
                "short": {"password": "pw-short", "backend": "new"},
            },
        }
        write_gateway_config(self.config_path, self.config)
        self.gw_proc = start_gateway(self.config_path)

    def stop(self):
        for proc in (getattr(self, "gw_proc", None),
                     getattr(self, "new_proc", None),
                     getattr(self, "old_proc", None)):
            if proc is not None:
                proc.stop()

    def backend_file(self, station, account, vpath):
        root = self.old_root if station == "old" else self.new_root
        parts = [p for p in vpath.split("/") if p]
        with open(os.path.join(root, account, *parts), "rb") as fh:
            return fh.read()

    def backend_exists(self, station, account, vpath):
        root = self.old_root if station == "old" else self.new_root
        parts = [p for p in vpath.split("/") if p]
        return os.path.exists(os.path.join(root, account, *parts))

    def set_route_on_disk(self, account, backend):
        self.config["accounts"][account]["backend"] = backend
        with open(self.config_path, "w", encoding="utf-8") as fh:
            json.dump(self.config, fh, indent=2)
