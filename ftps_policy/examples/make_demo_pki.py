#!/usr/bin/env python3
"""Mint a demo PKI tree and a ready-to-run station config.

Creates two endpoint scopes with independent server certificates and device
CAs (endpoint A has an ``old`` and a ``new`` generation so you can try the
rotation flow documented in README.md), then writes
``station.generated.json`` next to this script.

Requires the ``openssl`` CLI on PATH (the runtime package itself only needs
the Python standard library).

Usage::

    python3 examples/make_demo_pki.py
    cd /workspace
    python3 -m ftps_policy.server --config ftps_policy/examples/station.generated.json
"""

from __future__ import annotations

import json
import os
import socket
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# __file__ lives in <workspace>/ftps_policy/examples; the import root is the
# workspace directory that contains the ``ftps_policy`` package.
WORKSPACE = os.path.dirname(os.path.dirname(HERE))
if WORKSPACE not in sys.path:
    sys.path.insert(0, WORKSPACE)

from ftps_policy import certlab  # noqa: E402


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def main() -> int:
    pki = os.path.join(HERE, "pki")
    store = os.path.join(HERE, "store")
    os.makedirs(store, exist_ok=True)

    # Endpoint A old generation
    ca_srv_a_old = certlab.generate_ca(os.path.join(pki, "a-old"), "srv", "CN=A-Server-CA-Old")
    srv_a_old = certlab.issue_leaf(os.path.join(pki, "a-old"), "srv-a-old",
                                   "srv-a-old", ca_srv_a_old, server=True)
    ca_dev_a_old = certlab.generate_ca(os.path.join(pki, "a-old"), "dev", "CN=A-Device-CA-Old")
    certlab.issue_leaf(os.path.join(pki, "a-old"), "dev-a1", "dev-a1",
                       ca_dev_a_old, client=True)
    certlab.issue_leaf(os.path.join(pki, "a-old"), "dev-a2", "dev-a2",
                       ca_dev_a_old, client=True)
    # Endpoint A new generation (rotation target)
    ca_srv_a_new = certlab.generate_ca(os.path.join(pki, "a-new"), "srv", "CN=A-Server-CA-New")
    srv_a_new = certlab.issue_leaf(os.path.join(pki, "a-new"), "srv-a-new",
                                   "srv-a-new", ca_srv_a_new, server=True)
    ca_dev_a_new = certlab.generate_ca(os.path.join(pki, "a-new"), "dev", "CN=A-Device-CA-New")
    certlab.issue_leaf(os.path.join(pki, "a-new"), "dev-a-new", "dev-a-new",
                       ca_dev_a_new, client=True)
    # Endpoint B stable scope
    ca_srv_b = certlab.generate_ca(os.path.join(pki, "b"), "srv", "CN=B-Server-CA")
    srv_b = certlab.issue_leaf(os.path.join(pki, "b"), "srv-b", "srv-b",
                              ca_srv_b, server=True)
    ca_dev_b = certlab.generate_ca(os.path.join(pki, "b"), "dev", "CN=B-Device-CA")
    certlab.issue_leaf(os.path.join(pki, "b"), "dev-b1", "dev-b1",
                       ca_dev_b, client=True)

    cfg = {
        "admin": {"host": "127.0.0.1", "port": 8091, "token": "demo-token-change-me"},
        "endpoints": [
            {
                "id": "ep-a",
                "host": "127.0.0.1",
                "port": 21211,
                "root": os.path.join(store, "a"),
                "users": [{"name": "device-a", "password": "pw-a"}],
                "passive_lo": 32000,
                "passive_hi": 32063,
                "policy": {
                    "cert_chain": srv_a_old.chain,
                    "private_key": srv_a_old.key,
                    "trusted_ca": ca_dev_a_old.cert,
                },
            },
            {
                "id": "ep-b",
                "host": "127.0.0.1",
                "port": 21212,
                "root": os.path.join(store, "b"),
                "users": [{"name": "device-b", "password": "pw-b"}],
                "passive_lo": 32100,
                "passive_hi": 32163,
                "policy": {
                    "cert_chain": srv_b.chain,
                    "private_key": srv_b.key,
                    "trusted_ca": ca_dev_b.cert,
                },
            },
        ],
    }
    out = os.path.join(HERE, "station.generated.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)
    print(f"demo PKI under {pki}")
    print(f"config written to {out}")
    print("A rotation target policy:")
    print("  cert :", srv_a_new.chain)
    print("  key  :", srv_a_new.key)
    print("  CA   :", ca_dev_a_new.cert)
    print("admin token: demo-token-change-me")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
