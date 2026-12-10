"""Launcher for the two independent, ordinary FTP backend stations.

Each backend is a stock pyftpdlib server with its own persistent storage
directory and its own user database.  The gateway never modifies backend
configuration; backends do not know about each other or about migration.

Usage::

    python -m ftpswitch.backend_server --host 0.0.0.0 --port 2101 \
        --root /srv/old --user long:pw-long --user short:pw-short
"""

from __future__ import annotations

import argparse
import logging
import os

from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.log import config_logging
from pyftpdlib.servers import FTPServer

from pyftpdlib.handlers.ftp.control import FTPHandler


def build_server(host, port, root, users, passive_ports=None):
    authorizer = DummyAuthorizer()
    for credential in users:
        name, password = credential.split(":", 1)
        home = os.path.join(root, name)
        os.makedirs(home, exist_ok=True)
        authorizer.add_user(name, password, home, perm="elradfwMT")

    handler = FTPHandler
    handler.authorizer = authorizer
    handler.banner = "pyftpdlib backend ready."
    if passive_ports:
        lo, hi = passive_ports
        handler.passive_ports = list(range(lo, hi + 1))

    server = FTPServer((host, port), handler)
    return server


def main(argv=None):
    parser = argparse.ArgumentParser(description="Plain FTP backend station")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--root", required=True,
                        help="persistent storage root for this station")
    parser.add_argument("--user", action="append", default=[],
                        help="name:password, repeatable")
    parser.add_argument("--passive-lo", type=int, default=None)
    parser.add_argument("--passive-hi", type=int, default=None)
    args = parser.parse_args(argv)

    config_logging(level=logging.INFO)
    ports = (args.passive_lo, args.passive_hi) if args.passive_lo else None
    server = build_server(args.host, args.port, args.root, args.user, ports)
    logging.getLogger("ftpswitch.backend").info(
        "backend on %s:%d root=%s", args.host, args.port, args.root
    )
    try:
        server.serve_forever(timeout=1.0)
    except KeyboardInterrupt:
        server.close_all()


if __name__ == "__main__":
    main()
