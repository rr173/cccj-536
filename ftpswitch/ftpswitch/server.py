"""Gateway process entry point.

Usage::

    python -m ftpswitch.server /etc/ftpswitch/gateway.json

Boot sequence:

1. Load configuration and per-account persistent state.
2. Ingest the current routed backend of every account into the spool so
   the gateway holds all confirmed prefixes and products locally.
3. Start the FTP listener (passive mode, binary transfers).
4. Start the admin HTTP endpoint, the result pump timer and SIGHUP
   route-reload handling.
"""

from __future__ import annotations

import logging
import os
import queue
import signal

from pyftpdlib.log import config_logging
from pyftpdlib.servers import FTPServer

from .admin import AdminServer
from .config import Config
from .handler import Gateway, GatewayHandler, build_authorizer
from .ingest import ingest_account
from .mailbox import LoopMailbox
from .repair import RepairManager
from .router import Router
from .state import AccountState

log = logging.getLogger("ftpswitch")


def run(config_path):
    config_logging(level=logging.INFO)
    config = Config(config_path)
    os.makedirs(config.work_dir, exist_ok=True)

    states = {
        name: AccountState(config.work_dir, name)
        for name in config.accounts
    }

    result_queue = queue.Queue()

    router = Router(config, states, result_queue)

    # 1) spool every file the gateways is responsible for
    for name, account in config.accounts.items():
        backend_name = router.backend_for(name)
        ingest_account(config, states[name], backend_name)

    repairs = RepairManager(config, states, router)
    gateway = Gateway(config, states, router, repairs=repairs)

    authorizer = build_authorizer(config)
    GatewayHandler.authorizer = authorizer
    GatewayHandler.passive_ports = config.passive_ports
    GatewayHandler.masquerade_address = config.masquerade_address
    GatewayHandler.timeout = config.control_timeout
    GatewayHandler.dtp_handler.timeout = config.data_timeout

    server = FTPServer(
        (config.listen_host, config.listen_port), GatewayHandler
    )
    server.gateway = gateway
    # bound is used by the functional tests too
    server.bound_address = server.socket.getsockname()

    loop = server.ioloop
    mailbox = LoopMailbox(loop)
    admin = AdminServer(config, gateway, loop, mailbox, repairs=repairs)
    admin.start()

    pump = loop.call_every(0.05, gateway.pump_results)

    def sighup_handler(signum, frame):
        try:
            routes = router.apply_config_reload()
            log.info("SIGHUP route reload applied: %s", routes)
        except Exception:  # noqa: BLE001
            log.exception("SIGHUP route reload failed")

    signal.signal(signal.SIGHUP, sighup_handler)

    log.info("ftpswitch gateway listening on %s:%d (passive ports %s)",
             config.listen_host, config.listen_port,
             config.passive_ports or "ephemeral")
    try:
        server.serve_forever(timeout=1.0)
    except KeyboardInterrupt:
        pass
    finally:
        pump.cancel()
        mailbox.close()
        admin.stop()
        server.close_all()


def main(argv=None):
    import sys

    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        raise SystemExit("usage: python -m ftpswitch.server <config.json>")
    run(argv[0])


if __name__ == "__main__":
    main()
