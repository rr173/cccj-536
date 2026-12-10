"""Local admin HTTP endpoint for operations.

Endpoints (all require ``Authorization: Bearer <token>``):

* ``GET  /status``                       routes and migration states
* ``GET  /status/<account>``             detailed migration progress
* ``POST /migrate/<account>``            start migration to ``?backend=``
* ``POST /retry/<account>``              retry a failed migration
* ``POST /reload``                       reload the route table from disk
* ``POST /repair/<account>``             online verify/repair of one
                                         product (``?path=`` + ``?sha256=``,
                                         optional ``?verify_only=1``)
* ``GET  /repair/<op-id>``               poll a verify/repair operation
* ``POST /repair-stall``                 install/release/status the drill
                                         gate pausing a repair write
                                         (``?action=`` + ``?account=`` +
                                         ``?path=``)
* ``GET  /healthz``                      liveness probe

The HTTP handler threads only schedule work on the pyftpdlib I/O loop; all
state mutation still happens there.  A migration call blocks (with a long
poll) until the cutover finishes and reports whether the old station is
safe to power off.  Verify/repair runs asynchronously: the POST returns
202 immediately and the operator polls the operation id until it reaches
a terminal phase (``complete``/``verified`` 200, or ``failed`` 409).
"""

from __future__ import annotations

import json
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .repair import RepairError

log = logging.getLogger("ftpswitch.admin")


class AdminServer:
    def __init__(self, config, gateway, ioloop, mailbox, repairs=None):
        self.config = config
        self.gateway = gateway
        self.ioloop = ioloop
        self.mailbox = mailbox
        self.repairs = repairs
        self._httpd = None
        self._thread = None

    def start(self):
        admin = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                log.debug("admin: " + fmt, *args)

            def handle_one_request(self):
                try:
                    super().handle_one_request()
                except Exception:  # noqa: BLE001
                    log.exception("admin request failed")
                    raise

            def _send(self, code, payload):
                body = json.dumps(payload, indent=2).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _authorized(self):
                expected = "Bearer " + (admin.config.admin_token or "")
                return self.headers.get("Authorization") == expected

            def do_GET(self):
                if not self._authorized():
                    return self._send(401, {"error": "unauthorized"})
                parsed = urlparse(self.path)
                parts = [p for p in parsed.path.split("/") if p]
                if parts == ["healthz"]:
                    return self._send(200, {"ok": True})
                if parts == ["status"]:
                    return self._send(200, admin.overall_status())
                if len(parts) == 2 and parts[0] == "status":
                    return self._account_status(parts[1])
                if len(parts) == 2 and parts[0] == "repair":
                    return admin.run_on_loop(
                        lambda: self._repair_status(parts[1]), self
                    )
                return self._send(404, {"error": "unknown path"})

            def do_POST(self):
                if not self._authorized():
                    return self._send(401, {"error": "unauthorized"})
                parsed = urlparse(self.path)
                parts = [p for p in parsed.path.split("/") if p]
                query = parse_qs(parsed.query)
                if parts == ["reload"]:
                    return admin.run_on_loop(self._reload, self)
                if len(parts) == 2 and parts[0] == "migrate":
                    backend = (query.get("backend") or [None])[0]
                    return admin.run_on_loop(
                        lambda: self._migrate(parts[1], backend), self
                    )
                if len(parts) == 2 and parts[0] == "retry":
                    return admin.run_on_loop(
                        lambda: self._retry(parts[1]), self
                    )
                if len(parts) == 2 and parts[0] == "repair":
                    path = (query.get("path") or [None])[0]
                    digest = (query.get("sha256") or [None])[0]
                    verify_only = (query.get("verify_only")
                                   or query.get("verify-only")
                                   or ["0"])[0] in ("1", "true", "yes")
                    return admin.run_on_loop(
                        lambda: self._repair_start(
                            parts[1], path, digest, verify_only
                        ),
                        self,
                    )
                if parts == ["repair-stall"]:
                    action = (query.get("action") or [None])[0]
                    account = (query.get("account") or [None])[0]
                    path = (query.get("path") or [None])[0]
                    if action not in ("install", "release", "status") \
                            or not account or not path:
                        return self._send(
                            400,
                            {"error": "require action=install|release|status "
                                      "and account and path parameters"},
                        )
                    return admin.run_on_loop(
                        lambda: self._repair_gate(account, path, action),
                        self,
                    )
                return self._send(404, {"error": "unknown path"})

            def _reload(self):
                try:
                    routes = admin.gateway.router.apply_config_reload()
                except Exception as err:  # noqa: BLE001
                    return self._send(400, {"error": str(err)})
                return self._send(200, {"routes": routes})

            def _migrate(self, account, backend):
                router = admin.gateway.router
                if account not in admin.config.accounts:
                    return self._send(404, {"error": "unknown account"})
                if backend is None:
                    backend = admin._default_dst(account)
                if backend not in admin.config.backends:
                    return self._send(400, {"error": "unknown backend"})
                try:
                    gen = router.start_migration(account, backend)
                except (RuntimeError, ValueError) as err:
                    return self._send(409, {"error": str(err)})
                # Never block the I/O loop thread waiting for the cutover:
                # the result pump that completes the migration runs on that
                # same thread.  Hand back 202 and let the operator poll
                # /status/<account> until state == "migrated".
                result = router.migration_result(account)
                result["generation"] = gen
                result["poll"] = f"/status/{account}"
                return self._send(202, result)

            def _retry(self, account):
                try:
                    admin.gateway.router.retry_migration(account)
                except RuntimeError as err:
                    return self._send(409, {"error": str(err)})
                return self._send(202,
                                   admin.gateway.router.migration_result(account))

            # --- online product verification / repair ------------------

            def _repair_start(self, account, path, digest, verify_only):
                if admin.repairs is None:
                    return self._send(
                        503, {"error": "repair manager not available"}
                    )
                if not path:
                    return self._send(
                        400,
                        {"error": "query parameter 'path' is required"},
                    )
                if not digest:
                    return self._send(
                        400,
                        {"error": "query parameter 'sha256' is required"},
                    )
                try:
                    op_id = admin.repairs.start(
                        account, path, digest, verify_only=verify_only
                    )
                except RepairError as err:
                    text = str(err)
                    code = 409 if "already running" in text else 400
                    return self._send(code, {"error": text})
                except ValueError as err:
                    return self._send(400, {"error": str(err)})
                result = admin.repairs.public_result(op_id)
                # 202: verification/repair runs asynchronously; poll
                # GET /repair/<id> until phase is complete/verified/failed.
                return self._send(202, result)

            def _repair_status(self, op_id):
                result = admin.repairs.public_result(op_id)
                if result is None:
                    return self._send(404, {"error": "unknown repair id"})
                code = 409 if result["phase"] == "failed" else 200
                return self._send(code, result)

            def _repair_gate(self, account, path, action):
                from .state import normalize_vpath, VirtualPathError
                try:
                    vpath = normalize_vpath(path)
                except VirtualPathError as err:
                    return self._send(400, {"error": str(err)})
                router = admin.gateway.router
                if action == "install":
                    router.install_repair_gate(account, vpath)
                    return self._send(200, {
                        "installed": True, "account": account,
                        "vpath": vpath,
                        "note": "the next repair STOR for this target will "
                                "pause before payload bytes",
                    })
                if action == "status":
                    return self._send(200, {
                        "account": account, "vpath": vpath,
                        "armed": (account, vpath) in router.repair_gates,
                        "paused": router.repair_gate_paused(account, vpath),
                    })
                router.release_repair_gate(account, vpath)
                return self._send(200, {
                    "released": True, "account": account, "vpath": vpath,
                })

            def _account_status(self, account):
                if account not in admin.config.accounts:
                    return self._send(404, {"error": "unknown account"})
                result = admin.gateway.router.migration_result(account)
                # A completed cutover is the explicit signal operators wait
                # for before powering the old station off.
                if result.get("state") == "migrated":
                    result["old_station_safe_to_shut_down"] = True
                return self._send(200, result)

        self._httpd = ThreadingHTTPServer(
            (self.config.admin_host, self.config.admin_port), Handler
        )
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, name="ftpswitch-admin",
            daemon=True,
        )
        self._thread.start()
        log.info("admin endpoint on %s:%d", self.config.admin_host,
                 self.config.admin_port)

    def stop(self):
        if self._httpd is not None:
            self._httpd.shutdown()

    def run_on_loop(self, fn, http_handler):
        """Execute *fn* (which touches gateway state) on the I/O loop.

        fn must return quickly and never block: this runs inside the
        gateway's single I/O thread.  The HTTP worker thread waits here for
        the result, but the I/O loop stays free to service timers and data
        connections in the meantime.
        """
        done = threading.Event()
        box = {}

        def runner():
            try:
                box["value"] = fn()
            except Exception as err:  # noqa: BLE001
                box["error"] = err
            finally:
                done.set()

        self.mailbox.submit(runner)
        if not done.wait(timeout=30):
            return http_handler._send(
                504, {"error": "gateway I/O loop did not respond in time"}
            )
        if "error" in box:
            return http_handler._send(500, {"error": str(box["error"])})
        return box.get("value")

    def _default_dst(self, account):
        names = list(self.config.backends)
        current = self.gateway.router.backend_for(account)
        for name in names:
            if name != current:
                return name
        return None

    def overall_status(self):
        router = self.gateway.router
        return {
            "routes": dict(router.routes),
            "migration": {
                name: router.migration_status(name)
                for name in self.config.accounts
            },
        }
