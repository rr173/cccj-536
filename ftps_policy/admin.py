"""Local management HTTP API for endpoint policy rotation.

The admin server runs in its own daemon thread; all it touches in the FTP
process is the :class:`~ftps_policy.policy.PolicyRegistry`, whose swap is
atomic and whose validation happens before publication.  It provides the
operator's explicit "the new policy is live" signal: a successful
``POST /endpoints/<id>/policy`` returns the new generation and fingerprints
only after the registry reference has been swapped.

Endpoints:

* ``GET  /health``                      -> liveness (no token)
* ``GET  /endpoints``                  -> status of every endpoint
* ``GET  /endpoints/<id>``             -> detailed status of one endpoint
* ``POST /endpoints/<id>/policy``      -> validate + atomically rotate
* ``POST /endpoints/<id>/policy/validate`` -> dry-run validation only

The policy body accepts filesystem paths (``cert_chain`` /
``private_key`` / ``trusted_ca``; relative paths are resolved against the
station config directory) or inline PEM fields (``cert_chain_pem`` etc.).
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Optional
from urllib.parse import urlparse

from .policy import PolicyError, PolicySpec, PolicyRegistry

__all__ = ["AdminServer"]


class _AdminHandler(BaseHTTPRequestHandler):
    server_version = "ftpswitch-policy-admin/1.0"
    protocol_version = "HTTP/1.1"

    # Filled in by AdminServer.
    registry: PolicyRegistry = None  # type: ignore[assignment]
    token: Optional[str] = None
    base_dir: Optional[str] = None
    describe: Optional[Callable[[str], Dict[str, Any]]] = None

    def log_message(self, fmt, *args):  # silence default access logs
        return

    # ------------------------------------------------------------------
    # helpers
    # ------------------------------------------------------------------

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except BrokenPipeError:
            pass

    def _unauthorized(self) -> None:
        self._send_json(401, {"ok": False, "error": "missing or invalid bearer token"})

    def _authorized(self) -> bool:
        if not self.token:
            return True
        header = self.headers.get("Authorization", "")
        expected = "Bearer " + self.token
        # Constant-time-ish comparison is unnecessary for a local admin
        # token but avoid trivial timing differences anyway.
        if len(header) != len(expected):
            return False
        diff = 0
        for a, b in zip(header, expected):
            diff |= ord(a) ^ ord(b)
        return diff == 0

    def _read_json_body(self) -> Optional[Dict[str, Any]]:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            return None
        if length <= 0:
            return {}
        if length > 16 * 1024 * 1024:
            return None
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        if not isinstance(data, dict):
            return None
        return data

    def _endpoint_id_from_path(self, path: str) -> Optional[str]:
        parsed = urlparse(path)
        parts = [p for p in parsed.path.split("/") if p]
        # /endpoints/<id>[/policy[/validate]]
        if len(parts) >= 2 and parts[0] == "endpoints":
            return parts[1]
        return None

    # ------------------------------------------------------------------
    # routing
    # ------------------------------------------------------------------

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/health":
            self._send_json(200, {"ok": True})
            return
        if not self._authorized():
            self._unauthorized()
            return
        if path == "/endpoints":
            try:
                ids = self.registry.endpoint_ids()
                payload = [self._describe(eid) for eid in ids]
            except Exception as err:  # noqa: BLE001
                self._send_json(500, {"ok": False, "error": str(err)})
                return
            self._send_json(200, {"ok": True, "endpoints": payload})
            return
        eid = self._endpoint_id_from_path(path)
        if eid is not None and path.rstrip("/") == f"/endpoints/{eid}":
            self._handle_status(eid)
            return
        self._send_json(404, {"ok": False, "error": "not found"})

    def do_POST(self):  # noqa: N802
        if not self._authorized():
            self._unauthorized()
            return
        eid = self._endpoint_id_from_path(self.path)
        if eid is None:
            self._send_json(404, {"ok": False, "error": "not found"})
            return
        path = urlparse(self.path).path.rstrip("/")
        body = self._read_json_body()
        if body is None:
            self._send_json(
                400, {"ok": False, "error": "request body must be a JSON object"}
            )
            return
        if path == f"/endpoints/{eid}/policy":
            self._handle_apply(eid, body, validate_only=False)
        elif path == f"/endpoints/{eid}/policy/validate":
            self._handle_apply(eid, body, validate_only=True)
        else:
            self._send_json(404, {"ok": False, "error": "not found"})

    # ------------------------------------------------------------------
    # operations
    # ------------------------------------------------------------------

    def _describe(self, eid: str) -> Dict[str, Any]:
        if self.describe is not None:
            try:
                return self.describe(eid)
            except Exception:  # noqa: BLE001
                pass
        return self.registry.status(eid)

    def _handle_status(self, eid: str) -> None:
        try:
            self._send_json(200, {"ok": True, "endpoint": self._describe(eid)})
        except KeyError:
            self._send_json(404, {"ok": False, "error": f"unknown endpoint {eid}"})
        except Exception as err:  # noqa: BLE001
            self._send_json(500, {"ok": False, "error": str(err)})

    def _build_spec(self, eid: str, body: Dict[str, Any]) -> PolicySpec:
        return PolicySpec.from_config(eid, body, base_dir=self.base_dir)

    def _handle_apply(self, eid: str, body: Dict[str, Any],
                      validate_only: bool) -> None:
        try:
            spec = self._build_spec(eid, body)
        except Exception as err:  # noqa: BLE001
            self._send_json(
                400,
                {
                    "ok": False,
                    "error": f"invalid policy request: {err}",
                    "endpoint": eid,
                    "active_generation": self._generation(eid),
                },
            )
            return

        if validate_only:
            try:
                info = self.registry.validate_spec(eid, spec)
            except PolicyError as err:
                self._send_json(
                    422,
                    {
                        "ok": False,
                        "valid": False,
                        "error": str(err),
                        "endpoint": eid,
                        "active_generation": self._generation(eid),
                    },
                )
                return
            self._send_json(200, {"ok": True, "valid": True, "policy": info})
            return

        try:
            result = self.registry.apply_spec(eid, spec)
        except PolicyError as err:
            # The old policy is still active and serving.
            self._send_json(
                422,
                {
                    "ok": False,
                    "error": str(err),
                    "endpoint": eid,
                    "active_generation": self._generation(eid),
                    "active": self._safe_status(eid),
                },
            )
            return
        except KeyError as err:
            self._send_json(404, {"ok": False, "error": str(err)})
            return
        self._send_json(200, result.to_dict())

    def _generation(self, eid: str) -> Optional[int]:
        try:
            return self.registry.active(eid).generation
        except KeyError:
            return None

    def _safe_status(self, eid: str) -> Optional[Dict[str, Any]]:
        try:
            return self.registry.status(eid)
        except Exception:  # noqa: BLE001
            return None


class AdminServer:
    """Threaded HTTP management server wrapping a :class:`PolicyRegistry`."""

    def __init__(
        self,
        registry: PolicyRegistry,
        host: str = "127.0.0.1",
        port: int = 8091,
        token: Optional[str] = None,
        base_dir: Optional[str] = None,
        describe: Optional[Callable[[str], Dict[str, Any]]] = None,
    ) -> None:
        self.registry = registry
        self.host = host
        self.port = port
        self.token = token or None
        self.base_dir = base_dir
        self.describe = describe
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def address(self):
        if self._httpd is None:
            return (self.host, self.port)
        return self._httpd.server_address

    def start(self) -> None:
        if self._httpd is not None:
            return
        handler = type(
            "BoundAdminHandler",
            (_AdminHandler,),
            {
                "registry": self.registry,
                "token": self.token,
                "base_dir": self.base_dir,
                "describe": self.describe,
            },
        )
        self._httpd = ThreadingHTTPServer((self.host, self.port), handler)
        self._httpd.daemon_threads = True
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            name="ftps-policy-admin",
            daemon=True,
        )
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
            except Exception:  # noqa: BLE001
                pass
            try:
                self._httpd.server_close()
            except Exception:  # noqa: BLE001
                pass
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout)
            self._thread = None
