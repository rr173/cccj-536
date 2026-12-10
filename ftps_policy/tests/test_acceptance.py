#!/usr/bin/env python3
"""End-to-end acceptance suite for independently managed FTPS mTLS policies.

Run (no third-party dependencies beyond the stdlib + the pyftpdlib source
checkout next to this package)::

    cd /workspace/ftps_policy/tests
    python3 -I test_acceptance.py

The suite launches the real station as a separate OS process hosting TWO
listening endpoints with distinct certificates and device trust scopes,
drives policy rotation through the HTTP admin API, and verifies every
behaviour required by the task statement:

* mismatched cert/key and invalid trust material are rejected, the old policy
  keeps serving, and the other endpoint is untouched;
* a connection that received the banner before rotation but sends AUTH TLS
  afterwards uses the new policy;
* a device dropped from the trust scope cannot log in via old session
  resumption;
* pre-rotation control sessions finish an in-flight upload and open fresh
  protected data connections for retrieval after the switch, using the old
  server certificate they trust;
* data connections are bound to the control session's device certificate
  (same-CA second device is rejected); failed data auth leaves existing file
  bytes intact and the legitimate device retries on the same control;
* passive-mode explicit FTPS, byte-for-byte accounting on both endpoints,
  process stays online and the log has no tracebacks.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

# --- make the workspace importable even under `python -I` -----------------
TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PACKAGE_DIR = os.path.dirname(TESTS_DIR)
WORKSPACE_DIR = os.path.dirname(PACKAGE_DIR)
for _p in (WORKSPACE_DIR,):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ftps_policy import certlab  # noqa: E402

LAUNCHER = os.path.join(TESTS_DIR, "_run_station.py")

PASS_COUNT = 0
FAILURES: List[str] = []


def check(condition: bool, label: str, detail: str = "") -> None:
    global PASS_COUNT
    if condition:
        PASS_COUNT += 1
        print(f"PASS {label}")
    else:
        FAILURES.append(f"{label} {detail}".strip())
        print(f"FAIL {label} {detail}")


def info(msg: str) -> None:
    print(f".. {msg}")


# ---------------------------------------------------------------------------
# small utilities
# ---------------------------------------------------------------------------

def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def free_ports(n: int) -> List[int]:
    socks = [socket.socket(socket.AF_INET, socket.SOCK_STREAM) for _ in range(n)]
    ports = []
    for sock in socks:
        sock.bind(("127.0.0.1", 0))
        ports.append(sock.getsockname()[1])
    for sock in socks:
        sock.close()
    return ports


def deterministic_payload(seed: int, size: int) -> bytes:
    """Deterministic non-trivial bytes (catches truncation/ordering bugs)."""
    return bytes(((i * (seed * 31 + 7) + seed * 13) & 0xFF) for i in range(size))


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def server_cert_fp(path: str) -> str:
    der = certlab.pem_certificate_blocks(open(path, "rb").read())[0]
    return certlab.certificate_fingerprint_sha256(der)


def make_client_context(server_ca: str,
                        device_cert: Optional[str] = None,
                        device_key: Optional[str] = None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=server_ca)
    if device_cert:
        ctx.load_cert_chain(device_cert, device_key or device_cert)
    return ctx


# ---------------------------------------------------------------------------
# FTP client helpers
# ---------------------------------------------------------------------------

import ftplib  # noqa: E402


class FTPSession:
    """Logged-in passive explicit-FTPS session with a device certificate."""

    def __init__(self, port: int, user: str, password: str,
                 context: ssl.SSLContext, timeout: float = 30.0,
                 login: bool = True):
        self.port = port
        self.context = context
        self.ftp = ftplib.FTP_TLS(context=context, timeout=timeout)
        self.ftp.connect("127.0.0.1", port)
        self.welcome = self.ftp.welcome
        if login:
            self.ftp.login(user, password)
            self.ftp.prot_p()
            self.ftp.voidcmd("TYPE I")

    def server_fingerprint(self) -> str:
        return hashlib.sha256(
            self.ftp.sock.getpeercert(binary_form=True)
        ).hexdigest()

    def upload(self, name: str, data: bytes) -> None:
        self.ftp.storbinary(f"STOR {name}", io.BytesIO(data))

    def download(self, name: str, rest: Optional[int] = None) -> bytes:
        buf = io.BytesIO()
        self.ftp.retrbinary(f"RETR {name}", buf.write, rest=rest)
        return buf.getvalue()

    def close(self) -> None:
        try:
            self.ftp.quit()
        except Exception:  # noqa: BLE001
            try:
                self.ftp.close()
            except Exception:  # noqa: BLE001
                pass


class SlowReader:
    """File-like source that drips bytes so an upload spans a rotation."""

    def __init__(self, data: bytes, chunk: int = 16384, delay: float = 0.01):
        self._buf = io.BytesIO(data)
        self.chunk = chunk
        self.delay = delay
        self.bytes_read = 0
        self.first_read = threading.Event()

    def read(self, size: int = -1) -> bytes:
        n = self.chunk if size is None or size < 0 else min(size, self.chunk)
        chunk = self._buf.read(n)
        if chunk:
            self.bytes_read += len(chunk)
            self.first_read.set()
            if self.delay:
                time.sleep(self.delay)
        return chunk


def rogue_data_transfer(control: FTPSession, command: str, path: str,
                         rogue_ctx: ssl.SSLContext,
                         payload: Optional[bytes] = None
                         ) -> Tuple[str, str, bytes]:
    """Run a transfer whose DATA connection presents *rogue_ctx*'s cert.

    Order mirrors a normal ftplib passive transfer: PASV + TCP connect, the
    transfer command on the control channel (server returns 150 because the
    destination open is gated on data-TLS identity), then the rogue TLS
    handshake.  Returns ``(kind, control_reply, received_bytes)``.
    """
    ftp = control.ftp
    host, port = ftp.makepasv()
    raw = socket.create_connection((host, port), timeout=30)
    try:
        try:
            ftp.sendcmd(f"{command} {path}")
        except ftplib.Error as err:
            return "cmd-error", str(err), b""

        wrap_error: Optional[str] = None
        try:
            data_sock = rogue_ctx.wrap_socket(raw, server_hostname="127.0.0.1")
        except (ssl.SSLError, OSError) as err:
            wrap_error = f"{type(err).__name__}: {err}"
            data_sock = None

        received = b""
        if data_sock is not None:
            try:
                if payload is not None:
                    data_sock.sendall(payload)
                    try:
                        data_sock.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                else:
                    chunks: List[bytes] = []
                    while True:
                        chunk = data_sock.recv(65536)
                        if not chunk:
                            break
                        chunks.append(chunk)
                    received = b"".join(chunks)
            except OSError as err:
                wrap_error = (wrap_error or "") + f" send/recv: {err}"
            finally:
                try:
                    data_sock.close()
                except OSError:
                    pass

        try:
            reply = ftp.getresp()
            kind = "response"
        except ftplib.Error as err:
            reply = str(err)
            kind = "ftp-error"
        except Exception as err:  # noqa: BLE001
            reply = f"{type(err).__name__}: {err}"
            kind = "error"
        if wrap_error:
            reply = f"{reply} [data-tls: {wrap_error}]"
        return kind, reply, received
    finally:
        try:
            raw.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# station process + admin API
# ---------------------------------------------------------------------------

class StationProcess:
    def __init__(self, config_path: str):
        self.config_path = config_path
        self.log_dir = tempfile.mkdtemp(prefix="ftps-policy-station-log-")
        self.log_path = os.path.join(self.log_dir, "station.log")
        self.log_fh = open(self.log_path, "wb")
        env = dict(os.environ)
        env["PYTHONUNBUFFERED"] = "1"
        self.proc = subprocess.Popen(
            [sys.executable, "-I", LAUNCHER, "--config", config_path],
            stdout=self.log_fh,
            stderr=subprocess.STDOUT,
            env=env,
            cwd=WORKSPACE_DIR,
        )

    def alive(self) -> bool:
        return self.proc.poll() is None

    def wait_http(self, port: int, timeout: float = 40.0) -> None:
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            if not self.alive():
                raise RuntimeError(f"station exited early; log:\n{self.read_log()}")
            try:
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/health", timeout=2
                ) as resp:
                    if resp.status == 200:
                        return
            except OSError as err:
                last = err
                time.sleep(0.1)
        raise RuntimeError(f"admin not ready on {port}: {last}")

    def wait_tcp(self, port: int, timeout: float = 40.0) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError(f"FTP endpoint not listening on {port}")

    def read_log(self) -> str:
        try:
            self.log_fh.flush()
        except ValueError:
            pass
        with open(self.log_path, "rb") as fh:
            return fh.read().decode("utf-8", "replace")

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=10)
        try:
            self.log_fh.close()
        except OSError:
            pass


def admin_request(port: int, token: str, method: str, path: str,
                   body: Optional[Dict[str, Any]] = None
                   ) -> Tuple[int, Dict[str, Any]]:
    url = f"http://127.0.0.1:{port}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        try:
            payload = json.loads(err.read().decode("utf-8"))
        except Exception:  # noqa: BLE001
            payload = {}
        return err.code, payload


# ---------------------------------------------------------------------------
# background workload worker
# ---------------------------------------------------------------------------

@dataclass
class WorkerResult:
    name: str
    iterations: int = 0
    errors: List[str] = field(default_factory=list)
    bytes_verified: int = 0
    stop: threading.Event = field(default_factory=threading.Event)
    thread: Optional[threading.Thread] = None


def run_loop_worker(*, port: int, user: str, password: str,
                    server_ca: str, device_cert: str, device_key: str,
                    prefix: str, iterations: int, seed: int,
                    result: WorkerResult, delay: float = 0.02) -> None:
    """Continuously upload + download unique files on one old/new session."""
    session: Optional[FTPSession] = None
    try:
        ctx = make_client_context(server_ca, device_cert, device_key)
        session = FTPSession(port, user, password, ctx)
        for i in range(iterations):
            if result.stop.is_set():
                break
            size = 24 * 1024 + (i % 5) * 8 * 1024
            payload = deterministic_payload(seed + i, size)
            name = f"{prefix}-{i:03d}.bin"
            try:
                session.upload(name, payload)
                got = session.download(name)
                if got != payload:
                    result.errors.append(
                        f"{name}: byte mismatch sent={len(payload)} got={len(got)}"
                    )
                else:
                    result.bytes_verified += len(payload)
                result.iterations += 1
            except Exception as err:  # noqa: BLE001
                result.errors.append(
                    f"{name}: {type(err).__name__}: {err}\n"
                    + traceback.format_exc(limit=3)
                )
                # Give the control connection a chance to recover; a fresh
                # session is allowed for the worker to keep the load going.
                try:
                    session.close()
                except Exception:  # noqa: BLE001
                    pass
                try:
                    session = FTPSession(port, user, password, ctx)
                except Exception as reconnect_err:  # noqa: BLE001
                    result.errors.append(
                        f"reconnect failed: {type(reconnect_err).__name__}: "
                        f"{reconnect_err}"
                    )
                    time.sleep(0.2)
            if delay:
                time.sleep(delay)
    except Exception as err:  # noqa: BLE001
        result.errors.append(
            f"worker fatal: {type(err).__name__}: {err}\n"
            + traceback.format_exc(limit=4)
        )
    finally:
        if session is not None:
            try:
                session.close()
            except Exception:  # noqa: BLE001
                pass


# ---------------------------------------------------------------------------
# the acceptance scenario
# ---------------------------------------------------------------------------

def run_acceptance() -> int:
    workdir = tempfile.mkdtemp(prefix="ftps-policy-accept-")
    info(f"workdir: {workdir}")
    pki = os.path.join(workdir, "pki")
    store_a = os.path.join(workdir, "store-a")
    store_b = os.path.join(workdir, "store-b")
    os.makedirs(store_a, exist_ok=True)
    os.makedirs(store_b, exist_ok=True)

    # ---- PKI ----------------------------------------------------------------
    info("minting two independent PKI scopes (openssl)")
    # Endpoint A: old generation
    ca_srv_a_old = certlab.generate_ca(f"{pki}/a-old", "srv", "CN=A-Server-CA-Old")
    srv_a_old = certlab.issue_leaf(
        f"{pki}/a-old", "srv-a-old", "srv-a-old", ca_srv_a_old, server=True
    )
    ca_dev_a_old = certlab.generate_ca(f"{pki}/a-old", "dev", "CN=A-Device-CA-Old")
    dev_a1 = certlab.issue_leaf(
        f"{pki}/a-old", "dev-a1", "dev-a1", ca_dev_a_old, client=True
    )
    dev_a2 = certlab.issue_leaf(
        f"{pki}/a-old", "dev-a2", "dev-a2", ca_dev_a_old, client=True
    )
    # Endpoint A: new generation (different server cert + narrower device CA)
    ca_srv_a_new = certlab.generate_ca(f"{pki}/a-new", "srv", "CN=A-Server-CA-New")
    srv_a_new = certlab.issue_leaf(
        f"{pki}/a-new", "srv-a-new", "srv-a-new", ca_srv_a_new, server=True
    )
    ca_dev_a_new = certlab.generate_ca(f"{pki}/a-new", "dev", "CN=A-Device-CA-New")
    dev_anew = certlab.issue_leaf(
        f"{pki}/a-new", "dev-a-new", "dev-a-new", ca_dev_a_new, client=True
    )
    # Endpoint B: its own stable scope
    ca_srv_b = certlab.generate_ca(f"{pki}/b", "srv", "CN=B-Server-CA")
    srv_b = certlab.issue_leaf(f"{pki}/b", "srv-b", "srv-b", ca_srv_b, server=True)
    ca_dev_b = certlab.generate_ca(f"{pki}/b", "dev", "CN=B-Device-CA")
    dev_b1 = certlab.issue_leaf(f"{pki}/b", "dev-b1", "dev-b1", ca_dev_b, client=True)
    dev_b2 = certlab.issue_leaf(f"{pki}/b", "dev-b2", "dev-b2", ca_dev_b, client=True)
    # A device from a wholly foreign CA (negative TLS case)
    ca_foreign = certlab.generate_ca(f"{pki}/foreign", "ca", "CN=Foreign-Device-CA")
    dev_foreign = certlab.issue_leaf(
        f"{pki}/foreign", "dev-f", "dev-f", ca_foreign, client=True
    )
    # Invalid trust material + a mismatched key pairing
    bad_ca = certlab.write_invalid_ca(os.path.join(pki, "bad-device-ca.pem"))
    mismatched_key = os.path.join(pki, "a-new", "srv-a-old.key.copy")
    shutil.copyfile(srv_a_old.key, mismatched_key)

    fp_a_old = server_cert_fp(srv_a_old.cert)
    fp_a_new = server_cert_fp(srv_a_new.cert)
    fp_b = server_cert_fp(srv_b.cert)

    # ---- config + process ---------------------------------------------------
    port_a = free_port()
    port_b = free_port()
    admin_port = free_port()
    token = "accept-token-" + hashlib.sha256(os.urandom(16)).hexdigest()[:16]
    passive_a = free_ports(48)
    passive_b = free_ports(48)
    config = {
        "admin": {"host": "127.0.0.1", "port": admin_port, "token": token},
        "endpoints": [
            {
                "id": "ep-a",
                "host": "127.0.0.1",
                "port": port_a,
                "root": store_a,
                "users": [{"name": "device-a", "password": "pw-a"}],
                "passive_ports": passive_a,
                "policy": {
                    "cert_chain": srv_a_old.chain,
                    "private_key": srv_a_old.key,
                    "trusted_ca": ca_dev_a_old.cert,
                },
            },
            {
                "id": "ep-b",
                "host": "127.0.0.1",
                "port": port_b,
                "root": store_b,
                "users": [{"name": "device-b", "password": "pw-b"}],
                "passive_ports": passive_b,
                "policy": {
                    "cert_chain": srv_b.chain,
                    "private_key": srv_b.key,
                    "trusted_ca": ca_dev_b.cert,
                },
            },
        ],
    }
    config_path = os.path.join(workdir, "station.json")
    with open(config_path, "w", encoding="utf-8") as fh:
        json.dump(config, fh, indent=2)

    proc = StationProcess(config_path)
    try:
        proc.wait_http(admin_port)
        proc.wait_tcp(port_a)
        proc.wait_tcp(port_b)
        check(proc.alive(), "station process online with two endpoints")

        status, body = admin_request(admin_port, token, "GET", "/endpoints")
        ids = [e["endpoint"] for e in body.get("endpoints", [])]
        check(status == 200 and ids == ["ep-a", "ep-b"],
              "admin lists both independent endpoints", f"status={status} ids={ids}")

        # client contexts
        ctx_a_old = make_client_context(ca_srv_a_old.cert, dev_a1.cert, dev_a1.key)
        ctx_a_old_rogue = make_client_context(
            ca_srv_a_old.cert, dev_a2.cert, dev_a2.key
        )
        ctx_a_new = make_client_context(ca_srv_a_new.cert, dev_anew.cert, dev_anew.key)
        ctx_b = make_client_context(ca_srv_b.cert, dev_b1.cert, dev_b1.key)
        ctx_b_rogue_same_ca = make_client_context(
            ca_srv_b.cert, dev_b2.cert, dev_b2.key
        )
        ctx_b_rogue_foreign = make_client_context(
            ca_srv_b.cert, dev_foreign.cert, dev_foreign.key
        )
        # Trusts the NEW A server but presents the OLD device cert.
        ctx_a_olddev_vs_newserver = make_client_context(
            ca_srv_a_new.cert, dev_a1.cert, dev_a1.key
        )

        # ---- Phase 1: baseline transfers on both endpoints ------------------
        info("Phase 1: baseline mTLS transfers on A(old) and B")
        a_main = FTPSession(port_a, "device-a", "pw-a", ctx_a_old)
        check(a_main.server_fingerprint() == fp_a_old,
              "endpoint A initially serves the OLD server certificate")
        pa = deterministic_payload(11, 300 * 1024)
        a_main.upload("a-main.bin", pa)
        check(a_main.download("a-main.bin") == pa,
              "A old-policy upload+retrieve bytes match (300 KiB)")
        victim_a = b"A-VICTIM-" + hashlib.sha256(b"a").digest() * 8
        a_main.upload("a-victim.bin", victim_a)

        b_main = FTPSession(port_b, "device-b", "pw-b", ctx_b)
        check(b_main.server_fingerprint() == fp_b,
              "endpoint B serves its own distinct certificate")
        pb = deterministic_payload(23, 256 * 1024)
        b_main.upload("b-main.bin", pb)
        check(b_main.download("b-main.bin") == pb,
              "B upload+retrieve bytes match (256 KiB)")
        victim_b = b"B-VICTIM-KEEP-ME-" + hashlib.sha256(b"b").digest() * 8
        b_main.upload("b-victim.bin", victim_b)
        check(fp_a_old != fp_a_new != fp_b and fp_a_old != fp_b,
              "the two endpoints use different server certificates")

        # ---- Phase 2: data-connection device binding on B ------------------
        info("Phase 2: control<->data device binding enforcement on B")
        kind, reply, received = rogue_data_transfer(
            b_main, "STOR", "b-victim.bin", ctx_b_rogue_same_ca,
            payload=b"EVIL-DEVICE-B2-" * 4096,
        )
        check("522" in reply and "does not match" in reply,
              "same-CA second device STOR rejected with 522 binding error",
              f"{kind}:{reply[:160]}")
        check(b_main.download("b-victim.bin") == victim_b,
              "B victim file untouched after rogue STOR")

        kind, reply, received = rogue_data_transfer(
            b_main, "RETR", "b-victim.bin", ctx_b_rogue_same_ca
        )
        check("522" in reply and "does not match" in reply,
              "same-CA second device RETR rejected with 522 binding error",
              f"{kind}:{reply[:160]}")
        check(received == b"", "rogue RETR delivered no file bytes",
              f"received={len(received)}")
        check(b_main.download("b-victim.bin") == victim_b,
              "B victim still intact after rogue RETR")

        kind, reply, _ = rogue_data_transfer(
            b_main, "STOR", "b-victim.bin", ctx_b_rogue_foreign,
            payload=b"foreign" * 100,
        )
        check("522" in reply and "SSL handshake failed" in reply,
              "foreign-CA device data connection rejected at TLS",
              f"{kind}:{reply[:160]}")
        check(b_main.download("b-victim.bin") == victim_b,
              "B victim intact after foreign-CA data attempt")

        # Legitimate device retries on the SAME control connection.
        retry_payload = b"LEGIT-RETRY-ON-SAME-CONTROL-" * 2000
        b_main.upload("b-retry.bin", retry_payload)
        check(b_main.download("b-retry.bin") == retry_payload,
              "legitimate B device retries transfer on the original control")
        b_main.upload("b-victim.bin", victim_b)
        check(b_main.download("b-victim.bin") == victim_b,
              "B victim re-uploaded by legitimate device on same control OK")

        # Same binding check on A while it is still on the old policy.
        kind, reply, _ = rogue_data_transfer(
            a_main, "STOR", "a-victim.bin", ctx_a_old_rogue,
            payload=b"EVIL-A2" * 1000,
        )
        check("522" in reply and "does not match" in reply,
              "A old-policy same-CA rogue data device rejected",
              f"{reply[:160]}")
        check(a_main.download("a-victim.bin") == victim_a,
              "A victim intact after rogue data attempt")

        # ---- Phase 3: sustained background load on both endpoints ----------
        info("Phase 3: starting continuous old-session load on A and B")
        a_cycle_result = WorkerResult(name="a-cycles")
        a_cycle_result.thread = threading.Thread(
            target=run_loop_worker,
            kwargs=dict(
                port=port_a, user="device-a", password="pw-a",
                server_ca=ca_srv_a_old.cert,
                device_cert=dev_a1.cert, device_key=dev_a1.key,
                prefix="a-loop", iterations=20, seed=101,
                result=a_cycle_result, delay=0.02,
            ),
            name="a-cycle-worker", daemon=True,
        )
        b_worker_result = WorkerResult(name="b-loops")
        b_worker_result.thread = threading.Thread(
            target=run_loop_worker,
            kwargs=dict(
                port=port_b, user="device-b", password="pw-b",
                server_ca=ca_srv_b.cert,
                device_cert=dev_b1.cert, device_key=dev_b1.key,
                prefix="b-loop", iterations=24, seed=202,
                result=b_worker_result, delay=0.02,
            ),
            name="b-worker", daemon=True,
        )
        a_cycle_result.thread.start()
        b_worker_result.thread.start()

        # Long-lived A control session established BEFORE the switch; it will
        # carry the spanning upload and the post-switch retrieval.
        a_long = FTPSession(port_a, "device-a", "pw-a", ctx_a_old)
        check(a_long.server_fingerprint() == fp_a_old,
              "long-lived A session authenticated on old policy")

        # A client context that warmed an old-policy TLS session before the
        # rotation (used for the session-resumption narrowing check).
        resume_ctx = make_client_context(ca_srv_a_old.cert, dev_a1.cert, dev_a1.key)
        warm = FTPSession(port_a, "device-a", "pw-a", resume_ctx)
        warm.upload("a-resume-warm.bin", b"warm" * 4096)
        check(warm.download("a-resume-warm.bin") == b"warm" * 4096,
              "resumption probe warmed an old-policy session")
        warm.close()

        # Let background traffic accumulate before the failure injections.
        deadline = time.time() + 20
        while time.time() < deadline and (
            a_cycle_result.iterations < 3 or b_worker_result.iterations < 3
        ):
            if a_cycle_result.errors or b_worker_result.errors:
                break
            time.sleep(0.1)
        check(a_cycle_result.iterations >= 3 and not a_cycle_result.errors,
              "A old-session background traffic flowing",
              f"iters={a_cycle_result.iterations} errors={a_cycle_result.errors[:1]}")
        check(b_worker_result.iterations >= 3 and not b_worker_result.errors,
              "B background traffic flowing before rotation",
              f"iters={b_worker_result.iterations} errors={b_worker_result.errors[:1]}")
        check(proc.alive(), "station still online under load")

        # ---- Phase 4: failed rotations must not change the active policy ----
        info("Phase 4: injecting mismatched key and invalid trust material")

        def probe_a_cert(ctx: ssl.SSLContext) -> str:
            probe = ftplib.FTP_TLS(context=ctx, timeout=15)
            probe.connect("127.0.0.1", port_a)
            probe.auth()
            fp = hashlib.sha256(
                probe.sock.getpeercert(binary_form=True)
            ).hexdigest()
            probe.close()
            return fp

        code, body = admin_request(
            admin_port, token, "POST", "/endpoints/ep-a/policy",
            body={
                "cert_chain": srv_a_new.chain,
                "private_key": mismatched_key,  # new cert + OLD key
                "trusted_ca": ca_dev_a_new.cert,
            },
        )
        check(code == 422 and body.get("ok") is False,
              "mismatched cert/key rotation rejected (HTTP 422)",
              f"code={code} body={json.dumps(body)[:220]}")
        check(body.get("active_generation") == 1,
              "active generation stays 1 after mismatch",
              f"body={body.get('active_generation')}")
        check(("match" in body.get("error", "").lower()
               or "mismatch" in body.get("error", "").lower()),
              "mismatch error names the cert/key problem",
              body.get("error", "")[:160])
        status, body = admin_request(admin_port, token, "GET", "/endpoints/ep-a")
        check(body["endpoint"]["generation"] == 1
              and body["endpoint"]["server_cert"]["fingerprint_sha256"] == fp_a_old,
              "admin status still reports old A policy after failed apply")
        check(probe_a_cert(ctx_a_old) == fp_a_old,
              "new AUTH connections still receive the OLD A certificate after mismatch")

        code, body = admin_request(
            admin_port, token, "POST", "/endpoints/ep-a/policy",
            body={
                "cert_chain": srv_a_new.chain,
                "private_key": srv_a_new.key,
                "trusted_ca": bad_ca,
            },
        )
        check(code == 422 and body.get("ok") is False,
              "invalid trust material rotation rejected (HTTP 422)",
              f"code={code} body={json.dumps(body)[:220]}")
        check("CA" in body.get("error", "") or "PEM" in body.get("error", ""),
              "invalid CA error is explicit", body.get("error", "")[:160])
        check(body.get("active_generation") == 1,
              "active generation stays 1 after invalid CA")
        check(probe_a_cert(ctx_a_old) == fp_a_old,
              "new AUTH connections still receive OLD A certificate after bad CA")

        # Dry-run validation of the valid policy reports success without swap.
        code, body = admin_request(
            admin_port, token, "POST", "/endpoints/ep-a/policy/validate",
            body={
                "cert_chain": srv_a_new.chain,
                "private_key": srv_a_new.key,
                "trusted_ca": ca_dev_a_new.cert,
            },
        )
        check(code == 200 and body.get("valid") is True
              and body["policy"]["server_cert"]["fingerprint_sha256"] == fp_a_new,
              "validate endpoint accepts the new policy before commit")
        status, body = admin_request(admin_port, token, "GET", "/endpoints/ep-a")
        check(body["endpoint"]["generation"] == 1,
              "dry-run validation does not rotate")

        # B keeps serving its own policy throughout the A failure injections.
        check(b_main.server_fingerprint() == fp_b,
              "endpoint B certificate unchanged while A rejects bad policies")
        b_probe = FTPSession(port_b, "device-b", "pw-b", ctx_b)
        check(b_probe.server_fingerprint() == fp_b,
              "endpoint B accepts fresh legal sessions during A rotation attempts")
        b_probe.close()
        check(proc.alive(), "process remains online after failed rotations")

        # ---- Phase 5: spanning upload + banner-linger + successful switch -
        info("Phase 5: slow old-session upload spanning the valid rotation")
        spanning_payload = deterministic_payload(777, 3 * 1024 * 1024)
        reader = SlowReader(spanning_payload, chunk=16 * 1024, delay=0.01)
        span_error: List[BaseException] = []

        def spanning_upload():
            try:
                a_long.ftp.storbinary("STOR a-spanning.bin", reader,
                                      blocksize=16 * 1024)
            except BaseException as err:  # noqa: BLE001
                span_error.append(err)

        span_thread = threading.Thread(target=spanning_upload, daemon=True)
        span_thread.start()
        if not reader.first_read.wait(timeout=20):
            raise RuntimeError("spanning upload never started sending bytes")
        deadline = time.time() + 20
        while reader.bytes_read < 256 * 1024 and time.time() < deadline:
            time.sleep(0.02)
        check(reader.bytes_read >= 256 * 1024,
              "spanning upload is mid-flight when rotation begins",
              f"bytes={reader.bytes_read}")

        # Connection that already received the 220 banner but has not sent
        # AUTH yet — one with the NEW device, one with the OLD device cert
        # (but trusting the new server CA so the rejection is about trust scope).
        linger_new = ftplib.FTP_TLS(context=ctx_a_new, timeout=30)
        linger_new.connect("127.0.0.1", port_a)
        check(linger_new.welcome.startswith("220"),
              "linger-new received the welcome banner before rotation")
        linger_olddev = ftplib.FTP_TLS(context=ctx_a_olddev_vs_newserver, timeout=30)
        linger_olddev.connect("127.0.0.1", port_a)
        check(linger_olddev.welcome.startswith("220"),
              "linger-old-device received the welcome banner before rotation")

        code, body = admin_request(
            admin_port, token, "POST", "/endpoints/ep-a/policy",
            body={
                "cert_chain": srv_a_new.chain,
                "private_key": srv_a_new.key,
                "trusted_ca": ca_dev_a_new.cert,
            },
        )
        check(code == 200 and body.get("ok") is True,
              "valid new A policy committed (HTTP 200)",
              f"code={code} body={json.dumps(body)[:220]}")
        check(body.get("generation") == 2 and body.get("previous_generation") == 1,
              "A policy generation advanced 1 -> 2 with explicit result")
        check(body.get("server_cert_fingerprint_sha256") == fp_a_new,
              "commit result identifies the new server certificate")
        check(body.get("trusted_ca_fingerprints_sha256")
              == [server_cert_fp(ca_dev_a_new.cert)],
              "commit result identifies the new trusted device CA")

        # The banner-waiting NEW connection must upgrade with the new policy.
        try:
            linger_new.auth()
            linger_new_fp = hashlib.sha256(
                linger_new.sock.getpeercert(binary_form=True)
            ).hexdigest()
            check(linger_new_fp == fp_a_new,
                  "pre-banner connection's AUTH TLS uses the NEW certificate")
            linger_new.login("device-a", "pw-a")
            linger_new.prot_p()
            linger_new.voidcmd("TYPE I")
            linger_payload = b"LINGER-NEW-POLICY-" * 4096
            buf = io.BytesIO()
            linger_new.storbinary("STOR a-linger.bin", io.BytesIO(linger_payload))
            linger_new.retrbinary("RETR a-linger.bin", buf.write)
            check(buf.getvalue() == linger_payload,
                  "banner-linger new session logs in and transfers on new policy")
            linger_new.quit()
        except Exception as err:  # noqa: BLE001
            check(False, "banner-linger new session works", f"{type(err).__name__}: {err}")

        # The banner-waiting OLD device must be rejected by the narrowed scope.
        olddev_rejected = False
        olddev_detail = ""
        try:
            linger_olddev.auth()
            # TLS1.3 may complete the client handshake before the server's
            # client-cert verdict; the first authenticated command then fails.
            linger_olddev.login("device-a", "pw-a")
            linger_olddev.prot_p()
        except Exception as err:  # noqa: BLE001
            olddev_rejected = True
            olddev_detail = f"{type(err).__name__}: {err}"
        check(olddev_rejected,
              "old device cert (dropped by new CA) cannot AUTH/login after switch",
              olddev_detail[:180])
        try:
            linger_olddev.close()
        except Exception:  # noqa: BLE001
            pass

        # Old TLS session resumption material must not bypass the new scope.
        resume_rejected = False
        resume_detail = ""
        try:
            resume_ftp = ftplib.FTP_TLS(context=resume_ctx, timeout=20)
            resume_ftp.connect("127.0.0.1", port_a)
            resume_ftp.auth()
            resume_ftp.login("device-a", "pw-a")
            # If we get here the resumption bypassed mTLS verification.
            resume_ftp.close()
        except Exception as err:  # noqa: BLE001
            resume_rejected = True
            resume_detail = f"{type(err).__name__}: {err}"
        check(resume_rejected,
              "old session-resumption material cannot log into rotated A endpoint",
              resume_detail[:180])

        # Wait for the spanning upload to finish across the switch.
        span_thread.join(timeout=90)
        check(not span_thread.is_alive(), "spanning upload thread finished")
        check(not span_error,
              "old control session's spanning upload completed without error",
              repr(span_error[0])[:200] if span_error else "")
        check(reader.bytes_read == len(spanning_payload),
              "spanning upload source fully consumed",
              f"read={reader.bytes_read}/{len(spanning_payload)}")

        # On the SAME pre-rotation control connection, open a fresh protected
        # data connection to retrieve the spanning file and the earlier main.
        try:
            got_span = a_long.download("a-spanning.bin")
            check(got_span == spanning_payload,
                  "post-switch RETR on old control returns spanning bytes exactly",
                  f"got={len(got_span)} expected={len(spanning_payload)}")
            got_main = a_long.download("a-main.bin")
            check(got_main == pa,
                  "post-switch RETR of pre-existing file on old control matches")
        except Exception as err:  # noqa: BLE001
            check(False, "old control post-switch retrieval",
                  f"{type(err).__name__}: {err}\n{traceback.format_exc(limit=3)}")
        a_long.close()
        check(proc.alive(), "station process stayed online through rotation")

        # ---- Phase 6: new sessions on A use the new policy -----------------
        info("Phase 6: new A sessions under the rotated policy; B still serving")
        a_new = FTPSession(port_a, "device-a", "pw-a", ctx_a_new)
        check(a_new.server_fingerprint() == fp_a_new,
              "new A session presents the NEW certificate")
        pn = deterministic_payload(31337, 512 * 1024)
        a_new.upload("a-new-session.bin", pn)
        check(a_new.download("a-new-session.bin") == pn,
              "new-policy A session upload+retrieve bytes match (512 KiB)")
        # New device under the new CA but the SAME FTP account name/password.
        a_new.close()

        status, body = admin_request(admin_port, token, "GET", "/endpoints/ep-a")
        check(body["endpoint"]["generation"] == 2
              and body["endpoint"]["server_cert"]["fingerprint_sha256"] == fp_a_new
              and body["endpoint"]["trusted_device_cas"][0]["fingerprint_sha256"]
              == server_cert_fp(ca_dev_a_new.cert),
              "admin status reflects generation 2 and the narrowed trust scope")
        status, body = admin_request(admin_port, token, "GET", "/endpoints/ep-b")
        check(body["endpoint"]["generation"] == 1
              and body["endpoint"]["server_cert"]["fingerprint_sha256"] == fp_b,
              "endpoint B policy untouched by A rotation")

        # Wait for background workers to drain.
        a_cycle_result.thread.join(timeout=120)
        b_worker_result.thread.join(timeout=120)
        check(not a_cycle_result.thread.is_alive(), "A cycle worker drained")
        check(not b_worker_result.thread.is_alive(), "B worker drained")
        check(a_cycle_result.iterations == 20 and not a_cycle_result.errors,
              "A continuous old-session cycles all succeeded across rotation",
              f"iters={a_cycle_result.iterations} errors={a_cycle_result.errors[:2]}")
        check(b_worker_result.iterations == 24 and not b_worker_result.errors,
              "B continuous transfers all succeeded throughout",
              f"iters={b_worker_result.iterations} errors={b_worker_result.errors[:2]}")
        check(a_cycle_result.bytes_verified > 0
              and b_worker_result.bytes_verified > 0,
              "background byte verification accounted on both endpoints",
              f"A={a_cycle_result.bytes_verified} B={b_worker_result.bytes_verified}")

        # Final fresh transfers on B and A(new) after everything.
        b_final = FTPSession(port_b, "device-b", "pw-b", ctx_b)
        pb_final = deterministic_payload(909, 128 * 1024)
        b_final.upload("b-final.bin", pb_final)
        check(b_final.download("b-final.bin") == pb_final,
              "B final upload+retrieve bytes match")
        check(b_final.server_fingerprint() == fp_b, "B still serves its own cert")
        b_final.close()

        a_final = FTPSession(port_a, "device-a", "pw-a", ctx_a_new)
        pa_final = deterministic_payload(910, 128 * 1024)
        a_final.upload("a-final-new.bin", pa_final)
        check(a_final.download("a-final-new.bin") == pa_final,
              "A final new-policy upload+retrieve bytes match")
        a_final.close()

        # ---- Phase 7: bytes at rest + process/log health --------------------
        info("Phase 7: on-disk accounting and process/log health")
        a_home = os.path.join(store_a, "device-a")
        b_home = os.path.join(store_b, "device-b")
        span_on_disk = os.path.join(a_home, "a-spanning.bin")
        check(os.path.isfile(span_on_disk)
              and os.path.getsize(span_on_disk) == len(spanning_payload),
              "spanning file fully present on A storage with exact length")
        if os.path.isfile(span_on_disk):
            with open(span_on_disk, "rb") as fh:
                check(hashlib.sha256(fh.read()).hexdigest()
                      == sha256_bytes(spanning_payload),
                      "spanning file SHA-256 matches the delivered bytes")
        check(os.path.isfile(os.path.join(a_home, "a-new-session.bin")),
              "A new-policy file landed in A storage")
        check(os.path.isfile(os.path.join(b_home, "b-main.bin"))
              and os.path.isfile(os.path.join(b_home, "b-final.bin")),
              "B files landed in B storage (endpoint isolation)")
        # The rogue STOR never created/overwrote anything named rogue-ish and
        # the victim files retain their seeded bytes on disk.
        for home, name, expected in (
            (a_home, "a-victim.bin", victim_a),
            (b_home, "b-victim.bin", victim_b),
        ):
            path = os.path.join(home, name)
            ok = os.path.isfile(path) and open(path, "rb").read() == expected
            check(ok, f"on-disk {name} retains original content after auth attacks")

        check(proc.alive(), "station process is still the original process online")
        log = proc.read_log()
        check("Traceback (most recent call last)" not in log,
              "station log contains no unhandled tracebacks",
              log[-800:] if "Traceback" in log else "")
        check("PolicyStation online" in log, "station logged its online banner")
        check("endpoint ep-a listening" in log and "endpoint ep-b listening" in log,
              "both endpoints logged their listen addresses")
    finally:
        proc.stop()

    print()
    if FAILURES:
        print(f"ACCEPTANCE FAILED: {len(FAILURES)} check(s) failed, "
              f"{PASS_COUNT} passed")
        for item in FAILURES:
            print(" -", item)
        return 1
    print(f"ALL ACCEPTANCE CHECKS PASSED ({PASS_COUNT} checks)")
    print(f"artifacts retained under: {workdir}")
    return 0


def test_acceptance_scenario() -> None:
    """pytest entry point (the script is also runnable directly)."""
    rc = run_acceptance()
    assert rc == 0, "FTPS policy acceptance scenario failed"


if __name__ == "__main__":
    sys.exit(run_acceptance())
