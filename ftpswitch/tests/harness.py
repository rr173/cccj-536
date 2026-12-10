"""Test harness: process supervision and FTP client helpers.

The acceptance suite runs everything as separate OS processes with
separate working directories and persistent storage, mirroring the
container deployment (two backend stations, one gateway, two clients).
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKSPACE = os.path.dirname(ROOT)
# pyftpdlib lives next to the project as a source checkout.
PYTHONPATH = ROOT + os.pathsep + WORKSPACE
LAUNCHER = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "_launch.py")


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Process:
    def __init__(self, name, argv, cwd=None, env=None):
        self.name = name
        log_dir = tempfile.mkdtemp(prefix=f"ftpsw-{name}-")
        self.log_path = os.path.join(log_dir, "log")
        self.log_fh = open(self.log_path, "w", encoding="utf-8")
        full_env = dict(os.environ)
        full_env["PYTHONPATH"] = PYTHONPATH
        full_env["PYTHONUNBUFFERED"] = "1"
        if env:
            full_env.update(env)
        self.proc = subprocess.Popen(
            argv, cwd=cwd, env=full_env, stdout=self.log_fh,
            stderr=subprocess.STDOUT,
        )

    def stop(self, timeout=10):
        if self.proc.poll() is not None:
            return
        self.proc.terminate()
        try:
            self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=timeout)
        self.log_fh.close()

    def kill(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=10)
        self.log_fh.close()

    @property
    def alive(self):
        return self.proc.poll() is None

    def read_log(self):
        try:
            self.log_fh.flush()
        except ValueError:
            pass
        with open(self.log_path, "r", encoding="utf-8") as fh:
            return fh.read()


def wait_tcp(port, host="127.0.0.1", timeout=15):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1):
                return True
        except OSError as err:
            last = err
            time.sleep(0.1)
    raise RuntimeError(f"nothing listening on {host}:{port}: {last}")


def write_gateway_config(path, spec):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(spec, fh, indent=2)


def start_backend(name, root, users, port, passive_lo, passive_hi):
    argv = [sys.executable, "-I", LAUNCHER, "ftpswitch.backend_server",
            "--host", "127.0.0.1", "--port", str(port),
            "--root", root,
            "--passive-lo", str(passive_lo),
            "--passive-hi", str(passive_hi)]
    for user, password in users:
        argv += ["--user", f"{user}:{password}"]
    proc = Process(name, argv)
    wait_tcp(port)
    return proc


def start_gateway(config_path):
    proc = Process("gateway",
                   [sys.executable, "-I", LAUNCHER, "ftpswitch.server",
                    config_path])
    with open(config_path, encoding="utf-8") as fh:
        cfg = json.load(fh)
    wait_tcp(cfg["listen"]["port"])
    # give the admin endpoint a moment too
    wait_tcp(cfg["admin"]["port"])
    return proc


def admin_call(cfg, method, path, body=None):
    url = f"http://{cfg['admin']['host']}:{cfg['admin']['port']}{path}"
    data = None
    headers = {"Authorization": "Bearer " + cfg["admin"]["token"]}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers,
                                 method=method)
    with urllib.request.urlopen(req, timeout=320) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def wait_migration(cfg, account, timeout=120):
    """Poll the admin endpoint until the account finishes migrating."""
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        status, body = admin_call(cfg, "GET", f"/status/{account}")
        last = body
        if body.get("state") in ("migrated", "routed"):
            return status, body
        time.sleep(0.2)
    raise RuntimeError(f"migration of {account} did not finish: {last}")


def repair_start(cfg, account, path, sha256, verify_only=False):
    from urllib.parse import quote
    url = (f"/repair/{account}?path={quote(path, safe='/')}"
           f"&sha256={sha256}")
    if verify_only:
        url += "&verify_only=1"
    return admin_call(cfg, "POST", url)


REPAIR_TERMINAL = ("complete", "verified", "failed")


def repair_wait(cfg, op_id, timeout=60):
    """Poll a verify/repair operation to a terminal phase.

    A failed operation is served as HTTP 409; the JSON body is still
    returned so the caller can assert on the explicit failure result.
    """
    import urllib.error
    import urllib.request
    url = (f"http://{cfg['admin']['host']}:{cfg['admin']['port']}"
           f"/repair/{op_id}")
    headers = {"Authorization": "Bearer " + cfg["admin"]["token"]}
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                code = resp.status
                body = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            code = err.code
            body = json.loads(err.read().decode("utf-8"))
        last = body
        if body.get("phase") in REPAIR_TERMINAL:
            return code, body
        time.sleep(0.05)
    raise RuntimeError(f"repair {op_id} did not finish: {last}")


def repair_gate(cfg, action, account, path):
    from urllib.parse import quote
    url = (f"/repair-stall?action={action}&account={account}"
           f"&path={quote(path, safe='/')}")
    return admin_call(cfg, "POST", url)


def wait_repair_gate_paused(cfg, account, path, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        _code, body = repair_gate(cfg, "status", account, path)
        if body.get("paused"):
            return body
        time.sleep(0.05)
    raise RuntimeError("repair gate never reached the paused state")


def seed_file(root, account, name, content):
    """Place a file directly into a backend station's persistent store."""
    target_dir = os.path.join(root, account, os.path.dirname(name).lstrip("/"))
    os.makedirs(target_dir, exist_ok=True)
    with open(os.path.join(target_dir, os.path.basename(name)), "wb") as fh:
        fh.write(content)
