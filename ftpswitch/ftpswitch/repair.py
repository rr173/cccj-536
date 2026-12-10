"""Online verification and repair of ordinary published products.

The operator hands the gateway an acquisition account, a product virtual
path and the SHA-256 digest from the release manifest.  The gateway then
reconciles all three places a copy can live:

1. the authoritative gateway spool;
2. every configured backend file station (the station the account is
   routed to today and the other one).

Each replica is independently classified:

* ``missing``  -- no file at the product path;
* ``mismatch`` -- present, but the length or SHA-256 does not match;
* ``error``    -- the station could not be reached/queried at all;
* ``ok``       -- length and SHA-256 both match the manifest.

A repair only proceeds if at least one replica already verifies against
the manifest digest.  That good copy is the single source of truth for
the whole operation: it first rebuilds the gateway spool when needed,
then every bad station is rewritten through an atomic temp-file upload
plus on-station hash re-verification plus rename, so an existing file is
either fully intact or fully replaced.

The operation only reports ``complete`` when *both* backend stations and
the spool verify against the given digest.  If no replica is good, or any
write-back fails, it ends in the explicit ``failed`` state and every
pre-existing file is preserved; the operator can retry the same verify
and repair in the same running process.  Nothing here ever restarts the
gateway or drops a client control connection.
"""

from __future__ import annotations

import hashlib
import itertools
import logging
import os
import threading

from .backend import BackendError, BackendSession
from .state import normalize_vpath, VirtualPathError

log = logging.getLogger("ftpswitch.repair")

# Terminal phases exposed to the operator.
PENDING = "pending"
VERIFYING = "verifying"
REPAIRING = "repairing"
VERIFIED = "verified"
COMPLETE = "complete"
FAILED = "failed"

# Per-replica classifications.
OK = "ok"
MISSING = "missing"
MISMATCH = "mismatch"
ERROR = "error"


def sha256_file(path):
    with open(path, "rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def _classify_local(local_path, expected_size, digest):
    """Classify a local spool file without touching any backend."""
    if not os.path.exists(local_path):
        return MISSING
    try:
        if os.path.getsize(local_path) != expected_size:
            return MISMATCH
        if sha256_file(local_path) != digest:
            return MISMATCH
    except OSError:
        log.exception("local classification of %s failed", local_path)
        return ERROR
    return OK


def parse_sha256(text):
    """Validate a manifest SHA-256 hex digest; return it lower-cased."""
    if text is None:
        raise ValueError("missing sha256")
    digest = text.strip().lower()
    if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise ValueError(f"invalid SHA-256 digest: {text!r}")
    return digest


class RepairError(Exception):
    """Raised for bad repair requests (unknown product, bad digest...)."""


class RepairManager:
    """Owns the lifecycle of verify/repair operations (I/O loop thread).

    The manager itself only tracks bookkeeping.  Every blocking FTP call
    runs on router worker threads; the single I/O loop thread stays free
    to service control connections and ordinary transfers the whole time,
    including while a repair data connection is paused on its drill gate.
    """

    def __init__(self, config, states, router):
        self.config = config
        self.states = states
        self.router = router
        self._ops = {}
        self._lock = threading.Lock()
        self._counter = itertools.count(1)

    # --- queries --------------------------------------------------------

    def active_key(self, account, vpath):
        """Return the id of an in-flight op for this target, if any."""
        with self._lock:
            for op in self._ops.values():
                if op["account"] == account and op["vpath"] == vpath and \
                        op["phase"] in (PENDING, VERIFYING, REPAIRING):
                    return op["id"]
        return None
    def _update(self, op_id, **changes):
        with self._lock:
            self._ops[op_id].update(changes)
            return dict(self._ops[op_id])

    # --- entry point (I/O loop thread) ---------------------------------

    def start(self, account, raw_vpath, raw_digest, verify_only=False):
        if account not in self.config.accounts:
            raise RepairError(f"unknown account {account!r}")
        try:
            vpath = normalize_vpath(raw_vpath)
        except VirtualPathError as err:
            raise RepairError(str(err)) from err
        digest = parse_sha256(raw_digest)
        state = self.states[account]
        rec = state.get(vpath)
        if rec is None:
            raise RepairError(
                f"no known product {vpath} under account {account!r}"
            )
        if rec.kind != "product":
            raise RepairError(
                f"online repair covers ordinary products only; {vpath} is "
                f"a {rec.kind} record"
            )
        busy = self.active_key(account, vpath)
        if busy is not None:
            raise RepairError(
                f"a verify/repair operation {busy} is already running for "
                f"{vpath}"
            )

        op_id = f"repair-{next(self._counter)}"
        op = {
            "id": op_id,
            "account": account,
            "vpath": vpath,
            "sha256": digest,
            "expected_size": rec.confirmed,
            "phase": PENDING,
            "verify_only": bool(verify_only),
            "repaired": [],
            "error": None,
            "replicas": {
                "spool": {"status": PENDING},
                **{name: {"status": PENDING}
                   for name in self.config.backends},
            },
        }
        with self._lock:
            self._ops[op_id] = op

        # All verification -- including the local spool hash -- runs on
        # worker threads so the single I/O loop never blocks on a large
        # file digest and keeps servicing control connections.
        self._update(op_id, phase=VERIFYING)
        pending = [("spool", f"{op_id}:spool")]
        spool_job = _RepairJob(account, vpath, {
            "req_id": f"{op_id}:spool",
            "op_id": op_id,
            "backend_name": "spool",
            "vpath": vpath,
            "expected_size": rec.confirmed,
            "sha256": digest,
            "action": "spool_verify",
            "local_path": state.spool_path(vpath),
        })
        # Pinned to the routed backend for scheduling only; the step
        # itself never opens a backend connection.
        self.router.submit_repair(
            spool_job, self.router.backend_for(account)
        )

        # Fan one independent job per backend station out to the workers.
        for backend_name in self.config.backends:
            req_id = f"{op_id}:{backend_name}"
            job_extra = {
                "req_id": req_id,
                "op_id": op_id,
                "backend_name": backend_name,
                "vpath": vpath,
                "expected_size": rec.confirmed,
                "sha256": digest,
                "action": "verify",
            }
            gate = self.router.repair_gate(account, vpath)
            if gate is not None:
                job_extra["gate"] = gate
            job = _RepairJob(account, vpath, job_extra)
            self.router.submit_repair(job, backend_name)
            pending.append((backend_name, req_id))

        with self._lock:
            self._ops[op_id]["_pending"] = dict(pending)
            self._ops[op_id]["_state"] = state
        return op_id

    # --- worker result hand-off (I/O loop thread) -----------------------

    def on_station_result(self, job):
        op_id = job.extra["op_id"]
        backend_name = job.extra["backend_name"]
        action = job.extra.get("action")
        with self._lock:
            op = self._ops.get(op_id)
        if op is None or op["phase"] not in (VERIFYING, REPAIRING):
            return  # superseded/stale result

        if action == "spool_fetch":
            # Round dedicated to rebuilding the local authoritative spool.
            with self._lock:
                pending = self._ops[op_id].get("_pending", {})
                pending.pop(backend_name, None)
                still = dict(pending)
            if still:
                return
            if job.error is not None:
                self._record_replica(
                    op_id, "spool",
                    {"status": ERROR, "error": str(job.error)},
                )
            else:
                self._record_replica(op_id, "spool", {"status": OK})
            self._advance(op_id)
            return
        entry = {"status": OK}
        if job.error is not None:
            if action == "repair":
                # A write-back failure ends the whole operation explicitly;
                # every file already on disk (including the verified good
                # copies) stays retrievable and untouched.
                entry = {"status": ERROR, "error": str(job.error)}
                self._record_replica(op_id, backend_name, entry)
                self._fail(
                    op_id,
                    f"write-back to station {backend_name!r} failed: "
                    f"{job.error}; existing files preserved, retry the "
                    "repair",
                )
                return
            entry = {"status": ERROR, "error": str(job.error)}
        elif job.result is not None:
            entry = {"status": job.result["status"]}
        self._record_replica(op_id, backend_name, entry)
        if action == "repair" and entry["status"] == OK:
            with self._lock:
                repaired = self._ops[op_id]["repaired"]
                if backend_name not in repaired:
                    repaired.append(backend_name)

        with self._lock:
            pending = self._ops[op_id].get("_pending", {})
            pending.pop(backend_name, None)
            still = dict(pending)
        if still:
            return
        self._advance(op_id)

    # --- orchestration after a full round of station results -----------

    def _advance(self, op_id):
        with self._lock:
            op = dict(self._ops[op_id])
        replicas = op["replicas"]
        digest = op["sha256"]
        account = op["account"]
        vpath = op["vpath"]
        expected_size = op["expected_size"]
        state = op["_state"]

        if op["phase"] == VERIFYING:
            good = [name for name, r in replicas.items()
                    if r["status"] == OK]
            if not good:
                self._fail(
                    op_id,
                    "no replica matches the manifest SHA-256; all existing "
                    "files are preserved, fix or re-seed a copy and retry "
                    "the verify/repair",
                )
                return

            # Verification-only run: nothing is written.  Report the full
            # per-replica classification and stop while every file stays
            # exactly as found.
            if op.get("verify_only"):
                self._end_verified(op_id)
                return

            # Rebuild the authoritative spool from any good backend (a good
            # spool itself needs no fetch).  This is a local disk operation
            # driven from a worker job below when a fetch is required.
            spool_bad = replicas["spool"]["status"] != OK
            if spool_bad:
                donor = next((n for n in good if n != "spool"), None)
                if donor is None:
                    # Spool reported bad yet no backend is good -- cannot
                    # happen because good is non-empty and spool is bad,
                    # but keep the failure explicit.
                    self._fail(op_id,
                               "no good backend copy available to rebuild "
                               "the gateway spool")
                    return
                self._update(op_id, phase=REPAIRING)
                self._fetch_into_spool(op_id, donor)
                return
            self._update(op_id, phase=REPAIRING)
            self._dispatch_station_repairs(op_id)
            return

        if op["phase"] == REPAIRING:
            # A spool fetch round just finished.
            if replicas["spool"]["status"] != OK:
                self._fail(op_id,
                           f"could not rebuild the gateway spool: "
                           f"{replicas['spool'].get('error')}; existing "
                           "files preserved")
                return
            self._dispatch_station_repairs(op_id)

    def _dispatch_station_repairs(self, op_id):
        with self._lock:
            op = dict(self._ops[op_id])
        account = op["account"]
        vpath = op["vpath"]
        digest = op["sha256"]
        state = op["_state"]
        local = state.spool_path(vpath)
        pending = []
        for backend_name, replica in op["replicas"].items():
            if backend_name == "spool" or replica["status"] == OK:
                continue
            req_id = f"{op_id}:{backend_name}:repair"
            extra = {
                "req_id": req_id,
                "op_id": op_id,
                "backend_name": backend_name,
                "vpath": vpath,
                "expected_size": op["expected_size"],
                "sha256": digest,
                "action": "repair",
                "local_path": local,
            }
            gate = self.router.repair_gate(account, vpath)
            if gate is not None:
                extra["gate"] = gate
            job = _RepairJob(account, vpath, extra)
            self.router.submit_repair(job, backend_name)
            pending.append((backend_name, req_id))
        if not pending:
            self._finalize_if_all_ok(op_id)
            return
        with self._lock:
            self._ops[op_id]["_pending"] = dict(pending)

    def _fetch_into_spool(self, op_id, donor_backend):
        with self._lock:
            op = self._ops[op_id]
        state = op["_state"]
        vpath = op["vpath"]
        local = state.spool_path(vpath)
        req_id = f"{op_id}:spool-fetch"
        extra = {
            "req_id": req_id,
            "op_id": op_id,
            "backend_name": donor_backend,
            "vpath": vpath,
            "expected_size": op["expected_size"],
            "sha256": op["sha256"],
            "action": "spool_fetch",
            "local_path": local,
        }
        with self._lock:
            op["_pending"] = {donor_backend: req_id}
            op["replicas"]["spool"] = {"status": REPAIRING}
        job = _RepairJob(op["account"], vpath, extra)
        self.router.submit_repair(job, donor_backend)

    # --- finalization ---------------------------------------------------

    def _finalize_if_all_ok(self, op_id):
        with self._lock:
            op = self._ops[op_id]
            replicas = op["replicas"]
            all_ok = all(r["status"] == OK for r in replicas.values())
            if not all_ok:
                self._fail(
                    op_id,
                    "repair finished but some replicas still do not match: "
                    + ", ".join(
                        f"{name}={r['status']}"
                        for name, r in replicas.items()
                    ),
                )
                return
            # Every replica (spool included) was hash-verified on worker
            # threads; the spool's verification result is authoritative.
            op["phase"] = COMPLETE
            op["error"] = None
            op.pop("_pending", None)
            op.pop("_state", None)
            result = self._public(op)
        log.info("verify/repair %s for %r %s complete: %s",
                 op_id, result["account"], result["vpath"],
                 result["replicas"])
        return result

    def _fail(self, op_id, message):
        with self._lock:
            op = self._ops.get(op_id)
            if op is None:
                return
            op["phase"] = FAILED
            op["error"] = message
            for name, entry in op["replicas"].items():
                if entry["status"] in (PENDING, VERIFYING, REPAIRING):
                    op["replicas"][name] = {"status": ERROR,
                                            "error": "not reached"}
            op.pop("_pending", None)
            op.pop("_state", None)
            result = self._public(op)
        log.warning("verify/repair %s failed: %s", op_id, message)
        return result

    def _record_replica(self, op_id, name, entry):
        with self._lock:
            self._ops[op_id]["replicas"][name] = entry

    def _end_verified(self, op_id):
        """Finish a verify-only run without touching any file."""
        with self._lock:
            op = self._ops[op_id]
            op["phase"] = VERIFIED
            op.pop("_pending", None)
            op.pop("_state", None)
            result = self._public(op)
        log.info("verify-only %s for %r %s: %s",
                 op_id, result["account"], result["vpath"],
                 result["replicas"])
        return result

    # --- public projection ----------------------------------------------

    def public_result(self, op_id):
        with self._lock:
            op = self._ops.get(op_id)
            if op is None:
                return None
            return self._public(op)

    @staticmethod
    def _public(op):
        terminal = op["phase"] in (COMPLETE, VERIFIED, FAILED)
        all_ok = all(r["status"] == OK for r in op["replicas"].values())
        return {
            "id": op["id"],
            "account": op["account"],
            "vpath": op["vpath"],
            "sha256": op["sha256"],
            "expected_size": op["expected_size"],
            "phase": op["phase"],
            "verify_only": bool(op.get("verify_only")),
            # True only at a successful terminal state: a finished repair
            # with every replica matching, or a verify-only sweep where
            # every replica already matched.
            "complete": terminal and op["phase"] != FAILED and all_ok,
            "repaired": list(op.get("repaired", [])),
            "error": op.get("error"),
            "replicas": {name: dict(entry)
                         for name, entry in op["replicas"].items()},
        }


class _RepairJob:
    """Lightweight job object matching router.Job's worker interface."""

    __slots__ = ("kind", "account_name", "vpath", "local_path", "offset",
                 "dst", "extra", "result", "error")

    def __init__(self, account_name, vpath, extra):
        self.kind = "repair_product"
        self.account_name = account_name
        self.vpath = vpath
        self.local_path = extra.get("local_path")
        self.offset = 0
        self.dst = None
        self.extra = extra
        self.result = None
        self.error = None


# ---------------------------------------------------------------------
# worker side: one blocking step against one station
# ---------------------------------------------------------------------

def run_station_step(job, backend, account, result_gate=None):
    """Execute one verify / repair / spool-fetch step on a worker thread."""
    extra = job.extra
    vpath = extra["vpath"]
    expected_size = extra["expected_size"]
    digest = extra["sha256"]
    action = extra["action"]

    if action == "spool_verify":
        # Purely local disk classification; no backend connection at all.
        # Kept off the I/O loop thread so a big product digest cannot
        # stall control connections.
        job.result = {"status": _classify_local(
            extra["local_path"], expected_size, digest)}
        return

    def stall_hook():
        if result_gate is not None:
            result_gate.wait_if_armed()

    with BackendSession(backend, account) as sess:
        if action == "verify":
            status = sess.check_file(vpath, expected_size, digest)
            job.result = {"status": status}
            return

        if action == "spool_fetch":
            # Pull the station's verified-good copy into a temp spool file
            # and atomically replace the local (missing/corrupt) spool.
            tmp = extra["local_path"] + ".repair"
            os.makedirs(os.path.dirname(tmp), exist_ok=True)
            sess.download(vpath, tmp)
            if os.path.getsize(tmp) != expected_size or \
                    sha256_file(tmp) != digest:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
                raise BackendError(
                    f"donor copy on {backend.name!r} failed re-verification"
                )
            os.replace(tmp, extra["local_path"])
            job.result = {"status": OK}
            return

        if action == "repair":
            sess.atomic_upload(
                extra["local_path"], vpath, digest, stall=stall_hook
            )
            # Re-verify through the station's own RETR path.
            status = sess.check_file(vpath, expected_size, digest)
            if status != OK:
                raise BackendError(
                    f"post-write verification on {backend.name!r} reports "
                    f"{status}"
                )
            job.result = {"status": OK}
            return

    raise BackendError(f"unknown repair action {action!r}")
