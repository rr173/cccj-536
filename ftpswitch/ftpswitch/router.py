"""Route table, migration state machine and the worker job pump.

Threading model
---------------

* The pyftpdlib I/O loop thread owns all FTP sessions, the per-account
  :class:`~ftpswitch.state.AccountState` objects and the route table.
* A small pool of worker threads performs blocking FTP operations against
  the backends.  They never mutate gateway state themselves; they post
  result objects back through a thread-safe queue that the I/O loop polls.

Migration state machine (per account)
-------------------------------------

``routed`` -> (migrate requested) -> ``migrating`` -> ``migrated``

* ``migrating``: new backend jobs for the account are queued and held while
  the old station is drained; control connections keep working.
* The switch of the route pointer happens in a single atomic step on the
  I/O loop thread, after every pre-cutover file has been verified on the
  new station.  Only then is the operator told that the old station may be
  powered off.
"""

from __future__ import annotations

import logging
import os
import threading

from .backend import BackendError, BackendSession
from .state import dirs_of

log = logging.getLogger("ftpswitch.router")

ROUTED = "routed"
MIGRATING = "migrating"
MIGRATED = "migrated"


class RepairGate:
    """A pause point for the on-site repair drill.

    The repair worker waits on the gate *after* the target station
    accepted the repair ``STOR`` and *before* any payload byte is sent, so
    exactly that one data connection is suspended.  ``waiting`` is set
    while a worker is blocked on the gate, which lets the drill wait for
    the paused state before exercising other traffic.  All state here is
    touched under the gate's own lock; the gate itself is installed and
    removed on the I/O loop thread.
    """

    def __init__(self):
        self._event = threading.Event()
        self._lock = threading.Lock()
        self.waiting = 0
        self.armed = True

    def wait_if_armed(self):
        if self._event.is_set():
            return
        with self._lock:
            self.waiting += 1
        try:
            self._event.wait()
        finally:
            with self._lock:
                self.waiting -= 1

    def release(self):
        self.armed = False
        self._event.set()

    def is_paused(self):
        with self._lock:
            return self.waiting > 0


class Job:
    """A unit of backend work executed by a worker thread."""

    __slots__ = ("kind", "account_name", "vpath", "local_path", "offset",
                 "dst", "extra", "result", "error")

    def __init__(self, kind, account_name, vpath=None, *, local_path=None,
                 offset=0, dst=None, extra=None):
        self.kind = kind
        self.account_name = account_name
        self.vpath = vpath
        self.local_path = local_path
        self.offset = offset
        self.dst = dst
        self.extra = extra or {}
        self.result = None
        self.error = None


class Router:
    def __init__(self, config, states, result_queue):
        self.config = config
        self.states = states                      # account -> AccountState
        self.result_queue = result_queue
        # account -> backend name
        self.routes = dict(config.snapshot_routes())
        # account -> migration state
        self.migration = {name: ROUTED for name in config.accounts}
        self._held = {name: [] for name in config.accounts}
        self._lock = threading.Lock()
        # migration bookkeeping, touched on I/O loop thread only
        self._migrate_plan = {}
        self._migrate_generation = 0
        # Drill hooks: (account, vpath) -> threading.Event.  When present,
        # the repair worker pauses on it after the station accepted the
        # repair STOR but before sending payload bytes.  Only the pinned
        # repair data connection blocks; every other session/connection
        # (including other transfers to the same station) stays live.
        self.repair_gates = {}
        # serialize backend jobs for the same account (different accounts
        # still run fully in parallel)
        self.account_locks = {
            name: threading.Lock() for name in config.accounts
        }

    # --- routing -------------------------------------------------------

    def backend_for(self, account_name):
        """Current backend name for an account (atomic snapshot)."""
        with self._lock:
            return self.routes[account_name]

    def backend_spec(self, account_name):
        return self.config.backends[self.backend_for(account_name)]

    def is_migrating(self, account_name):
        with self._lock:
            return self.migration[account_name] == MIGRATING

    def migration_status(self, account_name):
        with self._lock:
            return self.migration[account_name]

    def reload_routes(self, routes):
        """Apply a SIGHUP/admin route reload.

        Migration states win over the file: an account mid-migration keeps
        its internal state instead of being flipped back.
        """
        with self._lock:
            for name, backend in routes.items():
                if self.migration[name] == ROUTED:
                    self.routes[name] = backend

    # --- job submission ------------------------------------------------

    def submit(self, job):
        """Route a job.  Jobs for a migrating account are held until the
        route flips, so no operation ever lands on the old station once
        draining has started."""
        with self._lock:
            if self.migration[job.account_name] == MIGRATING:
                self._held[job.account_name].append(job)
                return "held"
            backend_name = self.routes[job.account_name]
        self._dispatch(job, backend_name)
        return "submitted"

    def submit_to(self, job, backend_name):
        """Internal submission pinning a job to a specific backend.

        Used by the migration itself: the snapshot must be pushed to the
        destination even while new client work is being held.
        """
        self._dispatch(job, backend_name)
        return "submitted"

    def submit_repair(self, job, backend_name):
        """Pin a verify/repair job to one station.

        Repair is an operator-driven maintenance action that deliberately
        targets a named station (either one, not only the routed one), so
        it bypasses the migration hold and the per-account job lock: a
        paused repair transfer must never block ordinary client work.
        """
        self._dispatch(job, backend_name)
        return "submitted"

    # --- repair drill gates (I/O loop thread) --------------------------

    def install_repair_gate(self, account_name, vpath):
        """Arm a pause point for the next repair write of this target."""
        self.repair_gates[(account_name, vpath)] = RepairGate()

    def release_repair_gate(self, account_name, vpath):
        """Release a paused repair connection (and remove the gate)."""
        gate = self.repair_gates.pop((account_name, vpath), None)
        if gate is not None:
            gate.release()

    def repair_gate(self, account_name, vpath):
        return self.repair_gates.get((account_name, vpath))

    def repair_gate_paused(self, account_name, vpath):
        gate = self.repair_gates.get((account_name, vpath))
        return gate is not None and gate.is_paused()

    def _dispatch(self, job, backend_name):
        backend = self.config.backends[backend_name]
        account = self.config.accounts[job.account_name]
        lock = self.account_locks[job.account_name]
        threading.Thread(
            target=_run_job,
            args=(job, backend, account, self.result_queue, lock),
            name=f"backend-{backend_name}-{job.kind}",
            daemon=True,
        ).start()

    def _release_held(self, account_name, backend_name):
        held = self._held[account_name]
        self._held[account_name] = []
        for job in held:
            self._dispatch(job, backend_name)
        return len(held)

    # --- route reload (SIGHUP / admin) ---------------------------------

    def apply_config_reload(self):
        routes = self.config.reload_routes()
        self.reload_routes(routes)
        return dict(self.routes)

    # --- migration -----------------------------------------------------

    def start_migration(self, account_name, dst_backend):
        if account_name not in self.config.accounts:
            raise ValueError(f"unknown account {account_name!r}")
        if dst_backend not in self.config.backends:
            raise ValueError(f"unknown backend {dst_backend!r}")
        with self._lock:
            state = self.migration[account_name]
            if state == MIGRATING:
                raise RuntimeError("migration already in progress")
            if state == MIGRATED:
                raise RuntimeError("account already migrated")
            if self.routes[account_name] == dst_backend:
                raise RuntimeError(
                    f"account already uses backend {dst_backend!r}"
                )
            self.migration[account_name] = MIGRATING
        self._migrate_generation += 1
        gen = self._migrate_generation
        # Snapshot everything currently known on the gateway (which is the
        # set of confirmed prefixes + products, including everything
        # ingested from the old station at startup).
        plan = []
        for vpath, rec in self.states[account_name].iter_files():
            plan.append((vpath, rec.kind, rec.confirmed))
        self._migrate_plan[account_name] = {
            "gen": gen, "dst": dst_backend, "plan": plan,
            "done": set(), "failed": [],
        }
        log.info("migration of %r to %r started: %d files",
                 account_name, dst_backend, len(plan))
        if not plan:
            self._complete_cutover(account_name)
            return gen
        for vpath, kind, confirmed in plan:
            local = self.states[account_name].spool_path(vpath)
            job = Job(
                "migrate_file", account_name, vpath,
                local_path=local, offset=0,
                extra={"gen": gen, "kind": kind, "length": confirmed},
            )
            # Pinned to the destination regardless of the migrating flag.
            self.submit_to(job, dst_backend)
        return gen

    def note_migrate_result(self, job, ok, error):
        info = self._migrate_plan.get(job.account_name)
        if info is None or job.extra.get("gen") != info["gen"]:
            return  # stale job from a superseded attempt
        if ok:
            info["done"].add(job.vpath)
        else:
            info["failed"].append((job.vpath, str(error)))
        if len(info["done"]) + len(info["failed"]) == len(info["plan"]):
            if info["failed"]:
                self._abort_migration(job.account_name, info)
            else:
                self._complete_cutover(job.account_name)

    def retry_migration(self, account_name):
        info = self._migrate_plan.get(account_name)
        if info is None:
            raise RuntimeError("no migration to retry")
        failed = info["failed"]
        info["failed"] = []
        state = self.states[account_name]
        for vpath, _err in failed:
            rec = state.get(vpath)
            job = Job(
                "migrate_file", account_name, vpath,
                local_path=state.spool_path(vpath), offset=0,
                extra={"gen": info["gen"], "kind": rec.kind,
                       "length": rec.confirmed},
            )
            self.submit_to(job, info["dst"])

    def _complete_cutover(self, account_name):
        info = self._migrate_plan.pop(account_name, None)
        dst = info["dst"] if info else None
        released = 0
        with self._lock:
            self.routes[account_name] = dst
            self.migration[account_name] = MIGRATED
            released = len(self._held[account_name])
        # dispatch held jobs outside the lock
        if released:
            self._release_held(account_name, dst)
        log.info("migration of %r complete; route now -> %r; %d held jobs "
                 "released", account_name, dst, released)

    def _abort_migration(self, account_name, info):
        with self._lock:
            self.migration[account_name] = ROUTED
        # held jobs go back to the old station
        dst = self.routes[account_name]
        released = self._release_held(account_name, dst)
        self._migrate_plan.pop(account_name, None)
        log.error("migration of %r aborted (%d failed files); %d held jobs "
                  "released to %r", account_name, len(info["failed"]),
                  released, dst)

    def migration_result(self, account_name):
        info = self._migrate_plan.get(account_name)
        with self._lock:
            state = self.migration[account_name]
            route = self.routes[account_name]
        if state == MIGRATING and info is not None:
            return {
                "state": state, "backend": route,
                "total": len(info["plan"]),
                "done": len(info["done"]),
                "failed": list(info["failed"]),
            }
        return {"state": state, "backend": route}


# ---------------------------------------------------------------------
# worker side
# ---------------------------------------------------------------------

def _run_job(job, backend, account, result_queue, account_lock):
    """Blocking job body.  Always posts the job back with a result."""
    try:
        if job.kind == "bps_publish":
            # Purely local CPU/disk work: parse + verify the BPS patch and
            # stream the target CRC without materialising the (possibly
            # multi-GiB) image.  It never touches a backend, so it must not
            # be blocked by the per-account backend lock or a dead station.
            from . import bps as bps_mod
            extra = job.extra
            pin_abs = extra["pin_abs"]
            patch_spool = extra["patch_spool"]
            os.makedirs(os.path.dirname(pin_abs), exist_ok=True)
            tmp_pin = pin_abs + ".tmp"
            with open(patch_spool, "rb") as src, \
                    open(tmp_pin, "wb") as dst:
                while True:
                    chunk = src.read(1 << 20)
                    if not chunk:
                        break
                    dst.write(chunk)
                dst.flush()
                os.fsync(dst.fileno())
            os.replace(tmp_pin, pin_abs)
            info = bps_mod.verify_publish(extra["base_spool"], pin_abs)
            info["pin"] = extra["pin_rel"]
            info["id"] = extra["pin_id"]
            info["base"] = extra["base_vpath"]
            job.result = info
        elif job.kind == "repair_product":
            # Operator-driven verification/repair against one explicitly
            # named station.  Runs outside the per-account backend lock on
            # purpose: a repair transfer paused on its drill gate must not
            # hold up any ordinary client traffic for this account.
            from . import repair as repair_mod
            repair_mod.run_station_step(job, backend, account,
                                        result_gate=job.extra.get("gate"))
        else:
            with account_lock:
                with BackendSession(backend, account) as sess:
                    if job.kind in ("upload_part", "migrate_file"):
                        sess.ensure_dirs(dirs_of(job.vpath))
                        if job.kind == "upload_part":
                            # Authoritative spool: reconcile the backend prefix
                            # before resuming.
                            sess.upload(job.local_path, job.vpath, job.offset,
                                        reconcile=True)
                        else:
                            # Full copy of the confirmed prefix / product,
                            # capped at the length known at cutover so an
                            # in-flight segment cannot leak into the new
                            # station.
                            sess.upload(job.local_path, job.vpath, 0,
                                        limit=job.extra["length"])
                            _verify_length(sess, job.vpath,
                                           job.extra["length"])
                    elif job.kind == "rename":
                        sess.ensure_dirs(dirs_of(job.dst))
                        sess.rename(job.vpath, job.dst)
                    elif job.kind == "fetch":
                        os.makedirs(os.path.dirname(job.local_path),
                                    exist_ok=True)
                        sess.download(job.vpath, job.local_path)
                    elif job.kind == "ping":
                        sess.ping()
                    else:
                        raise BackendError(
                            f"unknown job kind {job.kind!r}"
                        )
    except Exception as err:  # noqa: BLE001 - reported, not raised
        job.error = err
        log.warning("backend job %s %s on %r failed: %s",
                    job.kind, job.vpath, backend.name, err)
        # Clean up a half-written pin so failed publishes leave no temp
        # allocation behind.
        if job.kind == "bps_publish":
            tmp = job.extra.get("pin_abs") + ".tmp"
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
    else:
        job.result = getattr(job, "result", None) or backend.name
    result_queue.put(job)


def _verify_length(sess, vpath, expected):
    actual = sess.size(vpath)
    if actual != expected:
        raise BackendError(
            f"length mismatch on {vpath}: backend has {actual} bytes, "
            f"expected {expected}"
        )
