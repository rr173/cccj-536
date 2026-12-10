"""FTP protocol interpreter for the switching gateway.

Semantics enforced here (see the acceptance specification):

* Passive mode, binary type, regular files inside prebuilt directories.
* A brand-new ``.part`` starts with plain ``STOR``.  An existing staging
  file can only be continued with ``REST`` + ``STOR`` and the marker must
  equal the last confirmed length; anything past the end or overwriting
  the confirmed prefix is rejected, leaving the bytes untouched.
* ``SIZE`` reports confirmed lengths only; a segment still being received
  does not count.
* One upload at a time per (account, staging path).
* ``RNFR``/``RNTO`` turn a finished ``.part`` into a not-yet-existing
  product without the ``.part`` suffix; products are read-only afterwards.
* The 226 for an upload is only sent after the segment is durably staged
  *and* accepted by the routed backend, so a 226 always means a confirmed
  prefix.  A paused data connection holds no gateway resources beyond the
  spool file and does not block account migration.
"""

from __future__ import annotations

import itertools
import os
import posixpath
import threading

from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers.ftp.control import FTPHandler
from pyftpdlib.log import logger

from .dtp import GatewayDTP
from .router import Job
from .state import VirtualPathError, is_part, normalize_vpath

_READ_ONLY_CMDS = ("DELE", "MKD", "RMD", "XMKD", "XRMD", "MFMT",
                   "SITE CHMOD", "APPE", "STOU")


class Gateway:
    """Process-wide glue object shared by all control sessions."""

    def __init__(self, config, states, router):
        self.config = config
        self.states = states
        self.router = router
        self.result_queue = router.result_queue
        # req_id -> callback(job); only touched on the I/O loop thread
        self.pending = {}
        self._counter = itertools.count(1)
        # (account, vpath) -> upload id; one upload per staging path
        self.upload_locks = {}
        # account -> serial lock for backend jobs (worker side)
        self.account_locks = {
            name: threading.Lock() for name in config.accounts
        }

    def new_id(self):
        return next(self._counter)

    # --- pump, driven by the I/O loop timer ----------------------------

    def pump_results(self):
        drained = 0
        while drained < 256:
            try:
                job = self.result_queue.get_nowait()
            except Exception:
                break
            drained += 1
            if job.kind == "migrate_file":
                self.router.note_migrate_result(
                    job, job.error is None, job.error
                )
                continue
            callback = self.pending.pop(job.extra.get("req_id"), None)
            if callback is not None:
                callback(job)
        return drained

    # --- upload locking ------------------------------------------------

    def begin_upload(self, account, vpath):
        key = (account, vpath)
        if key in self.upload_locks:
            return None
        uid = self.new_id()
        self.upload_locks[key] = uid
        return uid

    def end_upload(self, account, vpath, uid):
        if self.upload_locks.get((account, vpath)) == uid:
            del self.upload_locks[(account, vpath)]


def build_authorizer(config):
    authorizer = DummyAuthorizer()
    for name, account in config.accounts.items():
        home = os.path.join(config.work_dir, "spool", name)
        os.makedirs(home, exist_ok=True)
        authorizer.add_user(
            name, account.password, home,
            perm="elradfwMT",
        )
    return authorizer


class GatewayHandler(FTPHandler):
    dtp_handler = GatewayDTP
    banner = "ftpswitch gateway ready."

    # --- session plumbing ----------------------------------------------

    def _gw(self):
        return self.server.gateway

    def _state(self):
        return self._gw().states[self.username]

    def _vpath(self, fs_path):
        try:
            return normalize_vpath(self.fs.fs2ftp(fs_path))
        except VirtualPathError as err:
            self.respond(f"550 {err}.")
            return None

    def on_login(self, username):
        self._pending_upload = None
        self._rnfr_vpath = None
        logger.info("gateway session for %r opened", username)

    def on_disconnect(self):
        self._release_session_locks()

    def close(self):
        try:
            self._release_session_locks()
        finally:
            super().close()

    def _release_session_locks(self):
        gw = getattr(self.server, "gateway", None)
        if gw is None or not getattr(self, "username", ""):
            return
        pending = getattr(self, "_pending_upload", None)
        if pending:
            # A STOR answered with 150 whose data connection never
            # materialized: drop the queued fd, roll the spool back to the
            # confirmed prefix and free the per-path upload lock.
            fd = pending.get("fd")
            try:
                if fd is not None and not fd.closed:
                    fd.close()
            except OSError:
                logger.exception("close of orphaned upload fd failed")
            local = pending.get("local")
            if local is not None and os.path.exists(local):
                try:
                    os.truncate(local, pending["confirmed"])
                except OSError:
                    logger.exception("truncate on disconnect failed")
            gw.end_upload(self.username, pending["vpath"],
                          pending["upload_id"])
            self._pending_upload = None
        # also release any fd left in the not-yet-connected DTP queue
        queued = getattr(self, "_in_dtp_queue", None)
        if queued is not None:
            qfd = queued[0]
            try:
                if hasattr(qfd, "closed") and not qfd.closed:
                    qfd.close()
            except OSError:
                pass
            self._in_dtp_queue = None

    # --- raw argument validation before stock path translation --------

    # Commands whose argument is a pathname the client chooses.
    _PATH_ARG_CMDS = frozenset((
        "STOR", "APPE", "STOU", "RETR", "SIZE", "MDTM", "MFMT", "RNFR",
        "RNTO", "DELE", "MKD", "RMD", "XMKD", "XRMD", "CWD", "XCWD",
        "CDUP", "XCUP", "LIST", "NLST", "MLSD", "MLST", "STAT",
        "SITE CHMOD",
    ))

    def pre_process_command(self, line, cmd, arg):
        if self.authenticated and cmd in self._PATH_ARG_CMDS and arg:
            if _escapes_home(arg, self.fs.cwd if self.fs else "/"):
                self.respond(
                    "550 Path points outside the account home directory."
                )
                return
        super().pre_process_command(line, cmd, arg)

    # local spool hooks from stock DTP are replaced by our own flow
    def on_file_received(self, file):
        """No-op: handled in `_on_upload_dtp_closed`."""

    def on_incomplete_file_received(self, file):
        """No-op: handled in `_on_upload_dtp_closed`."""

    # --- unsupported / read-only commands ------------------------------

    def _reject_readonly(self, *args, **kwargs):
        self.respond(
            "502 Command not allowed through the switching gateway."
        )

    ftp_DELE = _reject_readonly
    ftp_MKD = _reject_readonly
    ftp_RMD = _reject_readonly
    ftp_XMKD = _reject_readonly
    ftp_XRMD = _reject_readonly
    ftp_MFMT = _reject_readonly
    ftp_SITE_CHMOD = _reject_readonly
    ftp_APPE = _reject_readonly
    ftp_STOU = _reject_readonly

    # --- REST: always 350 at marker time; validation happens at STOR ---

    def ftp_REST(self, line):
        if self._current_type != "i":
            self.respond("501 Resuming transfers requires TYPE I.")
            return
        try:
            marker = int(line)
            if marker < 0:
                raise ValueError
        except (ValueError, OverflowError):
            self.respond("501 Invalid parameter.")
            return
        self.respond(f"350 Restarting at position {marker}.")
        self._restart_position = marker

    # --- STOR -----------------------------------------------------------

    def ftp_STOR(self, file, mode="w"):
        gw = self._gw()
        vpath = self._vpath(file)
        if vpath is None:
            return
        if not is_part(vpath):
            self.respond(
                "550 Only new or existing '.part' staging files accept "
                "uploads; finished products are read-only."
            )
            return
        if self._current_type != "i":
            self.respond("501 Uploads require binary mode (TYPE I).")
            return

        marker = self._restart_position
        self._restart_position = 0
        state = self._state()
        rec = state.get(vpath)

        if rec is not None and rec.kind == "product":
            self.respond("550 Finished product is read-only.")
            return

        if rec is None:
            if marker != 0:
                # Exactly the reported field failure: REST on an empty
                # station must not create the file.
                self.respond(
                    f"550 No staging file {vpath}; cannot resume at "
                    f"{marker} past the end of an empty directory."
                )
                return
            confirmed = 0
            open_mode = "wb"
        else:
            confirmed = rec.confirmed
            if marker != confirmed:
                self.respond(
                    f"550 REST marker {marker} does not match the last "
                    f"confirmed length {confirmed} of {vpath}; the "
                    "confirmed prefix is unchanged."
                )
                return
            open_mode = "r+b"

        uid = gw.begin_upload(self.username, vpath)
        if uid is None:
            self.respond(
                "450 Another upload for this staging path is in progress."
            )
            return

        local = state.spool_path(vpath)
        try:
            state.ensure_dir(os.path.dirname(vpath) or "/")
            fd = open(local, open_mode)
            if marker:
                # Seek to the confirmed marker and drop any unconfirmed
                # tail left by a previous aborted/paused attempt: only the
                # confirmed prefix may survive, and this segment extends it.
                fd.seek(marker)
                fd.truncate(marker)
        except OSError as err:
            gw.end_upload(self.username, vpath, uid)
            self.respond(f"550 Cannot open staging file: {err}.")
            return

        if rec is None:
            # Registered with confirmed length 0; the arriving segment is
            # not confirmed until the 226.
            state.put_part(vpath, 0)

        self._pending_upload = {
            "vpath": vpath, "upload_id": uid, "marker": marker,
            "confirmed": confirmed, "local": local, "fd": fd,
        }
        if self.data_channel is not None:
            self.data_channel.upload_meta = (vpath, local, marker, uid)
            self.respond("125 Data connection already open. Transfer "
                         "starting.")
            self.data_channel.file_obj = fd
            self.data_channel.enable_receiving(self._current_type, "STOR")
        else:
            self.respond("150 File status okay. About to open data "
                         "connection.")
            self._in_dtp_queue = (fd, "STOR")

    def _on_dtp_connection(self):
        super()._on_dtp_connection()
        pending = getattr(self, "_pending_upload", None)
        if pending is not None and self.data_channel is not None:
            self.data_channel.upload_meta = (
                pending["vpath"], pending["local"], pending["marker"],
                pending["upload_id"],
            )

    def _on_upload_dtp_closed(self, meta, finished, length, error_msg=None):
        """Runs on the I/O loop thread when an upload data channel ends."""
        vpath, local, marker, uid = meta
        gw = self._gw()
        state = self._state()
        pending = self._pending_upload
        self._pending_upload = None

        def release():
            gw.end_upload(self.username, vpath, uid)

        if not finished or length is None:
            # Aborted / timed out: keep only the confirmed prefix.
            try:
                if os.path.exists(local):
                    os.truncate(local, state.confirmed_length(vpath))
            except OSError as err:
                logger.warning("truncate after failed upload failed: %s", err)
            release()
            if not self._closed:
                reply = error_msg or (
                    "426 Transfer aborted; confirmed prefix unchanged."
                )
                self.respond(reply)
            return

        previous = pending["confirmed"] if pending else \
            state.confirmed_length(vpath)
        if length < previous:
            # Should be impossible with our open modes; refuse to confirm.
            release()
            self.respond("451 Received fewer bytes than the confirmed "
                         "prefix; nothing changed.")
            return

        state.grow_part(vpath, length) if state.get(vpath) else \
            state.put_part(vpath, length)

        req_id = gw.new_id()
        job = Job(
            "upload_part", self.username, vpath,
            local_path=local, offset=previous,
            extra={"req_id": req_id, "length": length},
        )
        gw.pending[req_id] = lambda done_job: self._after_upload_job(
            done_job, vpath, uid, local, previous, length
        )
        placement = gw.router.submit(job)
        if placement == "held":
            logger.info("confirmation of %s for %r held during migration",
                        vpath, self.username)

    def _after_upload_job(self, job, vpath, uid, local, previous, length):
        gw = self._gw()
        gw.end_upload(self.username, vpath, uid)
        if job.error is not None:
            # Backend did not durably accept the segment: roll the spool
            # file back to the previously confirmed prefix so that SIZE and
            # the next REST marker stay truthful.
            try:
                os.truncate(local, previous)
                state = self._state()
                rec = state.get(vpath)
                if rec is not None:
                    rec.confirmed = previous
                    state.save()
            except OSError:
                logger.exception("rollback of %s failed", vpath)
            if not self._closed:
                self.respond(
                    "451 Backend did not confirm the segment; resend it "
                    f"with REST {previous}. Prefix unchanged."
                )
            return
        if not self._closed:
            self.respond("226 Transfer complete.")

    # --- SIZE: confirmed lengths only -----------------------------------

    def ftp_SIZE(self, path):
        if self._current_type != "i":
            self.respond("550 SIZE not allowed in ASCII mode.")
            return
        vpath = self._vpath(path)
        if vpath is None:
            return
        rec = self._state().get(vpath)
        if rec is None:
            self.respond(f"550 {vpath} is not retrievable.")
        else:
            self.respond(f"213 {rec.confirmed}")

    # --- RNFR / RNTO -----------------------------------------------------

    def ftp_RNFR(self, path):
        vpath = self._vpath(path)
        if vpath is None:
            return
        state = self._state()
        rec = state.get(vpath)
        if rec is None or rec.kind != "part":
            self.respond("550 RNFR requires an existing '.part' staging "
                         "file.")
            return
        if (self.username, vpath) in self._gw().upload_locks:
            self.respond("450 Upload still in progress for that path.")
            return
        self._rnfr_vpath = vpath
        self.respond("350 Ready for destination name.")

    def ftp_RNTO(self, path):
        src = getattr(self, "_rnfr_vpath", None)
        self._rnfr_vpath = None
        if not src:
            self.respond("503 Bad sequence of commands: use RNFR first.")
            return
        dst = self._vpath(path)
        if dst is None:
            return
        if is_part(dst):
            self.respond("550 Product name must not end with '.part'.")
            return
        state = self._state()
        if state.exists(dst):
            self.respond("550 Destination product already exists.")
            return
        if not state.exists(src):
            self.respond("550 Source staging file vanished.")
            return

        req_id = self._gw().new_id()
        job = Job(
            "rename", self.username, src, dst=dst,
            extra={"req_id": req_id},
        )
        self._gw().pending[req_id] = lambda done_job: \
            self._after_rename_job(done_job, src, dst)
        self._gw().router.submit(job)

    def _after_rename_job(self, job, src, dst):
        state = self._state()
        if job.error is not None:
            if not self._closed:
                self.respond("550 Rename failed on backend; staging name "
                             "is retained.")
            return
        try:
            src_local = state.spool_path(src)
            dst_local = state.spool_path(dst)
            os.makedirs(os.path.dirname(dst_local), exist_ok=True)
            os.replace(src_local, dst_local)
            length = os.path.getsize(dst_local)
            state.rename(src, dst, length)
        except OSError:
            logger.exception("local rename %s -> %s failed", src, dst)
            if not self._closed:
                self.respond("451 Local rename failed; retry RNFR/RNTO.")
            return
        if not self._closed:
            self.respond("250 Renaming ok.")

    # --- RETR: products only, streamed from the local authoritative copy

    def ftp_RETR(self, file):
        vpath = self._vpath(file)
        if vpath is None:
            return
        state = self._state()
        rec = state.get(vpath)
        if rec is None or rec.kind != "product":
            self.respond("550 Only published products can be retrieved.")
            return
        rest_pos = self._restart_position
        self._restart_position = 0
        local = state.spool_path(vpath)
        try:
            fd = open(local, "rb")
            if rest_pos:
                fd.seek(rest_pos)
        except (OSError, ValueError) as err:
            self.respond(f"550 Cannot open product: {err}.")
            return
        from pyftpdlib.handlers.ftp.producers import FileProducer
        producer = FileProducer(fd, self._current_type)
        self.push_dtp_data(producer, isproducer=True, file=fd, cmd="RETR")
        return file

    # --- migration awareness --------------------------------------------

    def migration_phase(self):
        return self._gw().router.migration_status(self.username)


def _escapes_home(raw_arg, cwd):
    """True if a raw FTP path argument normalizes above the home root.

    The stock filesystem layer silently collapses such inputs back inside
    the home (e.g. ``/../../x`` -> ``/x``); the gateway contract is to
    reject them explicitly instead.
    """
    text = raw_arg.replace("\\", "/").strip()
    if not text:
        return False
    if not text.startswith("/"):
        text = posixpath.join(cwd, text)
    depth = 0
    for part in text.split("/"):
        if part == "..":
            depth -= 1
            if depth < 0:
                return True
        elif part and part != ".":
            depth += 1
    return False
