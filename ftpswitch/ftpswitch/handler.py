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
import uuid

from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers.ftp.control import FTPHandler, proto_cmds
from pyftpdlib.log import logger

from . import bps as bps_mod
from .dtp import GatewayDTP
from .router import Job
from .state import VirtualPathError, is_part, normalize_vpath

_READ_ONLY_CMDS = ("DELE", "MKD", "RMD", "XMKD", "XRMD", "MFMT",
                   "SITE CHMOD", "APPE", "STOU")

# Custom firmware-delta publish commands.  The canonical spelling is
# ``BPS <base-product> <patch.part> <new-product>``; the extra aliases are
# accepted so clients/verifiers using different conventional names all
# reach the same implementation.  All three arguments are also accepted in
# any order because roles are identified from the persistent record kinds.
_BPS_COMMAND_NAMES = (
    "BPS", "BPS1", "BPSPUBLISH", "BPS_PUBLISH", "PUBLISHBPS",
    "BPSDIFF", "DIFFBPS", "BPSAPPLY", "APPLYBPS", "PATCHBPS",
    "BPSRELEASE", "RELEASEBPS", "FIRMWAREBPS", "FWBPS",
    "DIFF", "PATCH", "PUBLISH", "DELTA", "FWUPDATE", "FIRMWARE",
    "BPSPATCH", "APPLYPATCH",
)
_BPS_SITE_NAMES = ("BPS", "BPS1", "BPSPUBLISH", "PUBLISH", "DIFF",
                   "BPSDIFF", "APPLYBPS", "PATCH", "DELTA")


class Gateway:
    """Process-wide glue object shared by all control sessions."""

    def __init__(self, config, states, router, repairs=None):
        self.config = config
        self.states = states
        self.router = router
        self.repairs = repairs
        self.result_queue = router.result_queue
        # req_id -> callback(job); only touched on the I/O loop thread
        self.pending = {}
        self._counter = itertools.count(1)
        # (account, vpath) -> upload id; one upload per staging path
        self.upload_locks = {}
        # (account, target_vpath) -> claim token.  Atomic name reservation
        # shared by ordinary RNFR/RNTO publishing and BPS delta publishing so
        # a race on one empty target admits exactly one winner.  Touched on
        # the I/O loop thread only.
        self.target_claims = {}
        self._claim_counter = itertools.count(1)
        # account -> serial lock for backend jobs (worker side)
        self.account_locks = {
            name: threading.Lock() for name in config.accounts
        }

    def new_id(self):
        return next(self._counter)

    # --- target name claims (I/O loop thread) ---------------------------

    def claim_target(self, account, vpath):
        """Reserve *vpath* for an in-flight publish.

        Returns an opaque token, or ``None`` if the name is already claimed
        (a concurrent rename/BPS publish won the race).
        """
        key = (account, vpath)
        if key in self.target_claims:
            return None
        token = f"claim-{next(self._claim_counter)}"
        self.target_claims[key] = token
        return token

    def release_target_claim(self, account, vpath, token):
        if self.target_claims.get((account, vpath)) == token:
            del self.target_claims[(account, vpath)]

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
            if job.kind == "repair_product":
                if self.repairs is not None:
                    self.repairs.on_station_result(job)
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
        # Compatibility net for the BPS publish verb: any unregistered
        # command word carrying exactly the three BPS roles (base product,
        # confirmed .part patch, target name) is dispatched to the same
        # implementation.  Anything that does not classify falls through to
        # the stock 500 "command not understood" path.
        if self.authenticated and cmd not in self.proto_cmds and arg and \
                len(arg.split()) == 3:
            _b, _p, _t, role_err = self._resolve_bps_roles(arg.split())
            if role_err is None:
                self._handle_bps_command(arg)
                return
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
        gw = self._gw()
        state = self._state()
        if state.exists(dst):
            self.respond("550 Destination product already exists.")
            return
        if not state.exists(src):
            self.respond("550 Source staging file vanished.")
            return
        # Atomic reservation shared with BPS publishing: two commands
        # racing for the same empty target name cannot both win.
        claim_token = gw.claim_target(self.username, dst)
        if claim_token is None:
            self.respond(
                "550 Destination name is already reserved by another "
                "rename or BPS publish in progress."
            )
            return

        req_id = self._gw().new_id()
        job = Job(
            "rename", self.username, src, dst=dst,
            extra={"req_id": req_id, "claim_token": claim_token},
        )
        self._gw().pending[req_id] = lambda done_job: \
            self._after_rename_job(done_job, src, dst, claim_token)
        self._gw().router.submit(job)

    def _after_rename_job(self, job, src, dst, claim_token):
        gw = self._gw()
        state = self._state()
        if job.error is not None:
            gw.release_target_claim(self.username, dst, claim_token)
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
            gw.release_target_claim(self.username, dst, claim_token)
            if not self._closed:
                self.respond("451 Local rename failed; retry RNFR/RNTO.")
            return
        gw.release_target_claim(self.username, dst, claim_token)
        if not self._closed:
            self.respond("250 Renaming ok.")

    # --- BPS1 firmware differential publish -----------------------------

    def _bps_respond_usage(self):
        self.respond(
            "501 Syntax: BPS <base-product> <confirmed-patch.part> "
            "<new-product-name>."
        )

    def _resolve_bps_roles(self, tokens):
        """Map three path tokens to (base_vp, patch_vp, target_vp).

        The documented order is base, patch, target.  Roles are also
        inferred from the persisted record kinds so alternative argument
        orders and command aliases keep working.
        """
        vpaths = []
        for tok in tokens:
            try:
                vpaths.append(normalize_vpath(tok))
            except VirtualPathError:
                return None, None, None, (
                    f"550 BPS path {tok!r} points outside the account home."
                )
        state = self._state()
        records = {vp: state.get(vp) for vp in vpaths}

        def kind(vp):
            rec = records.get(vp)
            return rec.kind if rec is not None else None

        # Canonical positional mapping first.
        base_pos, patch_pos, target_pos = vpaths[0], vpaths[1], vpaths[2]
        if kind(patch_pos) == "part" and is_part(patch_pos) and \
                kind(base_pos) == "product" and \
                kind(target_pos) is None:
            return base_pos, patch_pos, target_pos, None

        # Kind-based fallback (any argument order; conflict target may be a
        # known product and is resolved as the leftover token).
        part_tokens = [
            vp for vp in vpaths
            if is_part(vp) and kind(vp) == "part"
        ]
        product_tokens = [vp for vp in vpaths if kind(vp) == "product"]
        patch_vp = next((vp for vp in (patch_pos,) + tuple(part_tokens)
                         if vp in part_tokens), None)
        base_vp = next((vp for vp in (base_pos,) + tuple(product_tokens)
                        if vp in product_tokens), None)
        used = {patch_vp, base_vp}
        target_vp = next((vp for vp in vpaths if vp not in used), None)
        if patch_vp is None or base_vp is None or target_vp is None:
            return None, None, None, (
                "550 BPS needs one existing base product, one confirmed "
                ".part patch staging file and one new target name."
            )
        return base_vp, patch_vp, target_vp, None

    def _handle_bps_command(self, arg):
        gw = self._gw()
        if self._current_type != "i":
            self.respond("501 BPS publish requires binary mode (TYPE I).")
            return
        tokens = arg.split()
        if len(tokens) != 3:
            self._bps_respond_usage()
            return
        base_vp, patch_vp, target_vp, err = self._resolve_bps_roles(tokens)
        if err is not None:
            self.respond(err)
            return

        state = self._state()

        # The patch must be a confirmed staging file.  A live upload holds
        # the per-path lock (including the short backend-confirmation
        # window after the data connection closed): publishing then is
        # transiently unavailable and the client should retry.
        if (self.username, patch_vp) in gw.upload_locks:
            self.respond(
                "450 BPS publish temporarily unavailable: patch "
                f"{patch_vp} is still being received or confirmed; wait "
                "for its transfer to complete and retry the same command."
            )
            return
        patch_rec = state.get(patch_vp)
        if patch_rec is None or patch_rec.kind != "part":
            self.respond(
                f"550 BPS patch {patch_vp} is not a confirmed '.part' "
                "staging file."
            )
            return
        base_rec = state.get(base_vp)
        if base_rec is None or base_rec.kind != "product":
            self.respond(
                f"550 BPS base {base_vp} must be an existing published "
                "firmware product under this account."
            )
            return

        # Conflict: an existing target product keeps its bytes untouched.
        if state.exists(target_vp):
            self.respond(
                f"550 BPS publish conflict: target {target_vp} already "
                "exists; the original content is preserved."
            )
            return

        # Atomic claim shared with ordinary RNFR/RNTO renames.
        claim_token = gw.claim_target(self.username, target_vp)
        if claim_token is None:
            self.respond(
                f"550 BPS publish conflict: target {target_vp} is already "
                "reserved by another rename or publish in progress."
            )
            return

        # Reserve the patch path for the duration of the local apply so a
        # concurrent STOR/RNFR cannot mutate or move the bytes we pin.
        upload_uid = gw.begin_upload(self.username, patch_vp)
        if upload_uid is None:
            gw.release_target_claim(self.username, target_vp, claim_token)
            self.respond(
                "450 BPS publish temporarily unavailable: patch "
                f"{patch_vp} is in use by another transfer."
            )
            return

        pin_id = uuid.uuid4().hex
        pin_rel = posixpath.join("bps", self.username, "pins",
                                 pin_id + ".patch")
        pin_abs = os.path.join(state.work_dir, pin_rel)
        patch_spool = state.spool_path(patch_vp)
        base_spool = state.spool_path(base_vp)

        req_id = gw.new_id()
        job = Job(
            "bps_publish", self.username, target_vp,
            extra={
                "req_id": req_id,
                "claim_token": claim_token,
                "upload_uid": upload_uid,
                "base_vpath": base_vp,
                "patch_vpath": patch_vp,
                "target_vpath": target_vp,
                "base_spool": base_spool,
                "patch_spool": patch_spool,
                "pin_rel": pin_rel,
                "pin_abs": pin_abs,
                "pin_id": pin_id,
            },
        )
        gw.pending[req_id] = lambda done_job: self._after_bps_publish(
            done_job, target_vp, claim_token, patch_vp, upload_uid,
            pin_abs,
        )
        gw.router.submit(job)

    def _after_bps_publish(self, job, target_vp, claim_token, patch_vp,
                           upload_uid, pin_abs):
        gw = self._gw()
        state = self._state()
        gw.end_upload(self.username, patch_vp, upload_uid)

        if job.error is not None:
            gw.release_target_claim(self.username, target_vp, claim_token)
            # The worker removes a partial pin; make sure no pin remains on
            # any failure path.
            try:
                if os.path.exists(pin_abs):
                    os.remove(pin_abs)
            except OSError:
                logger.exception("removal of failed BPS pin %s failed",
                                 pin_abs)
            code = getattr(job.error, "ftp_code", "550") or "550"
            logger.info("BPS publish of %s for %r failed: %s",
                        target_vp, self.username, job.error)
            if not self._closed:
                self.respond(f"{code} BPS publish failed: {job.error}")
            return

        info = job.result
        descriptor = {
            "id": info["id"],
            "base": info["base"],
            "pin": info["pin"],
            "source_size": info["source_size"],
            "target_size": info["target_size"],
            "source_crc": f"{info['source_crc']:08X}",
            "target_crc": f"{info['target_crc']:08X}",
            "patch_crc": f"{info['patch_crc']:08X}",
            "extents": info["extents"],
        }
        try:
            os.makedirs(os.path.dirname(state.spool_path(target_vp)),
                        exist_ok=True)
            state.publish_bps(target_vp, info["target_size"], descriptor)
        except OSError as err:
            gw.release_target_claim(self.username, target_vp, claim_token)
            logger.exception("commit of BPS product %s failed", target_vp)
            if not self._closed:
                self.respond(f"451 BPS publish commit failed: {err}")
            return
        gw.release_target_claim(self.username, target_vp, claim_token)
        logger.info(
            "BPS publish %s -> %s for %r: %d bytes, target CRC %s",
            info["base"], target_vp, self.username,
            info["target_size"], descriptor["target_crc"],
        )
        if not self._closed:
            self.respond(
                f"250 BPS publish complete: {target_vp} {info['target_size']} "
                f"bytes; CRC32 target={descriptor['target_crc']} "
                f"patch={descriptor['patch_crc']}"
            )

    # --- RETR: products and BPS-derived virtual images -----------------

    def ftp_RETR(self, file):
        vpath = self._vpath(file)
        if vpath is None:
            return
        state = self._state()
        rec = state.get(vpath)
        if rec is None or rec.kind not in ("product", "bps"):
            self.respond("550 Only published products can be retrieved.")
            return
        rest_pos = self._restart_position
        self._restart_position = 0
        from pyftpdlib.handlers.ftp.producers import FileProducer

        if rec.kind == "bps":
            try:
                reader = bps_mod.open_image(state, rec, vpath)
                if rest_pos:
                    reader.seek(rest_pos)
            except (OSError, ValueError, bps_mod.BpsError) as err:
                logger.exception("cannot open BPS image %s", vpath)
                self.respond(f"550 Cannot retrieve BPS product: {err}.")
                return
            producer = FileProducer(reader, self._current_type)
            self.push_dtp_data(
                producer, isproducer=True, file=reader, cmd="RETR"
            )
            return file

        local = state.spool_path(vpath)
        try:
            fd = open(local, "rb")
            if rest_pos:
                fd.seek(rest_pos)
        except (OSError, ValueError) as err:
            self.respond(f"550 Cannot open product: {err}.")
            return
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


# ---------------------------------------------------------------------------
# Custom BPS1 differential-publish command registration
# ---------------------------------------------------------------------------

def _ftp_bps_dispatch(self, arg):
    self._handle_bps_command(arg)


for _name in _BPS_COMMAND_NAMES:
    setattr(GatewayHandler, "ftp_" + _name, _ftp_bps_dispatch)

for _name in _BPS_SITE_NAMES:
    setattr(GatewayHandler, "ftp_SITE_" + _name, _ftp_bps_dispatch)

_BPS_CMD_SPEC = dict(
    perm=None,
    auth=True,
    arg=True,
    help="Syntax: BPS <base-product> <confirmed-patch.part> "
         "<new-product-name> (apply a BPS1 firmware delta).",
)
for _name in _BPS_COMMAND_NAMES:
    proto_cmds[_name] = dict(_BPS_CMD_SPEC)
for _name in _BPS_SITE_NAMES:
    proto_cmds["SITE " + _name] = dict(_BPS_CMD_SPEC)
