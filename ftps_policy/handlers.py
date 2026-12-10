"""Policy-aware FTPS control/data handlers for pyftpdlib.

Two security properties are implemented here on top of the stock
``FTPHandler`` / ``DTPHandler`` async machinery:

1. **Per-endpoint rotating policy at AUTH time.**  When ``AUTH TLS`` is
   processed the handler asks its server for the *currently committed*
   :class:`~ftps_policy.policy.FtpsPolicy`.  A connection that received the
   220 banner before a rotation but sends ``AUTH TLS`` afterwards therefore
   upgrades with the new policy.  The selected policy object is pinned on the
   control session (``_tls_policy``); every protected data connection opened
   later on that control connection reuses *that generation's* context, so
   pre-rotation control sessions keep working with the old server certificate
   and old device trust scope until they close.

2. **Control↔data device binding.**  The client certificate presented on the
   control TLS handshake is fingerprinted.  Every protected data connection
   must present the *same* device certificate (SHA-256 fingerprint match); a
   different device signed by the same trusted CA is rejected with 522.  For
   ``STOR`` the destination file is not opened/truncated until the data TLS
   handshake and the binding check have both succeeded, so a failed data
   authentication leaves existing file bytes untouched and the control
   connection stays available for a retry.
"""

from __future__ import annotations

import hashlib
import ssl
from typing import Optional

from pyftpdlib.exceptions import FilesystemError
from pyftpdlib.handlers.ftp.control import FTPHandler
from pyftpdlib.handlers.ftp.data import DTPHandler
from pyftpdlib.log import logger
from pyftpdlib.utils import strerror

from .tls_mixin import StdlibSSLConnectionMixin

__all__ = ["PolicyControlHandler", "PolicyDataHandler"]


def cert_sha256(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


class PolicyDataHandler(StdlibSSLConnectionMixin, DTPHandler):
    """Passive/active data channel carrying the pinned policy TLS context."""

    def __init__(self, sock, cmd_channel):
        DTPHandler.__init__(self, sock, cmd_channel)
        # Mixin state (class defaults exist, but make the session explicit).
        self._ssl_requested = False
        self._ssl_accepting = False
        self._ssl_established = False
        self._ssl_closing = False
        self._ssl_want_read = False
        self._ssl_want_write = False
        self._identity_verified = False
        self._peer_fingerprint: Optional[str] = None

        if getattr(self, "_closed", False):
            return
        if getattr(cmd_channel, "_prot", False) and cmd_channel._tls_policy is not None:
            # Use the policy generation pinned by the control connection,
            # never the endpoint's current (possibly rotated) policy.
            self._tls_policy = cmd_channel._tls_policy
            self.secure_connection(cmd_channel._tls_policy.ssl_context)

    def use_sendfile(self):
        # sendfile(2) cannot operate on an SSL socket.
        if isinstance(self.socket, ssl.SSLSocket):
            return False
        return super().use_sendfile()

    # ------------------------------------------------------------------
    # TLS lifecycle
    # ------------------------------------------------------------------

    def handle_ssl_established(self) -> None:
        der = self.peer_certificate_der()
        if not der:
            logger.warning(
                "data connection from %s completed TLS without a device "
                "certificate; rejecting",
                self.cmd_channel.get_repr_info(as_str=True),
            )
            self.handle_failed_ssl_handshake()
            return
        self._peer_fingerprint = cert_sha256(der)
        control_fp = getattr(self.cmd_channel, "_device_cert_fp", None)
        if not control_fp:
            logger.warning(
                "data connection has no authenticated control device to bind "
                "to; rejecting"
            )
            self.handle_identity_mismatch("control channel has no device identity")
            return
        if self._peer_fingerprint != control_fp:
            logger.warning(
                "data device %s does not match control device %s on %s",
                self._peer_fingerprint,
                control_fp,
                self.cmd_channel.get_repr_info(as_str=True),
            )
            self.handle_identity_mismatch(
                "data connection device certificate does not match the "
                "certificate authenticated on the control connection"
            )
            return

        self._identity_verified = True
        self.cmd_channel._on_data_tls_verified(self)

    def handle_identity_mismatch(self, reason: str) -> None:
        """Reject a TLS data channel whose device is not the control device."""
        try:
            self.cmd_channel.respond(
                f"522 {reason}."
            )
            self.cmd_channel.log_cmd("PROT", "P", 522, reason)
        except Exception:  # noqa: BLE001
            logger.exception("failed to send 522 identity mismatch")
        self.close()

    def handle_failed_ssl_handshake(self) -> None:
        # RFC-4217 §10.2: report 522 on the command channel.
        try:
            self.cmd_channel.respond("522 SSL handshake failed.")
            self.cmd_channel.log_cmd(
                "PROT", "P", 522, "SSL handshake failed."
            )
        except Exception:  # noqa: BLE001
            logger.exception("failed to send 522 handshake failure")
        self.close()

    def handle_ssl_eof(self) -> None:
        if self._initialized:
            self.handle_failed_ssl_handshake()
        else:
            self.close()


class PolicyControlHandler(StdlibSSLConnectionMixin, FTPHandler):
    """Control channel with per-AUTH policy selection and device binding."""

    tls_control_required = True
    tls_data_required = True
    dtp_handler = PolicyDataHandler

    proto_cmds = FTPHandler.proto_cmds.copy()
    proto_cmds.update(
        {
            "AUTH": dict(
                perm=None,
                auth=False,
                arg=True,
                help="Syntax: AUTH <SP> TLS|SSL (set up secure control channel).",
            ),
            "PBSZ": dict(
                perm=None,
                auth=False,
                arg=True,
                help="Syntax: PBSZ <SP> 0 (negotiate TLS buffer).",
            ),
            "PROT": dict(
                perm=None,
                auth=False,
                arg=True,
                help="Syntax: PROT <SP> [C|P] (set up un/secure data channel).",
            ),
        }
    )

    def __init__(self, conn, server, ioloop=None):
        FTPHandler.__init__(self, conn, server, ioloop)
        # StdlibSSLConnectionMixin.__init__ is not in FTPHandler's chain;
        # initialise its state explicitly.
        self._ssl_requested = False
        self._ssl_accepting = False
        self._ssl_established = False
        self._ssl_closing = False
        self._ssl_want_read = False
        self._ssl_want_write = False

        self._pbsz = False
        self._prot = False
        self._tls_policy = None
        self._ssl_context = None
        self._device_cert_der: Optional[bytes] = None
        self._device_cert_fp: Optional[str] = None
        self._device_cert_subject: Optional[str] = None
        # A STOR whose destructive open is deferred until data TLS is bound.
        self._pending_store = None
        self._endpoint_id = getattr(server, "endpoint_id", None) or getattr(
            type(self), "endpoint_id", "default"
        )
        self._session_counted = False
        self._extra_feats = ["AUTH TLS", "AUTH SSL", "PBSZ", "PROT"]

    # ------------------------------------------------------------------
    # connection lifecycle / accounting
    # ------------------------------------------------------------------

    def _registry_and_endpoint(self):
        registry = getattr(self.server, "policy_registry", None)
        if registry is None:
            registry = getattr(type(self), "policy_registry", None)
        endpoint_id = getattr(self.server, "endpoint_id", None) or getattr(
            type(self), "endpoint_id", "default"
        )
        return registry, endpoint_id

    def handle(self):
        FTPHandler.handle(self)
        if not self._session_counted and getattr(self, "connected", False):
            self._session_counted = True
            registry, endpoint_id = self._registry_and_endpoint()
            if registry is not None:
                try:
                    registry.note_session(endpoint_id, +1)
                except Exception:  # noqa: BLE001
                    logger.exception("session accounting failed")

    def close(self):
        if self._session_counted:
            self._session_counted = False
            registry, endpoint_id = self._registry_and_endpoint()
            if registry is not None:
                try:
                    registry.note_session(endpoint_id, -1)
                except Exception:  # noqa: BLE001
                    pass
        FTPHandler.close(self)

    def flush_account(self):
        FTPHandler.flush_account(self)
        # A re-login (USER on an authenticated connection) restarts the
        # protection negotiation; the TLS control channel itself and the
        # authenticated device certificate remain valid.
        self._pbsz = False
        self._prot = False
        self._pending_store = None

    # ------------------------------------------------------------------
    # command gating
    # ------------------------------------------------------------------

    def process_command(self, cmd, *args, **kwargs):
        if cmd in ("USER", "PASS"):
            required = getattr(self.server, "require_control_tls", True)
            if required and not self._ssl_established:
                msg = "SSL/TLS required on the control channel."
                self.respond("550 " + msg)
                self.log_cmd(cmd, args[0] if args else "", 550, msg)
                return
        elif cmd in ("PASV", "EPSV", "PORT", "EPRT"):
            required = getattr(self.server, "require_data_tls", True)
            if required and not self._prot:
                msg = "SSL/TLS required on the data channel."
                self.respond("550 " + msg)
                self.log_cmd(cmd, args[0] if args else "", 550, msg)
                return
        FTPHandler.process_command(self, cmd, *args, **kwargs)

    def handle_timeout(self):
        if self._ssl_accepting:
            logger.info("SSL handshake timeout")
            self.close()
        else:
            FTPHandler.handle_timeout(self)

    # ------------------------------------------------------------------
    # TLS commands
    # ------------------------------------------------------------------

    def ftp_AUTH(self, line):
        """Upgrade the control channel using the endpoint's CURRENT policy."""
        arg = (line or "").upper().strip()
        if isinstance(self.socket, ssl.SSLSocket):
            self.respond("503 Already using TLS.")
            return
        if arg not in ("TLS", "TLS-C", "SSL", "TLS-P"):
            self.respond(
                "502 Unrecognized encryption type (use TLS or SSL)."
            )
            return

        # Resolve at AUTH time on the I/O thread.  A rotation committed before
        # this point (even if the 220 banner was sent minutes earlier) is
        # what this connection gets.
        registry, endpoint_id = self._registry_and_endpoint()
        if registry is None:
            self.respond("421 Policy registry unavailable.")
            self.close()
            return
        try:
            policy = registry.active(endpoint_id)
        except KeyError:
            self.respond("421 Endpoint policy unavailable.")
            self.close()
            return

        self._tls_policy = policy
        self._ssl_context = policy.ssl_context
        self._endpoint_id = endpoint_id
        self.respond(f"234 AUTH {arg} successful.")
        self.secure_connection(policy.ssl_context)
        logger.info(
            "AUTH TLS on endpoint %s using policy generation %s "
            "(server cert %s)",
            endpoint_id,
            policy.generation,
            policy.server_cert_fingerprint[:12],
        )

    def ftp_PBSZ(self, line):
        if not isinstance(self.socket, ssl.SSLSocket):
            self.respond(
                "503 PBSZ not allowed on insecure control connection."
            )
            return
        self.respond("200 PBSZ=0 successful.")
        self._pbsz = True

    def ftp_PROT(self, line):
        arg = (line or "").upper().strip()
        if not isinstance(self.socket, ssl.SSLSocket):
            self.respond(
                "503 PROT not allowed on insecure control connection."
            )
        elif not self._pbsz:
            self.respond("503 You must issue the PBSZ command prior to PROT.")
        elif arg == "C":
            self.respond("200 Protection set to Clear")
            self._prot = False
        elif arg == "P":
            self.respond("200 Protection set to Private")
            self._prot = True
        elif arg in ("S", "E"):
            self.respond(f"521 PROT {arg} unsupported (use C or P).")
        else:
            self.respond("502 Unrecognized PROT type (use C or P).")

    # ------------------------------------------------------------------
    # control TLS established -> remember the authenticated device
    # ------------------------------------------------------------------

    def handle_ssl_established(self) -> None:
        der = self.peer_certificate_der()
        if der is None:
            # Policy contexts require a client certificate; reaching here
            # without one means the TLS stack did not expose it.
            logger.warning("control TLS established without peer certificate")
            return
        self._device_cert_der = der
        self._device_cert_fp = cert_sha256(der)
        subject = None
        try:
            cert = self.socket.getpeercert()  # type: ignore[attr-defined]
            if cert:
                subject = cert.get("subject")
        except Exception:  # noqa: BLE001
            pass
        self._device_cert_subject = str(subject)
        logger.info(
            "control device authenticated on endpoint %s: fp=%s subject=%s "
            "policy gen=%s",
            self._endpoint_id,
            self._device_cert_fp[:16],
            self._device_cert_subject,
            getattr(self._tls_policy, "generation", "?"),
        )

    def handle_failed_ssl_handshake(self) -> None:
        self.log("TLS control handshake failed.")
        self.close()

    # ------------------------------------------------------------------
    # Data-channel gating / device binding / safe STOR open
    # ------------------------------------------------------------------

    def _on_dtp_connection(self):
        """A data TCP connection was accepted.

        Queue consumption is deferred until the data TLS handshake has been
        verified and the device certificate has been bound to this control
        session (see :meth:`_on_data_tls_verified`).
        """
        if self._dtp_acceptor is not None:
            self._dtp_acceptor.close()
            self._dtp_acceptor = None
        if self._idler is not None and not self._idler.cancelled:
            self._idler.cancel()

    def _on_data_tls_verified(self, dtp: PolicyDataHandler) -> None:
        """Called by the DTP after TLS + fingerprint binding succeeded."""
        if self.data_channel is not dtp:
            return
        if self._out_dtp_queue is not None:
            self._arm_out_queue(dtp)
        elif self._pending_store is not None:
            self._arm_pending_store(dtp)

    def _on_dtp_close(self):
        FTPHandler._on_dtp_close(self)
        # Release resources belonging to a transfer that never got armed
        # (e.g. data TLS/binding failure before the file was attached).
        queue = self._out_dtp_queue
        if queue is not None:
            _data, _isproducer, file_obj, _cmd = queue
            if file_obj is not None:
                try:
                    file_obj.close()
                except OSError:
                    pass
            self._out_dtp_queue = None
        self._pending_store = None

    # --- outbound (RETR / LIST / ...) ---------------------------------

    def push_dtp_data(self, data, isproducer=False, file=None, cmd=None):
        dtp = self.data_channel
        if dtp is not None and getattr(dtp, "_identity_verified", False):
            FTPHandler.push_dtp_data(
                self, data, isproducer=isproducer, file=file, cmd=cmd
            )
            return
        # Data channel missing or its TLS identity not yet proven: answer the
        # transfer command with 150 and arm the push after verification.
        self.respond("150 File status okay. About to open data connection.")
        self._out_dtp_queue = (data, isproducer, file, cmd)

    def _arm_out_queue(self, dtp: PolicyDataHandler) -> None:
        data, isproducer, file_obj, cmd = self._out_dtp_queue
        self._out_dtp_queue = None
        dtp.cmd = cmd
        if file_obj is not None:
            dtp.file_obj = file_obj
        try:
            if not isproducer:
                dtp.push(data)
            else:
                dtp.push_with_producer(data)
            if self.data_channel is not None:
                dtp.close_when_done()
        except Exception:  # noqa: BLE001
            dtp.handle_error()

    # --- inbound (STOR / APPE / REST+STOR) ----------------------------

    def ftp_STOR(self, file, mode="w"):
        """Store a file, deferring the destructive open until data auth OK."""
        cmd = "APPE" if "a" in mode else "STOR"
        rest_pos = self._restart_position
        self._restart_position = 0

        dtp = self.data_channel
        if dtp is not None and getattr(dtp, "_identity_verified", False):
            # Fast path: a protected data connection that already completed
            # and was bound before the STOR command arrived.
            fd, error = self._open_store_file(file, mode, rest_pos)
            if error is not None:
                self.respond(f"550 {error}.")
                return file
            self.respond("125 Data connection already open. Transfer starting.")
            dtp.file_obj = fd
            dtp.enable_receiving(self._current_type, cmd)
            return file

        # Safe deferred path: do NOT create/truncate the destination yet.
        # If the data connection later fails TLS or device binding, the
        # existing file (if any) is never touched.
        self._pending_store = (file, mode, rest_pos, cmd)
        self.respond("150 File status okay. About to open data connection.")
        return file

    def _open_store_file(self, file, mode, rest_pos):
        """Open the destination and validate a REST marker.

        Returns ``(fd, None)`` on success or ``(None, error_text)``.
        """
        open_mode = "r+" if rest_pos else mode
        try:
            fd = self.run_as_current_user(self.fs.open, file, open_mode + "b")
        except (OSError, FilesystemError) as err:
            return None, strerror(err)

        if not rest_pos:
            return fd, None
        try:
            fsize = self.fs.getsize(file)
            if rest_pos > fsize:
                raise ValueError
            fd.seek(rest_pos)
        except ValueError:
            fd.close()
            return None, f"REST position ({rest_pos}) > file size ({fsize})"
        except (OSError, FilesystemError) as err:
            fd.close()
            return None, strerror(err)
        return fd, None

    def _arm_pending_store(self, dtp: PolicyDataHandler) -> None:
        pending = self._pending_store
        if pending is None:
            return
        self._pending_store = None
        file, mode, rest_pos, cmd = pending
        fd, error = self._open_store_file(file, mode, rest_pos)
        if error is not None:
            # The 150 preliminary reply was already sent; report the failure
            # as the data-channel final response (DTP.close emits _resp).
            dtp._resp = (f"550 {error}.", logger.warning)
            dtp.close()
            return
        dtp.file_obj = fd
        dtp.enable_receiving(self._current_type, cmd)
