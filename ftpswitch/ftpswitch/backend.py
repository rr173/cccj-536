"""Blocking FTP client used by the gateway worker threads.

The two backends remain *ordinary* independent FTP file stations; the
gateway talks to them over plain FTP (passive mode, binary type) using the
account's backend credentials.  Each job opens a fresh connection so that a
backend disappearing (the old station is eventually powered off) only
affects jobs explicitly routed to it.
"""

from __future__ import annotations

import hashlib
import ftplib
import io
import os
import uuid

from .state import dirs_of


class BackendError(Exception):
    """Backend operation failed.  ``code`` carries the FTP reply code."""

    def __init__(self, message, code=None):
        super().__init__(message)
        self.code = code


class BackendSession:
    def __init__(self, backend, account, timeout=None):
        self.backend = backend
        self.account = account
        self.timeout = timeout or backend.timeout
        self.ftp = None

    def __enter__(self):
        try:
            ftp = ftplib.FTP()
            ftp.connect(self.backend.host, self.backend.port,
                        timeout=self.timeout)
            ftp.login(self.account.backend_user,
                      self.account.backend_password)
            ftp.set_pasv(True)
            ftp.voidcmd("TYPE I")
        except (OSError, ftplib.Error) as err:
            raise BackendError(
                f"connect/login to backend {self.backend.name!r} failed: "
                f"{err}"
            ) from err
        self.ftp = ftp
        return self

    def __exit__(self, *exc):
        try:
            if self.ftp is not None:
                self.ftp.quit()
        except (OSError, ftplib.Error):
            try:
                self.ftp.close()
            except Exception:
                pass
        self.ftp = None
        return False

    # --- operations ----------------------------------------------------

    def size(self, vpath):
        try:
            return self.ftp.size(vpath)
        except ftplib.Error as err:
            raise BackendError(f"SIZE {vpath} failed: {err}",
                               _code(err)) from err

    def ensure_dirs(self, vdirs):
        for vdir in vdirs:
            if vdir == "/":
                continue
            try:
                self.ftp.mkd(vdir)
            except ftplib.error_perm as err:
                # 550: directory already exists (or other permanent error;
                # a subsequent file command will surface it).
                if _code(err) != 550:
                    raise BackendError(f"MKD {vdir} failed: {err}",
                                       _code(err)) from err

    def upload(self, local_path, vpath, offset, limit=None,
               reconcile=False):
        """Store *local_path* to *vpath* on the backend.

        *offset* is the already-confirmed prefix length the backend file
        is resumed at; *limit*, when given, caps how many bytes are read
        from the local file (used while migrating a spool file that may
        still be receiving an unconfirmed segment).

        When *reconcile* is set (normal segment uploads), the gateway's
        local spool is the authoritative copy: if the backend is missing
        the file or its length does not equal *offset*, the whole spool
        content (up to *limit*) is re-sent from the start instead of a
        blind resume.  This self-heals a backend that was re-pointed at
        without going through the migration copy.
        """
        resume_at = offset
        if reconcile and limit is None:
            try:
                backend_size = self.size(vpath)
            except BackendError:
                backend_size = None
            if backend_size != offset:
                # Backend lacks the matching prefix: rebuild it from the
                # authoritative spool file.
                resume_at = 0
        try:
            fh = open(local_path, "rb")
            try:
                if resume_at:
                    fh.seek(resume_at)
                if limit is not None:
                    fh = _LimitedReader(fh, limit)
                self.ftp.storbinary(
                    f"STOR {vpath}", fh, rest=resume_at or None
                )
            finally:
                fh.close()
        except ftplib.Error as err:
            raise BackendError(f"STOR {vpath} failed: {err}",
                               _code(err)) from err
        except OSError as err:
            raise BackendError(f"local read failed for {vpath}: {err}") \
                from err

    def download(self, vpath, local_path):
        try:
            with open(local_path, "wb") as fh:
                self.ftp.retrbinary(f"RETR {vpath}", fh.write)
        except ftplib.Error as err:
            raise BackendError(f"RETR {vpath} failed: {err}",
                               _code(err)) from err
        except OSError as err:
            raise BackendError(f"local write failed for {vpath}: {err}") \
                from err

    def rename(self, src, dst):
        try:
            self.ftp.rename(src, dst)
        except ftplib.Error as err:
            raise BackendError(f"RNFR/RNTO {src} -> {dst} failed: {err}",
                               _code(err)) from err

    def check_file(self, vpath, expected_size, expected_sha256):
        """Classify the backend's copy of *vpath*.

        Returns a status string:

        * ``"missing"``  -- the station does not hold the file (SIZE fails);
        * ``"mismatch"`` -- present but the length or SHA-256 differs;
        * ``"ok"``       -- length and SHA-256 both match.

        Any other protocol failure (connection loss, ...) raises
        :class:`BackendError` so callers can distinguish "verified bad"
        from "could not verify".
        """
        try:
            actual_size = self.ftp.size(vpath)
        except ftplib.error_perm as err:
            if _code(err) == 550:
                return "missing"
            raise BackendError(f"SIZE {vpath} failed: {err}",
                               _code(err)) from err
        except ftplib.Error as err:
            raise BackendError(f"SIZE {vpath} failed: {err}",
                               _code(err)) from err
        if actual_size != expected_size:
            return "mismatch"
        digest = hashlib.sha256()
        try:
            self.ftp.retrbinary(
                f"RETR {vpath}",
                lambda chunk: digest.update(chunk),
            )
        except ftplib.Error as err:
            raise BackendError(f"RETR {vpath} failed: {err}",
                               _code(err)) from err
        if digest.hexdigest() != expected_sha256.lower():
            return "mismatch"
        return "ok"

    def atomic_upload(self, local_path, vpath, expected_sha256,
                      stall=None):
        """Replace the backend's *vpath* with *local_path* atomically.

        The bytes are streamed to a unique temporary path in the same
        directory (using the same FTP session), hash-verified on the
        station via a full re-RETR, and only then renamed over the target.
        An existing target is therefore either fully intact or fully
        replaced -- never left half-written -- and a failed write never
        reports success.

        *stall*, when provided, is a zero-argument callback invoked after
        the station accepted the ``STOR`` command but before any payload
        byte is sent.  It is used by the on-site verification drill to
        pause exactly the repair data connection while other sessions keep
        receiving service.
        """
        directory = os.path.dirname(vpath) or "/"
        tmp_vpath = (directory.rstrip("/") + "/.repair-" +
                     uuid.uuid4().hex + ".tmp")
        try:
            self.ensure_dirs(dirs_of(vpath))
            with open(local_path, "rb") as fh:
                conn = self.ftp.transfercmd(f"STOR {tmp_vpath}")
                try:
                    if stall is not None:
                        stall()
                    while True:
                        chunk = fh.read(1 << 20)
                        if not chunk:
                            break
                        conn.sendall(chunk)
                finally:
                    conn.close()
                # Must receive the station's final 226 before continuing.
                self.ftp.voidresp()
            # Verify the station really holds the repaired bytes before
            # making them visible under the product name.
            actual_size = self.size(tmp_vpath)
            if actual_size != os.path.getsize(local_path):
                raise BackendError(
                    f"repair upload length mismatch on {vpath}: station "
                    f"holds {actual_size} bytes"
                )
            digest = hashlib.sha256()
            self.ftp.retrbinary(
                f"RETR {tmp_vpath}",
                lambda chunk: digest.update(chunk),
            )
            if digest.hexdigest() != expected_sha256.lower():
                raise BackendError(
                    f"repair upload hash mismatch on {vpath}: station "
                    f"holds {digest.hexdigest()}"
                )
            self.ftp.rename(tmp_vpath, vpath)
        except (ftplib.Error, OSError) as err:
            # Best-effort cleanup of the temporary upload; the target path
            # itself was never touched.
            try:
                self.ftp.delete(tmp_vpath)
            except Exception:  # noqa: BLE001
                pass
            if isinstance(err, BackendError):
                raise
            raise BackendError(
                f"repair STOR/RENAME for {vpath} failed: {err}",
                _code(err) if isinstance(err, ftplib.Error) else None,
            ) from err

    def walk_files(self):
        """Recursively list every regular file in the backend home.

        Yields ``(vpath, size)`` tuples in virtual (POSIX) notation.
        """
        yield from self._walk("/")

    def _walk(self, vdir):
        try:
            entries = list(self.ftp.mlsd(vdir))
        except (ftplib.Error, AttributeError):
            # Fall back to NLST + SIZE probing on minimal servers.
            yield from self._walk_nlst(vdir)
            return
        for name, facts in entries:
            if name in (".", ".."):
                continue
            child = "/" + name if vdir == "/" else vdir + "/" + name
            ftype = facts.get("type", "")
            if ftype == "dir":
                yield from self._walk(child)
            elif ftype == "file":
                size = int(facts.get("size", 0))
                yield child, size
            # other types (symlinks etc.) are out of scope

    def _walk_nlst(self, vdir):
        try:
            names = self.ftp.nlst(vdir)
        except ftplib.Error as err:
            raise BackendError(f"NLST {vdir} failed: {err}",
                               _code(err)) from err
        for name in names:
            child = name if name.startswith("/") else vdir.rstrip("/") + \
                "/" + name
            try:
                size = self.ftp.size(child)
            except ftplib.error_perm:
                yield from self._walk_nlst(child)
            else:
                yield child, size

    def ping(self):
        """Cheap liveness / credential check."""
        try:
            self.ftp.voidcmd("NOOP")
        except ftplib.Error as err:
            raise BackendError(f"NOOP failed: {err}", _code(err)) from err


def _code(err):
    """Extract the numeric reply code from an ftplib error, if present."""
    args = getattr(err, "args", None)
    if args and isinstance(args[0], str):
        prefix = args[0].split(" ", 1)[0]
        if prefix.isdigit():
            return int(prefix)
    return None


class _LimitedReader:
    """File wrapper that yields at most *limit* bytes."""

    def __init__(self, fh, limit):
        self._fh = fh
        self._left = int(limit)

    def read(self, size=-1):
        if self._left <= 0:
            return b""
        if size is None or size < 0 or size > self._left:
            size = self._left
        chunk = self._fh.read(size)
        self._left -= len(chunk)
        return chunk

    def close(self):
        self._fh.close()


def read_file_via_backend(backend, account, vpath):
    """One-shot helper returning a file's bytes (used by tests/admin)."""
    with BackendSession(backend, account) as sess:
        buf = io.BytesIO()
        sess.ftp.retrbinary(f"RETR {vpath}", buf.write)
        return buf.getvalue()
