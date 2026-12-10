"""Non-blocking TLS mixin built on the standard-library :mod:`ssl`.

pyftpdlib's shipped FTPS integration is built on pyOpenSSL
(``pyftpdlib.handlers.ftps.ssl.SSLConnectionMixin``).  This module provides
the same small async handshake/send/recv surface against :mod:`ssl` so the
policy station has no third-party runtime dependency and can rotate
:class:`ssl.SSLContext` objects per endpoint generation.

The mixin is cooperative with pyftpdlib's custom I/O loop:

* the underlying accepted socket is already non-blocking (pyftpdlib relies on
  that);
* ``wrap_socket(..., do_handshake_on_connect=False)`` hands back an
  :class:`ssl.SSLSocket` sharing the same fd;
* :class:`ssl.SSLWantReadError` / :class:`ssl.SSLWantWriteError` re-arm the
  poller for the missing direction;
* application ``send``/``recv`` translate TLS want states into the same
  ``_RetryError`` / zero-result conventions the rest of pyftpdlib uses.
"""

from __future__ import annotations

import errno
import ssl
from typing import Optional

from pyftpdlib.exceptions import _RetryError
from pyftpdlib.ioloop import _ERRNOS_DISCONNECTED
from pyftpdlib.log import debug

__all__ = ["StdlibSSLConnectionMixin"]


class StdlibSSLConnectionMixin:
    """Mixin adding explicit-TLS handshake support to an AsyncChat subclass."""

    _ssl_requested = False
    _ssl_accepting = False
    _ssl_established = False
    _ssl_closing = False
    _ssl_want_read = False
    _ssl_want_write = False

    # Set by the control handler once AUTH TLS has selected a policy.
    _tls_policy = None

    # ------------------------------------------------------------------
    # setup
    # ------------------------------------------------------------------

    def secure_connection(self, ssl_context: ssl.SSLContext) -> None:
        """Upgrade the plain socket to a server-side TLS socket.

        The handshake is driven asynchronously by :meth:`handle_read_event`
        / :meth:`handle_write_event`.
        """
        self._ssl_requested = True
        try:
            raw = self.socket
            try:
                raw.setblocking(False)
            except OSError:
                # pyftpdlib already runs accepted sockets non-blocking; if a
                # custom socket ignores this, the want-exception path still
                # keeps the loop correct for normally buffered handshakes.
                pass
            ssl_sock = ssl_context.wrap_socket(
                raw,
                server_side=True,
                do_handshake_on_connect=False,
            )
        except OSError as err:
            debug(
                "call: secure_connection(); can't secure TLS connection "
                f"{err!r}; closing",
                self,
            )
            self.close()
            return

        self.socket = ssl_sock
        fileno = ssl_sock.fileno()
        if fileno is not None and fileno != self._fileno:
            self._fileno = fileno
        self._ssl_accepting = True
        self._ssl_want_read = False
        self._ssl_want_write = False
        # Make sure the poller is interested in readability for the
        # initial ClientHello / handshake flight.
        self._sync_ssl_io_events()

    # ------------------------------------------------------------------
    # event predicates
    # ------------------------------------------------------------------

    def readable(self):  # type: ignore[override]
        if self._ssl_accepting or self._ssl_want_read:
            return True
        return super().readable()

    def writable(self):  # type: ignore[override]
        if self._ssl_want_write:
            return True
        return super().writable()

    # ------------------------------------------------------------------
    # handshake state machine
    # ------------------------------------------------------------------

    def _sync_ssl_io_events(self) -> None:
        """Re-arm the I/O loop for the direction the TLS stack needs."""
        if getattr(self, "_closed", False):
            return
        base = getattr(self, "_wanted_io_events", self.ioloop.READ)
        if self._ssl_want_read:
            events = base | self.ioloop.READ
        elif self._ssl_want_write:
            events = base | self.ioloop.WRITE
        else:
            events = base
        current = getattr(self, "_current_io_events", None)
        if events != current:
            try:
                self.modify_ioloop_events(events)
            except Exception:  # noqa: BLE001
                debug("call: _sync_ssl_io_events() failed", self)

    def _do_ssl_handshake(self) -> None:
        self._ssl_accepting = True
        self._ssl_want_read = False
        self._ssl_want_write = False
        try:
            self.socket.do_handshake()
        except ssl.SSLWantReadError:
            self._ssl_want_read = True
            debug("TLS handshake wants read", self)
        except ssl.SSLWantWriteError:
            self._ssl_want_write = True
            debug("TLS handshake wants write", self)
        except (ssl.SSLError, OSError) as err:
            debug(f"call: _do_ssl_handshake(), err: {err!r}", self)
            self.handle_failed_ssl_handshake()
            return
        else:
            debug("TLS connection established", self)
            self._ssl_accepting = False
            self._ssl_established = True
            self._ssl_want_read = False
            self._ssl_want_write = False
            self._sync_ssl_io_events()
            self.handle_ssl_established()

    def handle_ssl_established(self) -> None:
        """Called once the TLS handshake has completed successfully."""

    def handle_failed_ssl_handshake(self) -> None:
        """Must be implemented by the concrete handler."""
        raise NotImplementedError("handle_failed_ssl_handshake()")

    def handle_read_event(self) -> None:  # type: ignore[override]
        if not self._ssl_requested:
            super().handle_read_event()
            return
        self._ssl_want_read = False
        if self._ssl_accepting:
            self._do_ssl_handshake()
        elif self._ssl_closing:
            self._do_ssl_shutdown()
        else:
            super().handle_read_event()
        self._sync_ssl_io_events()

    def handle_write_event(self) -> None:  # type: ignore[override]
        if not self._ssl_requested:
            super().handle_write_event()
            return
        self._ssl_want_write = False
        if self._ssl_accepting:
            self._do_ssl_handshake()
        elif self._ssl_closing:
            self._do_ssl_shutdown()
        else:
            super().handle_write_event()
        self._sync_ssl_io_events()

    # ------------------------------------------------------------------
    # data transfer wrappers
    # ------------------------------------------------------------------

    def send(self, data):  # type: ignore[override]
        if not isinstance(data, (bytes, bytearray, memoryview)):
            data = bytes(data)
        if not data:
            return 0
        try:
            return super().send(data)
        except ssl.SSLWantReadError:
            self._ssl_want_read = True
            self._sync_ssl_io_events()
            return 0
        except ssl.SSLWantWriteError:
            self._ssl_want_write = True
            self._sync_ssl_io_events()
            return 0
        except ssl.SSLZeroReturnError:
            debug("TLS send -> zero return, closing", self)
            super().handle_close()
            return 0
        except ssl.SSLError as err:
            # A TLS-level fatal error (e.g. peer reset during encrypted write).
            debug(f"TLS send error: {err!r}", self)
            if isinstance(err, OSError) and err.errno in _ERRNOS_DISCONNECTED:
                super().handle_close()
                return 0
            raise
        except OSError as err:
            if err.errno in _ERRNOS_DISCONNECTED or err.errno == errno.EPIPE:
                super().handle_close()
                return 0
            raise

    def recv(self, buffer_size):  # type: ignore[override]
        try:
            return super().recv(buffer_size)
        except ssl.SSLWantReadError as err:
            self._ssl_want_read = True
            self._sync_ssl_io_events()
            raise _RetryError from err
        except ssl.SSLWantWriteError as err:
            self._ssl_want_write = True
            self._sync_ssl_io_events()
            raise _RetryError from err
        except ssl.SSLZeroReturnError:
            debug("TLS recv -> zero return, closing", self)
            super().handle_close()
            return b""
        except ssl.SSLError as err:
            debug(f"TLS recv error: {err!r}", self)
            if isinstance(err, OSError) and err.errno in _ERRNOS_DISCONNECTED:
                super().handle_close()
                return b""
            raise

    # ------------------------------------------------------------------
    # shutdown (best effort; pyftpdlib's own close path closes the fd)
    # ------------------------------------------------------------------

    def _do_ssl_shutdown(self) -> None:
        self._ssl_closing = True
        try:
            self.socket.unwrap()
        except ssl.SSLWantReadError:
            self._ssl_want_read = True
        except ssl.SSLWantWriteError:
            self._ssl_want_write = True
        except (ssl.SSLError, OSError):
            self._ssl_established = False
            self._ssl_closing = False
            super().close()
        else:
            self._ssl_established = False
            self._ssl_closing = False
            super().close()

    def peer_certificate_der(self) -> Optional[bytes]:
        """Return the peer (device) certificate DER, or None."""
        sock = getattr(self, "socket", None)
        if not isinstance(sock, ssl.SSLSocket):
            return None
        try:
            return sock.getpeercert(binary_form=True)
        except Exception:  # noqa: BLE001
            return None
