"""Data-channel handler with deferred success replies.

The gateway receives every upload into a local spool file first.  A
segment is only *confirmed* after the client cleanly finishes the data
connection; the 226 reply is therefore withheld until the gateway has
persisted the segment (and pushed it to the currently routed backend).

Incoming transfers that stall mid-segment produce no confirmation at all:
the client simply holds the data connection open and the confirmed prefix
stays untouched, which is exactly what makes a cutover while an upload is
paused safe.
"""

from __future__ import annotations

from pyftpdlib.handlers.ftp.data import DTPHandler


class GatewayDTP(DTPHandler):
    def __init__(self, sock, cmd_channel):
        super().__init__(sock, cmd_channel)
        # Set by the control channel when a STOR starts:
        #   (vpath, local_spool_path, marker, upload_id)
        self.upload_meta = None
        self._deferred_error = None

    def handle_close(self):
        if self.upload_meta is not None and not self._closed:
            # Mirror the stock rule for receiving channels: a clean client
            # EOF completes the transfer; only suppress the reply.
            if self.receive:
                self.transfer_finished = True
            # Suppress the stock 226/426 response: the control channel will
            # answer once the segment has been fully processed (or after an
            # abort, with an error reply).
            self._stash_close(error=not self.transfer_finished)
            return
        super().handle_close()

    def handle_error(self):
        if self.upload_meta is not None:
            self._stash_close(error=True)
            return
        super().handle_error()

    def handle_timeout(self):
        if self.upload_meta is not None:
            self._deferred_error = "421 Data connection timed out."
            self.close()
            return
        super().handle_timeout()

    def _stash_close(self, error=False):
        """Close the data channel but remember the outcome for the
        control channel instead of emitting a reply here."""
        meta = self.upload_meta
        finished = self.transfer_finished and not error
        length = None
        try:
            if self.file_obj is not None and not self.file_obj.closed:
                self.file_obj.flush()
                length = self.file_obj.tell()
        except OSError:
            finished = False
        # close() would normally send the response; clear _resp so it does
        # not, then hand everything to the control channel.
        self._resp = ()
        self.close()
        self.cmd_channel._on_upload_dtp_closed(
            meta, finished, length, self._deferred_error
        )
