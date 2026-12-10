"""Thread-safe hand-off onto the pyftpdlib I/O loop thread.

pyftpdlib's scheduler heap is not thread-safe: calling ``ioloop.call_later``
from another thread mutates the heap while the I/O loop may be popping
from it, which corrupts ordering and silently stops timers.

This module provides a small self-pipe registered as a permanent IOLoop
channel.  Other threads enqueue plain callables and ring a doorbell; the
I/O loop drains and executes them on its own thread.  The read end is only
readable while it holds unread doorbell bytes, so an idle mailbox blocks
epoll normally instead of busy-looping; there is no arm/disarm dance and
therefore no window in which a doorbell can be lost.
"""

from __future__ import annotations

import collections
import errno
import socket

from pyftpdlib.ioloop import AsyncChat
from pyftpdlib.log import logger


class LoopMailbox(AsyncChat):
    def __init__(self, ioloop):
        self._r, self._w = socket.socketpair()
        AsyncChat.__init__(self, self._r, ioloop=ioloop)
        self._pending = collections.deque()
        self.set_terminator(None)
        self.collect_incoming_data = self._on_data

    def submit(self, fn):
        """Schedule fn() on the I/O loop thread (from any thread).

        Appending to the deque and ringing the pipe are independent but
        both safe across threads: the I/O loop re-checks the deque on
        every read event, so a callback queued just after a drain still
        triggers its own doorbell.
        """
        self._pending.append(fn)
        try:
            self._w.sendall(b"\x00")
        except OSError as err:
            if err.errno != errno.EBADF:
                logger.exception("mailbox doorbell failed")

    def _on_data(self, data):
        # ``data`` is the doorbell byte(s) asynchat just read off the
        # socket; its content is meaningless.  Drain every callback that
        # has been queued so far.
        while True:
            try:
                fn = self._pending.popleft()
            except IndexError:
                break
            try:
                fn()
            except Exception:  # noqa: BLE001
                logger.exception("mailbox callback failed")

    def found_terminator(self):  # terminator is None; never called
        pass

    def readable(self):
        return True

    def writable(self):
        return False

    def close(self):
        for sock in (self._r, self._w):
            try:
                sock.close()
            except OSError:
                pass
        AsyncChat.close(self)
