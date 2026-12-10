"""FTP client helpers used by the acceptance tests."""

from __future__ import annotations

import ftplib
import io


class FTPSession:
    def __init__(self, host, port, user, password, timeout=30):
        self.ftp = ftplib.FTP()
        self.ftp.connect(host, port, timeout=timeout)
        self.ftp.login(user, password)
        self.ftp.set_pasv(True)
        self.ftp.voidcmd("TYPE I")

    def close(self):
        try:
            self.ftp.quit()
        except Exception:
            self.ftp.close()

    # --- helpers -------------------------------------------------------

    def size(self, path):
        return self.ftp.size(path)

    def store_new(self, path, data):
        buf = io.BytesIO(data)
        self.ftp.storbinary(f"STOR {path}", buf)

    def resume_store(self, path, offset, data):
        buf = io.BytesIO(data)
        self.ftp.storbinary(f"STOR {path}", buf, rest=offset)

    def rest_then_stor_raw(self, offset, path):
        """Return (data socket, initial reply) for a paused upload."""
        conn = self.ftp.transfercmd(f"STOR {path}", rest=offset)
        return conn

    def finish_raw(self, conn):
        """Close a raw data connection cleanly and read the final reply."""
        conn.shutdown(2)
        conn.close()
        return self.ftp.getresp()

    def rename(self, src, dst):
        self.ftp.rename(src, dst)

    def retr(self, path, rest=None):
        buf = io.BytesIO()
        self.ftp.retrbinary(f"RETR {path}", buf.write, rest=rest)
        return buf.getvalue()

    def send(self, line):
        return self.ftp.sendcmd(line)

    def pwd(self):
        return self.ftp.pwd()

    def nlst(self, path="."):
        return self.ftp.nlst(path)


def expect_error(session, fn, code):
    """Assert that fn() raises an ftplib error with the given reply code."""
    try:
        fn()
    except ftplib.Error as err:
        text = str(err)
        if not text.startswith(str(code)):
            raise AssertionError(
                f"expected reply {code}, got {text}"
            ) from err
        return text
    raise AssertionError(f"expected an FTP {code} error, call succeeded")
