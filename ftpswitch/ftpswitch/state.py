"""Virtual path handling and persistent per-account state.

State model
-----------

For every account the gateway keeps one JSON state file under
``<work_dir>/state/<account>.json``::

    {"files": {"/run.part": {"kind": "part", "confirmed": 4096},
               "/run.dat":  {"kind": "product"}}}

``confirmed`` is the length of the prefix that has already been acknowledged
with a 226 to the instrument.  Bytes of a segment that is still being
received never count towards ``confirmed`` (they live in a spool file that
is not visible through SIZE).

All mutation happens on the gateway I/O loop thread; the worker threads only
return results that are applied there.  Persistence uses atomic
write-temp-then-rename.
"""

from __future__ import annotations

import json
import os
import posixpath

PART_SUFFIX = ".part"


class VirtualPathError(Exception):
    """Raised when an FTP path argument is not acceptable."""


def normalize_vpath(path):
    """Normalize an FTP (POSIX) path and ensure it stays inside the home.

    Returns an absolute, normalized virtual path such as ``"/a/b.run"``.
    Empty / dotted inputs map to the home directory itself.
    """
    if path is None:
        path = ""
    path = path.replace("\\", "/")
    if not path.startswith("/"):
        path = "/" + path
    normalized = posixpath.normpath(path)
    if normalized == ".":
        normalized = "/"
    if normalized != "/" and not normalized.startswith("/"):
        raise VirtualPathError("path escapes home directory")
    # posixpath.normpath keeps ".." segments that escape the root visible;
    # reject anything ending above the home directory.
    parts = [p for p in normalized.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise VirtualPathError("path escapes home directory")
    return "/" + "/".join(parts) if parts else "/"


def is_part(vpath):
    return vpath != "/" and vpath.endswith(PART_SUFFIX)


def dirs_of(vpath):
    """All parent virtual directories of *vpath*, shallowest first."""
    out = []
    cur = posixpath.dirname(vpath)
    while cur and cur != "/":
        out.append(cur)
        cur = posixpath.dirname(cur)
    return list(reversed(out))


class FileRecord:
    __slots__ = ("kind", "confirmed", "info")

    def __init__(self, kind, confirmed=0, info=None):
        assert kind in ("part", "product", "bps")
        self.kind = kind
        # Products keep the full length for quick sanity checks; it is also
        # what RETR streams back.  For a "bps" record it is the header
        # target size of the virtual generated image.
        self.confirmed = int(confirmed)
        # Optional descriptor for derived (BPS) products:
        # {"id", "base": "/base.bin", "pin": "bps/<acct>/pins/<id>.patch",
        #  "source_crc", "target_crc", "patch_crc"}
        self.info = dict(info) if info else None

    def to_json(self):
        obj = {"kind": self.kind, "confirmed": self.confirmed}
        if self.info:
            obj["bps"] = self.info
        return obj

    @classmethod
    def from_json(cls, obj):
        return cls(obj["kind"], obj.get("confirmed", 0), obj.get("bps"))


class AccountState:
    """In-memory + on-disk state for one acquisition account."""

    def __init__(self, work_dir, account):
        self.account = account
        self.work_dir = work_dir
        self.state_dir = os.path.join(work_dir, "state")
        self.spool_root = os.path.join(work_dir, "spool", account)
        self.state_path = os.path.join(self.state_dir, account + ".json")
        self.files = {}
        os.makedirs(self.state_dir, exist_ok=True)
        os.makedirs(self.spool_root, exist_ok=True)
        self._load()

    def _load(self):
        if not os.path.exists(self.state_path):
            return
        with open(self.state_path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        for vpath, obj in raw.get("files", {}).items():
            self.files[vpath] = FileRecord.from_json(obj)

    def save(self):
        tmp = self.state_path + ".tmp"
        payload = {
            "account": self.account,
            "files": {p: rec.to_json() for p, rec in self.files.items()},
        }
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.state_path)

    # --- queries -------------------------------------------------------

    def get(self, vpath):
        return self.files.get(vpath)

    def exists(self, vpath):
        return vpath in self.files

    def confirmed_length(self, vpath):
        rec = self.files.get(vpath)
        return rec.confirmed if rec is not None else 0

    def iter_files(self):
        return iter(self.files.items())

    # --- mutations (I/O loop thread only) ------------------------------

    def put_part(self, vpath, confirmed):
        self.files[vpath] = FileRecord("part", confirmed)
        self.save()

    def grow_part(self, vpath, confirmed):
        rec = self.files[vpath]
        assert rec.kind == "part"
        assert confirmed >= rec.confirmed
        rec.confirmed = confirmed
        self.save()

    def convert_to_product(self, vpath, length):
        rec = self.files.pop(vpath)
        assert rec.kind == "part"
        self.files[vpath] = FileRecord("product", length)
        self.save()

    def rename(self, src, dst, length):
        rec = self.files.pop(src)
        self.files[dst] = FileRecord("product", length if rec.kind == "part"
                                    else rec.confirmed)
        self.save()

    def publish_bps(self, dst, target_size, info):
        """Commit a BPS-derived virtual product (I/O loop thread only).

        The target bytes are never materialised: the record points at the
        pinned patch blob and the immutable base product, and the image is
        streamed through :mod:`ftpswitch.bps` on SIZE/RETR.
        """
        self.files[dst] = FileRecord("bps", target_size, info=info)
        self.save()

    # --- spool filesystem mapping --------------------------------------

    def spool_path(self, vpath):
        """Map a virtual path to the concrete spool file on disk."""
        parts = [p for p in vpath.split("/") if p]
        return os.path.join(self.spool_root, *parts)

    def ensure_dir(self, vdir):
        os.makedirs(self.spool_path(vdir), exist_ok=True)
