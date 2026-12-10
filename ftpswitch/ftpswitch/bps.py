"""Streaming BPS1 (Binary Patch System) patch engine.

The gateway publishes firmware images described by a BPS1 patch plus the
account's immutable base product.  The generated target can be as large as
2 GiB (the acceptance representative), so the engine never materialises the
target and never buffers it whole:

* the patch is parsed once into a compact list of output *extents*;
* every operation is validated against the declared sizes and the bytes
  already produced (copy bounds, overlapping ``TargetCopy`` semantics);
* CRC32 of the patch, the base and the generated image are all checked;
* :class:`BpsImage` is a seekable, file-like random-access view of the
  virtual target, so ``SIZE`` reports the header target length and
  binary ``RETR``/``REST`` stream arbitrary suffixes with bounded memory
  and no target file on disk.

The variable-length integer encoding is the canonical BPS1 one (the same
one Flips implements): base-128 groups, least-significant group first, the
high bit marks the *last* group and every group past the first carries an
implicit +1 bias.  Test vectors: ``0 -> 80``, ``128 -> 00 80``,
``255 -> 7F 80``.

The four operations, with their exact BPS1 semantics::

    SourceRead  L   T[W:W+L] = Base[W:W+L]          (source offset = W)
    TargetRead  L   T[W:W+L] = next L patch bytes
    SourceCopy  L,S T[W:W+L] = Base[S:S+L]
    TargetCopy  L,O T[W:W+L] = cyclic repetition of
                        T[O:W] (period G = W - O),
                        byte-by-byte overlap semantics, i.e. a copy can
                        read bytes produced earlier in the same op.

``W`` is the current target write position before the operation.
"""

from __future__ import annotations

import os
import struct
import zlib

MAGIC = b"BPS1"

OP_SOURCEREAD = 0b00
OP_TARGETREAD = 0b01
OP_SOURCECOPY = 0b10
OP_TARGETCOPY = 0b11

# Keep individual chunk/seed buffers comfortably small.  The disk budget for
# the representative round is 64 MiB; RAM is not the measured resource but
# bounded buffers keep the gateway responsive.
CHUNK = 1 << 20
SEED_CACHE_LIMIT = 1 << 20
MAX_METADATA = 1 << 20


class BpsError(ValueError):
    """Any BPS structural / checksum failure.

    ``ftp_code`` is the FTP reply code the gateway should use; every
    publish failure is a permanent 5xx so the control connection survives.
    """

    def __init__(self, message, ftp_code="550"):
        super().__init__(message)
        self.ftp_code = ftp_code


class BpsTruncated(BpsError):
    def __init__(self, message):
        super().__init__(message, ftp_code="550")


# ---------------------------------------------------------------------------
# variable-length integers (canonical BPS1 encoding)
# ---------------------------------------------------------------------------

def encode_varint(number):
    """Encode an integer using the BPS1 variable-length scheme."""
    if number < 0:
        raise ValueError("BPS varint cannot encode negative values")
    out = bytearray()
    shift = 1
    while True:
        out.append(number & 0x7F)
        number -= out[-1]
        if number == 0:
            out[-1] |= 0x80  # the terminating group has the high bit set
            break
        number -= shift
        number >>= 7
        shift += 7
    return bytes(out)


def read_varint(fh):
    """Read one BPS1 varint from a binary file object."""
    value = 0
    shift = 0  # bit scale for the current group (0, 7, 14, ...)
    while True:
        raw = fh.read(1)
        if not raw:
            raise BpsTruncated(
                "BPS patch truncated while reading a variable-length integer"
            )
        byte = raw[0]
        if shift >= 64:
            raise BpsError("BPS variable-length integer is too large")
        group = (byte & 0x7F) + (1 if shift > 0 else 0)
        value += group << shift
        if byte & 0x80:
            return value
        shift += 7


def _read_exact(fh, length, what):
    """Read exactly *length* bytes; raise a truncation error on EOF."""
    chunks = []
    remaining = int(length)
    while remaining > 0:
        chunk = fh.read(min(remaining, CHUNK))
        if not chunk:
            raise BpsTruncated(f"BPS patch truncated while reading {what}")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks) if len(chunks) > 1 else chunks[0]


def _drain(fh, length, what):
    remaining = int(length)
    while remaining > 0:
        chunk = fh.read(min(remaining, 65536))
        if not chunk:
            raise BpsTruncated(f"BPS patch truncated while reading {what}")
        remaining -= len(chunk)


class _CrcReader:
    """File wrapper that accumulates CRC32 over every byte read."""

    def __init__(self, inner):
        self.inner = inner
        self.crc = 0

    def read(self, size=-1):
        data = self.inner.read(size)
        if data:
            self.crc = zlib.crc32(data, self.crc) & 0xFFFFFFFF
        return data

    def tell(self):
        return self.inner.tell()

    def seek(self, *args):
        return self.inner.seek(*args)

    def close(self):
        return self.inner.close()


# ---------------------------------------------------------------------------
# parsed patch model
# ---------------------------------------------------------------------------

class BpsPatch:
    __slots__ = (
        "source_size", "target_size", "metadata", "extents",
        "source_crc", "target_crc", "patch_crc", "patch_size",
    )

    def __init__(self):
        self.source_size = 0
        self.target_size = 0
        self.metadata = b""
        # Extent tuples, in target write order:
        #   ("base",   src_offset, length)
        #   ("patch",  patch_file_offset, length)
        #   ("repeat", seed_start, period, length)  -> T[W:W+L] repeats
        #       T[seed_start:seed_start+period] with period = W-seed_start
        self.extents = []
        self.source_crc = 0
        self.target_crc = 0
        self.patch_crc = 0
        self.patch_size = 0


def parse_patch(patch_path):
    """Parse and structurally validate a BPS1 patch file.

    Performs magic, truncation, opcode and copy-bounds checks and verifies
    the patch's own CRC32 footer.  The base CRC/size and the generated
    target CRC are checked by :func:`verify_publish` while streaming.
    """
    patch_size = os.path.getsize(patch_path)
    if patch_size < 4 + 3 + 12:
        raise BpsError(
            f"BPS patch is too small ({patch_size} bytes) to contain a "
            "BPS1 header and CRC footer"
        )

    with open(patch_path, "rb") as raw:
        fh = _CrcReader(raw)
        magic = fh.read(4)
        if magic != MAGIC:
            shown = magic.hex(" ") if magic else "<empty>"
            raise BpsError(
                f"BPS1 magic mismatch: expected {MAGIC!r}, got {shown!r}"
            )

        source_size = read_varint(fh)
        target_size = read_varint(fh)
        metadata_size = read_varint(fh)
        if metadata_size > MAX_METADATA:
            raise BpsError(
                f"BPS metadata block is implausibly large: {metadata_size} bytes"
            )
        metadata = _read_exact(fh, metadata_size, "metadata") \
            if metadata_size else b""

        model = BpsPatch()
        model.source_size = source_size
        model.target_size = target_size
        model.metadata = metadata
        model.patch_size = patch_size

        write_pos = 0
        # Running absolute cursors for copy offsets (wire deltas).
        source_cursor = 0
        target_cursor = 0

        while write_pos < target_size:
            cmd = read_varint(fh)
            opcode = cmd & 0x03
            length = (cmd >> 2) + 1  # the wire stores length - 1

            if length > target_size - write_pos:
                raise BpsError(
                    f"BPS operation at target offset {write_pos} writes "
                    f"{length} bytes past the declared target size "
                    f"{target_size}"
                )

            if opcode == OP_SOURCEREAD:
                # SourceRead reads the source at the current write offset.
                if write_pos + length > source_size:
                    raise BpsError(
                        f"BPS SourceRead copy out of bounds: target offset "
                        f"{write_pos}+{length} exceeds base size "
                        f"{source_size}"
                    )
                model.extents.append(("base", write_pos, length))

            elif opcode == OP_TARGETREAD:
                payload_off = fh.tell()
                _read_exact(fh, length, "TargetRead payload")
                model.extents.append(("patch", payload_off, length))

            elif opcode == OP_SOURCECOPY:
                delta = _read_signed_delta(fh)
                source_cursor += delta
                if source_cursor < 0:
                    raise BpsError(
                        "BPS SourceCopy offset went negative"
                    )
                if source_cursor + length > source_size:
                    raise BpsError(
                        f"BPS SourceCopy copy out of bounds: base offset "
                        f"{source_cursor}+{length} exceeds base size "
                        f"{source_size}"
                    )
                model.extents.append(("base", source_cursor, length))
                source_cursor += length

            else:  # OP_TARGETCOPY
                delta = _read_signed_delta(fh)
                target_cursor += delta
                if target_cursor < 0:
                    raise BpsError(
                        "BPS TargetCopy offset went negative"
                    )
                if target_cursor >= write_pos:
                    raise BpsError(
                        f"BPS TargetCopy copy out of bounds: source offset "
                        f"{target_cursor} is not within the {write_pos} "
                        "bytes already generated"
                    )
                period = write_pos - target_cursor
                model.extents.append(
                    ("repeat", target_cursor, period, length)
                )
                target_cursor += length

            write_pos += length

        # Exactly the 12-byte footer (source CRC, target CRC, patch CRC)
        # must follow the command stream.
        remaining = patch_size - fh.tell()
        if remaining != 12:
            if remaining < 12:
                raise BpsTruncated(
                    f"BPS patch truncated: expected 12 CRC footer bytes, "
                    f"only {remaining} remain"
                )
            raise BpsError(
                f"BPS patch has {remaining - 12} trailing byte(s) after "
                "the CRC footer start"
            )

        model.source_crc = struct.unpack("<I", _read_exact(fh, 4, "source CRC"))[0]
        model.target_crc = struct.unpack("<I", _read_exact(fh, 4, "target CRC"))[0]
        patch_crc_actual = fh.crc  # CRC over bytes [0, patch_size - 4)
        model.patch_crc = struct.unpack(
            "<I", _read_exact(fh, 4, "patch CRC")
        )[0]
        if model.patch_crc != patch_crc_actual:
            raise BpsError(
                f"BPS patch CRC32 mismatch: patch claims "
                f"{model.patch_crc:08X}, computed {patch_crc_actual:08X}"
            )

    return model


def _read_signed_delta(fh):
    """Read a copy-offset varint and decode its zigzag-ish signed delta.

    Low bit is the sign (1 = negative); the remaining bits are the
    magnitude.  This matches the canonical BPS wire encoding.
    """
    raw = read_varint(fh)
    magnitude = raw >> 1
    return -magnitude if (raw & 1) else magnitude


# ---------------------------------------------------------------------------
# streaming virtual target
# ---------------------------------------------------------------------------

def extent_length(ext):
    return ext[-1] if ext[0] == "repeat" else ext[2]


class BpsImage:
    """Seekable file-like view of the target produced by a BPS patch.

    The target is evaluated from the extent recipe on demand; repeat
    extents resolve through cyclic repetition of an earlier target range
    (the overlapping TargetCopy recurrence).  No full-target buffer or
    file is ever created.
    """

    def __init__(self, patch_model, base_path, patch_path, name="bps-target"):
        self.model = patch_model
        self.target_size = int(patch_model.target_size)
        self._base_path = base_path
        self._patch_path = patch_path
        self._base = open(base_path, "rb")
        self._patch = open(patch_path, "rb")
        self._pos = 0
        self.closed = False
        self.name = name
        # period -> resolved seed bytes, only for small seeds
        self._seed_cache = {}

    # -- file-like surface used by pyftpdlib's FileProducer --------------

    def seek(self, offset, whence=os.SEEK_SET):
        if whence == os.SEEK_SET:
            pos = offset
        elif whence == os.SEEK_CUR:
            pos = self._pos + offset
        elif whence == os.SEEK_END:
            pos = self.target_size + offset
        else:
            raise ValueError("bad whence")
        if pos < 0:
            raise ValueError("negative seek position")
        self._pos = pos
        return pos

    def tell(self):
        return self._pos

    def read(self, size=-1):
        if self.closed:
            raise ValueError("read from closed BPS image")
        if size is None or size < 0:
            size = self.target_size - self._pos
        if size <= 0 or self._pos >= self.target_size:
            self._pos = min(self._pos, self.target_size)
            return b""
        size = min(int(size), self.target_size - self._pos)
        data = self.read_range(self._pos, size)
        self._pos += len(data)
        return data

    def close(self):
        if not self.closed:
            self.closed = True
            for fh in (self._base, self._patch):
                try:
                    fh.close()
                except OSError:
                    pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # -- range evaluation -----------------------------------------------

    def read_range(self, start, length):
        """Return *length* target bytes starting at absolute offset *start*."""
        start = int(start)
        length = int(length)
        if length <= 0:
            return b""
        if start < 0 or start >= self.target_size:
            return b""
        length = min(length, self.target_size - start)

        out = bytearray()
        cursor = 0  # global target write offset of the current extent
        for ext in self.model.extents:
            e_len = extent_length(ext)
            e_end = cursor + e_len
            if start + length <= cursor:
                break
            if start < e_end and start + length > cursor:
                lo = max(start, cursor)
                hi = min(start + length, e_end)
                local_start = lo - cursor
                want = hi - lo
                out += self._read_extent(ext, local_start, want)
            cursor = e_end
            if len(out) >= length:
                break
        return bytes(out[:length])

    def _pread(self, fh, offset, length):
        fh.seek(offset)
        chunks = []
        remaining = length
        while remaining > 0:
            chunk = fh.read(min(remaining, CHUNK))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _read_extent(self, ext, local_start, length):
        kind = ext[0]
        if kind == "base":
            _, src_off, _e_len = ext
            return self._pread(self._base, src_off + local_start, length)
        if kind == "patch":
            _, patch_off, _e_len = ext
            return self._pread(self._patch, patch_off + local_start, length)
        # repeat: ("repeat", seed_start, period, ext_len)
        _, seed_start, period, _e_len = ext
        return self._read_repeat(seed_start, period, local_start, length)

    def _seed(self, seed_start, period):
        cached = self._seed_cache.get(period)
        if cached is None and period <= SEED_CACHE_LIMIT:
            cached = self.read_range(seed_start, period)
            self._seed_cache[period] = cached
        return cached

    def _read_repeat(self, seed_start, period, local_start, length):
        """Bytes of a TargetCopy span.

        Output local index ``i`` maps to seed position
        ``seed_start + (i mod period)`` -- the overlapping forward copy
        recurrence (a copy may read bytes it just produced).
        """
        cached_seed = self._seed(seed_start, period) if period <= SEED_CACHE_LIMIT \
            else None

        result = bytearray()
        done = 0
        while done < length:
            i = local_start + done
            phase = i % period
            n = min(length - done, CHUNK)
            # Never cross more than one period boundary per assembled block
            # when using the cached seed; the slice formula handles it.
            if cached_seed is not None:
                cycles = (phase + n + period - 1) // period
                block = (cached_seed * cycles)[phase:phase + n]
                result += block
                done += len(block)
            else:
                # Large seed: resolve the needed seed interval(s) directly.
                piece = min(n, period - phase)
                result += self.read_range(seed_start + phase, piece)
                done += piece
                if piece < n and phase + piece == period:
                    continue
        return bytes(result)


# ---------------------------------------------------------------------------
# publish verification (runs on a gateway worker thread)
# ---------------------------------------------------------------------------

def crc32_file(path, chunk=CHUNK):
    crc = 0
    with open(path, "rb") as fh:
        while True:
            data = fh.read(chunk)
            if not data:
                break
            crc = zlib.crc32(data, crc) & 0xFFFFFFFF
    return crc


def verify_publish(base_path, patch_path):
    """Apply all BPS1 checks without writing the target.

    Returns a dict of verified descriptor values.  Raises :class:`BpsError`
    (or :class:`OSError`) on any failure.
    """
    model = parse_patch(patch_path)

    base_size = os.path.getsize(base_path)
    if base_size != model.source_size:
        raise BpsError(
            "BPS base size mismatch: patch source size is "
            f"{model.source_size} bytes but the selected base product is "
            f"{base_size} bytes; choose the matching base firmware"
        )

    base_crc = crc32_file(base_path)
    if base_crc != model.source_crc:
        raise BpsError(
            f"BPS base CRC32 mismatch: patch expects source CRC "
            f"{model.source_crc:08X}, base is {base_crc:08X}; choose the "
            "matching base firmware"
        )

    target_crc = 0
    total = 0
    with BpsImage(model, base_path, patch_path, name="bps-target") as image:
        while True:
            chunk = image.read(CHUNK)
            if not chunk:
                break
            target_crc = zlib.crc32(chunk, target_crc) & 0xFFFFFFFF
            total += len(chunk)

    if total != model.target_size:
        raise BpsError(
            f"BPS target length mismatch: generated {total} bytes, patch "
            f"declares {model.target_size}"
        )
    if target_crc != model.target_crc:
        raise BpsError(
            f"BPS generated image CRC32 mismatch: patch expects target CRC "
            f"{model.target_crc:08X}, generated {target_crc:08X}"
        )

    return {
        "target_size": model.target_size,
        "source_size": model.source_size,
        "source_crc": model.source_crc,
        "target_crc": model.target_crc,
        "patch_crc": model.patch_crc,
        "extents": len(model.extents),
    }


def open_image(state, record, target_vpath):
    """Build a :class:`BpsImage` for a persisted ``kind == "bps"`` record.

    *state* is an :class:`~ftpswitch.state.AccountState`; *record* its
    FileRecord with the ``bps`` descriptor.
    """
    info = record.info or {}
    pin_rel = info["pin"]
    pin_abs = os.path.join(state.work_dir, pin_rel)
    base_vpath = info["base"]
    base_abs = state.spool_path(base_vpath)
    if not os.path.exists(pin_abs):
        raise BpsError(f"BPS patch pin is missing: {pin_rel}")
    if not os.path.exists(base_abs):
        raise BpsError(f"BPS base product is missing: {base_vpath}")
    model = parse_patch(pin_abs)
    image = BpsImage(model, base_abs, pin_abs, name=target_vpath)
    return image
