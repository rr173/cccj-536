"""End-to-end acceptance for BPS1 firmware differential publishing.

Run: python -I test_bps_release.py

Covers the task contract:

* one FTP command names (base product, confirmed ``.part`` patch, new target);
* all four BPS1 operations, including overlapping TargetCopy that reads
  bytes produced earlier in the same operation;
* CRC32 checks of base / patch / generated image and explicit 5xx errors for
  bad magic, truncation, copy out of bounds and checksum mismatch;
* 450 while the patch reception is not confirmed, 550 conflict with the
  original target preserved, and a shared claim so RNTO vs BPS racing the
  same empty target has exactly one winner;
* SIZE / binary RETR / REST+RETR including an empty read at EOF;
* persistence across a gateway restart;
* the representative 8 MiB base -> 2 GiB target round (overlapping 4 KiB
  TargetCopy repeat + distinct tail) with <= 64 MiB peak new disk
  allocation across gateway spool/state/bps pins and both backend stores.
"""

import os
import struct
import sys
import threading
import time
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ftplib  # noqa: E402
from clients import FTPSession, expect_error  # noqa: E402
from topology import Topology  # noqa: E402

# Canonical BPS1 varint (high bit marks the LAST group).
def enc_varint(n):
    out = bytearray()
    shift = 1
    while True:
        out.append(n & 0x7F)
        n -= out[-1]
        if n == 0:
            out[-1] |= 0x80
            break
        n -= shift
        n >>= 7
        shift += 7
    return bytes(out)


def crc32(b):
    return zlib.crc32(b) & 0xFFFFFFFF


def assemble_patch(source_size, target_size, ops, source_crc, target_crc):
    body = (b"BPS1" + enc_varint(source_size) + enc_varint(target_size)
            + enc_varint(0) + ops)
    patch = body + struct.pack("<I", source_crc) + \
        struct.pack("<I", target_crc)
    return patch + struct.pack("<I", crc32(patch))


def op_sourceread(length):
    return enc_varint((length - 1) << 2 | 0b00)


def op_targetread(payload):
    return enc_varint((len(payload) - 1) << 2 | 0b01) + payload


def op_sourcecopy(length, absolute_offset, cursor=0):
    delta = absolute_offset - cursor
    wire = (abs(delta) << 1) | (1 if delta < 0 else 0)
    return enc_varint((length - 1) << 2 | 0b10) + enc_varint(wire)


def op_targetcopy(length, absolute_offset, cursor=0):
    delta = absolute_offset - cursor
    wire = (abs(delta) << 1) | (1 if delta < 0 else 0)
    return enc_varint((length - 1) << 2 | 0b11) + enc_varint(wire)


def reference_apply(base, patch_ops_spec, target_size):
    """Independent oracle: bytearray semantics from the BPS1 spec."""
    target = bytearray(target_size)
    w = 0
    src_cursor = 0
    tgt_cursor = 0
    for spec in patch_ops_spec:
        kind = spec[0]
        length = spec[1]
        if kind == "SR":
            target[w:w + length] = base[w:w + length]
        elif kind == "TR":
            payload = spec[2]
            target[w:w + length] = payload
        elif kind == "SC":
            off = spec[2]
            target[w:w + length] = base[off:off + length]
            src_cursor = off + length
        elif kind == "TC":
            off = spec[2]
            for i in range(length):
                target[w + i] = target[off + i]
            tgt_cursor = off + length
        w += length
    return bytes(target)


class DiskSampler(threading.Thread):
    def __init__(self, roots):
        super().__init__(daemon=True)
        self.roots = roots
        self.stop_evt = threading.Event()
        self.baseline = self._blocks()
        self.peak = self.baseline

    def _blocks(self):
        total = 0
        for root in self.roots:
            if not os.path.exists(root):
                continue
            for dirpath, dirnames, filenames in os.walk(root):
                try:
                    total += os.stat(dirpath).st_blocks
                except OSError:
                    pass
                for name in filenames:
                    try:
                        total += os.stat(os.path.join(dirpath, name)).st_blocks
                    except OSError:
                        pass
        return total

    def run(self):
        while not self.stop_evt.is_set():
            self.peak = max(self.peak, self._blocks())
            self.stop_evt.wait(0.02)

    def stop(self):
        self.stop_evt.set()
        self.join(timeout=5)
        return (self.peak - self.baseline) * 512


def size_fails(session, path):
    try:
        session.size(path)
        return False
    except ftplib.Error as err:
        return str(err).startswith("550")


def main():
    topo = Topology()
    topo.start()
    failures = []

    def check(name, fn):
        try:
            fn()
            print(f"PASS {name}")
        except Exception as err:  # noqa: BLE001
            import traceback
            failures.append((name, err))
            print(f"FAIL {name}: {err!r}")
            traceback.print_exc()

    try:
        # ------------------------------------------------------------------
        # Part 1: all four operations through the FTP command
        # ------------------------------------------------------------------
        s = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long",
                       timeout=60)

        base = b"BASE-FIRMWARE-v1!!"          # 20 bytes
        s.store_new("/fw-base.part", base)
        s.rename("/fw-base.part", "/fw-base.bin")
        assert s.size("/fw-base.bin") == len(base)

        # Layout:
        #   SR 5            -> base[0:5]   = b"BASE-"
        #   TR 2 b"AB"      -> positions 5..6
        #   SC 4 off 0      -> base[0:4]   = b"BASE" at 7..10
        #   TC 8 off 5      -> repeat T[5:11]=b"ABBASE" cyclically
        ops = b"".join([
            op_sourceread(5),
            op_targetread(b"AB"),
            op_sourcecopy(4, 0),
            op_targetcopy(8, 5),
        ])
        expected = reference_apply(base, [
            ("SR", 5), ("TR", 2, b"AB"), ("SC", 4, 0), ("TC", 8, 5),
        ], 19)
        assert len(expected) == 19
        patch = assemble_patch(len(base), len(expected), ops,
                              crc32(base), crc32(expected))
        s.store_new("/allops.part", patch)
        resp = s.send("BPS /fw-base.bin /allops.part /allops.out")
        assert resp.startswith("250"), resp
        assert s.size("/allops.out") == len(expected)
        got = s.retr("/allops.out")
        assert got == expected, (got, expected)
        # REST from an arbitrary middle position.
        assert s.retr("/allops.out", rest=7) == expected[7:]
        # REST at EOF -> empty.
        assert s.retr("/allops.out", rest=len(expected)) == b""
        print("PASS all four BPS1 ops incl. overlapping TargetCopy")

        # Alias + kind-based role inference with reversed (patch, base,
        # target) argument order on the BPSPUBLISH spelling.
        resp = s.send("BPSPUBLISH /allops.part /fw-base.bin /alias.out")
        assert resp.startswith("250"), resp
        assert s.retr("/alias.out") == expected
        print("PASS alias command with non-positional argument order")
        s.close()

        # ------------------------------------------------------------------
        # Part 2: negative cases + retry with the same target name
        # ------------------------------------------------------------------
        sn = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long",
                         timeout=60)
        tiny_base = b"BASE-DATA-0001"       # 14 bytes
        sn.store_new("/tiny.part", tiny_base)
        sn.rename("/tiny.part", "/tiny-base.bin")
        good_ops = op_sourceread(len(tiny_base))
        good_patch = assemble_patch(
            len(tiny_base), len(tiny_base), good_ops,
            crc32(tiny_base), crc32(tiny_base))
        sn.store_new("/good.part", good_patch)

        bad_magic = b"XXXX" + good_patch[4:]
        sn.store_new("/neg-magic.part", bad_magic)
        expect_error(sn, lambda: sn.send(
            "BPS /tiny-base.bin /neg-magic.part /m.out"), 550)
        assert size_fails(sn, "/m.out")

        sn.store_new("/neg-trunc.part", good_patch[:-7])
        expect_error(sn, lambda: sn.send(
            "BPS /tiny-base.bin /neg-trunc.part /t.out"), 550)
        assert size_fails(sn, "/t.out")

        oob_ops = (enc_varint((100 - 1) << 2 | 0b10)
                   + enc_varint((10 << 1) | 0))
        oob_patch = assemble_patch(len(tiny_base), 114, oob_ops,
                                   crc32(tiny_base), 0x12345678)
        sn.store_new("/neg-oob.part", oob_patch)
        expect_error(sn, lambda: sn.send(
            "BPS /tiny-base.bin /neg-oob.part /o.out"), 550)
        assert size_fails(sn, "/o.out")

        bad_crc = assemble_patch(len(tiny_base), len(tiny_base), good_ops,
                                 crc32(tiny_base), 0xDEADBEEF)
        sn.store_new("/neg-crc.part", bad_crc)
        expect_error(sn, lambda: sn.send(
            "BPS /tiny-base.bin /neg-crc.part /c.out"), 550)
        assert size_fails(sn, "/c.out")
        print("PASS magic/truncation/bounds/CRC failures are explicit 550 "
              "and leave no target")

        # Wrong base then the matching base, reusing the same target name.
        match_base = b"MATCH-BASE-AAA"    # 14 bytes
        sn.store_new("/match-base.part", match_base)
        sn.rename("/match-base.part", "/match-base.bin")
        match_patch = assemble_patch(
            len(match_base), len(match_base),
            op_sourceread(len(match_base)),
            crc32(match_base), crc32(match_base))
        sn.store_new("/match.patch.part", match_patch)
        expect_error(sn, lambda: sn.send(
            "BPS /tiny-base.bin /match.patch.part /retry.out"), 550)
        assert size_fails(sn, "/retry.out")
        resp = sn.send("BPS /match-base.bin /match.patch.part /retry.out")
        assert resp.startswith("250"), resp
        assert sn.retr("/retry.out") == match_base
        assert sn.send("NOOP").startswith("200")
        print("PASS wrong-base failure -> swap matching base -> same target "
              "name succeeds; control stays usable")
        sn.close()

        # Conflict preserves the existing product.
        sc = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long",
                        timeout=60)
        keep = b"keep-conflict-bytes"
        sc.store_new("/exists.part", keep)
        sc.rename("/exists.part", "/exists.bin")
        expect_error(sc, lambda: sc.send(
            "BPS /tiny-base.bin /good.part /exists.bin"), 550)
        assert sc.retr("/exists.bin") == keep
        print("PASS target conflict reports 550 and preserves content")
        sc.close()

        # Unconfirmed patch (paused upload) -> 450.
        si = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long",
                        timeout=60)
        conn = si.rest_then_stor_raw(0, "/inflight.part")
        conn.sendall(b"partial")
        time.sleep(0.2)
        schk = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long",
                          timeout=60)
        try:
            schk.send("BPS /tiny-base.bin /inflight.part /inflight.out")
            raise AssertionError("publish while patch unconfirmed succeeded")
        except ftplib.Error as err:
            assert str(err).startswith("450"), str(err)
        schk.close()
        assert si.finish_raw(conn).startswith("226")
        si.close()
        print("PASS unconfirmed patch -> 450; upload still completes")

        # Race: RNTO vs BPS on the same empty target, exactly one winner.
        race_bad = []
        for i in range(3):
            name = f"/race-{i}.bin"
            src = f"/race-src-{i}.part"
            rename_payload = f"RENAME-{i}".encode()
            sr = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
            sr.store_new(src, rename_payload)
            sr.close()
            race_lit = b"BPS-RACE-WINNER-01"
            race_target = tiny_base + race_lit
            race_ops = op_sourceread(len(tiny_base)) + op_targetread(race_lit)
            race_patch = assemble_patch(
                len(tiny_base), len(race_target), race_ops,
                crc32(tiny_base), crc32(race_target))
            sp = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
            sp.store_new(f"/race-patch-{i}.part", race_patch)
            sp.close()

            sa = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
            sb = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
            barrier = threading.Barrier(2)
            outcomes = {}

            def do_rename():
                try:
                    barrier.wait()
                    outcomes["rename"] = sa.ftp.rename(src, name)
                except Exception as err:  # noqa: BLE001
                    outcomes["rename"] = err

            def do_bps():
                try:
                    barrier.wait()
                    outcomes["bps"] = sb.send(
                        f"BPS /tiny-base.bin /race-patch-{i}.part {name}")
                except Exception as err:  # noqa: BLE001
                    outcomes["bps"] = err

            ta = threading.Thread(target=do_rename)
            tb = threading.Thread(target=do_bps)
            ta.start(); tb.start()
            ta.join(30); tb.join(30)
            sa.close(); sb.close()
            oks = [k for k, v in outcomes.items() if isinstance(v, str)]
            errs = [k for k, v in outcomes.items()
                    if isinstance(v, Exception)]
            if len(oks) != 1 or len(errs) != 1:
                race_bad.append(f"round {i}: {outcomes}")
                continue
            winner = oks[0]
            rv = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
            got = rv.retr(name)
            rv.close()
            want = rename_payload if winner == "rename" else race_target
            if got != want:
                race_bad.append(f"round {i}: content from {winner} mismatch")
        assert not race_bad, "; ".join(race_bad)
        print("PASS RNTO vs BPS race on empty target: exactly one winner")

        # ------------------------------------------------------------------
        # Part 3: representative 8 MiB -> 2 GiB scale round + disk cap
        # ------------------------------------------------------------------
        base_size = 8 << 20
        target_size = 2 << 30
        block_len = 4096
        tail_len = 64 << 10
        block = bytes(((i * 73 + 0x5A) & 0xFF) or 1 for i in range(block_len))
        tail = (b"TAIL-REGION-DIFFERENT-" * (tail_len // 22)
                + bytes((i * 17 + 3) & 0xFF for i in range(tail_len % 22)))
        assert len(tail) == tail_len
        repeat_end = target_size - tail_len
        repeat_len = repeat_end - block_len

        base_path = os.path.join(topo.tmp, "scale-base.bin")
        with open(base_path, "wb") as fh:
            pattern = bytes((i * 31 + (i >> 8)) & 0xFF for i in range(4096))
            written = 0
            while written < base_size:
                n = min(4096, base_size - written)
                fh.write(pattern[:n])
                written += n
        base_crc = crc32(open(base_path, "rb").read())

        # Expected target CRC streamed (never materialised).
        tgt_crc = crc32(block)
        rep = block * 256
        done = 0
        while done < repeat_len:
            n = min(len(rep), repeat_len - done)
            tgt_crc = zlib.crc32(rep[:n], tgt_crc) & 0xFFFFFFFF
            done += n
        tgt_crc = zlib.crc32(tail, tgt_crc) & 0xFFFFFFFF

        scale_ops = (
            op_targetread(block)
            + enc_varint((repeat_len - 1) << 2 | 0b11) + enc_varint(0)
            + op_targetread(tail)
        )
        scale_patch = assemble_patch(base_size, target_size, scale_ops,
                                    base_crc, tgt_crc)
        patch_path = os.path.join(topo.tmp, "update.scale.part")
        with open(patch_path, "wb") as fh:
            fh.write(scale_patch)

        ss = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long",
                        timeout=120)
        with open(base_path, "rb") as fh:
            ss.ftp.storbinary("STOR /scale-base.part", fh,
                              blocksize=1 << 20)
        ss.rename("/scale-base.part", "/scale-base.bin")
        ss.store_new("/update.part", scale_patch)
        assert ss.size("/update.part") == len(scale_patch)

        roots = [topo.work_dir, topo.old_root, topo.new_root]
        sampler = DiskSampler(roots)
        sampler.start()
        t0 = time.time()
        resp = ss.send("BPS /scale-base.bin /update.part /scale-target.bin")
        elapsed = time.time() - t0
        assert resp.startswith("250"), resp
        assert ss.size("/scale-target.bin") == target_size
        print(f"PASS scale publish 8MiB->2GiB in {elapsed:.1f}s ({resp[:80]})")

        rest = repeat_end - block_len - 100
        suffix = ss.retr("/scale-target.bin", rest=rest)
        # Independent expected suffix.
        expected_suffix = bytearray()
        pos = rest
        if pos < block_len:
            expected_suffix += block[pos:block_len]
            pos = block_len
        if pos < repeat_end:
            phase = pos % block_len
            length = repeat_end - pos
            while length:
                n = min(length, block_len - phase)
                expected_suffix += block[phase:phase + n]
                length -= n
                phase = 0
            pos = repeat_end
        expected_suffix += tail[pos - repeat_end:]
        assert suffix == bytes(expected_suffix), \
            (len(suffix), len(expected_suffix))
        boundary = repeat_end - rest
        assert suffix[boundary:boundary + tail_len] == tail
        delta = sampler.stop()
        print(f"PASS scale suffix crosses repeat boundary "
              f"({len(suffix)} bytes); peak new disk allocation "
              f"{delta / 1024 / 1024:.2f} MiB")
        assert delta <= 64 << 20, f"{delta} bytes"
        assert ss.retr("/scale-target.bin", rest=target_size) == b""
        ss.close()

        # Restart persistence of the scale image and the small BPS product.
        topo.gw_proc.stop()
        import harness
        topo.gw_proc = harness.start_gateway(topo.config_path)
        sr2 = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long",
                         timeout=120)
        assert sr2.size("/scale-target.bin") == target_size
        assert sr2.retr("/scale-target.bin", rest=rest) == bytes(
            expected_suffix)
        assert sr2.retr("/allops.out") == expected
        sr2.close()
        print("PASS BPS products (scale + small) survive gateway restart")

    finally:
        if failures:
            print("\n--- gateway log ---")
            try:
                print(topo.gw_proc.read_log()[-8000:])
            except Exception:  # noqa: BLE001
                pass
        topo.stop()

    if failures:
        raise SystemExit(f"{len(failures)} BPS test(s) failed: "
                         f"{[n for n, _ in failures]}")
    print("\nALL BPS RELEASE TESTS PASSED")


if __name__ == "__main__":
    main()
