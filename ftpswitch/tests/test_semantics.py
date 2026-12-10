"""Protocol-level semantics tests (negative cases and boundary checks).

Run: python -I test_semantics.py
"""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ftplib  # noqa: E402

from clients import FTPSession, expect_error  # noqa: E402
from topology import Topology  # noqa: E402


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
        long = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
        short = FTPSession("127.0.0.1", topo.gw_port, "short", "pw-short")

        # 1. Onboarding: SIZE exposes the seeded 4-byte confirmed prefix.
        def t1():
            assert long.size("/run.part") == 4, long.size("/run.part")
        check("ingested confirmed prefix visible via SIZE", t1)

        # 2. The reported field failure, reversed through the gateway:
        #    REST 4 on an empty station answers 350, the following STOR
        #    must answer 550 and must not create the file.
        def t2():
            s = FTPSession("127.0.0.1", topo.gw_port, "short", "pw-short")
            try:
                r = s.send("REST 4")
                assert r.startswith("350"), r
                expect_error(
                    s, lambda: s.store_new("/ghost.part", b"x"), 550)
                # SIZE must fail: nothing was created.
                try:
                    s.size("/ghost.part")
                except ftplib.Error as err:
                    assert str(err).startswith("550"), str(err)
                else:
                    raise AssertionError("ghost.part was created")
            finally:
                s.close()
        check("REST past end on empty staging dir -> 350 then 550", t2)

        # 3. Correct resume at the confirmed marker works.
        def t3():
            s = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
            s.resume_store("/run.part", 4, b"-SEG1")
            assert s.size("/run.part") == 9
            s.close()
        check("REST 4 + STOR appends a confirmed segment", t3)

        # 4. Wrong marker rejected; prefix bytes unchanged.
        def t4():
            s = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
            # Any mismatch with the last confirmed length is a 5xx, and
            # the spec's over-end case may use 550 or 554.
            for bad in (7, 99):
                try:
                    s.resume_store("/run.part", bad, b"x")
                except ftplib.Error as err:
                    assert str(err)[:3] in ("550", "554"), str(err)
                else:
                    raise AssertionError(f"marker {bad} was accepted")
            assert s.size("/run.part") == 9
            s.close()
        check("wrong/over-end REST marker rejected, prefix untouched", t4)

        # 5. Prefix bytes on disk survive the rejected attempts.
        def t5():
            # RETR of a still-staged .part is refused (products only);
            # inspect the authoritative spool file directly.
            spool = os.path.join(topo.work_dir, "spool", "long", "run.part")
            with open(spool, "rb") as fh:
                assert fh.read(4) == b"PRE!"
        check("confirmed prefix bytes preserved", t5)

        # 6. Brand-new part starts with plain STOR (no REST).
        def t6():
            s = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
            s.store_new("/fresh.part", b"abc")
            assert s.size("/fresh.part") == 3
            s.close()
        check("new .part via plain STOR", t6)

        # 7. Upload to a non-.part name is refused; products read-only.
        def t7():
            expect_error(
                long, lambda: long.store_new("/note.txt", b"x"), 550)
        check("STOR without .part suffix refused", t7)

        # 8. Publish flow: RNFR/RNTO to a non-.part, nonexistent target.
        def t8():
            s = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
            s.rename("/fresh.part", "/fresh.dat")
            assert s.retr("/fresh.dat") == b"abc"
            # staging name is gone
            try:
                s.size("/fresh.part")
            except ftplib.Error as err:
                assert str(err).startswith("550"), str(err)
            else:
                raise AssertionError("staging name still visible")
            # product is read-only
            expect_error(
                s, lambda: s.store_new("/fresh.dat", b"z"), 550)
            # duplicate product target rejected
            expect_error(
                s, lambda: s.rename("/run.part", "/fresh.dat"), 550)
            # RNTO ending in .part rejected
            expect_error(
                s, lambda: s.rename("/run.part", "/other.part"), 550)
            s.close()
        check("RNFR/RNTO publish, RETR and product read-only", t8)

        # 9. One upload at a time per staging path.
        def t9():
            s1 = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
            s2 = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
            conn = s1.rest_then_stor_raw(9, "/run.part")
            conn.sendall(b"AA")
            time.sleep(0.3)
            expect_error(
                s2, lambda: s2.resume_store("/run.part", 9, b"BB"), 450)
            conn.shutdown(2)
            conn.close()
            assert s1.ftp.getresp().startswith("226")
            assert s1.size("/run.part") == 11
            s1.close()
            s2.close()
        check("concurrent upload of the same staging path refused", t9)

        # 10. Short account keeps an independent same-named file.
        def t10():
            short_prefix = b"SHORT-PREFIX-7"
            base = len(short_prefix)
            assert short.size("/run.part") == base
            s = FTPSession("127.0.0.1", topo.gw_port, "short", "pw-short")
            added = b"-S"
            s.resume_store("/run.part", base, added)
            assert s.size("/run.part") == base + len(added)
            s.close()
            # long's file is unaffected and keeps its own confirmed length
            assert long.size("/run.part") == 11
            # and the bytes really are the two independent streams
            spool_long = os.path.join(
                topo.work_dir, "spool", "long", "run.part")
            spool_short = os.path.join(
                topo.work_dir, "spool", "short", "run.part")
            with open(spool_long, "rb") as fh:
                assert fh.read(4) == b"PRE!"
            with open(spool_short, "rb") as fh:
                assert fh.read() == short_prefix + b"-S"
        check("same-named files isolated per account", t10)

        # 11. Prebuilt-directory scope: traversal never escapes the spool.
        def t11():
            # A path that normpath cannot keep inside the home must be
            # refused; a benign relative sequence simply resolves inside it.
            expect_error(
                long,
                lambda: long.store_new("/../../evil.part", b"x"),
                550,
            )
            spool_root = os.path.join(topo.work_dir, "spool", "long")
            assert not os.path.exists(
                os.path.join(topo.work_dir, "spool", "evil.part"))
            assert not os.path.exists(
                os.path.join(topo.work_dir, "evil.part"))
        check("path traversal cannot leave the account home", t11)

        long.close()
        short.close()
    finally:
        if failures:
            print("\n--- gateway log ---")
            print(topo.gw_proc.read_log()[-4000:])
        topo.stop()

    if failures:
        raise SystemExit(f"{len(failures)} semantic test(s) failed")
    print("\nALL SEMANTIC TESTS PASSED")


if __name__ == "__main__":
    main()
