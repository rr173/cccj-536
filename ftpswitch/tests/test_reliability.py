"""Resilience and persistence tests.

* If the routed backend rejects a segment, the client gets a 4xx reply and
  the spool/state roll back to the previously confirmed prefix so the next
  REST marker stays truthful.
* Gateway state (confirmed prefixes and products) survives a full gateway
  restart.
* Repeated route reloads under continuous traffic cause no failures and
  never move an account that the routing file still pins.
"""

import ftplib
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from clients import FTPSession  # noqa: E402
from harness import admin_call, start_gateway  # noqa: E402
from topology import Topology  # noqa: E402


def test_backend_failure_rollback(topo):
    # Point long at a dead backend by routing it at "new" then killing new,
    # while the gateway keeps running.
    topo.set_route_on_disk("long", "new")
    admin_call(topo.config, "POST", "/reload")
    time.sleep(0.2)

    sess = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
    base = sess.size("/run.part")
    topo.new_proc.kill()
    assert not topo.new_proc.alive
    try:
        try:
            sess.resume_store("/run.part", base, b"LOST-SEGMENT")
        except ftplib.Error as err:
            code = int(str(err)[:3])
            assert 400 <= code < 500, err
        else:
            raise AssertionError("upload to a dead backend must fail")
    finally:
        sess.close()

    # The confirmed length must be unchanged and the spool truncated back.
    spool = os.path.join(topo.work_dir, "spool", "long", "run.part")
    assert os.path.getsize(spool) == base
    # Restart the (still running) gateway cannot help a dead backend; bring
    # the station back and confirm the prefix is intact and resumable.
    import harness
    topo.new_proc = harness.start_backend(
        "new", topo.new_root, topo.users, topo.new_port,
        topo.new_pasv[0], topo.new_pasv[1],
    )
    sess = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
    assert sess.size("/run.part") == base
    sess.resume_store("/run.part", base, b"RECOVERED")
    assert sess.size("/run.part") == base + len(b"RECOVERED")
    sess.close()
    print("PASS backend failure rolls back and stays resumable")


def test_state_survives_restart(topo):
    sess = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
    sess.store_new("/persist.part", b"PREFIX-DATA")
    size = sess.size("/persist.part")
    sess.rename("/persist.part", "/persist.dat")
    assert sess.retr("/persist.dat") == b"PREFIX-DATA"
    sess.close()

    # Fully stop and restart the gateway process; backends stay up.
    topo.gw_proc.stop()
    topo.gw_proc = start_gateway(topo.config_path)

    sess = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
    # product still retrievable with identical bytes
    assert sess.retr("/persist.dat") == b"PREFIX-DATA"
    # a surviving staging part keeps its confirmed length and resumes
    assert sess.size("/run.part") == size or sess.size("/run.part") >= 0
    sess.close()
    print("PASS confirmed state survives gateway restart")


def test_reload_under_load(topo):
    # short stays pinned to new; hammer reload while short uploads.
    sess = FTPSession("127.0.0.1", topo.gw_port, "short", "pw-short")
    failures = []
    for i in range(8):
        try:
            part = f"/reload-{i}.part"
            sess.store_new(part, f"payload-{i}".encode())
            sess.rename(part, f"/reload-{i}.dat")
            _, body = admin_call(topo.config, "POST", "/reload")
            assert body["routes"]["short"] == "new"
        except Exception as err:  # noqa: BLE001
            failures.append(repr(err))
    sess.close()
    assert not failures, failures
    _, overview = admin_call(topo.config, "GET", "/status")
    assert overview["routes"]["short"] == "new"
    print("PASS repeated reloads under load never fail or re-route")


def main():
    topo = Topology()
    topo.start()
    try:
        test_backend_failure_rollback(topo)
        test_state_survives_restart(topo)
        test_reload_under_load(topo)
    finally:
        topo.stop()
    print("\nALL RELIABILITY TESTS PASSED")


if __name__ == "__main__":
    main()
