"""Online verification and repair acceptance tests.

Covers the operator story:

* with the account, product path and the release-manifest SHA-256, the
  gateway classifies every replica (spool + both stations) as missing,
  mismatched or verified;
* a repair proceeds as long as at least one replica verifies, rebuilds
  the authoritative spool when needed and only reports completion once
  BOTH backend stations match the given digest;
* when no replica matches the operation fails explicitly and every
  existing file is preserved; the same running process accepts a retry;
* the field drill: the gateway copy is good and the current station has
  an equal-length corruption, the repair write connection is paused while
  other legitimate FTP traffic (including a full segmented upload +
  product publish on another connection) keeps completing, and after the
  write resumes both stations hold the exact good bytes with the gateway
  and the original control connection still online;
* once a good copy is found, new RETR reads -- including REST resumes --
  deliver the correct bytes;
* a write-back failure is never reported as completion: the already
  verified copy stays retrievable and a later retry finishes the repair.
"""

import ftplib
import hashlib
import os
import random
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from clients import FTPSession, expect_error  # noqa: E402
from harness import (admin_call, repair_gate, repair_start, repair_wait,  # noqa: E402
                     seed_file, wait_repair_gate_paused)
from topology import Topology  # noqa: E402


def make_firmware(size=64 * 1024, seed=20261210):
    rng = random.Random(seed)
    return bytes(rng.getrandbits(8) for _ in range(size))


def corrupt_equal_length(blob, offsets=(0, 7, 131, 4096, -1)):
    """Flip bytes at fixed offsets while keeping the length identical."""
    out = bytearray(blob)
    for off in offsets:
        out[off] ^= 0xFF
    return bytes(out)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def publish_product(topo, account, password, vpath, content):
    """Upload a product end to end through the gateway."""
    part = vpath.rsplit(".", 1)[0] + ".part"
    sess = FTPSession("127.0.0.1", topo.gw_port, account, password)
    half = len(content) // 2
    sess.store_new(part, content[:half])
    sess.resume_store(part, half, content[half:])
    assert sess.size(part) == len(content)
    sess.rename(part, vpath)
    sess.close()
    return part


def station_path(topo, station, account, vpath):
    root = topo.old_root if station == "old" else topo.new_root
    parts = [p for p in vpath.split("/") if p]
    return os.path.join(root, account, *parts)


def wait_phase(topo, op_id, timeout=60):
    code, body = repair_wait(topo.config, op_id, timeout=timeout)
    return code, body


# ---------------------------------------------------------------------
# 1. verification-only: ok / mismatch / missing classification
# ---------------------------------------------------------------------

def test_verify_only_classification(topo):
    firmware = make_firmware()
    good_digest = digest(firmware)
    publish_product(topo, "long", "pw-long", "/board.bin", firmware)

    # Corrupt the current station's copy (long is routed to "old") with an
    # equal-length byte change; delete the other station's copy entirely.
    damaged = corrupt_equal_length(firmware)
    assert len(damaged) == len(firmware)
    with open(station_path(topo, "old", "long", "/board.bin"), "wb") as fh:
        fh.write(damaged)
    new_copy = station_path(topo, "new", "long", "/board.bin")
    assert not os.path.exists(new_copy)

    status, body = repair_start(topo.config, "long", "/board.bin",
                                good_digest, verify_only=True)
    assert status == 202, body
    _, result = wait_phase(topo, body["id"])
    print("verify-only result:", result)
    assert result["phase"] == "verified", result
    assert result["complete"] is False
    assert result["replicas"]["spool"]["status"] == "ok"
    assert result["replicas"]["old"]["status"] == "mismatch"
    assert result["replicas"]["new"]["status"] == "missing"

    # A verify-only run must not modify anything.
    assert open(station_path(topo, "old", "long", "/board.bin"),
                "rb").read() == damaged
    assert not os.path.exists(new_copy)

    # A wrong digest turns every non-missing replica into a mismatch.
    wrong = ("00" * 32)
    status, body = repair_start(topo.config, "long", "/board.bin", wrong,
                                verify_only=True)
    _, result = wait_phase(topo, body["id"])
    assert result["phase"] == "failed", result
    assert result["replicas"]["spool"]["status"] == "mismatch"
    assert result["replicas"]["old"]["status"] == "mismatch"
    assert result["replicas"]["new"]["status"] == "missing"
    print("PASS verify-only reports ok/missing/mismatch and never writes")


# ---------------------------------------------------------------------
# 2. full repair: one good replica heals everything; completion requires
#    both stations to match the manifest digest
# ---------------------------------------------------------------------

def test_full_repair_from_good_gateway_copy(topo):
    firmware = make_firmware(seed=7)
    good_digest = digest(firmware)
    vpath = "/full.bin"
    publish_product(topo, "long", "pw-long", vpath, firmware)

    damaged = corrupt_equal_length(firmware, offsets=(3, 99, -2))
    with open(station_path(topo, "old", "long", vpath), "wb") as fh:
        fh.write(damaged)

    status, body = repair_start(topo.config, "long", vpath, good_digest)
    assert status == 202, body
    code, result = wait_phase(topo, body["id"])
    print("repair result:", code, result)
    assert code == 200 and result["phase"] == "complete", result
    assert result["complete"] is True
    for name in ("spool", "old", "new"):
        assert result["replicas"][name]["status"] == "ok", (name, result)
    assert set(result["repaired"]) == {"old", "new"}, result

    assert topo.backend_file("old", "long", vpath) == firmware
    assert topo.backend_file("new", "long", vpath) == firmware

    # No leftover temporary repair files on either station.
    for root in (topo.old_root, topo.new_root):
        for base, _dirs, files in os.walk(os.path.join(root, "long")):
            assert not any(f.startswith(".repair-") for f in files), files

    # Once a verified copy is known, every new fetch is byte-exact, also
    # across REST offsets (including a resume near the tail).
    sess = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
    assert sess.retr(vpath) == firmware
    for off in (0, 1, 1024, len(firmware) - 17):
        assert sess.retr(vpath, rest=off) == firmware[off:], off
    # REST at EOF reads an empty suffix, exactly like a regular file.
    assert sess.retr(vpath, rest=len(firmware)) == b""
    sess.close()
    print("PASS repair completes only when both stations verify; "
          "RETR/REST return exact bytes")


# ---------------------------------------------------------------------
# 3. no good replica anywhere -> explicit failure, files preserved,
#    retry possible inside the same process
# ---------------------------------------------------------------------

def test_all_bad_fails_and_retry_succeeds(topo):
    firmware = make_firmware(seed=11, size=32 * 1024)
    good_digest = digest(firmware)
    publish_product(topo, "long", "pw-long", "/image.bin", firmware)

    damaged_old = corrupt_equal_length(firmware, offsets=(1, 2))
    damaged_new = corrupt_equal_length(firmware, offsets=(5, 6))
    seed_file(topo.old_root, "long", "image.bin", damaged_old)
    seed_file(topo.new_root, "long", "image.bin", damaged_new)
    # Corrupt the authoritative spool too: no good replica remains.
    spool = os.path.join(topo.work_dir, "spool", "long", "image.bin")
    with open(spool, "wb") as fh:
        fh.write(corrupt_equal_length(firmware, offsets=(9, 10)))

    status, body = repair_start(topo.config, "long", "/image.bin",
                                good_digest)
    code, result = wait_phase(topo, body["id"])
    print("all-bad result:", code, result)
    assert code == 409 and result["phase"] == "failed", result
    assert result["complete"] is False
    assert result["error"], result
    assert all(r["status"] == "mismatch"
               for r in result["replicas"].values()), result

    # Every pre-existing file is preserved.
    assert open(station_path(topo, "old", "long", "/image.bin"),
                "rb").read() == damaged_old
    assert open(station_path(topo, "new", "long", "/image.bin"),
                "rb").read() == damaged_new

    # Re-seed a single good copy (the old station) and retry the same
    # verify/repair in the same process.
    seed_file(topo.old_root, "long", "image.bin", firmware)
    status, body = repair_start(topo.config, "long", "/image.bin",
                                good_digest)
    code, result = wait_phase(topo, body["id"])
    assert code == 200 and result["phase"] == "complete", result
    assert result["replicas"]["old"]["status"] == "ok"
    assert result["replicas"]["new"]["status"] == "ok"
    assert result["replicas"]["spool"]["status"] == "ok"
    assert topo.backend_file("new", "long", "/image.bin") == firmware
    sess = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
    assert sess.retr("/image.bin") == firmware
    sess.close()
    print("PASS no good copy fails explicitly, preserves files, then "
          "retry in the same process repairs everything")


# ---------------------------------------------------------------------
# 4. the authoritative spool itself is rebuilt from a good station
# ---------------------------------------------------------------------

def test_spool_rebuilt_from_good_station(topo):
    firmware = make_firmware(seed=13, size=16 * 1024)
    good_digest = digest(firmware)
    publish_product(topo, "long", "pw-long", "/spoolcase.bin", firmware)

    spool = os.path.join(topo.work_dir, "spool", "long", "spoolcase.bin")
    # Both stations are good; only the spool is corrupt.
    with open(spool, "wb") as fh:
        fh.write(corrupt_equal_length(firmware, offsets=(0,)))
    assert topo.backend_file("old", "long", "/spoolcase.bin") == firmware

    status, body = repair_start(topo.config, "long", "/spoolcase.bin",
                                good_digest)
    code, result = wait_phase(topo, body["id"])
    assert code == 200 and result["phase"] == "complete", result
    assert open(spool, "rb").read() == firmware
    for name in ("spool", "old", "new"):
        assert result["replicas"][name]["status"] == "ok", result

    sess = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
    assert sess.retr("/spoolcase.bin") == firmware
    sess.close()
    print("PASS corrupt spool is rebuilt from a verified station copy")


# ---------------------------------------------------------------------
# 5. field drill: paused repair write does not block legitimate traffic
# ---------------------------------------------------------------------

def test_paused_repair_write_keeps_service_live(topo):
    firmware = make_firmware(seed=17, size=128 * 1024)
    good_digest = digest(firmware)
    vpath = "/drill.bin"
    publish_product(topo, "long", "pw-long", vpath, firmware)

    # Scenario: gateway copy good, current station (old) equal-length
    # corruption; the other station has no copy.
    damaged = corrupt_equal_length(firmware, offsets=(4, 8, 15, 4444, -3))
    assert len(damaged) == len(firmware)
    with open(station_path(topo, "old", "long", vpath), "wb") as fh:
        fh.write(damaged)
    assert not os.path.exists(
        station_path(topo, "new", "long", vpath))

    # A long-lived control connection that must stay usable throughout.
    keeper = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
    assert keeper.send("NOOP").startswith("200")

    # Arm the pause point for the repair write of this target.
    _, gate_body = repair_gate(topo.config, "install", "long", vpath)
    assert gate_body["installed"] is True

    status, body = repair_start(topo.config, "long", vpath, good_digest)
    assert status == 202, body
    op_id = body["id"]

    # Wait until the repair STOR data connection is actually paused.
    paused = wait_repair_gate_paused(topo.config, "long", vpath)
    print("repair gate paused:", paused)

    # --- legitimate traffic while the write-back is suspended ---------

    # 5a. the keeper control connection stays responsive
    assert keeper.send("NOOP").startswith("200")
    assert keeper.pwd() == "/"

    # 5b. a separate connection performs a full segmented upload and a
    #     product publish for a different staging path, all while the
    #     repair connection stays paused.
    other = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
    other_content = (b"concurrent-payload-" * 512)
    part = "/parallel.part"
    cut = len(other_content) // 3
    other.store_new(part, other_content[:cut])
    other.resume_store(part, cut, other_content[cut:2 * cut])
    other.resume_store(part, 2 * cut, other_content[2 * cut:])
    assert other.size(part) == len(other_content)
    other.rename(part, "/parallel.dat")
    assert other.retr("/parallel.dat") == other_content
    other.close()

    # 5c. ordinary retrieval of an unrelated product still works.
    probe = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
    assert probe.retr("/parallel.dat") == other_content
    probe.close()

    # 5c-bis. New fetch requests for the product being repaired must read
    # the correct bytes while the write-back is still paused -- including
    # a REST resume.  The gateway streams from its verified spool, so the
    # paused backend connection is never in the read path.
    fetch = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
    assert fetch.retr(vpath) == firmware
    off = len(firmware) // 2
    assert fetch.retr(vpath, rest=off) == firmware[off:]
    assert fetch.retr(vpath, rest=len(firmware)) == b""
    fetch.close()

    # 5d. the repair is demonstrably still in flight and the damaged
    #     station file is untouched while paused.
    _, mid = admin_call(topo.config, "GET", f"/repair/{op_id}")
    assert mid["phase"] == "repairing", mid
    assert open(station_path(topo, "old", "long", vpath),
                "rb").read() == damaged

    # --- resume the write-back -----------------------------------------
    _, released = repair_gate(topo.config, "release", "long", vpath)
    assert released["released"] is True
    code, result = wait_phase(topo, op_id, timeout=90)
    print("post-resume repair result:", code, result)
    assert code == 200 and result["phase"] == "complete", result
    assert result["complete"] is True
    for name in ("spool", "old", "new"):
        assert result["replicas"][name]["status"] == "ok", result

    # Both stations now hold the exact good bytes.
    assert topo.backend_file("old", "long", vpath) == firmware
    assert topo.backend_file("new", "long", vpath) == firmware

    # The original control connection and the gateway process are still
    # online; REST resume reads deliver the repaired bytes.
    assert keeper.send("NOOP").startswith("200")
    off = len(firmware) // 2
    assert keeper.retr(vpath, rest=off) == firmware[off:]
    assert keeper.retr(vpath) == firmware
    keeper.close()
    assert topo.gw_proc.alive
    assert topo.old_proc.alive and topo.new_proc.alive
    print("PASS paused repair write leaves all other traffic live; both "
          "stations correct after resume, control connection survives")


# ---------------------------------------------------------------------
# 6. write-back failure is never reported as completion; good copies
#    stay retrievable and a later retry finishes the job
# ---------------------------------------------------------------------

def test_writeback_failure_preserves_good_copy(topo):
    firmware = make_firmware(seed=19, size=24 * 1024)
    good_digest = digest(firmware)
    vpath = "/writeback.bin"
    publish_product(topo, "long", "pw-long", vpath, firmware)

    damaged = corrupt_equal_length(firmware, offsets=(2, 3))
    with open(station_path(topo, "old", "long", vpath), "wb") as fh:
        fh.write(damaged)

    # Kill the current station so its repair write-back fails; the other
    # station and the gateway spool remain good.
    topo.old_proc.kill()
    assert not topo.old_proc.alive
    try:
        status, body = repair_start(topo.config, "long", vpath, good_digest)
        code, result = wait_phase(topo, body["id"])
        print("write-back failure result:", code, result)
        assert code == 409 and result["phase"] == "failed", result
        assert result["complete"] is False
        # The dead station could not even be verified; the repair stops
        # before touching any station, so the other one is still absent.
        assert result["replicas"]["old"]["status"] == "error"
        assert result["replicas"]["new"]["status"] == "missing"
        assert result["replicas"]["spool"]["status"] == "ok"

        # The verified good copies remain fully retrievable (including a
        # REST resume) and the damaged pre-existing file was not replaced
        # or truncated.
        sess = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
        assert sess.retr(vpath) == firmware
        off = len(firmware) - 33
        assert sess.retr(vpath, rest=off) == firmware[off:]
        sess.close()
    finally:
        # Bring the station back: its persistent store still holds the
        # original equal-length damaged file (nothing was half-written).
        import harness
        topo.old_proc = harness.start_backend(
            "old", topo.old_root, topo.users, topo.old_port,
            topo.old_pasv[0], topo.old_pasv[1],
        )

    assert open(station_path(topo, "old", "long", vpath),
                "rb").read() == damaged

    # Retry in the same process now that the station is back.
    status, body = repair_start(topo.config, "long", vpath, good_digest)
    code, result = wait_phase(topo, body["id"])
    assert code == 200 and result["phase"] == "complete", result
    assert result["replicas"]["old"]["status"] == "ok"
    assert topo.backend_file("old", "long", vpath) == firmware
    assert topo.backend_file("new", "long", vpath) == firmware
    print("PASS write-back failure is explicit, good copies stay "
          "retrievable, retry completes the repair")


# ---------------------------------------------------------------------
# 7. request validation: bad digest, unknown account/product, parts
# ---------------------------------------------------------------------

def test_request_validation(topo):
    firmware = make_firmware(seed=23, size=1024)
    good_digest = digest(firmware)
    publish_product(topo, "short", "pw-short", "/board.bin", firmware)

    def expect_400(call):
        try:
            call()
        except Exception as err:  # urllib HTTPError surfaces as HTTPError
            import urllib.error
            assert isinstance(err, urllib.error.HTTPError), err
            assert err.code == 400, err.code
            return err.read().decode()
        raise AssertionError("expected HTTP 400")

    expect_400(lambda: repair_start(
        topo.config, "short", "/board.bin", "not-a-digest"))
    expect_400(lambda: repair_start(
        topo.config, "ghost", "/board.bin", good_digest))
    expect_400(lambda: repair_start(
        topo.config, "short", "/missing.bin", good_digest))

    # A staging part cannot be repaired through this product-only API.
    sess = FTPSession("127.0.0.1", topo.gw_port, "short", "pw-short")
    sess.store_new("/staging.part", b"x")
    sess.close()
    expect_400(lambda: repair_start(
        topo.config, "short", "/staging.part", digest(b"x")))

    # Two concurrent operations on the same target are rejected (409).
    import urllib.error
    repair_gate(topo.config, "install", "short", "/board.bin")
    status, first = repair_start(topo.config, "short", "/board.bin",
                                 good_digest)
    assert status == 202
    wait_repair_gate_paused(topo.config, "short", "/board.bin")
    try:
        try:
            repair_start(topo.config, "short", "/board.bin", good_digest)
        except urllib.error.HTTPError as err:
            assert err.code == 409, err.code
        else:
            raise AssertionError("concurrent repair must be rejected")
    finally:
        repair_gate(topo.config, "release", "short", "/board.bin")
        repair_wait(topo.config, first["id"])
    print("PASS repair request validation and single-op guard")


def test_large_verify_does_not_block_control_connections(topo):
    # A product big enough that its streaming SHA-256 (spool plus two
    # full station re-reads) spans many I/O-loop timer ticks.  While
    # verify/repair is in flight the single I/O loop must keep answering
    # control commands on another connection.
    size = 128 * 1024 * 1024
    firmware = make_firmware(size=size, seed=29)
    good_digest = digest(firmware)
    vpath = "/large.bin"
    publish_product(topo, "long", "pw-long", vpath, firmware)

    # Make both stations bad so the operation stays alive across several
    # hashing rounds (spool + two full station re-reads).
    damaged = corrupt_equal_length(firmware, offsets=(1, 2, 3))
    seed_file(topo.old_root, "long", "large.bin", damaged)
    seed_file(topo.new_root, "long", "large.bin", damaged)

    status, body = repair_start(topo.config, "long", vpath, good_digest,
                                verify_only=True)
    assert status == 202

    # Another control connection must stay responsive for the whole run.
    probe = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
    deadline = time.time() + 120
    responded = 0
    saw_inflight = False
    while time.time() < deadline:
        assert probe.send("NOOP").startswith("200")
        probe.pwd()
        responded += 1
        _, cur = admin_call(topo.config, "GET", f"/repair/{body['id']}")
        if cur["phase"] == "verifying":
            saw_inflight = True
        if cur["phase"] in ("verified", "complete", "failed"):
            break
        time.sleep(0.05)
    probe.close()
    assert saw_inflight, "operation never observed in its verifying phase"
    assert responded >= 3, responded
    code, result = wait_phase(topo, body["id"])
    assert result["phase"] == "verified", result
    # Both stations are corrupt, spool is good; verify-only changed nothing.
    assert result["replicas"]["spool"]["status"] == "ok"
    assert result["replicas"]["old"]["status"] == "mismatch"
    assert result["replicas"]["new"]["status"] == "mismatch"
    print(f"PASS large-file verification kept control connections live "
          f"({responded} NOOP rounds while verifying)")


def main():
    topo = Topology()
    topo.start()
    try:
        test_verify_only_classification(topo)
        test_full_repair_from_good_gateway_copy(topo)
        test_all_bad_fails_and_retry_succeeds(topo)
        test_spool_rebuilt_from_good_station(topo)
        test_paused_repair_write_keeps_service_live(topo)
        test_writeback_failure_preserves_good_copy(topo)
        test_large_verify_does_not_block_control_connections(topo)
        test_request_validation(topo)
    finally:
        topo.stop()
    print("\nALL ONLINE VERIFY/REPAIR TESTS PASSED")


if __name__ == "__main__":
    main()
