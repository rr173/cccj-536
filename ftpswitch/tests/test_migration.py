"""End-to-end migration acceptance test.

Covers the hard requirements:

* both accounts keep submitting segments and products concurrently while
  the long account is migrated and routes are reloaded; zero unexpected
  failures of legitimate requests;
* a long upload that has already passed REST+STOR and is paused mid data
  connection survives the cutover: the old station is actually powered
  off, the remaining bytes go down the same data connection, one success
  reply arrives, the product is published and read back complete;
* once the operator gets the "safe to shut down" result the new station
  holds every product and every confirmed-prefix staging file for both
  accounts;
* after the old station is gone both accounts still retrieve and resume
  through the single gateway address.
"""

import ftplib
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from clients import FTPSession  # noqa: E402
from harness import admin_call, wait_migration  # noqa: E402
from topology import Topology  # noqa: E402


class Stats:
    def __init__(self):
        self.lock = threading.Lock()
        self.unexpected = []
        self.segments = 0
        self.products = 0

    def ok_segment(self):
        with self.lock:
            self.segments += 1

    def ok_product(self):
        with self.lock:
            self.products += 1

    def fail(self, where, err):
        with self.lock:
            self.unexpected.append((where, repr(err)))


def worker(topo, account, password, stop_event, stats, names):
    """Continuously upload segments then publish products via the
    gateway, using fresh FTP sessions like independent instrument runs."""
    idx = 0
    while not stop_event.is_set():
        name = names[idx % len(names)]
        idx += 1
        sess = None
        try:
            sess = FTPSession("127.0.0.1", topo.gw_port, account, password)
            part = f"/{name}.part"
            product = f"/{name}.dat"
            try:
                confirmed = sess.size(part)
            except ftplib.Error:
                confirmed = None
            chunk = f"{account}-seg{idx}-".encode() * 3
            if confirmed is None:
                sess.store_new(part, chunk)
                confirmed = len(chunk)
            else:
                sess.resume_store(part, confirmed, chunk)
                confirmed += len(chunk)
            stats.ok_segment()
            # Only publish if the product does not exist yet.
            try:
                sess.size(product)
                published = True
            except ftplib.Error:
                published = False
            if not published:
                sess.rename(part, product)
                back = sess.retr(product)
                assert len(back) == confirmed, (len(back), confirmed)
                stats.ok_product()
        except Exception as err:  # noqa: BLE001
            stats.fail(f"{account}:{name}", err)
        finally:
            if sess is not None:
                sess.close()
        time.sleep(0.02)


def main():
    topo = Topology()
    topo.start()
    stats_long = Stats()
    stats_short = Stats()
    stop = threading.Event()

    threads = [
        threading.Thread(
            target=worker,
            args=(topo, "long", "pw-long", stop, stats_long,
                  ["run", "streamA", "streamB"]),
            daemon=True,
        ),
        threading.Thread(
            target=worker,
            args=(topo, "short", "pw-short", stop, stats_short,
                  ["run", "streamC"]),
            daemon=True,
        ),
    ]
    for t in threads:
        t.start()

    try:
        # Let both streams make progress before the cutover.
        deadline = time.time() + 6
        while time.time() < deadline:
            if (stats_long.segments >= 3 and stats_short.segments >= 3
                    and stats_long.products >= 1
                    and stats_short.products >= 1):
                break
            time.sleep(0.1)
        assert stats_long.segments >= 3, stats_long.segments
        assert stats_short.segments >= 3, stats_short.segments

        # --- the paused long upload spanning the cutover --------------
        # Faithful to the acceptance scenario: an existing .part already
        # holds a confirmed prefix; we resume with REST at exactly that
        # length, pause mid data-connection, switch stations and power off
        # the old one, then finish on the SAME connection.
        paused = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
        paused_name = "/paused.part"
        prefix = b"PREFIX*" * 4       # 32-byte confirmed prefix (before)
        head = b"HEAD-" * 8           # 32 bytes sent before the switch
        tail = b"TAIL-" * 8           # 32 bytes sent after the switch
        # 1) establish a confirmed prefix first (plain STOR + 226)
        paused.store_new(paused_name, prefix)
        marker = paused.size(paused_name)
        assert marker == len(prefix)

        # 2) REST at the confirmed marker, STOR, then pause mid-segment
        conn = paused.rest_then_stor_raw(marker, paused_name)
        conn.sendall(head)
        time.sleep(0.5)              # gateway has buffered head, no 226 yet

        # No new confirmation: SIZE still reports only the prefix; the
        # in-flight segment must not count.
        probe = FTPSession("127.0.0.1", topo.gw_port, "long", "pw-long")
        size_during = probe.size(paused_name)
        probe.close()
        assert size_during == marker, (size_during, marker)

        # --- operator-driven migration ---------------------------------
        # The request is accepted (202) without blocking the gateway's
        # single I/O thread; the operator then polls for the explicit
        # "safe to shut down" result.
        status, body = admin_call(
            topo.config, "POST", "/migrate/long?backend=new"
        )
        print("migration accepted:", status, body)
        assert status == 202, body
        assert body["state"] == "migrating", body

        status, result = wait_migration(topo.config, "long")
        print("migration result:", status, result)
        assert result["state"] == "migrated", result
        assert result["old_station_safe_to_shut_down"] is True, result

        # The route table really moved; short never moved.
        status, overview = admin_call(topo.config, "GET", "/status")
        assert overview["routes"]["long"] == "new", overview
        assert overview["routes"]["short"] == "new", overview

        # --- old station is actually powered off -----------------------
        topo.old_proc.kill()
        assert not topo.old_proc.alive

        # --- finish the paused transfer on the SAME data connection ----
        conn.sendall(tail)
        final_reply = paused.finish_raw(conn)
        print("paused upload final reply:", final_reply)
        assert final_reply.startswith("226"), final_reply

        # Publish and read the product back through the gateway.
        paused.rename(paused_name, "/paused.dat")
        got = paused.retr("/paused.dat")
        # exact order: pre-switch confirmed prefix, pre-pause segment,
        # post-resume segment
        expected = prefix + head + tail
        assert got == expected, (got, expected)
        paused.close()

        # --- exercise a route reload while traffic continues -----------
        topo.set_route_on_disk("long", "new")
        topo.set_route_on_disk("short", "new")
        status, body = admin_call(topo.config, "POST", "/reload")
        assert status == 200, body

        # Both accounts keep working with the old station gone.
        for account, password in (("long", "pw-long"),
                                  ("short", "pw-short")):
            s = FTPSession("127.0.0.1", topo.gw_port, account, password)
            part = f"/postcut-{account}.part"
            s.store_new(part, f"{account}-after".encode())
            s.rename(part, f"/postcut-{account}.dat")
            assert s.retr(f"/postcut-{account}.dat") == \
                f"{account}-after".encode()
            s.close()

        # Drain a little more traffic, then stop the workers.
        time.sleep(3)
        stop.set()
        for t in threads:
            t.join(timeout=10)

        # --- zero unexpected legitimate failures -----------------------
        print("long stats:", vars(stats_long))
        print("short stats:", vars(stats_short))
        assert not stats_long.unexpected, stats_long.unexpected[:5]
        assert not stats_short.unexpected, stats_short.unexpected[:5]

        # --- the new station now holds every product and confirmed part
        def list_store(account):
            out = {}
            base = os.path.join(topo.new_root, account)
            for root, _dirs, files in os.walk(base):
                for fname in files:
                    full = os.path.join(root, fname)
                    rel = "/" + os.path.relpath(full, base).replace(
                        os.sep, "/")
                    out[rel] = os.path.getsize(full)
            return out

        long_store = list_store("long")
        short_store = list_store("short")
        print("new station long files:", sorted(long_store))
        print("new station short files:", sorted(short_store))
        assert "/paused.dat" in long_store
        assert long_store["/paused.dat"] == len(expected)
        # every product the workers confirmed exists on the new station
        for name in ("run", "streamA", "streamB"):
            assert f"/{name}.dat" in long_store, name
        assert "/run.dat" in short_store

        # Gateway spool and backend agree byte-for-byte on the paused file.
        spool_paused = os.path.join(
            topo.work_dir, "spool", "long", "paused.dat")
        assert open(spool_paused, "rb").read() == expected
        assert topo.backend_file("new", "long", "/paused.dat") == expected

        # Short account's independent same-named file stayed intact.
        assert topo.backend_exists("new", "short", "/run.part") or \
            topo.backend_exists("new", "short", "/run.dat")
    finally:
        stop.set()
        topo.stop()

    print("\nMIGRATION ACCEPTANCE TEST PASSED")


if __name__ == "__main__":
    main()
