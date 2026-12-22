#!/usr/bin/env python3
"""Test vc100-storage against a temporary VC100 instance."""
import argparse
import gzip
import hashlib
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


def wait_for(condition, process):
    for _ in range(150):
        if condition():
            return
        if process.poll() is not None:
            raise RuntimeError(f"controller exited: {process.returncode}")
        time.sleep(0.1)
    raise RuntimeError("timed out waiting for controller")


def migrate(base, db, ac, old, busybox):
    original = base / "original"
    original.mkdir()
    with subprocess.Popen([str(old), "--data-dir", str(original), "--http", "127.0.0.1:36431",
                           "--listen", "127.0.0.1:5246", "--adopt", "02:00:00:00:00:02"]) as p:
        try:
            wait_for(lambda: (original / "ac.db-wal").exists(), p)
            time.sleep(1)
        finally:
            p.terminate()
            assert p.wait(timeout=10) == 0
    source = original / "ac.db"
    with sqlite3.connect(source) as conn:
        before = conn.execute("pragma user_version").fetchone()[0]
        now = int(time.time() * 1000)
        conn.execute("insert into event(at,type,data) values(?,'test.migration','{}')", (now,))
        conn.execute("insert into sample values(0,?,'test',?,'{}')", (now, now))
    conn.close()
    original_bytes = source.read_bytes()
    ram, store = base / "ram", base / "store"
    ram.mkdir()
    store.mkdir()
    script = (ROOT / "vc100-storage/files/vc100-flash").read_text()
    script = script.replace("/etc/vc100/data", str(original))
    script = script.replace("/tmp/vc100", str(ram)).replace("/etc/vc100/flash", str(store))
    script = script.replace("/usr/libexec/vc100-db", str(db))
    script = script.replace("sleep 300", "sleep 1").replace("sleep 120", "sleep 1")
    supervisor = base / "supervisor"
    supervisor.write_text(script)
    shell = [str(busybox), "ash"] if busybox else ["/bin/sh"]
    live = ram / "data"
    cmd = shell + [str(supervisor), str(ac), "--data-dir", str(live),
                   "--listen", "127.0.0.1:5246", "--http", "127.0.0.1:36431"]
    p = subprocess.Popen(cmd)
    try:
        wait_for(lambda: (store / "a/sums").is_file(), p)
        with sqlite3.connect(live / "ac.db") as conn:
            after = conn.execute("pragma user_version").fetchone()[0]
            assert conn.execute("select 1 from event where type='test.migration'").fetchone()
            assert conn.execute("select 1 from sample where object='test'").fetchone()
            assert "02:00:00:00:00:02" in str(conn.execute("select snapshot from config_revision").fetchall())
        conn.close()
        for name in ("dtls-cert.pem", "dtls-key.pem", "admin-token"):
            assert (original / name).read_bytes() == (live / name).read_bytes()
    finally:
        p.terminate()
        assert p.wait(timeout=15) == 0
    assert source.read_bytes() == original_bytes
    print(f"PASS: v{before} -> v{after}, history, credentials and AP in RAM, original identical")


def test(base, db, ac, busybox):
    ram, store = base / "ram", base / "store"
    ram.mkdir()
    store.mkdir()
    supervisor = base / "supervisor"
    script = (ROOT / "vc100-storage/files/vc100-flash").read_text()
    script = script.replace("/etc/vc100/data", str(base / "original"))
    script = script.replace("/tmp/vc100", str(ram)).replace("/etc/vc100/flash", str(store))
    script = script.replace("/usr/libexec/vc100-db", str(db))
    # Speed up polling and debounce in the test copy.
    supervisor.write_text(script.replace("-ge 300", "-ge 2").replace("sleep 300", "sleep 1").replace("sleep 120", "sleep 1").replace("sleep 2", "sleep 1"))
    shell = [str(busybox), "ash"] if busybox else ["/bin/sh"]
    live = ram / "data/ac.db"
    command = [str(ac), "--data-dir", str(live.parent), "--listen", "127.0.0.1:5246",
               "--http", "127.0.0.1:36431"]
    mac = "02:00:00:00:00:01"

    def start(*args):
        return subprocess.Popen(shell + [str(supervisor)] + command + list(args))

    def stop(p):
        if p.poll() is None:
            p.terminate()
            assert p.wait(timeout=15) == 0

    def status():
        path = ram / "status"
        return path.read_text().split()[0] if path.exists() else ""

    def cold():
        shutil.rmtree(ram)
        ram.mkdir()

    def state():
        target = base / "state"
        target.unlink(missing_ok=True)
        subprocess.run([db, "state", live, target], check=True)
        return hashlib.sha256(target.read_bytes()).digest()

    p = start("--adopt", mac)
    try:
        wait_for(lambda: status() == "synced", p)
        cert = (live.parent / "dtls-cert.pem").read_bytes()
        initial = state()
        with sqlite3.connect(live) as conn:
            assert conn.execute("pragma journal_mode").fetchone() == ("wal",)
            conn.execute("pragma wal_autocheckpoint=0")
            conn.executemany("insert into sample values(0,0,?,0,?)",
                             [(str(i), "{}") for i in range(500)])
            now = int(time.time() * 1000)
            conn.execute("insert into event(id,at,type,data) values(?,?,?,?)",
                         (900000, now, "fixture", "{}"))
            conn.execute("insert into rrm_survey values(?,?,?,?)", (900000, now, now, "{}"))
            conn.execute("insert into roam_scan values(?,?,?,?,?,?)",
                         (b"123456", b"abcdef", 0, now, -50, 1))
            conn.execute("insert into roam_log(id,at,until,count,client,kind,ap,radio,band,ssid) "
                         "values(?,?,?,?,?,?,?,?,?,?)",
                         (900000, now, now, 1, "02:00:00:00:00:01", "join",
                          "02:00:00:00:00:02", 0, "", ""))
            conn.commit()
            assert state() == initial
            time.sleep(3)
            assert not (store / "b").exists()
            conn.execute("insert into api_token values(?,?,?,?,?,NULL)",
                         ("fixture", "example", "read", b"example", 1))
            conn.commit()
            changed = state()
            assert changed != initial
            conn.execute("update api_token set last_used_at=111")
            conn.commit()
            assert state() == changed
            wait_for(lambda: status() == "pending", p)
            wait_for(lambda: (store / "b/sums").exists() and status() == "synced", p)
            assert conn.execute("select count(*) from sample").fetchone()[0] >= 500
            counts = {table: conn.execute("select count(*) from " + table).fetchone()[0]
                      for table in ("event", "rrm_survey", "roam_scan", "roam_log")}
            assert all(value >= 1 for value in counts.values()), counts
            copy = base / "snapshot.db"
            copy.write_bytes(gzip.decompress((store / "b/ac.db.gz").read_bytes()))
            with sqlite3.connect(copy) as snap:
                for table in ("event", "sample", "rrm_survey", "roam_scan", "roam_log"):
                    assert not snap.execute("select 1 from " + table).fetchone()
                assert snap.execute("select id from api_token").fetchone()[0] == "fixture"
                assert snap.execute("pragma integrity_check").fetchone() == ("ok",)
            snap.close()
        conn.close()
    finally:
        stop(p)
    print("PASS: live WAL, compact snapshot, debounce and stable trigger fields")
    p = start()
    try:
        wait_for(lambda: (ram / "pid").exists() and status() == "synced", p)
        with sqlite3.connect(live) as conn:
            assert conn.execute("select count(*) from sample").fetchone()[0] >= 500
        conn.close()
        (ram / "request").mkdir()
        wait_for(lambda: (store / "a/meta").is_file() and
                 (store / "a/meta").read_text().startswith("3 "), p)
    finally:
        stop(p)
    print("PASS: warm restart preserves history, manual save rotates generations")
    (store / "a/ac.db.gz").write_bytes(b"corrupt")
    cold()
    p = start()
    try:
        wait_for(lambda: status() == "synced", p)
        assert (live.parent / "dtls-cert.pem").read_bytes() == cert
        with sqlite3.connect(live) as conn:
            assert mac in str(conn.execute("select snapshot from config_revision order by revision desc").fetchone())
            assert conn.execute("select id from api_token").fetchone()[0] == "fixture"
        conn.close()
    finally:
        stop(p)
    (store / "b/ac.db.gz").write_bytes(b"corrupt")
    cold()
    p = start()
    assert p.wait(timeout=10) != 0 and not live.exists() and status() == "error"
    print("PASS: fallback generation, identity, fail closed on double corruption")
    with sqlite3.connect(copy) as conn:
        conn.execute("pragma user_version=77")
        conn.execute("create table future_data(id integer primary key autoincrement, value text)")
        conn.execute("insert into future_data(value) values('preserve')")
        conn.execute("create unique index future_id on future_data(value)")
        conn.execute("alter table config_revision add column new_field integer default 42")
    conn.close()
    dest = base / "future.db"
    subprocess.run([db, "snapshot", copy, dest], check=True)
    with sqlite3.connect(dest) as conn:
        assert conn.execute("pragma user_version").fetchone() == (77,)
        assert conn.execute("select value from future_data").fetchone() == ("preserve",)
        assert conn.execute("select new_field from config_revision").fetchone() == (42,)
    conn.close()
    with sqlite3.connect(copy) as conn:
        conn.execute("alter table sample rename column bucket to unknown")
    conn.close()
    dest = base / "bad.db"
    assert subprocess.run([db, "snapshot", copy, dest]).returncode != 0 and not dest.exists()
    assert subprocess.run([db, "snapshot", copy, copy]).returncode != 0
    print("PASS: additive schema retained, incompatible telemetry and overwrite rejected")


def test_quota(base, db):
    path = base / "quota.db"
    with sqlite3.connect(path) as conn:
        conn.execute("pragma application_id=1094922544")
        conn.execute("pragma user_version=6")
        conn.execute("create table config_revision(revision integer primary key,created_at integer not null,author text not null,summary text not null,snapshot blob not null)")
        conn.execute("insert into config_revision values(1,1,'test','',x'01')")
        conn.execute("create table config_head(id integer primary key check(id=1),revision integer not null references config_revision(revision))")
        conn.execute("insert into config_head values(1,1)")
        conn.execute("create table sample(tier integer not null,bucket integer not null,object text not null,ts integer not null,v text not null,primary key(tier,bucket,object,ts)) without rowid")
        conn.executemany("insert into sample values(0,0,?,?,?)", ((str(i), i, "x" * 1024) for i in range(22000)))
    with sqlite3.connect(path) as conn:
        before = conn.execute("select count(*) from sample").fetchone()[0]
        limit_pages = 16 * 1024 * 1024 // conn.execute("pragma page_size").fetchone()[0]
        assert conn.execute("pragma page_count").fetchone()[0] > limit_pages
    subprocess.run([db, "prune", path, "16"], check=True)
    subprocess.run([db, "verify", path], check=True, capture_output=True)
    with sqlite3.connect(path) as conn:
        pages = conn.execute("pragma page_count").fetchone()[0]
        rows = conn.execute("select count(*) from sample").fetchone()[0]
        assert pages <= limit_pages * 3 // 4, (pages, limit_pages)
        assert rows < before, (rows, before)
    subprocess.run([db, "prune", path, "16"], check=True)
    with sqlite3.connect(path) as conn:
        assert conn.execute("select count(*) from sample").fetchone()[0] == rows
    print("PASS: over-limit history pruned below 75%; database integrity preserved")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("db", type=Path)
    parser.add_argument("ac", type=Path)
    parser.add_argument("--busybox", type=Path)
    parser.add_argument("--old", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        migrate(Path(directory), args.db.resolve(), args.ac.resolve(), (args.old or args.ac).resolve(), args.busybox)
    with tempfile.TemporaryDirectory() as directory:
        test(Path(directory), args.db.resolve(), args.ac.resolve(), args.busybox)
    with tempfile.TemporaryDirectory() as directory:
        test_quota(Path(directory), args.db.resolve())
