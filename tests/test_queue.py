"""
The seed queue: migrations, claiming, and recovery.

A case is expected to survive the worker dying mid-flight, and to be
resumable by a second worker. Both of those are easy to break in ways that
look fine until two workers run at once.
"""
import datetime
import sqlite3
import tempfile
import unittest
from pathlib import Path

import _bootstrap  # noqa: F401
import store
from seeds import Seed


def _fresh():
    return store.Store(Path(tempfile.mkdtemp()))


class Migrations(unittest.TestCase):
    def test_fresh_database_lands_on_the_latest_version(self):
        s = _fresh()
        v = s.db.execute("PRAGMA user_version").fetchone()[0]
        self.assertEqual(v, len(store.MIGRATIONS))

    def test_pragmas_are_what_the_durability_argument_assumes(self):
        """
        WAL plus synchronous=NORMAL is the pair that lets every write commit
        on its own without an fsync per row. If either drifts, the comment in
        store.py about surviving a dead worker stops being true.
        """
        s = _fresh()
        self.assertEqual(
            s.db.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
        self.assertEqual(s.db.execute("PRAGMA synchronous").fetchone()[0], 1)

    def test_database_written_before_versioning_migrates_without_loss(self):
        """
        Databases created by the old code already have `parent` and
        `confidence` but still report user_version 0. The runner has to
        tolerate the duplicate column and carry the rows forward.
        """
        tmp = Path(tempfile.mkdtemp())
        db = sqlite3.connect(tmp / "cases.db")
        db.executescript("""
            CREATE TABLE cases (id TEXT PRIMARY KEY, label TEXT,
                created_at TEXT, status TEXT, max_depth INTEGER);
            CREATE TABLE seeds (case_id TEXT, key TEXT, kind TEXT, value TEXT,
                origin TEXT, depth INTEGER, state TEXT, added_at TEXT,
                parent TEXT, PRIMARY KEY (case_id, key));
            CREATE TABLE results (id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT, source TEXT, seed_key TEXT, status TEXT,
                started_at TEXT, finished_at TEXT, raw_path TEXT, sha256 TEXT,
                error TEXT, verified INTEGER, dppa_dropped TEXT, data_json TEXT);
            ALTER TABLE seeds ADD COLUMN confidence INTEGER DEFAULT 100;
        """)
        db.execute("INSERT INTO cases VALUES('c-old','old','2026-01-01','pending',1)")
        db.execute("INSERT INTO seeds(case_id,key,kind,value,origin,depth,"
                   "state,added_at) VALUES('c-old','username:joao','username',"
                   "'joao','manual',0,'pending','2026-01-01')")
        db.commit()
        db.close()

        s = store.Store(tmp)

        self.assertEqual(s.db.execute("PRAGMA user_version").fetchone()[0],
                         len(store.MIGRATIONS))
        cols = {r[1] for r in s.db.execute("PRAGMA table_info(seeds)")}
        self.assertIn("claimed_by", cols)
        self.assertIn("claimed_at", cols)
        kept = s.db.execute(
            "SELECT COUNT(*) FROM seeds WHERE case_id='c-old'").fetchone()[0]
        self.assertEqual(kept, 1, "migration dropped an existing seed")

    def test_migrating_twice_is_a_no_op(self):
        tmp = Path(tempfile.mkdtemp())
        store.Store(tmp)
        s = store.Store(tmp)          # reopen: _migrate runs again
        self.assertEqual(s.db.execute("PRAGMA user_version").fetchone()[0],
                         len(store.MIGRATIONS))


class Claiming(unittest.TestCase):
    def setUp(self):
        self.s = _fresh()
        self.cid = self.s.new_case("claim", max_depth=1)
        for v in ("alfa", "bravo", "charlie"):
            self.s.add_seed(self.cid, Seed.make("username", v))

    def test_two_workers_never_get_the_same_seed(self):
        """
        The claim has to be one statement. Read-then-update left a window
        where both workers selected the same row, collected it twice, and
        produced duplicate results that read like corroboration from two
        independent captures.
        """
        handed = []
        for w in ("A", "B", "A", "B"):
            seed = self.s.next_pending(self.cid, worker=w)
            if seed:
                handed.append(seed.value)

        self.assertEqual(len(handed), 3)
        self.assertEqual(len(handed), len(set(handed)),
                         f"a seed was handed out twice: {handed}")

    def test_the_claim_records_an_owner(self):
        self.s.next_pending(self.cid, worker="worker-A")
        owner = self.s.db.execute(
            "SELECT claimed_by FROM seeds WHERE case_id=? AND state='running'",
            (self.cid,)).fetchone()["claimed_by"]
        self.assertEqual(owner, "worker-A")

    def test_order_is_deterministic_across_runs(self):
        """
        depth and added_at (one-second resolution) tie constantly inside a
        burst of derived seeds. Without rowid in the ORDER BY, SQLite may
        break those ties differently on each run and the same case replayed
        produces a report that cannot be diffed against the previous one.
        """
        def drain():
            s = _fresh()
            cid = s.new_case("order", max_depth=1)
            for v in ("delta", "echo", "foxtrot", "golf", "hotel"):
                s.add_seed(cid, Seed.make("username", v))
            out = []
            while True:
                seed = s.next_pending(cid)
                if seed is None:
                    return out
                out.append(seed.value)

        self.assertEqual(drain(), drain())


class StaleRecovery(unittest.TestCase):
    def setUp(self):
        self.s = _fresh()
        self.cid = self.s.new_case("stale", max_depth=1)
        self.s.add_seed(self.cid, Seed.make("username", "alfa"))

    def test_a_live_claim_is_left_alone(self):
        """
        reset_running used to return EVERY running seed to the queue, so a
        second worker starting on a live case yanked the seed out from under
        the first one that was still collecting it.
        """
        self.s.next_pending(self.cid, worker="A")
        self.assertEqual(self.s.reset_running(self.cid), 0)

    def test_a_dead_claim_is_recovered(self):
        self.s.next_pending(self.cid, worker="A")
        old = (datetime.datetime.now(datetime.timezone.utc)
               - datetime.timedelta(minutes=30)).isoformat(timespec="seconds")
        self.s.db.execute("UPDATE seeds SET claimed_at=? WHERE case_id=?",
                          (old, self.cid))
        self.s.db.commit()
        self.assertEqual(self.s.reset_running(self.cid), 1)

    def test_a_recovered_seed_can_be_claimed_again(self):
        self.s.next_pending(self.cid, worker="A")
        self.s.db.execute("UPDATE seeds SET claimed_at='2000-01-01T00:00:00+00:00' "
                          "WHERE case_id=?", (self.cid,))
        self.s.db.commit()
        self.s.reset_running(self.cid)
        seed = self.s.next_pending(self.cid, worker="B")
        self.assertIsNotNone(seed, "recovered seed was not handed to worker B")
        self.assertEqual(seed.value, "alfa")



class Closing(unittest.TestCase):
    def test_close_checkpoints_and_is_idempotent(self):
        """
        Nothing used to close the connection. In WAL mode that leaves the
        -wal file un-checkpointed and growing across runs, so cases.db stops
        being a file you can copy somewhere and read on its own.
        """
        root = Path(tempfile.mkdtemp())
        s = store.Store(root)
        cid = s.new_case("close", max_depth=1)
        for i in range(50):
            s.add_seed(cid, Seed.make("username", f"u{i}"))

        wal = root / "cases.db-wal"
        self.assertTrue(wal.exists(), "expected a WAL file while open")

        s.close()
        self.assertTrue((root / "cases.db").exists())
        self.assertLessEqual(wal.stat().st_size if wal.exists() else 0, 0,
                             "WAL was not checkpointed on close")

        s.close()          # second call must not raise

    def test_store_works_as_a_context_manager(self):
        root = Path(tempfile.mkdtemp())
        with store.Store(root) as s:
            cid = s.new_case("ctx", max_depth=1)
            self.assertTrue(cid.startswith("c-"))
        self.assertIsNone(s.db)


class ResumeAfterDeath(unittest.TestCase):
    """
    The case this engine exists for: the connection drops mid-collection and
    you come back a minute later.

    A 15-minute staleness window applied here was a regression. Reconnecting
    inside the window, which is the normal case, left the in-flight seed in
    `running`, the queue drained around it, and set_case_status(DONE) marked
    the case finished with a lead that was never collected. Silently.
    """

    def setUp(self):
        self.s = _fresh()
        self.cid = self.s.new_case("resume", max_depth=1)
        for v in ("alfa", "bravo"):
            self.s.add_seed(self.cid, Seed.make("username", v))

    def test_a_seed_in_flight_when_the_worker_died_comes_back(self):
        flying = self.s.next_pending(self.cid, worker="dead-worker")
        self.assertIsNotNone(flying)

        # reconnect 40 seconds later: well inside any staleness window
        reclaimed = self.s.reset_running(self.cid, stale_seconds=0)
        self.assertEqual(reclaimed, 1, "the in-flight seed was not reclaimed")

        drained = []
        while True:
            seed = self.s.next_pending(self.cid, worker="new-worker")
            if seed is None:
                break
            drained.append(seed.value)
            self.s.mark_seed(self.cid, seed.key, store.DONE)

        self.assertIn(flying.value, drained,
                      "the seed that was in flight never got collected")

    def test_nothing_is_left_running_after_a_full_drain(self):
        self.s.next_pending(self.cid, worker="dead-worker")
        self.s.reset_running(self.cid, stale_seconds=0)
        while True:
            seed = self.s.next_pending(self.cid, worker="new")
            if seed is None:
                break
            self.s.mark_seed(self.cid, seed.key, store.DONE)

        stuck = self.s.db.execute(
            "SELECT COUNT(*) FROM seeds WHERE case_id=? AND state=?",
            (self.cid, store.RUNNING)).fetchone()[0]
        self.assertEqual(stuck, 0,
                         "a seed was stranded in running while the case "
                         "would have been marked done")

    def test_work_case_defaults_to_reclaiming_everything(self):
        """
        cli.py will not start a worker while a live pid exists, so any seed
        still running at this point belongs to a dead one.
        """
        import inspect
        sig = inspect.signature(store.work_case)
        self.assertEqual(sig.parameters["reclaim_stale"].default, 0)

if __name__ == "__main__":
    unittest.main()
