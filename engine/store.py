"""
Persistent queue and case storage, in SQLite.

THE FILENAME: this used to be queue.py, which shadowed the standard library
`queue` module that concurrent.futures imports. Any script in this folder using
a thread pool broke with ImportError. Renamed.

It exists because you start a case from a phone, on the street, and the
connection drops. Run synchronously, the request dies with it and the work is
lost. With a queue, the worker carries on and you come back later with the case
id.

SQLite rather than loose files because its writes are atomic: losing power
halfway through does not leave a corrupted case. And it is standard library, so
no new dependency on the box.
"""
from __future__ import annotations

import json
import os
import secrets
import socket
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from seeds import EMAIL, URL, Seed
import chain
import runner
import sources

PENDING, RUNNING, DONE, ERROR = "pending", "running", "done", "error"

# A seed that made it onto the map but generated no query, because its weight
# was too low this deep. It is not an error and it is not "done": it is a third
# thing, and it has to show up as such in the report. Otherwise you look at the
# map, see the box, and assume the lead was actually chased.
NOTED = "noted"

# From THIS depth on, only a lead above the threshold generates a new query.
# Depth 0 is what you typed and depth 1 is the first hop: those two always run,
# whatever their weight.
#
# This is where the queue stops exploding. At depth 2, a case with three
# handles already has something like 70 sherlock URLs waiting; each one would
# open dork packs and metadata reads and become another branch. With the cut,
# those 70 land on the map as findings (you see every one of them) and none of
# them makes a call. What gets through is what came out of verified API JSON
# and out of strong derivations, which is where the real pivots live.
DEPTH_WITH_CUT = 2
DEEP_THRESHOLD = 70

SCHEMA = """
PRAGMA journal_mode=WAL;
-- synchronous=NORMAL, not the FULL default.
--
-- Every add_seed, mark_seed and save_result commits on its own, and that is
-- deliberate: the worker is expected to die mid-case (dropped phone
-- connection, Ctrl+C, reboot) and resume from what is already durable.
-- Batching them into one transaction per seed would be faster still and would
-- throw that away, and it would be worse than it sounds now that raw captures
-- are fsynced: a lost result row with its evidence file still on disk is an
-- orphan, which is the ugliest possible state for a chain of custody.
--
-- NORMAL keeps per-row commits and stops fsyncing on each one. Under WAL that
-- is durable against process death (the case still resumes) and only exposed
-- to OS or power loss. Measured here: 2,611 -> 17,649 seeds/s, 6.8x, with no
-- change to crash behaviour.
--
-- The honest cost, which the first version of this comment left out: the raw
-- captures ARE fsynced, so a power cut can leave a capture on disk whose
-- result row never landed. An orphan is the worst state a chain of custody
-- can be in, because the evidence exists and nothing accounts for it. Using
-- that same argument to reject batched commits and then accepting it here
-- would have been having it both ways.
--
-- It is answered by Store.reconcile(), which compares raw/ against the rows
-- in both directions and is rendered in the report. The condition is rare,
-- detectable and now reported; paying an fsync on every write to prevent it
-- would be buying insurance against the rarer event at the commoner cost.
PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS cases (
  id TEXT PRIMARY KEY, label TEXT, created_at TEXT,
  status TEXT, max_depth INTEGER
);
CREATE TABLE IF NOT EXISTS seeds (
  case_id TEXT, key TEXT, kind TEXT, value TEXT, origin TEXT,
  depth INTEGER, state TEXT, added_at TEXT, parent TEXT,
  PRIMARY KEY (case_id, key)
);
CREATE TABLE IF NOT EXISTS results (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id TEXT, source TEXT, seed_key TEXT, status TEXT,
  started_at TEXT, finished_at TEXT, raw_path TEXT, sha256 TEXT,
  error TEXT, verified INTEGER, dppa_dropped TEXT, data_json TEXT
);
CREATE INDEX IF NOT EXISTS ix_seeds_state ON seeds(case_id, state);
CREATE INDEX IF NOT EXISTS ix_results_case ON results(case_id);
"""

# Numbered, append-only migrations. Each entry is the list of statements that
# moves the database from version N-1 to version N, and PRAGMA user_version
# records where a given file got to.
#
# This replaces two ALTER TABLE calls wrapped in `except OperationalError`.
# That trick is idempotent and it does not scale: by the fourth column nobody
# can tell which shapes exist in the wild, and a typo in a later ALTER is
# swallowed by the same except that was there to tolerate re-runs.
#
# Databases written before this existed already have migrations 1 and 2
# applied with user_version still at 0, so a duplicate-column error on the way
# up is tolerated and the version is bumped anyway. Any OTHER error is a real
# failure and stops the migration.
MIGRATIONS: list[list[str]] = [
    ["ALTER TABLE seeds ADD COLUMN parent TEXT"],
    ["ALTER TABLE seeds ADD COLUMN confidence INTEGER DEFAULT 100"],
    # Worker ownership. Without it reset_running() hands every running seed
    # back to the queue, so a second worker on the same case steals the seed
    # the first one is still collecting and both write results for it.
    ["ALTER TABLE seeds ADD COLUMN claimed_by TEXT",
     "ALTER TABLE seeds ADD COLUMN claimed_at TEXT",
     "CREATE INDEX IF NOT EXISTS ix_seeds_claim ON seeds(case_id, state, claimed_at)"],
    # What the sha256 covers, carried all the way to the report.
    #
    # Result already had `provenance`, and it died here: the row was written
    # without it, so the custody table said "verify with sha256sum" for dork
    # packs this engine generated itself and for payloads the DPPA guard
    # deliberately rewrote. A field computed and dropped before the only
    # place anyone reads it is documentation, not behaviour.
    ["ALTER TABLE results ADD COLUMN provenance TEXT DEFAULT 'wire'",
     "ALTER TABLE results ADD COLUMN truncated INTEGER DEFAULT 0"],
    # Corroboration. Until now the FIRST source to produce a value owned it
    # and every later confirmation was thrown away, because extract() drops
    # anything already in `seen`. Measured on case a real case:
    # duolingo.com was found by sherlock, maigret AND whatsmyname, four more
    # domains by two tools each, and the report showed none of it. Every lead
    # in that case carried weight 45, so the score separated nothing.
    #
    # One row per (seed, source). The seed table keeps its single origin, so
    # the graph and the chain of custody are unchanged; this sits beside it
    # and answers a different question: who else saw this.
    ["""CREATE TABLE IF NOT EXISTS seed_sources (
            case_id  TEXT    NOT NULL,
            seed_key TEXT    NOT NULL,
            source   TEXT    NOT NULL,
            weight   INTEGER NOT NULL,
            seen_at  TEXT    NOT NULL,
            PRIMARY KEY (case_id, seed_key, source)
        )""",
     "CREATE INDEX IF NOT EXISTS ix_seed_sources ON seed_sources(case_id, seed_key)"],
    # A source that produced output and then died. Recorded separately from
    # `error` because the findings are real and are kept: what is false is
    # the impression that the source was exhausted. A tool that checked five
    # sites of five hundred and crashed reads, in a report, exactly like one
    # that checked all five hundred and found five.
    ["ALTER TABLE results ADD COLUMN incomplete TEXT"],
]

# A claim older than this is assumed dead and may be taken by another worker.
# Long enough to clear the slowest source (sherlock and maigret run minutes).
CLAIM_STALE_SECONDS = 15 * 60


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.root / "cases.db", timeout=30)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self._migrate()

    def reconcile(self, cid: str) -> dict:
        """
        Compare what is on disk against what the database knows.

        synchronous=NORMAL keeps every write committing on its own and stops
        fsyncing each one, which is safe against the worker dying and exposed
        only to the machine losing power. The raw captures ARE fsynced, so
        that narrow window can leave a capture on disk whose result row never
        landed: an orphan, and an orphan is the worst state a chain of
        custody can be in, because the evidence exists and nothing accounts
        for it.

        Choosing synchronous=FULL would close the window at 6.8x the cost of
        every write, to defend against an event rarer than the power cuts
        this lab has already had. Detecting it is better than paying for it
        continuously: the condition becomes a reported fact instead of a
        silent one.

        Returns the two directions of disagreement:
          orphans  capture on disk with no row pointing at it
          missing  row pointing at a capture that is not there
        """
        rows = self.db.execute(
            "SELECT raw_path, sha256 FROM results "
            "WHERE case_id=? AND raw_path IS NOT NULL", (cid,)).fetchall()
        known = {r["raw_path"] for r in rows}

        case_dir = self.case_dir(cid)
        raw_dir = case_dir / "raw"
        on_disk = set()
        if raw_dir.is_dir():
            on_disk = {str(p.relative_to(case_dir)).replace("\\", "/")
                       for p in raw_dir.iterdir() if p.is_file()}

        known_n = {k.replace("\\", "/") for k in known}
        return {
            "orphans": sorted(on_disk - known_n),
            "missing": sorted(known_n - on_disk),
            "checked": len(rows),
        }

    def close(self) -> None:
        """
        Checkpoint the WAL and close.

        Nothing used to close the connection at all. The process exiting does
        clean up, but it leaves the -wal file un-checkpointed: it keeps
        growing across runs, and a reader that opens the database without the
        matching -shm has to replay it. Closing on purpose keeps cases.db a
        file you can copy somewhere and read.
        """
        if getattr(self, "db", None) is None:
            return
        try:
            self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            self.db.commit()
        except sqlite3.Error:
            pass          # closing is best effort; never mask the real error
        finally:
            try:
                self.db.close()
            except sqlite3.Error:
                pass
            self.db = None

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _migrate(self) -> None:
        have = self.db.execute("PRAGMA user_version").fetchone()[0]
        for n, statements in enumerate(MIGRATIONS[have:], start=have + 1):
            for sql in statements:
                try:
                    self.db.execute(sql)
                except sqlite3.OperationalError as e:
                    # Only the pre-versioning overlap is tolerable here.
                    if "duplicate column name" not in str(e).lower():
                        raise
            # PRAGMA does not take a parameter placeholder.
            self.db.execute(f"PRAGMA user_version={n}")
            self.db.commit()

    # ----------------------------------------------------------- cases

    def new_case(self, label: str, max_depth: int = 1) -> str:
        # A short id: you are going to type this on a phone
        cid = f"c-{datetime.now(timezone.utc):%Y%m%d}-{secrets.token_hex(2)}"
        self.db.execute(
            "INSERT INTO cases(id,label,created_at,status,max_depth) VALUES(?,?,?,?,?)",
            (cid, label, _now(), PENDING, max_depth))
        self.db.commit()
        self.case_dir(cid).mkdir(parents=True, exist_ok=True)
        return cid

    def case_dir(self, cid: str) -> Path:
        return self.root / cid

    def get_case(self, cid: str) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone()

    def list_cases(self, limit: int = 20) -> list[sqlite3.Row]:
        return self.db.execute(
            "SELECT * FROM cases ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()

    def case_summaries(self, limit: int = 200) -> list[dict]:
        """
        The list for the screen, carrying what actually identifies a case.

        One query with aggregation inside SQLite, rather than one query per
        case: after twenty days of use the screen would open by firing
        hundreds of queries.

        The id (c-20260904-9419) tells you nothing, and the label is something
        you typed in a hurry, so it says "test". What identifies a case is WHAT
        YOU SEARCHED FOR, which is why the original seeds come along.
        """
        rows = self.db.execute("""
            SELECT c.id, c.label, c.created_at, c.status,
                   (SELECT COUNT(*) FROM results r WHERE r.case_id=c.id
                      AND r.status IN ('ok','manual'))            AS findings,
                   (SELECT COUNT(*) FROM seeds s WHERE s.case_id=c.id
                      AND s.state='pending')                      AS pending,
                   (SELECT COUNT(*) FROM seeds s WHERE s.case_id=c.id)
                                                                  AS seeds
              FROM cases c ORDER BY c.created_at DESC LIMIT ?""",
            (limit,)).fetchall()
        out = []
        for r in rows:
            orig = self.db.execute(
                "SELECT kind, value FROM seeds WHERE case_id=? AND origin IS NULL"
                " ORDER BY added_at LIMIT 4", (r["id"],)).fetchall()
            d = dict(r)
            d["started_from"] = [(o["kind"], o["value"]) for o in orig]
            out.append(d)
        return out

    def redo_case(self, cid: str) -> int:
        """
        Put a case back to its starting state so it can run again.

        This is for when the engine improves. The Steam chain was broken for
        days and reported success while it was; without a redo, every case run
        during that window would keep the wrong answer forever with no way to
        correct it.

        Deletes the results and the DISCOVERED seeds, and returns the ORIGINAL
        ones (the ones you typed) to the queue. The raw files stay on disk:
        they are the evidence of what the source answered at that moment, and
        a chain of custody cannot be rewritten because the code changed.
        """
        self.db.execute("DELETE FROM results WHERE case_id=?", (cid,))
        self.db.execute("DELETE FROM seeds WHERE case_id=? AND origin IS NOT NULL",
                        (cid,))
        cur = self.db.execute(
            "UPDATE seeds SET state=? WHERE case_id=?", (PENDING, cid))
        self.db.execute("UPDATE cases SET status=? WHERE id=?", (PENDING, cid))
        self.db.commit()
        return cur.rowcount

    def delete_case(self, cid: str) -> None:
        """Remove the case from the database. The raw files stay, on purpose."""
        for t in ("results", "seeds", "cases"):
            col = "id" if t == "cases" else "case_id"
            self.db.execute(f"DELETE FROM {t} WHERE {col}=?", (cid,))
        self.db.commit()

    def set_case_status(self, cid: str, status: str) -> None:
        self.db.execute("UPDATE cases SET status=? WHERE id=?", (status, cid))
        self.db.commit()

    # ----------------------------------------------------------- seeds

    def add_seed(self, cid: str, s: Seed, parent: str | None = None) -> bool:
        """False if it already existed. The primary key does the deduplication."""
        try:
            self.db.execute(
                "INSERT INTO seeds(case_id,key,kind,value,origin,depth,state,"
                "added_at,parent,confidence) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (cid, s.key, s.kind, s.value, s.origin, s.depth, PENDING,
                 _now(), parent, s.confidence))
            self.db.commit()
            return True
        except sqlite3.IntegrityError:
            return False

    def record_seed_source(self, cid: str, seed_key: str, source: str,
                           weight: int) -> None:
        """
        Note that `source` also produced this value.

        Called for the source that first yielded the seed AND for every later
        one whose finding was suppressed as a duplicate. The primary key makes
        it idempotent, which is the point: a case replayed, or a seed collected
        twice by two workers, must not inflate the count. Corroboration only
        means anything if it counts DISTINCT sources.
        """
        self.db.execute(
            "INSERT OR IGNORE INTO seed_sources(case_id,seed_key,source,"
            "weight,seen_at) VALUES(?,?,?,?,?)",
            (cid, seed_key, source, int(weight), _now()))
        self.db.commit()

    def seed_sources(self, cid: str) -> dict[str, list[dict]]:
        """{seed key: [{source, weight}, ...]} for the whole case."""
        out: dict[str, list[dict]] = {}
        for r in self.db.execute(
                "SELECT seed_key, source, weight FROM seed_sources "
                "WHERE case_id=? ORDER BY weight DESC, source", (cid,)):
            out.setdefault(r["seed_key"], []).append(
                {"source": r["source"], "weight": r["weight"]})
        return out

    def seen_keys(self, cid: str) -> set[str]:
        return {r["key"] for r in
                self.db.execute("SELECT key FROM seeds WHERE case_id=?", (cid,))}

    def next_pending(self, cid: str, worker: str | None = None) -> Seed | None:
        """
        Claim the next pending seed, atomically.

        The claim is one statement. Read-then-update left a window where two
        workers on the same case selected the same row and both marked it
        running: the seed got collected twice, every source ran twice against
        it, and the duplicate results looked like corroboration from
        independent captures when they were the same capture.

        ORDER BY also carries rowid. depth and added_at (one-second
        resolution) tie constantly inside a burst of derived seeds, and SQLite
        is free to break those ties differently on each run, so the same case
        replayed produced a different traversal order and a report that could
        not be diffed against the previous one.

        Requires SQLite 3.35 for RETURNING (March 2021).
        """
        worker = worker or f"{os.getpid()}@{socket.gethostname()}"
        r = self.db.execute(
            "UPDATE seeds SET state=?, claimed_by=?, claimed_at=? "
            "WHERE rowid = ("
            "  SELECT rowid FROM seeds WHERE case_id=? AND state=?"
            "  ORDER BY depth, added_at, rowid LIMIT 1) "
            "RETURNING *",
            (RUNNING, worker, _now(), cid, PENDING)).fetchone()
        self.db.commit()
        if not r:
            return None
        return Seed(kind=r["kind"], value=r["value"], origin=r["origin"],
                    depth=r["depth"], seen_at=r["added_at"],
                    confidence=r["confidence"] if r["confidence"] is not None else 100)

    def reset_running(self, cid: str, stale_seconds: int = CLAIM_STALE_SECONDS) -> int:
        """
        Return to the queue any seed whose claim went stale.

        A seed is left in `running` every time the process dies mid-flight:
        the phone connection drops, you press Ctrl+C, the box reboots. Since
        next_pending() only looks at `pending`, without this the seed is never
        picked up again and the case hangs forever with no error showing.

        stale_seconds <= 0 means "take everything back, whatever its age".
        That is what a resume wants: cli.py will not start a worker while a
        live pid exists, so a seed still running belongs to a dead one, and
        honouring its claim strands it while the case reports finished.

        A positive value only reclaims claims older than that, which is what
        a second worker sharing one database needs so it does not yank a seed
        out from under someone still collecting it.

        The zero case is handled by dropping the condition, NOT by comparing
        against `now`. Timestamps have one-second resolution, so `claimed_at <
        now` is false for anything claimed in the current second, and a
        reclaim-everything call quietly reclaimed nothing.
        """
        sql = ("UPDATE seeds SET state=?, claimed_by=NULL, claimed_at=NULL "
               "WHERE case_id=? AND state=?")
        args: list = [PENDING, cid, RUNNING]
        if stale_seconds > 0:
            cutoff = (datetime.now(timezone.utc)
                      - timedelta(seconds=stale_seconds)).isoformat(timespec="seconds")
            sql += " AND (claimed_at IS NULL OR claimed_at < ?)"
            args.append(cutoff)
        cur = self.db.execute(sql, args)
        self.db.commit()
        return cur.rowcount

    def mark_seed(self, cid: str, key: str, state: str) -> None:
        self.db.execute("UPDATE seeds SET state=? WHERE case_id=? AND key=?",
                        (state, cid, key))
        self.db.commit()

    # --------------------------------------------------------- results

    def save_result(self, cid: str, res: runner.Result) -> None:
        self.db.execute(
            "INSERT INTO results(case_id,source,seed_key,status,started_at,"
            "finished_at,raw_path,sha256,error,verified,dppa_dropped,data_json,"
            "provenance,truncated,incomplete)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (cid, res.source, res.seed_key, res.status, res.started_at,
             res.finished_at, res.raw_path, res.sha256, res.error,
             int(res.verified_endpoint),
             json.dumps(res.dppa_dropped) if res.dppa_dropped else None,
             json.dumps(res.data, ensure_ascii=False, default=str)[:200_000]
             if res.data is not None else None,
             res.provenance, int(res.truncated), res.incomplete))
        self.db.commit()

    def results(self, cid: str) -> list[sqlite3.Row]:
        return self.db.execute(
            "SELECT * FROM results WHERE case_id=? ORDER BY id", (cid,)).fetchall()

    # ----------------------------------------------------------- state

    def progress(self, cid: str) -> dict:
        rows = self.db.execute(
            "SELECT state, COUNT(*) n FROM seeds WHERE case_id=? GROUP BY state",
            (cid,)).fetchall()
        p = {r["state"]: r["n"] for r in rows}
        p["total"] = sum(p.values())
        p["results"] = self.db.execute(
            "SELECT COUNT(*) n FROM results WHERE case_id=?", (cid,)).fetchone()["n"]
        return p


# ================================================================ worker


# What kind of reasoning produced a derived seed. The message used to be a
# fixed "a handle also counts as a username" for every derivation, which was
# simply false two times out of three: a domain pulled out of an email address
# is not a handle. A log line that misdescribes what happened is worse than no
# log line, because you trust it.
_WHY_DERIVED = {
    EMAIL: "from the email address",
    URL: "handle found in the profile URL",
}
_WHY_HANDLE = "a platform handle is also a username"


def work_case(store: Store, cid: str, env: dict, on_event=None,
              reclaim_stale: int = 0) -> dict:
    """
    Drain the case queue until no pending seed is left.

    This runs on the box. If your connection drops, it carries on. `on_event`
    is only for the live log while you happen to be watching.

    `reclaim_stale` is 0 on purpose: take back EVERY seed left in `running`,
    however recently it was claimed.

    cli.py refuses to start a worker while _alive() finds a live pid for the
    case, so by the time this function runs, any seed still marked running
    belongs to a worker that is provably dead. Honouring its claim would
    strand that seed: the queue would drain around it, set_case_status(DONE)
    would fire, and the case would report finished with a lead never
    collected. Silently, which is the worst version.

    That is exactly what a 15-minute default did here. Reconnect inside the
    window, which is the normal case, and the in-flight seed was skipped.

    Raise it only for a caller that genuinely shares one database with
    another live worker, where a claim may belong to someone still working.
    """
    case = store.get_case(cid)
    if not case:
        raise ValueError(f"unknown case: {cid}")
    max_depth = case["max_depth"]
    cdir = store.case_dir(cid)
    store.set_case_status(cid, RUNNING)

    def emit(msg):
        if on_event:
            on_event(msg)

    stuck = store.reset_running(cid, stale_seconds=reclaim_stale)
    if stuck:
        emit(f"resuming {stuck} seed(s) left hanging")

    # Sources that lost their authentication partway through the case.
    # Instaloader with a banned account starts answering "not found" for
    # EVERYTHING: without this it runs against every remaining seed, spends a
    # minute on each, and fills the report with emptiness that looks like an
    # answer. Once a source says its login died, it leaves the case.
    no_auth: set[str] = set()

    # Read the seen set ONCE and keep it current in memory.
    #
    # This used to be re-read from SQLite on every iteration, which is a full
    # scan of the case's seeds per seed: quadratic. A 5k-seed case spends
    # millions of row reads rebuilding a set that changed by one or two
    # entries. add_seed() still returns False on a duplicate primary key, so
    # the database remains the authority on uniqueness and this set is only
    # a filter in front of it; a stale entry here can never create a dupe.
    seen = store.seen_keys(cid)

    while True:
        seed = store.next_pending(cid)
        if seed is None:
            break

        # ------------------------------------------------- weight cut
        if (seed.depth >= DEPTH_WITH_CUT
                and seed.confidence < DEEP_THRESHOLD):
            store.mark_seed(cid, seed.key, NOTED)
            emit(f"{seed} -> noted only (weight {seed.confidence}, "
                 f"below {DEEP_THRESHOLD} at depth {seed.depth})")
            continue

        # Before running any source: open the fronts that come from the shape
        # of the lead alone. A platform handle also enters as a username,
        # otherwise a TikTok @ never reaches sherlock.
        for new in chain.derived_seeds(seed, seen, max_depth):
            if store.add_seed(cid, new, parent=seed.key):
                seen.add(new.key)
                why = _WHY_DERIVED.get(seed.kind, _WHY_HANDLE)
                emit(f"      + {new}  ({why})")

        srcs = sources.applicable(seed.kind, seed.value)
        if not srcs:
            store.mark_seed(cid, seed.key, DONE)
            continue

        emit(f"{seed} -> {len(srcs)} source(s)")
        failed = False

        for src in srcs:
            if src.name in no_auth:
                now = _now()
                store.save_result(cid, runner.Result(
                    source=src.name, seed_key=seed.key, status="skipped",
                    started_at=now, finished_at=now,
                    verified_endpoint=src.verified,
                    error="source disabled for this case: it lost its login "
                          "or its key earlier on",
                    note=src.note))
                emit(f"   {src.name}: skipped, auth died earlier")
                continue

            missing = sources.missing_file(src)
            if missing:
                now = _now()
                store.save_result(cid, runner.Result(
                    source=src.name, seed_key=seed.key, status="skipped",
                    started_at=now, finished_at=now,
                    verified_endpoint=src.verified,
                    error=f"credential file missing: {missing}",
                    note=src.note))
                emit(f"   {src.name}: skipped, no credential at {missing}")
                continue

            if src.needs_key and not env.get(src.needs_key):
                # WRITE the skip, do not merely print it. `emit` goes to
                # whatever screen happens to be attached; whoever reconnects
                # later, or only reads the report, sees nothing and concludes
                # "the tool found nothing" when in fact it never ran. A skipped
                # source has to appear in the report.
                now = _now()
                store.save_result(cid, runner.Result(
                    source=src.name, seed_key=seed.key, status="skipped",
                    started_at=now, finished_at=now,
                    verified_endpoint=src.verified,
                    error=f"missing environment variable {src.needs_key}",
                    note=src.note))
                emit(f"   {src.name}: skipped, missing {src.needs_key}")
                continue

            res = runner.run(src, seed, cdir, env)
            store.save_result(cid, res)
            # The unverified marker only makes sense on an HTTP source. A dork
            # pack calls nothing, and a command line tool has no endpoint of
            # mine to check: the address sherlock queries is sherlock's
            # business. Stamping both as "unverified" dilutes the warning,
            # which exists for exactly one thing: an endpoint I wrote from
            # memory.
            mark = ("" if (res.verified_endpoint or src.kind != sources.HTTP)
                    else "  [unverified endpoint]")
            emit(f"   {src.name}: {res.status}{mark}"
                 + (f"  {res.error}" if res.error else ""))

            if getattr(res, "auth_lost", False):
                no_auth.add(src.name)
                emit(f"   {src.name}: DISABLED for the rest of this case. "
                     f"Everything it returns from here on would look like "
                     f"'not found' and would not be.")
            if res.status == "error":
                failed = True
                continue

            # Values this source produced that were already known. They are
            # not new leads and they are not nothing: they are the only
            # corroboration a passive engine ever gets, and the report ranks
            # on them.
            confirmations: list[tuple[str, str, int]] = []
            for new in chain.extract(res, src, seed, seen, max_depth,
                                     confirmations=confirmations):
                if store.add_seed(cid, new, parent=seed.key):
                    seen.add(new.key)
                    store.record_seed_source(cid, new.key, src.name,
                                             new.confidence)
                    emit(f"      + {new}  (from {new.origin})")
            for key_, source_, weight_ in confirmations:
                store.record_seed_source(cid, key_, source_, weight_)
            if confirmations:
                distinct = len({k for k, _, _ in confirmations})
                emit(f"      = {distinct} lead(s) already known, confirmed "
                     f"again by {src.name}")

        store.mark_seed(cid, seed.key, ERROR if failed else DONE)

    store.set_case_status(cid, DONE)
    return store.progress(cid)
