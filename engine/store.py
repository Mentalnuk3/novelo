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
import secrets
import sqlite3
from datetime import datetime, timezone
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


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.root / "cases.db", timeout=30)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        # The `parent` column arrived later. An older database does not have
        # it, and without it the report's graph would have to guess who
        # produced whom from the source name and the depth, which goes wrong
        # the moment the same source runs on two seeds at the same level.
        # ALTER fails when the column already exists: that is the idempotent
        # way to migrate in SQLite.
        try:
            self.db.execute("ALTER TABLE seeds ADD COLUMN parent TEXT")
            self.db.commit()
        except sqlite3.OperationalError:
            pass
        # `confidence` arrived later too. The DEFAULT 100 is what keeps old
        # cases working: a seed with no stored weight reads back as 100 and
        # behaves exactly as it always did, instead of reading NULL, becoming
        # 0, and getting cut by the depth threshold for no reason.
        try:
            self.db.execute(
                "ALTER TABLE seeds ADD COLUMN confidence INTEGER DEFAULT 100")
            self.db.commit()
        except sqlite3.OperationalError:
            pass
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

    def seen_keys(self, cid: str) -> set[str]:
        return {r["key"] for r in
                self.db.execute("SELECT key FROM seeds WHERE case_id=?", (cid,))}

    def next_pending(self, cid: str) -> Seed | None:
        r = self.db.execute(
            "SELECT * FROM seeds WHERE case_id=? AND state=? "
            "ORDER BY depth, added_at LIMIT 1",
            (cid, PENDING)).fetchone()
        if not r:
            return None
        self.db.execute("UPDATE seeds SET state=? WHERE case_id=? AND key=?",
                        (RUNNING, cid, r["key"]))
        self.db.commit()
        return Seed(kind=r["kind"], value=r["value"], origin=r["origin"],
                    depth=r["depth"], seen_at=r["added_at"],
                    confidence=r["confidence"] if r["confidence"] is not None else 100)

    def reset_running(self, cid: str) -> int:
        """
        Return to the queue any seed left stuck in `running`.

        This happens every time the process dies mid-flight: the phone
        connection drops, you press Ctrl+C, the box reboots. Since
        next_pending() only looks at `pending`, without this the seed is never
        picked up again and the case hangs forever with no error showing
        anywhere.
        """
        cur = self.db.execute(
            "UPDATE seeds SET state=? WHERE case_id=? AND state=?",
            (PENDING, cid, RUNNING))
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
            "finished_at,raw_path,sha256,error,verified,dppa_dropped,data_json)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (cid, res.source, res.seed_key, res.status, res.started_at,
             res.finished_at, res.raw_path, res.sha256, res.error,
             int(res.verified_endpoint),
             json.dumps(res.dppa_dropped) if res.dppa_dropped else None,
             json.dumps(res.data, ensure_ascii=False, default=str)[:200_000]
             if res.data is not None else None))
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


def work_case(store: Store, cid: str, env: dict, on_event=None) -> dict:
    """
    Drain the case queue until no pending seed is left.

    This runs on the box. If your connection drops, it carries on. `on_event`
    is only for the live log while you happen to be watching.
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

    stuck = store.reset_running(cid)
    if stuck:
        emit(f"resuming {stuck} seed(s) left hanging")

    # Sources that lost their authentication partway through the case.
    # Instaloader with a banned account starts answering "not found" for
    # EVERYTHING: without this it runs against every remaining seed, spends a
    # minute on each, and fills the report with emptiness that looks like an
    # answer. Once a source says its login died, it leaves the case.
    no_auth: set[str] = set()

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

        seen = store.seen_keys(cid)
        # Before running any source: open the fronts that come from the shape
        # of the lead alone. A platform handle also enters as a username,
        # otherwise a TikTok @ never reaches sherlock.
        for new in chain.derived_seeds(seed, seen, max_depth):
            if store.add_seed(cid, new, parent=seed.key):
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

            for new in chain.extract(res, src, seed, seen, max_depth):
                if store.add_seed(cid, new, parent=seed.key):
                    emit(f"      + {new}  (from {new.origin})")

        store.mark_seed(cid, seed.key, ERROR if failed else DONE)

    store.set_case_status(cid, DONE)
    return store.progress(cid)
