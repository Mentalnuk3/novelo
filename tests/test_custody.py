"""
Chain of custody: the raw capture and its hash.

This file exists because the engine's central claim is that a finding can be
audited back to the bytes it came from. Every test here pins a property that
claim depends on, and each one of them was broken at some point.
"""
import hashlib
import tempfile
import unittest
from pathlib import Path

import _bootstrap  # noqa: F401  (sets sys.path)
import runner
from seeds import Seed


class WriteRaw(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.seed = Seed.make("username", "builderman")

    def test_hash_covers_the_bytes_received(self):
        """
        The digest must be of the wire bytes, not of a decoded-and-re-encoded
        copy of them.

        The original implementation took an already-decoded str and did
        blob.encode("utf-8", "replace"). Any byte that is not valid UTF-8
        became U+FFFD before hashing, so the recorded digest described a
        rewrite of the response. A hash that does not match what the endpoint
        sent proves nothing the moment somebody disputes the capture.
        """
        wire = b'{"ok":true,"name":"jos\xff","n":1}'   # 0xff: invalid UTF-8

        rel, digest = runner._write_raw(self.dir, "src", self.seed, wire)

        self.assertEqual((self.dir / rel).read_bytes(), wire,
                         "stored file differs from what was handed in")
        self.assertEqual(digest, hashlib.sha256(wire).hexdigest(),
                         "digest does not cover the wire bytes")

        # And prove the old behaviour really would have differed, so this test
        # cannot quietly start passing against a reintroduced bug.
        rewritten = wire.decode("utf-8", "replace").encode("utf-8", "replace")
        self.assertNotEqual(hashlib.sha256(rewritten).hexdigest(), digest)

    def test_two_captures_in_the_same_second_do_not_collide(self):
        """
        The timestamp has one-second resolution. Re-running a source against
        the same seed inside one second used to overwrite the first capture
        while its database row kept pointing at the path with the old hash.
        """
        a_bytes = b'{"run":1}'
        b_bytes = b'{"run":2}'

        rel_a, dig_a = runner._write_raw(self.dir, "src", self.seed, a_bytes)
        rel_b, dig_b = runner._write_raw(self.dir, "src", self.seed, b_bytes)

        self.assertNotEqual(rel_a, rel_b, "second capture overwrote the first")
        self.assertEqual((self.dir / rel_a).read_bytes(), a_bytes)
        self.assertEqual((self.dir / rel_b).read_bytes(), b_bytes)
        self.assertIn(dig_a[:8], rel_a, "digest is not in the filename")
        self.assertIn(dig_b[:8], rel_b)

    def test_identical_payloads_are_distinguished_by_content_not_luck(self):
        """Same bytes twice: same digest, and the file is still readable."""
        payload = b'{"same":true}'
        rel_a, dig_a = runner._write_raw(self.dir, "src", self.seed, payload)
        rel_b, dig_b = runner._write_raw(self.dir, "src", self.seed, payload)
        self.assertEqual(dig_a, dig_b)
        self.assertEqual((self.dir / rel_a).read_bytes(), payload)
        self.assertEqual((self.dir / rel_b).read_bytes(), payload)

    def test_empty_payload_is_hashed_not_skipped(self):
        """
        An endpoint that answers with nothing is a finding ("semantic
        emptiness" is a first-class result here), so it still gets a file and
        a digest rather than a null.
        """
        rel, digest = runner._write_raw(self.dir, "src", self.seed, b"")
        self.assertEqual((self.dir / rel).read_bytes(), b"")
        self.assertEqual(digest, hashlib.sha256(b"").hexdigest())

    def test_seed_value_cannot_escape_the_raw_directory(self):
        """
        Regression guard, not a fix. The sanitiser already replaced anything
        outside [A-Za-z0-9-_.] before this work started, so this passed
        against the old code too.

        It is pinned because the filename is built from a seed value, and a
        seed value is data collected from somewhere else. Loosening that
        character class later, to keep the @ in a handle for instance, is a
        plausible and reasonable-sounding change that reopens it.
        """
        base = (self.dir / "raw").resolve()
        for hostile in ("../../etc/passwd",
                        "..\..\windows\system32\drivers\etc\hosts",
                        "/etc/shadow",
                        "....//....//etc/passwd",
                        "a/../../b"):
            with self.subTest(value=hostile):
                nasty = Seed.make("username", "placeholder")
                object.__setattr__(nasty, "value", hostile)
                rel, _ = runner._write_raw(self.dir, "src", nasty, b"x")
                written = (self.dir / rel).resolve()
                self.assertTrue(
                    str(written).startswith(str(base)),
                    f"{hostile!r} escaped raw/: {written}")


class Provenance(unittest.TestCase):
    """
    The digest is only evidence when the reader knows what it covers. Three
    different things get written as "raw" and only one of them is the wire.
    """

    def test_result_defaults_to_wire(self):
        r = runner.Result(source="s", seed_key="k", status="ok",
                          started_at="t", finished_at="t",
                          verified_endpoint=True)
        self.assertEqual(r.provenance, "wire")
        self.assertFalse(r.truncated)

    def test_provenance_survives_to_dict(self):
        r = runner.Result(source="s", seed_key="k", status="ok",
                          started_at="t", finished_at="t",
                          verified_endpoint=True, provenance="filtered")
        self.assertEqual(r.to_dict()["provenance"], "filtered")


if __name__ == "__main__":
    unittest.main()


class ProvenanceSurvivesStorage(unittest.TestCase):
    """
    The gap this class exists to close.

    `provenance` and `truncated` were computed on Result and never written to
    the database, so they vanished between the collection and the only place
    anyone reads: the report. The custody table went on telling the reader to
    "verify with sha256sum" for dork packs this engine generated itself and
    for payloads the DPPA guard deliberately rewrote.

    Testing Result.to_dict() did not catch it, because asdict() round-trips
    the object in memory and never touches SQLite.
    """

    def setUp(self):
        import tempfile as _tf
        from pathlib import Path as _P
        import store as _store
        self.store_mod = _store
        self.s = _store.Store(_P(_tf.mkdtemp()))
        self.cid = self.s.new_case("provenance", max_depth=1)

    def _save(self, **kw):
        base = dict(source="src", seed_key="username:x", status="ok",
                    started_at="2026-01-01T00:00:00+00:00",
                    finished_at="2026-01-01T00:00:01+00:00",
                    verified_endpoint=True, raw_path="raw/x.bin",
                    sha256="deadbeef")
        base.update(kw)
        self.s.save_result(self.cid, runner.Result(**base))

    def test_the_column_exists(self):
        cols = {r[1] for r in self.s.db.execute("PRAGMA table_info(results)")}
        self.assertIn("provenance", cols)
        self.assertIn("truncated", cols)

    def test_filtered_is_still_filtered_when_read_back(self):
        self._save(provenance="filtered", dppa_dropped=["owner_name"])
        row = self.s.results(self.cid)[0]
        self.assertEqual(row["provenance"], "filtered")

    def test_generated_is_still_generated_when_read_back(self):
        self._save(provenance="generated", status="manual")
        self.assertEqual(self.s.results(self.cid)[0]["provenance"], "generated")

    def test_truncation_survives(self):
        self._save(truncated=True)
        self.assertTrue(self.s.results(self.cid)[0]["truncated"])

    def test_the_report_tells_the_reader_what_the_hash_covers(self):
        """
        A hash presented without its provenance invites verification against
        an endpoint that, for two of the four kinds, was never contacted.
        """
        import report
        self._save(provenance="filtered")
        self._save(provenance="generated", seed_key="username:y")
        txt = report.render_txt(self.s, self.cid)
        self.assertIn("filtered", txt)
        self.assertIn("generated", txt)
        self.assertIn("provenance", txt.lower())


class Reconciliation(unittest.TestCase):
    """
    synchronous=NORMAL trades an fsync per row for 6.8x throughput and keeps
    per-row commits, so a dead worker loses nothing. A power cut can still
    lose the last rows while their captures, which ARE fsynced, survive on
    disk. That leaves evidence nothing accounts for.

    Paying synchronous=FULL on every write to defend against that would be
    buying insurance against the rarer event with the commoner cost.
    Detecting it turns a silent condition into a reported one.
    """

    def setUp(self):
        import tempfile as _tf
        from pathlib import Path as _P
        import store as _store
        self.s = _store.Store(_P(_tf.mkdtemp()))
        self.cid = self.s.new_case("reconcile", max_depth=1)
        self.seed = Seed.make("username", "builderman")

    def test_a_clean_case_reconciles(self):
        rel, digest = runner._write_raw(
            self.s.case_dir(self.cid), "src", self.seed, b"{}")
        self.s.save_result(self.cid, runner.Result(
            source="src", seed_key=self.seed.key, status="ok",
            started_at="t", finished_at="t", verified_endpoint=True,
            raw_path=rel, sha256=digest))
        out = self.s.reconcile(self.cid)
        self.assertEqual(out["orphans"], [])
        self.assertEqual(out["missing"], [])

    def test_a_capture_with_no_row_is_reported_as_an_orphan(self):
        """The power-cut shape: the file was fsynced, the row was not."""
        rel, _ = runner._write_raw(
            self.s.case_dir(self.cid), "src", self.seed, b"{}")
        out = self.s.reconcile(self.cid)
        self.assertEqual(len(out["orphans"]), 1)
        self.assertIn(rel.replace(chr(92), "/"), out["orphans"][0])

    def test_a_row_pointing_at_nothing_is_reported_too(self):
        """Evidence deleted or moved out from under a finished case."""
        self.s.save_result(self.cid, runner.Result(
            source="src", seed_key=self.seed.key, status="ok",
            started_at="t", finished_at="t", verified_endpoint=True,
            raw_path="raw/gone.bin", sha256="deadbeef"))
        out = self.s.reconcile(self.cid)
        self.assertEqual(out["missing"], ["raw/gone.bin"])
