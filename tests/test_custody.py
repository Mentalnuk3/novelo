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
        The filename is built from the seed value, which comes from collected
        data. A value containing path separators must not write outside raw/.
        """
        nasty = Seed.make("username", "a" * 3)
        object.__setattr__(nasty, "value", "../../etc/passwd")
        rel, _ = runner._write_raw(self.dir, "src", nasty, b"x")
        written = (self.dir / rel).resolve()
        self.assertTrue(
            str(written).startswith(str((self.dir / "raw").resolve())),
            f"escaped the raw directory: {written}")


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
