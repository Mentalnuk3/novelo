"""
The command-line execution path, exercised against real subprocesses.

This path was rewritten twice and nothing covered it. The first version let
a timeout leave grandchildren running; the second claimed a memory ceiling
it did not have, because communicate() buffers both streams in full before
anything can trim them.

The tool here is python3 itself, so these run anywhere without installing an
OSINT tool to test the runner.
"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

import _bootstrap  # noqa: F401
import runner
from seeds import Seed
from sources import CLI, Source

POSIX = os.name == "posix"


def _src(code: str, name: str = "t", timeout: int | None = None) -> Source:
    """A CLI source whose 'tool' is python3 running a one-liner."""
    return Source(name, name, ("username",), CLI, "high",
                  command=f'python3 -c "{code}"', timeout=timeout)


class Capture(unittest.TestCase):
    def setUp(self):
        self.seed = Seed.make("username", "builderman")
        self.dir = Path(tempfile.mkdtemp())

    def test_stdout_comes_back_as_bytes(self):
        out, err, rc = runner._run_cli(
            _src("print('hello')"), self.seed, self.dir)
        self.assertIsInstance(out, bytes)
        self.assertIn(b"hello", out)
        self.assertIsNone(err)

    def test_stderr_is_labelled_and_kept(self):
        out, _, _rc = runner._run_cli(
            _src("import sys; sys.stderr.write('boom')"), self.seed, self.dir)
        self.assertIn(b"--- stderr ---", out)
        self.assertIn(b"boom", out)

    def test_invalid_utf8_survives_to_the_hash(self):
        """
        The CLI path feeds _write_raw, which hashes what it is given. A tool
        emitting a byte that is not valid UTF-8 must not have it rewritten on
        the way through.
        """
        out, _, _rc = runner._run_cli(
            _src("import sys; sys.stdout.buffer.write(b'a\\\\xffb')"),
            self.seed, self.dir)
        self.assertIn(b"\xff", out)

    def test_a_missing_tool_is_an_error_not_a_crash(self):
        out, err, rc = runner._run_cli(
            _src("x", name="nope").__class__(
                "nope", "nope", ("username",), CLI, "high",
                command="definitely-not-a-real-binary --go"),
            self.seed, self.dir)
        self.assertEqual(out, b"")
        self.assertIsNotNone(err)
        self.assertIn("tool missing", err)


class Ceilings(unittest.TestCase):
    def setUp(self):
        self.seed = Seed.make("username", "builderman")
        self.dir = Path(tempfile.mkdtemp())

    def test_a_flood_of_output_is_cut_at_the_ceiling(self):
        """
        Bounded, and bounded without holding the whole thing first. The
        previous version trimmed after communicate() had already buffered
        everything, so the peak was whatever the tool felt like printing.
        """
        big = runner.MAX_PAYLOAD + (2 * 1024 * 1024)
        out, _, _rc = runner._run_cli(
            _src(f"import sys; sys.stdout.write('x' * {big})"),
            self.seed, self.dir)
        self.assertLessEqual(
            len(out), runner.MAX_PAYLOAD + 256,
            "payload exceeded the ceiling")
        self.assertIn(b"truncated by engine", out)

    def test_a_flood_of_stderr_is_cut_too(self):
        out, _, _rc = runner._run_cli(
            _src(f"import sys; sys.stderr.write('e' * {runner.MAX_STDERR * 3})"),
            self.seed, self.dir)
        self.assertLessEqual(len(out), runner.MAX_PAYLOAD + runner.MAX_STDERR + 256)


class Timeout(unittest.TestCase):
    def setUp(self):
        self.seed = Seed.make("username", "builderman")
        self.dir = Path(tempfile.mkdtemp())

    def test_a_hung_tool_is_killed_and_reported(self):
        started = time.monotonic()
        out, err, rc = runner._run_cli(
            _src("import time; time.sleep(60)", timeout=2),
            self.seed, self.dir)
        elapsed = time.monotonic() - started
        self.assertIsNotNone(err)
        self.assertIn("exceeded", err)
        self.assertLess(elapsed, 30, "the kill path took too long")

    def test_the_per_source_timeout_is_what_applies(self):
        """
        Not the global ceiling. whois used to be allowed the same ten minutes
        as maigret, so one hung lookup cost the case ten minutes of wall
        clock for a query that answers in under a second.
        """
        started = time.monotonic()
        runner._run_cli(_src("import time; time.sleep(60)", timeout=2),
                        self.seed, self.dir)
        self.assertLess(time.monotonic() - started, runner.TIMEOUT_CLI)

    @unittest.skipUnless(POSIX, "process groups are a POSIX concept")
    def test_the_whole_process_group_dies_not_just_the_parent(self):
        """
        subprocess timeouts kill the process they spawned and nothing else.
        amass and subfinder fan out into children that outlive it, keep
        hammering upstream APIs and keep holding CPU, and after a few
        timeouts the box is saturated by orphans nothing is waiting on.
        """
        marker = Path(tempfile.mkdtemp()) / "child-still-alive"
        code = (
            "import subprocess,sys,time; "
            f"subprocess.Popen([sys.executable,'-c',"
            f"\\\"import time,pathlib;time.sleep(8);"
            f"pathlib.Path(r'{marker}').write_text('x')\\\"]); "
            "time.sleep(60)")
        runner._run_cli(_src(code, timeout=2), self.seed, self.dir)
        time.sleep(10)
        self.assertFalse(
            marker.exists(),
            "a grandchild outlived the timeout and finished its work")


if __name__ == "__main__":
    unittest.main()
