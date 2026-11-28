"""
A tool that stopped early must not read as a tool that finished.

Both defects here came out of one real case, and neither was visible in the
report that announced success.

A handle that genuinely ends in three dots was the trigger. The investigator
typed it on purpose; the tools honoured it; the engine did not.

  1. sherlock built the hostname "<handle>....<site>", whose empty DNS label
     urllib3 rejects with LocationParseError. sherlock does not catch it, so
     it died partway through its site list after printing five hits. The
     result was stored as `ok`. Nothing anywhere said that the remaining
     several hundred sites were never checked.

  2. The generic extractor ran `url.rstrip(".,;)")` on every URL it found,
     which turned the correctly reported

         https://<platform>/<handle>...

     into a URL for a DIFFERENT handle, one without the dots, which is a
     different account and possibly a different person. The report then
     showed a profile nobody had looked at, and the raw capture next to it
     said something else.

The second is the worse of the two: the first withholds information, the
second invents it.
"""
import tempfile
import unittest
from pathlib import Path

import _bootstrap  # noqa: F401
import chain
import runner
from seeds import Seed
from sources import CLI, Source

REAL_CRASH = (
    "Traceback (most recent call last):\n"
    '  File "/opt/venv/bin/sherlock", line 6, in <module>\n'
    "    sys.exit(main())\n"
    "urllib3.exceptions.LocationParseError: Failed to parse: "
    "'builderman....empretienda.com.ar', label empty or too long\n"
)


def _src(code: str, name: str) -> Source:
    return Source(name, name, ("username",), CLI, "high",
                  command=f'python3 -c "{code}"', timeout=20)


def _run(code: str, name: str) -> runner.Result:
    seed = Seed.make("username", "builderman")
    return runner.run(_src(code, name), seed, Path(tempfile.mkdtemp()), {})


class CrashDetector(unittest.TestCase):
    def test_a_python_traceback_reads_as_a_crash(self):
        self.assertTrue(runner._crashed(REAL_CRASH))

    def test_ordinary_output_does_not(self):
        self.assertFalse(runner._crashed(
            "[+] Chess: https://www.chess.com/member/builderman"))

    def test_empty_output_does_not(self):
        self.assertFalse(runner._crashed(""))

    def test_a_network_error_alone_is_not_a_crash(self):
        """
        The two detectors answer different questions and must not collapse
        into each other: a resolver failure means the tool could not reach
        anything, a traceback means it stopped running.
        """
        self.assertFalse(runner._crashed(
            "ERROR: Failed to resolve 'api.github.com'"))


class Caught(unittest.TestCase):
    def test_a_tool_that_printed_findings_then_died_is_flagged(self):
        res = _run("import sys; "
                   "print('[+] Chess: https://www.chess.com/member/x'); "
                   "sys.stderr.write('Traceback (most recent call last):\\n"
                   "urllib3.exceptions.LocationParseError: bad label\\n'); "
                   "sys.exit(1)", "sherlock")
        self.assertIsNotNone(res.incomplete,
                             "a crashed run was recorded as a clean one")
        self.assertIn("PARTIAL", res.incomplete)

    def test_its_findings_are_kept(self):
        """
        The leads above the crash are real. Marking the result an error would
        discard them, because extract() refuses any status that is not ok,
        and would trade a silent omission for a louder one.
        """
        res = _run("import sys; "
                   "print('[+] Chess: https://www.chess.com/member/x'); "
                   "sys.stderr.write('Traceback (most recent call last):\\n'); "
                   "sys.exit(1)", "sherlock")
        self.assertEqual("ok", res.status)
        new = chain.extract(res, _src("pass", "sherlock"),
                            Seed.make("username", "builderman"),
                            set(), max_depth=2)
        self.assertTrue(new, "the findings before the crash were thrown away")


class NotCaught(unittest.TestCase):
    """Each of these would be a false alarm, and a false alarm is noise."""

    def test_a_clean_run_is_not_flagged(self):
        res = _run("print('[+] Chess: https://www.chess.com/member/x')",
                   "sherlock")
        self.assertIsNone(res.incomplete)

    def test_whois_exiting_one_on_nxdomain_is_not_a_crash(self):
        """
        Measured: `whois` on a domain that does not exist exits 1 and prints
        2255 bytes of a correct answer. Keying on the exit code alone would
        mark every NXDOMAIN as a broken source, which is the same mistake as
        before with the sign flipped.
        """
        res = _run("import sys; print('No match for NAOEXISTE-XYZ.COM'); "
                   "sys.exit(1)", "whois_domain")
        self.assertIsNone(res.incomplete)
        self.assertNotEqual("error", res.status)

    def test_a_crash_with_no_output_stays_an_error(self):
        """
        Nothing was established, so the existing rule owns this one: it is an
        error, not a partial success.
        """
        res = _run("import sys; "
                   "sys.stderr.write('Traceback (most recent call last):\\n'); "
                   "sys.exit(1)", "sherlock")
        self.assertEqual("error", res.status)


class UrlTrimming(unittest.TestCase):
    def test_a_handle_ending_in_dots_survives(self):
        """
        The real regression. The tool reported this URL correctly and the
        engine rewrote it into somebody else's.
        """
        self.assertEqual(
            "https://www.bandcamp.com/builderman...",
            chain._trim_url("https://www.bandcamp.com/builderman..."))

    def test_a_sentence_period_is_still_removed(self):
        """Why the rstrip was there. That reason is still valid."""
        self.assertEqual("https://example.com/x",
                         chain._trim_url("https://example.com/x."))

    def test_brackets_and_separators_still_go(self):
        for raw in ("https://example.com/x)", "https://example.com/x,",
                    "https://example.com/x;", "https://example.com/x]"):
            with self.subTest(raw=raw):
                self.assertEqual("https://example.com/x", chain._trim_url(raw))

    def test_the_extractor_keeps_the_dots_end_to_end(self):
        """
        Not just the helper: the path the real case went through.
        """
        out = chain._generic(
            "[+] Bandcamp: https://www.bandcamp.com/builderman...")
        self.assertIn(("url", "https://www.bandcamp.com/builderman..."), out)

    def test_two_handles_differing_only_by_dots_stay_different_leads(self):
        """
        The consequence that matters. These are different accounts, and the
        old trimming collapsed one into the other silently.
        """
        a = Seed.make("url", "https://www.bandcamp.com/builderman...")
        b = Seed.make("url", "https://www.bandcamp.com/builderman")
        self.assertNotEqual(a.key, b.key)


if __name__ == "__main__":
    unittest.main()
