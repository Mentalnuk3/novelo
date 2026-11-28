"""
"Found nothing" and "never ran" must not produce the same row.

A real case, c-20261128-6ce2, is the reason this file exists. A VPN kill switch
had closed the VM's network to everything but port 22, so sherlock could not
fetch its own site list and checked zero sites. The engine recorded it as:

    Collections : 1  (0 with errors)
      28/11/2026 05:49 UTC  sherlock
          sha256 : b3645a2750c778f43888ff6a2e2a0a01a370ce8d43a7060a2508c29139d77934

A clean report, with a hash certifying 877 bytes of resolver failure. Worse,
the URL inside the error text was mined for leads and presented under
"DISCOVERED BY THE ENGINE / Nothing below was typed by the investigator".

The guards here come in pairs, because each fix has a way of going too far:
every test that proves a failure is now caught is followed by one proving that
a legitimate "found nothing" is still not a failure.
"""
import tempfile
import unittest
from pathlib import Path

import _bootstrap  # noqa: F401
import chain
import runner
from seeds import Seed
from sources import CLI, Source

FIXTURES = Path(__file__).parent / "fixtures"


def _fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def _src(code: str, name: str, timeout: int | None = 20) -> Source:
    """A CLI source whose 'tool' is python3 printing a canned output."""
    return Source(name, name, ("username",), CLI, "high",
                  command=f'python3 -c "{code}"', timeout=timeout)


def _run(code: str, name: str) -> runner.Result:
    seed = Seed.make("username", "builderman")
    return runner.run(_src(code, name), seed, Path(tempfile.mkdtemp()), {})


class Detector(unittest.TestCase):
    """The two predicates, against the bytes the real case produced."""

    def test_the_real_capture_reads_as_a_network_failure(self):
        self.assertTrue(runner._net_broken(_fixture("sherlock__net_broken.txt")))

    def test_a_healthy_run_does_not(self):
        self.assertFalse(runner._net_broken(_fixture("sherlock__found.txt")))

    def test_the_real_capture_establishes_nothing(self):
        self.assertTrue(
            runner.EMPTY["sherlock"](_fixture("sherlock__net_broken.txt")))

    def test_a_healthy_run_establishes_something(self):
        self.assertFalse(
            runner.EMPTY["sherlock"](_fixture("sherlock__found.txt")))

    def test_an_update_notice_alone_is_not_a_finding(self):
        """
        sherlock prints a banner and an update URL before it checks anything.
        Text came back, so the old `blob.strip()` test said ok. Only a "[+]"
        line is a hit.
        """
        self.assertTrue(runner.EMPTY["sherlock"](
            "Update available! 0.16.0 --> 0.16.2\n[*] Checking username x on:\n"))

    def test_empty_string_is_not_a_network_failure(self):
        self.assertFalse(runner._net_broken(""))


class Caught(unittest.TestCase):
    """What used to be recorded as ok."""

    def test_a_tool_that_could_not_resolve_is_an_error(self):
        res = _run("import sys; "
                   "print('ERROR: Problem while attempting to access data "
                   "file URL: Failed to resolve api.github.com'); "
                   "sys.exit(1)", "sherlock")
        self.assertEqual(res.status, "error")
        self.assertIsNotNone(res.error)

    def test_the_raw_capture_is_kept_anyway(self):
        """
        An error is not a reason to throw the evidence away. The output is
        still what the tool said, and the case has to be able to show it.
        """
        res = _run("import sys; print('Failed to resolve api.github.com'); "
                   "sys.exit(1)", "sherlock")
        self.assertEqual(res.status, "error")
        self.assertIsNotNone(res.raw_path)
        self.assertIsNotNone(res.sha256)

    def test_nothing_found_plus_a_non_zero_exit_is_an_error(self):
        """No network marker at all: the exit code carries it on its own,
        but only because the source also established nothing."""
        res = _run("import sys; print('something broke internally'); "
                   "sys.exit(2)", "sherlock")
        self.assertEqual(res.status, "error")

    def test_the_error_text_cannot_become_a_lead(self):
        """
        Defect B was a symptom of defect A. extract() already refuses any
        status that is not ok, so classifying the result correctly is what
        keeps the tool's own error URL out of the queue.
        """
        res = _run("import sys; print('ERROR: data file URL "
                   "https://raw.githubusercontent.com/sherlock-project/"
                   "sherlock/master/sherlock_project/resources/data.json "
                   "Failed to resolve'); sys.exit(1)", "sherlock")
        self.assertEqual(res.status, "error")
        new = chain.extract(res, _src("pass", "sherlock"),
                            Seed.make("username", "builderman"),
                            set(), max_depth=2)
        self.assertEqual(new, [], "a failed source was mined for leads")


class NotCaught(unittest.TestCase):
    """
    The other half. Each of these would be a false error, and a false error is
    how you stop trusting the report.
    """

    def test_a_healthy_run_is_still_ok(self):
        res = _run("print('[+] Chess: https://www.chess.com/member/builderman')",
                   "sherlock")
        self.assertEqual(res.status, "ok")

    def test_a_genuine_nothing_found_is_empty_not_error(self):
        """Network fine, exit 0, no hits. That is an answer."""
        res = _run("print('[*] Checking username ghost-account-xyz on:')",
                   "sherlock")
        self.assertEqual(res.status, "empty")
        self.assertIsNone(res.error)

    def test_whois_on_a_domain_that_does_not_exist_is_not_an_error(self):
        """
        Measured on the VM: `whois naoexiste-xyz987654.com` exits 1 and prints
        2255 bytes of a correct "No match" answer. Trusting the exit code on
        its own would have turned every NXDOMAIN into a failed source, which
        is the same defect as before with the sign flipped.
        """
        res = _run("import sys; "
                   "print('No match for domain NAOEXISTE-XYZ987654.COM'); "
                   "sys.exit(1)", "whois_domain")
        self.assertNotEqual(res.status, "error")

    def test_one_refused_connection_in_a_good_run_is_not_a_failure(self):
        """
        A tool that checks hundreds of sites will report a refused connection
        now and then. It established plenty, so the network marker must not
        override that.
        """
        res = _run("print('[+] Chess: https://www.chess.com/member/x'); "
                   "print('ERROR: connection refused for SomeSite')",
                   "sherlock")
        self.assertEqual(res.status, "ok")

    def test_a_source_with_no_emptiness_rule_keeps_its_old_behaviour(self):
        """
        The change must not reclassify sources it was never measured against.
        A tool with no EMPTY entry that prints text is ok, exit code or not.
        """
        res = _run("import sys; print('some output'); sys.exit(1)",
                   "whatsmyname")
        self.assertEqual(res.status, "ok")


class JunkHosts(unittest.TestCase):
    def test_the_sherlock_data_file_is_not_a_pivot(self):
        self.assertFalse(chain._useful_url(
            "https://raw.githubusercontent.com/sherlock-project/sherlock/"
            "master/sherlock_project/resources/data.json"))

    def test_github_com_was_already_filtered_and_still_is(self):
        self.assertFalse(chain._useful_url(
            "https://github.com/sherlock-project/sherlock/releases/tag/v0.16.2"))

    def test_a_real_profile_on_a_real_host_still_passes(self):
        self.assertTrue(chain._useful_url(
            "https://www.chess.com/member/builderman"))
        self.assertTrue(chain._useful_url(
            "https://bsky.app/profile/builderman.bsky.social"))


if __name__ == "__main__":
    unittest.main()
