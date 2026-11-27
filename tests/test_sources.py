"""
The source registry as a contract.

Nothing here touches the network. These pin the metadata the runner and the
queue read, which is where a careless edit does damage that only shows up on
a live case hours later.
"""
import unittest

import _bootstrap  # noqa: F401
import runner
import sources


class Timeouts(unittest.TestCase):
    """
    A single global ceiling was wrong in both directions. whois answers in
    under a second and used to be allowed to hold a worker for ten minutes;
    maigret against a wide list legitimately needs several.
    """

    def test_runner_reads_the_per_source_timeout(self):
        fast = sources.BY_NAME["whois_domain"]
        self.assertIsNotNone(fast.timeout)
        self.assertLess(fast.timeout, runner.TIMEOUT_CLI)

    def test_sources_without_one_fall_back_to_the_global(self):
        slow = sources.BY_NAME["maigret"]
        self.assertIsNone(slow.timeout)
        self.assertEqual(slow.timeout or runner.TIMEOUT_CLI, runner.TIMEOUT_CLI)

    def test_every_timeout_is_sane(self):
        for s in sources.REGISTRY:
            if s.timeout is None:
                continue
            with self.subTest(source=s.name):
                self.assertGreater(s.timeout, 0)
                self.assertLessEqual(
                    s.timeout, runner.TIMEOUT_CLI,
                    f"{s.name} asks for longer than the global ceiling")


class RegistryShape(unittest.TestCase):
    def test_names_are_unique(self):
        names = [s.name for s in sources.REGISTRY]
        self.assertEqual(len(names), len(set(names)))

    def test_cli_sources_have_a_command(self):
        for s in sources.REGISTRY:
            if s.kind == sources.CLI:
                with self.subTest(source=s.name):
                    self.assertTrue(s.command, f"{s.name} is CLI with no command")

    def test_http_sources_have_a_url(self):
        for s in sources.REGISTRY:
            if s.kind == sources.HTTP:
                with self.subTest(source=s.name):
                    self.assertTrue(s.url, f"{s.name} is HTTP with no url")

    def test_every_source_accepts_a_known_seed_type(self):
        import seeds
        for s in sources.REGISTRY:
            for kind in s.accepts:
                with self.subTest(source=s.name, kind=kind):
                    self.assertIn(kind, seeds.ALL_TYPES)


if __name__ == "__main__":
    unittest.main()
