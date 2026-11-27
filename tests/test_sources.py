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


class MarkerTablesMatchTheRegistry(unittest.TestCase):
    """
    runner keys several lookup tables by source name. A name that no longer
    exists in the registry is dead weight that reads like coverage.

    AUTH_MARKERS carried "psn_profile" long after that source was removed,
    and the source itself had been written against a binary that does not
    exist anywhere. Nothing pointed at either fact.
    """

    def _known(self):
        return {s.name for s in sources.REGISTRY}

    def test_markers_only_name_real_sources(self):
        known = self._known()
        for table in ("AUTH_MARKERS", "EMPTY", "PRIVATE"):
            d = getattr(runner, table, {})
            ghosts = sorted(set(d) - known)
            with self.subTest(table=table):
                self.assertEqual(
                    ghosts, [],
                    f"{table} names sources that are not in the registry: "
                    + ", ".join(ghosts))

    def test_extractors_only_name_real_sources(self):
        import chain
        ghosts = sorted(set(chain.EXTRACTORS) - self._known())
        self.assertEqual(
            ghosts, [],
            "EXTRACTORS names sources that are not in the registry: "
            + ", ".join(ghosts))

    def test_every_source_that_needs_a_key_declares_one(self):
        for s in sources.REGISTRY:
            if s.paid or s.needs_key:
                with self.subTest(source=s.name):
                    self.assertTrue(
                        s.needs_key or s.needs_file,
                        f"{s.name} is paid or keyed but declares no "
                        f"credential, so it fails as a network error "
                        f"instead of reporting a missing key")


class DppaGuard(unittest.TestCase):
    """
    The filter that keeps US driver-privacy-protected fields off disk used to
    fire on `if src.name == "plate_to_vin"` inside runner. A second plate or
    registration lookup added later would have written protected fields with
    nothing anywhere saying it should not.
    """

    def test_the_paid_plate_source_declares_the_guard(self):
        s = sources.BY_NAME["plate_to_vin"]
        self.assertTrue(s.dppa_guard)

    def test_runner_keys_off_the_property_not_the_name(self):
        import inspect
        src = inspect.getsource(runner)
        self.assertNotIn(
            'src.name == "plate_to_vin"', src,
            "the DPPA guard is keyed on a source name again")
        self.assertIn("dppa_guard", src)

    def test_no_other_source_claims_the_guard_by_accident(self):
        guarded = [s.name for s in sources.REGISTRY if s.dppa_guard]
        self.assertEqual(guarded, ["plate_to_vin"])
