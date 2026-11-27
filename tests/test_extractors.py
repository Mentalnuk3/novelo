"""
Extractors against real response shapes.

This is the file that closes the process gap. Three sources shipped broken
because the shape they were written against was not the shape the endpoint
returns, and the only defence was reading the code carefully:

  - xbox_profile, where the useful fields sit one level deeper than expected
  - the GHunt calendar, where `events` is an object and not the list the
    extractor walked
  - psn_profile, written against a binary that does not exist anywhere

An extractor that raises takes the whole source down with it and the case
records an error instead of a finding. An extractor that silently returns
nothing is worse, because the report then says "no leads" with confidence.

RULE: no new source gets merged without at least one fixture here.
test_every_extractor_has_a_fixture enforces it.

Fixtures are named `<source>__<scenario>.json` and hold SANITISED captures:
the shape is real, the values are not. Real investigations never go in this
directory, which is public.
"""
import json
import unittest
from pathlib import Path

import _bootstrap  # noqa: F401
from _bootstrap import FIXTURES
import chain
from seeds import Seed

# Inputs an endpoint can realistically produce when it changes, plus the ones
# a careless caller produces. None of them may raise.
DEGENERATE = [
    None, {}, [], "", 0, False,
    {"unexpected": "shape"},
    {"data": None}, {"data": []}, {"data": {}},
    {"data": [{}]}, {"data": [None]},
    [{"no": "keys we know"}],
    {"response": {"players": None}},
    {"players": [{"steamid": None}]},
    "a bare string, not json",
    {"nested": {"deeply": {"and": {"wrongly": True}}}},
]


def _fixtures_for(source: str) -> list[Path]:
    return sorted(FIXTURES.glob(f"{source}__*.json"))


class Robustness(unittest.TestCase):
    """
    Every extractor, against every degenerate input. No fixtures needed, so
    this covers sources nobody has captured yet, which is exactly where the
    next shape change will land.
    """

    def test_no_extractor_raises_on_degenerate_input(self):
        parent = Seed.make("username", "builderman")
        for name, fn in sorted(chain.EXTRACTORS.items()):
            for data in DEGENERATE:
                with self.subTest(source=name, data=repr(data)[:40]):
                    try:
                        out = fn(data, parent)
                    except Exception as e:          # noqa: BLE001
                        self.fail(f"{name} raised {type(e).__name__}: {e}")
                    self.assertIsInstance(
                        out, list, f"{name} returned {type(out).__name__}")

    def test_every_pair_returned_is_shaped_correctly(self):
        """A yield has to be (kind, value) with both non-empty strings."""
        parent = Seed.make("username", "builderman")
        for name, fn in sorted(chain.EXTRACTORS.items()):
            for path in _fixtures_for(name):
                data = json.loads(path.read_text(encoding="utf-8"))
                for pair in fn(data, parent):
                    with self.subTest(source=name, fixture=path.name):
                        self.assertIsInstance(pair, tuple)
                        self.assertEqual(len(pair), 2)
                        kind, value = pair
                        self.assertIsInstance(kind, str)
                        self.assertIsInstance(value, str)
                        self.assertTrue(value.strip(),
                                        f"{name} yielded an empty value")


class Fixtures(unittest.TestCase):
    def test_no_extractor_raises_on_a_real_shape(self):
        parent = Seed.make("domain", "example-target.net")
        for name, fn in sorted(chain.EXTRACTORS.items()):
            for path in _fixtures_for(name):
                with self.subTest(source=name, fixture=path.name):
                    data = json.loads(path.read_text(encoding="utf-8"))
                    try:
                        fn(data, parent)
                    except Exception as e:          # noqa: BLE001
                        self.fail(f"{name} raised on {path.name}: "
                                  f"{type(e).__name__}: {e}")

    def test_every_fixture_names_a_registered_source(self):
        """A fixture for a source that no longer exists is dead weight and
        hides the fact that its extractor went away."""
        known = set(chain.EXTRACTORS)
        for path in sorted(FIXTURES.glob("*.json")):
            source = path.name.split("__", 1)[0]
            with self.subTest(fixture=path.name):
                self.assertIn(source, known,
                              f"{path.name} names no registered extractor")


class KnownShapes(unittest.TestCase):
    """Pinned behaviour for shapes that have been seen in the wild."""

    def setUp(self):
        self.domain = Seed.make("domain", "example-target.net")
        self.email = Seed.make("email", "alvo@example.com")

    def _load(self, name):
        return json.loads((FIXTURES / name).read_text(encoding="utf-8"))

    def test_dns_a_yields_the_address(self):
        out = chain.EXTRACTORS["dns_a"](
            self._load("dns_a__found.json"), self.domain)
        values = [v for _, v in out]
        self.assertIn("203.0.113.10", values)

    def test_dns_a_on_nxdomain_yields_nothing_quietly(self):
        """
        An empty answer is a finding, not a crash and not an invention. The
        Authority section carries nameserver strings that must NOT be mined
        as if they were answers.
        """
        out = chain.EXTRACTORS["dns_a"](
            self._load("dns_a__nxdomain.json"), self.domain)
        self.assertEqual(out, [])

    def test_dns_a_without_an_answer_key_does_not_raise(self):
        out = chain.EXTRACTORS["dns_a"](
            self._load("dns_a__no_answer_key.json"), self.domain)
        self.assertEqual(out, [])

    def test_ghunt_no_account_is_empty_not_an_error(self):
        out = chain.EXTRACTORS["ghunt_email"](
            self._load("ghunt_email__no_account.json"), self.email)
        self.assertEqual(out, [])

    def test_ghunt_survives_the_old_portuguese_shape(self):
        """
        A capture from the pre-rename engine, kept verbatim. The current
        extractor checks `error`; this payload says `erro`, so it falls
        through the guard and has to be handled by the parsing path without
        raising.
        """
        out = chain.EXTRACTORS["ghunt_email"](
            self._load("ghunt_email__legacy_pt_shape.json"), self.email)
        self.assertEqual(out, [])

    def test_ghunt_profile_finds_the_play_games_handle(self):
        """
        The Play Games handle is the pivot that matters: it ties a Gmail
        address to a gaming account.
        """
        out = chain.EXTRACTORS["ghunt_email"](
            self._load("ghunt_email__profile.json"), self.email)
        values = [v for _, v in out]
        self.assertIn("AlvoPlayer", values)

    def test_ghunt_profile_does_not_yield_the_empty_fullname(self):
        """
        names.PROFILE.fullname comes back empty from Google. It must not
        become a NAME seed, which would be a person called "".
        """
        out = chain.EXTRACTORS["ghunt_email"](
            self._load("ghunt_email__profile.json"), self.email)
        self.assertTrue(all(v.strip() for _, v in out))

    def test_ghunt_profile_does_not_mine_the_avatar_url(self):
        """An avatar on googleusercontent is never a person."""
        out = chain.EXTRACTORS["ghunt_email"](
            self._load("ghunt_email__profile.json"), self.email)
        self.assertFalse(
            any("googleusercontent" in v for _, v in out),
            "an avatar CDN URL leaked out as a lead")


# Extractors that predate the fixture rule. Each one is untested against any
# real response shape, which is the condition that produced three broken
# sources. The list only ever shrinks: capture a real response, sanitise it
# into tests/fixtures/<source>__<scenario>.json, delete the line.
#
# Nothing new goes in here. A source added without a fixture fails the build.
WITHOUT_FIXTURES_YET = {
    "exif_meta",
    "minecraft_uuid",
    "nhtsa_vin",
    "roblox_history",
    "roblox_profile",
    "steam_friends",
    "steam_resolve",
    "steam_summary",
    "whois_domain",
    "xbox_profile",
}


class Coverage(unittest.TestCase):
    """
    The process rule, as a test rather than an intention.

    "No new source without a fixture" was the lesson from psn_profile, a
    source written against a binary that does not exist. A lesson nobody
    enforces is a lesson that gets relearned.
    """

    def test_new_extractors_ship_with_a_fixture(self):
        missing = {name for name in chain.EXTRACTORS
                   if not _fixtures_for(name)}
        unexpected = sorted(missing - WITHOUT_FIXTURES_YET)
        self.assertEqual(
            unexpected, [],
            "a source was added without a fixture: " + ", ".join(unexpected) +
            "\nCapture one real response, sanitise it, and save it as "
            "tests/fixtures/<source>__<scenario>.json")

    def test_the_debt_list_does_not_grow_stale(self):
        """
        A name left in the grandfathered list after its fixture arrives, or
        after the source is deleted, quietly weakens the rule above.
        """
        missing = {name for name in chain.EXTRACTORS
                   if not _fixtures_for(name)}
        resolved = sorted(WITHOUT_FIXTURES_YET - missing)
        self.assertEqual(
            resolved, [],
            "these now have fixtures (or no longer exist) and must come out "
            "of WITHOUT_FIXTURES_YET: " + ", ".join(resolved))

    def test_the_remaining_debt_is_visible(self):
        """Not an assertion. Prints what is still uncovered, every run."""
        missing = sorted(name for name in chain.EXTRACTORS
                         if not _fixtures_for(name))
        if missing:
            print(f"\n  [fixture debt] {len(missing)} of "
                  f"{len(chain.EXTRACTORS)} extractors have no real-shape "
                  f"fixture: {', '.join(missing)}")


if __name__ == "__main__":
    unittest.main()
