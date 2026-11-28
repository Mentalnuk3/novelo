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

Fixtures are named `<source>__<scenario>.json`, or `.txt` where the source
returns plain text as whois and the CLI tools do. They hold SANITISED
captures: the shape is real, the values are not. Real investigations never go
in this directory, which is public, and neither does a bystander whose
details a real capture happened to include. Two tests at the bottom of
RealCaptures enforce that rather than trusting whoever adds the next one.
"""
import json
import re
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


# Fixtures named for something that is not an extractor. These feed other
# test files (sherlock's two captures drive the runner's failure detectors in
# test_failure_vs_empty.py) and must not be mistaken for a dead extractor.
NOT_EXTRACTORS = {"sherlock"}


def _fixtures_for(source: str) -> list[Path]:
    """
    Every capture for one source, JSON or text.

    `.txt` matters: whois and the CLI tools return plain text, and globbing
    only `.json` meant a text source could never leave the debt list below no
    matter how many real captures it had.
    """
    return sorted(list(FIXTURES.glob(f"{source}__*.json"))
                  + list(FIXTURES.glob(f"{source}__*.txt")))


def _load_fixture(path: Path):
    """A capture as its extractor receives it: parsed JSON, or raw text."""
    raw = path.read_text(encoding="utf-8")
    return raw if path.suffix == ".txt" else json.loads(raw)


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
                data = _load_fixture(path)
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
                    data = _load_fixture(path)
                    try:
                        fn(data, parent)
                    except Exception as e:          # noqa: BLE001
                        self.fail(f"{name} raised on {path.name}: "
                                  f"{type(e).__name__}: {e}")

    def test_every_fixture_names_a_registered_source(self):
        """A fixture for a source that no longer exists is dead weight and
        hides the fact that its extractor went away."""
        known = set(chain.EXTRACTORS) | NOT_EXTRACTORS
        for path in sorted(list(FIXTURES.glob("*.json"))
                           + list(FIXTURES.glob("*.txt"))):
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
WITHOUT_FIXTURES_YET: set[str] = set()

# Sources whose NEGATIVE path is captured and whose POSITIVE path is not.
#
# This exists because leaving the distinction out would have quietly lied.
# roblox_history is the pivot that relinks a renamed account to what it did
# before, and the capture here proves only the empty case: five accounts were
# queried live (ids 1, 2, 16, 156, 261, 48103520) and every one came back
# `{"previousPageCursor":null,"nextPageCursor":null,"data":[]}`, because none
# of them ever paid to change name. The envelope is therefore confirmed; the
# shape of an element INSIDE `data` is not, and that element is the only part
# the extractor reads. Roblox rate-limits this endpoint hard (HTTP 429 after
# a couple of calls), so finding a renamed account is a patient job, not a
# loop. Fabricating the element was the alternative and is worse: the test
# would then assert the shape this engine guessed, which is exactly how
# xbox_profile shipped broken.
POSITIVE_PATH_UNCONFIRMED = {
    "roblox_history",
    # The friend list of the account used for the capture is private, which
    # the API answers with 401 and a body of `{}`. That is a real scenario
    # and worth pinning, but it carries no shape: the structure of a
    # POPULATED list is still unseen. The extractor walks
    # response.friendslist.friends, and nothing here proves those keys.
    "steam_friends",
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

    def test_a_half_covered_source_cannot_dodge_the_fixture_rule(self):
        """
        POSITIVE_PATH_UNCONFIRMED weakens nothing: a name may sit there only
        once it has a real capture of its own. Otherwise it would become a
        second place to park a source with no fixture at all.
        """
        for name in sorted(POSITIVE_PATH_UNCONFIRMED):
            with self.subTest(source=name):
                self.assertIn(name, chain.EXTRACTORS,
                              f"{name} is not a registered extractor")
                self.assertTrue(
                    _fixtures_for(name),
                    f"{name} claims a captured negative path but has no "
                    f"fixture; it belongs in WITHOUT_FIXTURES_YET instead")
                self.assertNotIn(
                    name, WITHOUT_FIXTURES_YET,
                    f"{name} cannot be in both lists")

    def test_the_remaining_debt_is_visible(self):
        """Not an assertion. Prints what is still uncovered, every run."""
        missing = sorted(name for name in chain.EXTRACTORS
                         if not _fixtures_for(name))
        if missing:
            print(f"\n  [fixture debt] {len(missing)} of "
                  f"{len(chain.EXTRACTORS)} extractors have no real-shape "
                  f"fixture: {', '.join(missing)}")
        if POSITIVE_PATH_UNCONFIRMED:
            print(f"  [partial] negative path only, positive path never seen: "
                  f"{', '.join(sorted(POSITIVE_PATH_UNCONFIRMED))}")


class RealCaptures(unittest.TestCase):
    """
    The captures taken on 28/11/2026 against the live endpoints, each pinned
    to what the extractor actually returned rather than to what reading the
    code suggested it would.
    """

    def _load(self, name):
        return _load_fixture(FIXTURES / name)

    # ------------------------------------------------------------ minecraft

    def test_minecraft_yields_the_current_name(self):
        out = chain.EXTRACTORS["minecraft_uuid"](
            self._load("minecraft_uuid__found.json"),
            Seed.make("minecraft", "notch"))
        self.assertEqual([("username", "Notch")], out)

    def test_minecraft_404_body_yields_nothing(self):
        """
        Mojang answers a missing name with 200-shaped JSON carrying `path`
        and `errorMessage`. There is no `name` key, so nothing is seeded;
        the error text must not be mined either.
        """
        out = chain.EXTRACTORS["minecraft_uuid"](
            self._load("minecraft_uuid__no_such_name.json"),
            Seed.make("minecraft", "notch"))
        self.assertEqual([], out)

    # --------------------------------------------------------------- roblox

    def test_roblox_profile_yields_the_stable_id_and_the_handle(self):
        """
        The live response carries two fields the extractor's own comment did
        not mention, `requestedUsername` and `hasVerifiedBadge`. Neither may
        become a seed.
        """
        out = chain.EXTRACTORS["roblox_profile"](
            self._load("roblox_profile__found.json"),
            Seed.make("roblox", "builderman"))
        self.assertIn(("roblox", "156"), out)
        self.assertIn(("username", "builderman"), out)
        self.assertEqual(2, len(out), f"something extra leaked: {out}")

    def test_roblox_profile_does_not_repeat_the_display_name(self):
        """
        displayName equals name on this account. Seeding it as a NAME would
        invent a person called "builderman", so the extractor only yields it
        when the two differ.
        """
        out = chain.EXTRACTORS["roblox_profile"](
            self._load("roblox_profile__found.json"),
            Seed.make("roblox", "builderman"))
        self.assertNotIn("name", [k for k, _ in out])

    def test_roblox_profile_on_an_unknown_name_yields_nothing(self):
        """`{"data":[]}` with HTTP 200: found nothing, and not an error."""
        out = chain.EXTRACTORS["roblox_profile"](
            self._load("roblox_profile__no_such_name.json"),
            Seed.make("roblox", "builderman"))
        self.assertEqual([], out)

    def test_roblox_history_with_no_previous_names_yields_nothing(self):
        """
        The cursor keys are present and `data` is empty. The extractor must
        not mine the envelope: `previousPageCursor` is null here, and a
        change that started seeding cursors would fill the queue with None.
        """
        out = chain.EXTRACTORS["roblox_history"](
            self._load("roblox_history__no_previous_names.json"),
            Seed.make("roblox", "156"))
        self.assertEqual([], out)

    # ---------------------------------------------------------------- nhtsa

    def test_nhtsa_decodes_despite_a_check_digit_complaint(self):
        """
        THIS IS THE ONE WORTH READING.

        The capture carries ErrorCode "1" and ErrorText "Check Digit (9th
        position) does not calculate properly", and decodes the vehicle
        correctly anyway. Any future "improvement" that bails out when
        ErrorCode is not "0" silently kills this source, and with it the
        recall lookup that chains off the VEHICLE seed.
        """
        data = self._load("nhtsa_vin__found.json")
        self.assertEqual("1", data["Results"][0]["ErrorCode"])
        out = chain.EXTRACTORS["nhtsa_vin"](
            data, Seed.make("vin", "1FTFW1ET5DFC10312"))
        self.assertEqual([("vehicle", "FORD|F-150|2013")], out)

    def test_nhtsa_on_a_junk_vin_yields_nothing(self):
        """
        The endpoint answers 200 with every field present and EMPTY, rather
        than an error. Make, Model and ModelYear are "", so the guard that
        requires all three is what stops a VEHICLE seed of "||" reaching the
        recall endpoint.
        """
        out = chain.EXTRACTORS["nhtsa_vin"](
            self._load("nhtsa_vin__bad_vin.json"),
            Seed.make("vin", "1FTFW1ET5DFC10312"))
        self.assertEqual([], out)

    # ----------------------------------------------------------------- exif

    def test_exif_yields_the_person_and_the_coordinates(self):
        out = chain.EXTRACTORS["exif_meta"](
            self._load("exif_meta__found.json"),
            Seed.make("url", "https://exemplo.org/foto-publicada.jpg"))
        self.assertIn(("name", "Fulano de Tal"), out)
        self.assertIn(("address", "-22.951916, -43.210487"), out)

    def test_exif_coordinates_survive_arriving_as_numbers(self):
        """
        meta.py passes exiftool -n, so GPSLatitude and GPSLongitude come back
        as JSON NUMBERS, not strings. The extractor formats them, which works
        for floats; a future `.strip()` on them would raise AttributeError
        and take the source down.
        """
        fields = self._load("exif_meta__found.json")["metadata"]
        self.assertIsInstance(fields["GPSLatitude"], float)
        self.assertIsInstance(fields["GPSLongitude"], float)

    def test_exif_metadata_naming_only_software_yields_nothing(self):
        """
        Artist "Microsoft Word" is the common case, and seeding it would send
        the engine off to dork a word processor across four search engines.
        """
        out = chain.EXTRACTORS["exif_meta"](
            self._load("exif_meta__only_software.json"),
            Seed.make("url", "https://exemplo.org/documento.jpg"))
        self.assertEqual([], out)

    # ---------------------------------------------------------------- whois

    def test_whois_keeps_the_organisation_and_drops_every_redaction(self):
        """
        The nasa.gov capture carries thirty-seven REDACTED FOR PRIVACY lines,
        among them Registrant Name and Registrant Email, both keys the
        extractor reads. Not one of them may become a seed: a case holding a
        person called "REDACTED FOR PRIVACY" then sends sherlock, maigret and
        four dork engines after that phrase.

        The floor is thirty rather than the exact count, so a registry
        trimming a field does not fail the test it is not about.
        """
        raw = self._load("whois_domain__redacted.txt")
        self.assertGreater(raw.count("REDACTED FOR PRIVACY"), 30)
        out = chain.EXTRACTORS["whois_domain"](
            raw, Seed.make("domain", "nasa.gov"))
        self.assertEqual(
            [("name", "National Aeronautics and Space Administration")], out)

    def test_whois_br_dialect_yields_the_contact_icann_hides(self):
        """
        Why the whois source exists at all. registro.br still publishes a
        named person and a reachable address where an ICANN registry returns
        REDACTED, and on the real capture this fixture was sanitised from,
        one of those addresses was the technical contact's personal Gmail.
        """
        out = chain.EXTRACTORS["whois_domain"](
            self._load("whois_domain__br_dialect.txt"),
            Seed.make("domain", "exemplo-sa.com.br"))
        kinds = {k for k, _ in out}
        self.assertIn("name", kinds)
        self.assertIn("email", kinds)
        self.assertIn(("name", "Fulano de Tal"), out)
        self.assertIn(("email", "beltrano.detal@gmail.com"), out)

    def test_whois_does_not_mine_the_registrar_boilerplate(self):
        """
        Both captures end in pages of legal notice carrying icann.org URLs
        and cert.br mailboxes. The allow-list extractor is what keeps those
        out; the generic regex behind it would take all of them.
        """
        for name in ("whois_domain__redacted.txt",
                     "whois_domain__br_dialect.txt"):
            out = chain.EXTRACTORS["whois_domain"](
                self._load(name), Seed.make("domain", "exemplo-sa.com.br"))
            with self.subTest(fixture=name):
                for _, value in out:
                    self.assertNotIn("icann.org", value)
                    self.assertNotIn("cert.br", value)
                    self.assertNotIn("registro.br", value)

    # ----------------------------------------------------------------- steam

    def test_steam_resolve_yields_the_numeric_id(self):
        out = chain.EXTRACTORS["steam_resolve"](
            self._load("steam_resolve__found.json"),
            Seed.make("steam", "alvoexemplo"))
        self.assertEqual([("steam", "76561197960000000")], out)

    def test_steam_resolve_on_an_unknown_vanity_yields_nothing(self):
        """
        Steam answers HTTP 200 with `success: 42` and no steamid. An
        extractor keying on the status code alone would read that as a hit
        and then seed nothing, or worse, seed the message.
        """
        data = self._load("steam_resolve__no_such_vanity.json")
        self.assertEqual(42, data["response"]["success"])
        self.assertEqual([], chain.EXTRACTORS["steam_resolve"](
            data, Seed.make("steam", "alvoexemplo")))

    def test_steam_summary_yields_the_persona_and_the_vanity_handle(self):
        """
        Two handles out of one record: the display name, and the one inside
        profileurl, which is the stable vanity handle and frequently differs
        from what the person currently calls themselves.
        """
        out = chain.EXTRACTORS["steam_summary"](
            self._load("steam_summary__found.json"),
            Seed.make("steam", "76561197960000000"))
        values = [v for _, v in out]
        self.assertIn("AlvoExemplo", values)
        self.assertIn("alvoexemplo", values)

    def test_steam_summary_copes_with_realname_being_absent(self):
        """
        The live response has no `realname` key at all, not an empty one.
        The extractor reads it, so the fixture pins that absence: a change
        to `player["realname"]` would raise KeyError on every real profile.
        """
        player = self._load("steam_summary__found.json")["response"]["players"][0]
        self.assertNotIn("realname", player)
        self.assertTrue(chain.EXTRACTORS["steam_summary"](
            self._load("steam_summary__found.json"),
            Seed.make("steam", "76561197960000000")))

    def test_steam_friends_on_a_private_list_yields_nothing(self):
        """The API answers 401 with `{}`. Not an answer, and not a crash."""
        self.assertEqual([], chain.EXTRACTORS["steam_friends"](
            self._load("steam_friends__private.json"),
            Seed.make("steam", "76561197960000000")))

    # ------------------------------------------------------------------ xbox

    def test_xbox_yields_only_the_exact_match(self):
        """
        THE ONE THIS FIXTURE EXISTS FOR.

        The Xbox search is fuzzy: one gamertag came back as FIFTEEN people,
        one of them the subject and fourteen strangers with similar names.
        Extracting all of them would fill a case with bystanders wearing the
        shape of findings. The extractor's docstring has claimed this since
        it was written and nothing tested it until now.
        """
        data = self._load("xbox_profile__found.json")
        self.assertEqual(15, len(data["content"]["people"]))
        out = chain.EXTRACTORS["xbox_profile"](
            data, Seed.make("xbox", "AlvoExemplo"))
        values = [v for _, v in out]
        self.assertIn("AlvoExemplo", values)
        for v in values:
            self.assertNotIn("AlvoExemplo7", v,
                             "a fuzzy-match stranger leaked out as a finding")

    def test_xbox_reads_people_nested_under_content(self):
        """
        The field sits one level deeper than the documentation implied, and
        an earlier extractor looked at the top level, came back empty, and
        reported success. The nesting is pinned here so it cannot regress
        quietly.
        """
        data = self._load("xbox_profile__found.json")
        self.assertIn("people", data["content"])
        self.assertNotIn("people", {k: v for k, v in data.items()
                                    if k != "content"})

    def test_xbox_mines_the_bio_of_the_right_person_only(self):
        out = chain.EXTRACTORS["xbox_profile"](
            self._load("xbox_profile__found.json"),
            Seed.make("xbox", "AlvoExemplo"))
        self.assertIn(("email", "alvo@exemplo.invalid"), out)

    def test_xbox_on_a_gamertag_nobody_matches_yields_nothing(self):
        """Fifteen near misses and no exact match is not fourteen findings."""
        self.assertEqual([], chain.EXTRACTORS["xbox_profile"](
            self._load("xbox_profile__found.json"),
            Seed.make("xbox", "NinguemComEsseNome")))

    def test_a_fixture_naming_a_person_declares_itself_sanitised(self):
        """
        A guard on the directory itself, not on an extractor.

        The live .br capture named a real person and carried his personal
        Gmail. It was sanitised before being saved, and this is what stops
        the next one being committed raw: a capture that holds contact keys
        has to say, in the file, that its values were replaced.

        The check is deliberately structural. Listing the real name and
        address here as forbidden strings would have put them in this public
        repository through the test instead of the fixture, which is the
        same leak by a longer route.
        """
        contact_keys = ("person:", "e-mail:", "responsible:",
                        "registrant name:", "registrant email:")
        for path in sorted(FIXTURES.glob("*.txt")):
            text = path.read_text(encoding="utf-8")
            low = text.lower()
            if not any(k in low for k in contact_keys):
                continue
            with self.subTest(fixture=path.name):
                # A response that redacts its own contacts needs no notice:
                # there was nothing to replace.
                if "redacted" in low:
                    continue
                self.assertIn(
                    "SANITISED", text,
                    f"{path.name} carries contact fields and no SANITISED "
                    f"notice. Either the values were replaced and the file "
                    f"must say so, or a real person's details are about to "
                    f"be published.")

    def test_no_fixture_carries_this_networks_exit_address(self):
        """
        Several tools echo the querying IP back. registro.br puts it in the
        response header, which means a raw capture records the exit address
        of whatever box ran the engine. That is this operator's
        infrastructure, not the subject's, and it does not belong in a
        public repository either.
        """
        exit_ip = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
        allowed = {
            "203.0.113", "198.51.100", "192.0.2",   # RFC 5737, for documents
            "127.0.0", "0.0.0", "255.255.255",
        }
        for path in sorted(list(FIXTURES.glob("*.json"))
                           + list(FIXTURES.glob("*.txt"))):
            text = path.read_text(encoding="utf-8")
            for found in set(exit_ip.findall(text)):
                prefix = found.rsplit(".", 1)[0]
                with self.subTest(fixture=path.name, ip=found):
                    self.assertIn(
                        prefix, allowed,
                        f"{path.name} holds the address {found}. If that is "
                        f"a capture artefact, replace it with one from the "
                        f"RFC 5737 documentation ranges.")


if __name__ == "__main__":
    unittest.main()
