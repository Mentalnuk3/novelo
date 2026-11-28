"""
Ranked findings: consolidation, corroboration, and the score.

The report used to print every lead in collection order with the weight of
whatever produced it. On case a real case that was thirty-nine lines all
reading `weight: 45`, because every command line tool yields the same number.
A column where every row is equal ranks nothing.

Two signals were being discarded, both measured on that case before any of
this was written:

  - duolingo.com was reported by sherlock, maigret AND whatsmyname, and four
    more platforms by two tools each. extract() dropped every repeat as a
    duplicate, so three tools agreeing looked exactly like one tool guessing.

  - the same account arrived by different URLs. sherlock returns
    duolingo.com/profile/<handle>, whatsmyname returns the API URL. Same
    platform, same handle, counted as two unrelated findings. This one has to
    be fixed FIRST, because the agreement is invisible until the URLs merge.

Every test below names the real URL shape that motivated it. The ones that
start "still" are the other half: a guard that the ranking did not start
claiming more than it knows.
"""
import tempfile
import unittest
from pathlib import Path

import _bootstrap  # noqa: F401
import chain
import report
import store
from seeds import Seed
from sources import CLI, Source


def _fresh():
    return store.Store(Path(tempfile.mkdtemp()))


def _row(key, kind, value, origin, confidence=45, depth=1, state="done"):
    """A seeds row as _findings reads it. sqlite3.Row is a mapping here."""
    return {"key": key, "kind": kind, "value": value, "origin": origin,
            "confidence": confidence, "depth": depth, "state": state}


class HandleFromUrl(unittest.TestCase):
    """
    _platform_and_handle, against URL shapes taken from a real run.

    The first version read the first path segment after a known prefix and
    got three of these wrong.
    """

    def test_a_plain_profile_url(self):
        self.assertEqual(("kick.com", "builderman"),
                         report._platform_and_handle("https://kick.com/builderman"))

    def test_www_is_not_part_of_the_platform(self):
        """Otherwise www.duolingo.com and duolingo.com never merge."""
        self.assertEqual(
            ("duolingo.com", "builderman"),
            report._platform_and_handle("https://www.duolingo.com/profile/builderman"))

    def test_the_handle_comes_from_the_end_not_the_front(self):
        """
        /users/profiles/minecraft/<handle> gave "profiles" when the first
        segment after /users/ was taken. Reading backwards gives the handle.
        """
        self.assertEqual(
            ("api.mojang.com", "builderman"),
            report._platform_and_handle(
                "https://api.mojang.com/users/profiles/minecraft/builderman"))

    def test_a_query_parameter_wins_over_the_path(self):
        """
        /user/tools/users_rating/?username=<handle> gave "tools" from the
        path. The query parameter is unambiguous, so it is read first.
        """
        self.assertEqual(
            ("wikimapia.org", "builderman"),
            report._platform_and_handle(
                "http://wikimapia.org/user/tools/users_rating/?username=builderman"))

    def test_an_at_prefix_is_stripped(self):
        self.assertEqual(
            ("flipboard.com", "builderman"),
            report._platform_and_handle("https://flipboard.com/@builderman"))

    def test_trailing_dots_are_stripped_so_the_group_holds(self):
        """
        The real case ran against the value "builderman...", so the tools' own
        cleaned output and the engine's substituted URLs disagreed by three
        characters and split one account into two findings.
        """
        self.assertEqual(
            report._platform_and_handle("https://kick.com/builderman.../"),
            report._platform_and_handle("https://kick.com/builderman/"))

    def test_a_numeric_id_is_a_real_handle(self):
        """wikimapia and Roblox name accounts with a number."""
        self.assertEqual(
            ("wikimapia.org", "451432"),
            report._platform_and_handle("http://wikimapia.org/user/451432"))

    def test_a_bare_host_is_not_a_profile(self):
        """
        sherlock emitted a bare https://discord.com. Calling that a profile
        would put a platform in the findings with nobody attached to it.
        """
        self.assertIsNone(report._platform_and_handle("https://discord.com"))

    def test_a_cdn_asset_is_not_a_profile(self):
        """
        An avatar URL on Cloudflare Images became a "profile" whose handle
        was the file's UUID. The UUID guard is what stops it; the host is
        also filtered upstream now, which does not help cases already
        collected.
        """
        got = report._platform_and_handle(
            "https://imagedelivery.net/abc/"
            "5c27f1b9-c9c2-4fe6-50f3-46f4daedc000/original")
        self.assertNotIn("5c27f1b9-c9c2-4fe6-50f3-46f4daedc000",
                         got or ("", ""))

    def test_a_dot_inside_a_handle_is_normal(self):
        """
        A run returned the account "fulano.tal" and a rule reading "a dot
        means a filename" demoted it out of the profile list entirely. The
        filename case is decided by extension, before this ever matters.
        """
        self.assertEqual(
            ("kick.com", "fulano.tal"),
            report._platform_and_handle("https://kick.com/fulano.tal/"))

    def test_a_filename_is_not_a_handle(self):
        self.assertIsNone(
            report._platform_and_handle("https://example.net/img/photo.jpg"))


class Score(unittest.TestCase):
    def test_one_source_scores_its_own_weight(self):
        self.assertEqual(45, report._score(45, 1))

    def test_a_second_source_raises_it(self):
        self.assertGreater(report._score(45, 2), report._score(45, 1))

    def test_a_third_raises_it_further_but_not_without_limit(self):
        """
        The bonus is shallow on purpose: sherlock, maigret and whatsmyname
        share much of their site list, so three agreeing is three similar
        checks rather than three independent witnesses.
        """
        two, three, ten = (report._score(45, n) for n in (2, 3, 10))
        self.assertGreater(three, two)
        self.assertEqual(three, ten)

    def test_nothing_discovered_can_score_as_high_as_what_you_typed(self):
        """A typed seed is 100 because the investigator vouched for it."""
        self.assertLess(report._score(90, 9), 100)
        self.assertLessEqual(report._score(90, 9),
                             report.MAX_DISCOVERED_SCORE)


class Consolidation(unittest.TestCase):
    def test_two_urls_for_one_account_become_one_finding(self):
        seeds_ = [
            _row("u1", "url", "https://www.duolingo.com/profile/builderman",
                 "sherlock"),
            _row("u2", "url",
                 "https://www.duolingo.com/2017-06-30/users?username=builderman",
                 "whatsmyname"),
        ]
        f = report._findings(seeds_, {})
        self.assertEqual(1, len(f["profiles"]))
        self.assertEqual(["https://www.duolingo.com/2017-06-30/"
                          "users?username=builderman",
                          "https://www.duolingo.com/profile/builderman"],
                         f["profiles"][0]["urls"])

    def test_merging_is_what_makes_the_agreement_visible(self):
        """
        The two URLs above carry one source each. Only once they are one
        finding does the report know that two tools agree.
        """
        seeds_ = [
            _row("u1", "url", "https://www.duolingo.com/profile/builderman",
                 "sherlock"),
            _row("u2", "url",
                 "https://www.duolingo.com/2017-06-30/users?username=builderman",
                 "whatsmyname"),
        ]
        g = report._findings(seeds_, {})["profiles"][0]
        self.assertEqual(["sherlock", "whatsmyname"], g["sources"])
        self.assertGreater(g["score"], 45)

    def test_different_handles_on_one_platform_stay_apart(self):
        """
        Consolidating by host alone would have merged a stranger's account
        into the subject's. maigret returned exactly that on a real run.
        """
        seeds_ = [
            _row("u1", "url", "https://kick.com/builderman/", "maigret"),
            _row("u2", "url", "https://kick.com/outrapessoa/",
                 "maigret"),
        ]
        self.assertEqual(2, len(report._findings(seeds_, {})["profiles"]))

    def test_a_handle_that_is_not_the_one_searched_is_flagged(self):
        seeds_ = [
            _row("t1", "username", "builderman", None, confidence=100, depth=0),
            _row("u1", "url", "https://kick.com/outrapessoa/",
                 "maigret"),
        ]
        g = report._findings(seeds_, {})["profiles"][0]
        self.assertTrue(g["other_handle"])

    def test_still_not_flagged_when_the_handle_is_the_one_searched(self):
        seeds_ = [
            _row("t1", "username", "builderman", None, confidence=100, depth=0),
            _row("u1", "url", "https://kick.com/builderman", "maigret"),
        ]
        self.assertFalse(report._findings(seeds_, {})["profiles"][0]
                         ["other_handle"])

    def test_the_seed_you_typed_is_never_a_finding(self):
        """It is the starting point, and it has its own section."""
        seeds_ = [_row("t1", "username", "builderman", None,
                       confidence=100, depth=0)]
        f = report._findings(seeds_, {})
        self.assertEqual([], f["profiles"])
        self.assertEqual({}, f["plain"])

    def test_names_and_emails_are_grouped_by_kind(self):
        seeds_ = [
            _row("n1", "name", "Fulano de Tal", "whois_domain", confidence=85),
            _row("e1", "email", "fulano@exemplo.com", "whois_domain",
                 confidence=85),
        ]
        f = report._findings(seeds_, {})
        self.assertIn("name", f["plain"])
        self.assertIn("email", f["plain"])

    def test_a_case_collected_before_the_table_existed_still_renders(self):
        """
        seed_sources is empty for every case already on disk. The fallback is
        the seed's own weight, so an old report still ranks, just with no
        agreement to show.
        """
        seeds_ = [_row("u1", "url", "https://kick.com/builderman", "maigret")]
        g = report._findings(seeds_, {})["profiles"][0]
        self.assertEqual(["maigret"], g["sources"])
        self.assertEqual(45, g["score"])


class Corroboration(unittest.TestCase):
    """extract() has to report what it suppresses, or nothing can count it."""

    def _res(self, text):
        import runner
        return runner.Result(
            source="maigret", seed_key="k", status="ok",
            started_at="x", finished_at="x", verified_endpoint=False,
            data=text)

    def _src(self):
        return Source("maigret", "maigret", ("username",), CLI, "high",
                      command="true")

    def test_a_value_already_known_is_reported_as_a_confirmation(self):
        parent = Seed.make("username", "builderman")
        url = "https://kick.com/builderman"
        seen = {Seed.make("url", url).key}
        confirmations = []
        new = chain.extract(self._res(url), self._src(), parent, seen,
                            max_depth=2, confirmations=confirmations)
        self.assertEqual([], new, "a known value came back as a new lead")
        self.assertEqual(1, len(confirmations))
        key, source, weight = confirmations[0]
        self.assertEqual("maigret", source)
        self.assertGreater(weight, 0)

    def test_a_new_value_is_a_lead_and_not_a_confirmation(self):
        parent = Seed.make("username", "builderman")
        confirmations = []
        new = chain.extract(self._res("https://kick.com/builderman"),
                            self._src(), parent, set(), max_depth=2,
                            confirmations=confirmations)
        self.assertEqual(1, len(new))
        self.assertEqual([], confirmations)

    def test_callers_that_pass_nothing_behave_exactly_as_before(self):
        """The parameter is optional; the old call site must be untouched."""
        parent = Seed.make("username", "builderman")
        url = "https://kick.com/builderman"
        seen = {Seed.make("url", url).key}
        self.assertEqual(
            [], chain.extract(self._res(url), self._src(), parent, seen,
                              max_depth=2))


class Recording(unittest.TestCase):
    def test_the_table_exists_after_migration(self):
        s = _fresh()
        self.assertEqual(len(store.MIGRATIONS),
                         s.db.execute("PRAGMA user_version").fetchone()[0])
        s.db.execute("SELECT case_id, seed_key, source, weight, seen_at "
                     "FROM seed_sources")
        s.close()

    def test_two_sources_on_one_seed_are_both_kept(self):
        s = _fresh()
        cid = s.new_case("teste")
        s.record_seed_source(cid, "k1", "sherlock", 45)
        s.record_seed_source(cid, "k1", "maigret", 45)
        self.assertEqual(2, len(s.seed_sources(cid)["k1"]))
        s.close()

    def test_recording_the_same_source_twice_does_not_inflate_the_count(self):
        """
        A case replayed, or a seed collected twice by two workers, must not
        look like corroboration. store.py already warns about duplicate
        results being mistaken for independent captures; the primary key is
        what keeps that true here.
        """
        s = _fresh()
        cid = s.new_case("teste")
        for _ in range(4):
            s.record_seed_source(cid, "k1", "sherlock", 45)
        self.assertEqual(1, len(s.seed_sources(cid)["k1"]))
        s.close()

    def test_sources_from_one_case_do_not_leak_into_another(self):
        s = _fresh()
        a, b = s.new_case("a"), s.new_case("b")
        s.record_seed_source(a, "k1", "sherlock", 45)
        self.assertEqual({}, s.seed_sources(b))
        s.close()


if __name__ == "__main__":
    unittest.main()
