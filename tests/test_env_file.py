"""
The keys on disk have to reach the engine, whoever started it.

Only the `ot` shell wrapper sourced ~/.novelo-env, so the keys reached Python
by inheritance alone. A worker started any other way got none of them, and
the case recorded every keyed source as

    steam_resolve: skipped, missing environment variable STEAM_API_KEY

with the key sitting in the file the whole time. The report was honest about
what happened and pointed at the wrong cause, which is the kind of error that
costs an afternoon: the reader goes off to create a key they already have.
"""
import os
import tempfile
import unittest
from pathlib import Path

import _bootstrap  # noqa: F401
import sources


def _write(text: str) -> str:
    p = Path(tempfile.mkdtemp()) / ".novelo-env"
    p.write_text(text, encoding="utf-8")
    return str(p)


class Loading(unittest.TestCase):
    def test_an_export_line_is_read(self):
        env = {}
        got = sources.load_env_file(
            _write("export STEAM_API_KEY=ABC123\n"), env)
        self.assertEqual(["STEAM_API_KEY"], got)
        self.assertEqual("ABC123", env["STEAM_API_KEY"])

    def test_a_bare_assignment_is_read_too(self):
        env = {}
        sources.load_env_file(_write("OPENXBL_KEY=xyz\n"), env)
        self.assertEqual("xyz", env["OPENXBL_KEY"])

    def test_comments_and_blank_lines_are_ignored(self):
        env = {}
        got = sources.load_env_file(
            _write("# a note\n\n   \nexport A=1\n"), env)
        self.assertEqual(["A"], got)

    def test_quotes_are_stripped(self):
        """
        apikey.sh writes bare values, but a hand-edited file is the one that
        goes wrong, and a key carrying a stray quote fails authentication in
        a way that reads exactly like a revoked key.
        """
        env = {}
        sources.load_env_file(_write('export A="q1"\nexport B=\'q2\'\n'), env)
        self.assertEqual("q1", env["A"])
        self.assertEqual("q2", env["B"])

    def test_a_missing_file_is_not_an_error(self):
        """Most installs have no file at all. That is normal, not a failure."""
        self.assertEqual(
            [], sources.load_env_file("/nao/existe/.novelo-env", {}))

    def test_an_already_exported_variable_wins(self):
        """
        Someone who exported a key for one run means it for that run. A file
        read afterwards must not quietly replace it.
        """
        env = {"STEAM_API_KEY": "from-the-shell"}
        got = sources.load_env_file(
            _write("export STEAM_API_KEY=from-the-file\n"), env)
        self.assertEqual("from-the-shell", env["STEAM_API_KEY"])
        self.assertEqual([], got, "it reported loading what it did not load")

    def test_only_names_come_back_never_values(self):
        """
        The return value is printed into worker.log, which is tailed over a
        dropped link and copied into the case folder. A value must not be in
        it.
        """
        secret = "SUPERSECRETVALUE123"
        got = sources.load_env_file(_write(f"export K={secret}\n"), {})
        self.assertEqual(["K"], got)
        self.assertNotIn(secret, "".join(got))

    def test_a_line_with_no_value_is_skipped(self):
        env = {}
        sources.load_env_file(_write("export EMPTY=\nexport GOOD=1\n"), env)
        self.assertNotIn("EMPTY", env)
        self.assertEqual("1", env["GOOD"])

    def test_the_real_default_path_is_the_one_apikey_sh_writes(self):
        self.assertEqual("~/.novelo-env", sources.ENV_FILE_DEFAULT)


class Wiring(unittest.TestCase):
    def test_missing_keys_sees_what_was_loaded(self):
        """
        The end of the chain. Loading is pointless if the check that decides
        "skipped, missing key" reads a different dictionary.
        """
        env = {}
        sources.load_env_file(_write("export STEAM_API_KEY=ABC\n"), env)
        keyed = [s for s in sources.BY_NAME.values() if s.needs_key == "STEAM_API_KEY"]
        self.assertTrue(keyed, "no source needs STEAM_API_KEY any more")
        self.assertEqual([], sources.missing_keys(keyed, env))

    def test_without_the_file_those_sources_are_still_reported_missing(self):
        keyed = [s for s in sources.BY_NAME.values() if s.needs_key == "STEAM_API_KEY"]
        self.assertEqual(["STEAM_API_KEY"], sources.missing_keys(keyed, {}))

    def test_the_worker_loads_it_at_import(self):
        """
        Guards the wiring, not the helper: the call is easy to drop while
        tidying imports, and nothing else would notice until a case silently
        skipped every keyed source again.
        """
        src = (Path(__file__).parent.parent / "engine" / "worker.py").read_text(
            encoding="utf-8")
        self.assertIn("load_env_file", src)

    def test_the_cli_loads_it_too(self):
        src = (Path(__file__).parent.parent / "engine" / "cli.py").read_text(
            encoding="utf-8")
        self.assertIn("load_env_file", src)


if __name__ == "__main__":
    unittest.main()
