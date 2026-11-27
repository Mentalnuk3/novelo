"""
What counts as a usable lead.

Every entry here keeps something out of the queue that used to get in and
become a query. A bad seed is not merely noise: it spends a source's rate
limit and puts a confident-looking line in the report.
"""
import unittest

import _bootstrap  # noqa: F401
import chain
from seeds import (ADDRESS, BATTLENET, EMAIL, IP, NAME, PHONE, PLATE, VIN,
                   Seed, validate)


class PersonNames(unittest.TestCase):
    """
    NAME seeds come mostly from document metadata, and the Author and Creator
    fields hold the software that wrote the file far more often than the
    person who wrote the document. Each one used to become a seed and then a
    dork: a web search for "Microsoft Word" attached to the case.
    """

    SOFTWARE_AND_PLACEHOLDERS = [
        "Microsoft Word", "Microsoft Office", "Adobe Acrobat", "Acrobat",
        "LibreOffice", "OpenOffice", "Google Docs", "Canva", "Photoshop",
        "Skia", "Skia/PDF", "Chromium", "Chrome", "Quartz", "wkhtmltopdf",
        "REDACTED FOR PRIVACY", "redacted", "Privacy", "Withheld",
        "unknown", "Anonymous", "N/A", "n/a", "none", "null",
        "admin", "Administrator", "user", "Owner", "Default",
        "  Google Docs  ",          # padding must not smuggle it through
    ]

    REAL_PEOPLE = [
        "Bruno Airosa Cabrera", "Ana", "Jean-Luc Picard", "Yu Na Kim",
        "O'Brien", "Muller", "de la Cruz", "Mary-Jane Watson",
        "Jose da Silva", "Wang Wei",
    ]

    def test_software_and_placeholders_are_rejected(self):
        for value in self.SOFTWARE_AND_PLACEHOLDERS:
            with self.subTest(value=value):
                self.assertIsNotNone(
                    validate(NAME, value),
                    f"{value!r} was accepted as a person's name")

    def test_real_names_are_accepted(self):
        for value in self.REAL_PEOPLE:
            with self.subTest(value=value):
                self.assertIsNone(
                    validate(NAME, value),
                    f"{value!r} was rejected: {validate(NAME, value)}")

    def test_two_letter_names_are_real_names(self):
        """
        Wu, Li, Ng, Oh: surnames carried by hundreds of millions of people.
        A flat three-character floor erased them, which is the kind of
        rule that looks tidy and deletes a continent.
        """
        for value in ("Wu", "Li", "Ng", "Oh", "An", "Jo"):
            with self.subTest(value=value):
                self.assertIsNone(validate(NAME, value))

    def test_too_short_and_letterless_are_rejected(self):
        for value in ("a", "12", "--", "N/", " ", "123 456"):
            with self.subTest(value=value):
                self.assertIsNotNone(validate(NAME, value))

    def test_address_needs_some_substance(self):
        self.assertIsNotNone(validate(ADDRESS, "x"))
        self.assertIsNone(validate(ADDRESS, "221B Baker Street"))


class ExistingValidators(unittest.TestCase):
    """Regression cover for the rules that were already there."""

    def test_vin(self):
        self.assertIsNone(validate(VIN, "1HGCM82633A004352"))
        self.assertIsNotNone(validate(VIN, "1HGCM82633A00435"))    # 16 chars
        self.assertIsNotNone(validate(VIN, "1HGCM82633A0043I2"))   # has I

    def test_email(self):
        self.assertIsNone(validate(EMAIL, "a@b.co"))
        self.assertIsNotNone(validate(EMAIL, "a@b"))
        self.assertIsNotNone(validate(EMAIL, "not an email"))

    def test_battletag(self):
        self.assertIsNone(validate(BATTLENET, "Name#1234"))
        self.assertIsNotNone(validate(BATTLENET, "Name"))

    def test_phone_and_plate(self):
        self.assertIsNotNone(validate(PHONE, "123"))
        self.assertIsNone(validate(PHONE, "+1 407 555 0100"))
        self.assertIsNotNone(validate(PLATE, "A"))

    def test_private_addresses_are_not_leads(self):
        """
        Tool output is full of 127.0.0.1 and 192.168.x.x. On a home lab a
        192.168 picked up by accident points back at the investigator's own
        network.
        """
        for bad in ("127.0.0.1", "192.168.1.1", "10.0.0.1", "169.254.1.1"):
            with self.subTest(ip=bad):
                self.assertIsNotNone(validate(IP, bad))
        self.assertIsNone(validate(IP, "185.199.108.153"))


class UsefulUrl(unittest.TestCase):
    """
    The extension has to be read from the path. Splitting the whole URL on
    the last dot reads the query string too, so every versioned asset
    ("/a.min.js?v=2" -> "js?v=2") walked straight past the filter and became
    a seed.
    """

    ASSETS = [
        "https://site.net/a.min.js?v=2",
        "https://site.net/style.css?rev=9",
        "https://site.net/photo.PNG",
        "https://site.net/font.woff2",
        "https://site.net/clip.mp4",
        "https://site.net/app.js",
    ]
    PIVOTS = [
        "https://site.net/joao",
        "https://site.net/a.b/c",          # dot in a path segment, no extension
        "https://site.net/user/profile",
        "https://site.net/~someone",
    ]

    def test_assets_are_not_pivots(self):
        for u in self.ASSETS:
            with self.subTest(url=u):
                self.assertFalse(chain._useful_url(u))

    def test_profiles_are_pivots(self):
        for u in self.PIVOTS:
            with self.subTest(url=u):
                self.assertTrue(chain._useful_url(u))

    def test_noise_hosts_are_dropped(self):
        self.assertFalse(chain._useful_url("https://github.com/joao"))
        self.assertFalse(chain._useful_url("https://www.google.com/search?q=x"))

    def test_malformed_url_does_not_raise(self):
        for u in ("", "http://", "https://[", "not a url"):
            with self.subTest(url=u):
                self.assertIsInstance(chain._useful_url(u), bool)


class DeterministicOrder(unittest.TestCase):
    def test_generic_returns_a_stable_order(self):
        """
        _generic iterated a set, whose order varies with PYTHONHASHSEED
        between processes. The same case replayed produced the same findings
        in a different order, so two reports could not be diffed.
        """
        text = ("zeta@x.com alfa@x.com meio@x.com "
                "https://b.net/p https://a.net/p")
        first = chain._generic(text)
        self.assertEqual(first, chain._generic(text))
        emails = [v for k, v in first if k == EMAIL]
        self.assertEqual(emails, sorted(emails))


if __name__ == "__main__":
    unittest.main()
