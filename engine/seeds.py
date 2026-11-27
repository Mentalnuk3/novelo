"""
Lead types, normalisation and validation.

A seed is the pair (type, value). Everything in the engine turns around that:
a source declares which types it accepts, the router picks sources by type, and
the chaining step hands new seeds back to the queue.

Normalising on the way in is what makes deduplication work. "Joao_Silva",
"joao_silva" and " joao_silva " are the same person and must not become three
separate jobs.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

# ------------------------------------------------------------------ types

USERNAME = "username"
EMAIL = "email"
PHONE = "phone"
NAME = "name"
ADDRESS = "address"
DOMAIN = "domain"
URL = "url"
IP = "ip"
# social
INSTAGRAM = "instagram"
TIKTOK = "tiktok"
# games: every platform is its own type, because their identifiers do not
# interchange and a source that takes one would silently fail on another
ROBLOX = "roblox"
STEAM = "steam"
XBOX = "xbox"
MINECRAFT = "minecraft"
PSN = "psn"
BATTLENET = "battlenet"
# vehicle
VIN = "vin"
PLATE = "plate"
VEHICLE = "vehicle"   # "make|model|year", derived from the VIN

ALL_TYPES = (
    USERNAME, EMAIL, PHONE, NAME, ADDRESS, DOMAIN, URL, IP,
    INSTAGRAM, TIKTOK,
    ROBLOX, STEAM, XBOX, MINECRAFT, PSN, BATTLENET,
    VIN, PLATE, VEHICLE,
)

# readable label, used in the report and in the menu
LABELS = {
    USERNAME: "Username", EMAIL: "Email", PHONE: "Phone",
    NAME: "Person name", ADDRESS: "Address", DOMAIN: "Domain", URL: "URL",
    IP: "IP address",
    INSTAGRAM: "Instagram", TIKTOK: "TikTok",
    ROBLOX: "Roblox", STEAM: "Steam", XBOX: "Xbox", MINECRAFT: "Minecraft",
    PSN: "PlayStation Network", BATTLENET: "Battle.net",
    VIN: "VIN", PLATE: "Plate (US)",
    VEHICLE: "Vehicle",
}


# ---------------------------------------------------------- normalisation

_ws = re.compile(r"\s+")


def _handle(v: str) -> str:
    """Generic handle: no @, no whitespace, lowercase."""
    return _ws.sub("", v).lstrip("@").lower()


def normalize(kind: str, value: str) -> str:
    v = value.strip()
    if kind == XBOX:
        # An Xbox gamertag CAN contain a space ("Major Nelson"), and the API
        # search is literal: looking for "majornelson" returns fifteen
        # near-matches and does not return the real one. Stripping the space
        # here destroyed the query at its source. So: lowercase and collapse
        # repeated whitespace, but KEEP the space.
        return _ws.sub(" ", v).lstrip("@").lower()
    if kind in (USERNAME, INSTAGRAM, TIKTOK, ROBLOX, STEAM, MINECRAFT, PSN):
        return _handle(v)
    if kind == BATTLENET:
        # A BattleTag keeps its discriminator: Name#1234
        return _ws.sub("", v)
    if kind == EMAIL:
        return v.lower()
    if kind == PHONE:
        # digits only, keeping a leading + for international numbers
        d = re.sub(r"[^\d+]", "", v)
        return d if d.startswith("+") else "+1" + d if len(d) == 10 else d
    if kind == VIN:
        return re.sub(r"[^A-HJ-NPR-Z0-9]", "", v.upper())
    if kind == PLATE:
        return re.sub(r"[^A-Z0-9]", "", v.upper())
    if kind == DOMAIN:
        return v.lower().removeprefix("http://").removeprefix("https://").split("/")[0]
    if kind == IP:
        return v.strip("[]")
    if kind in (NAME, ADDRESS):
        return _ws.sub(" ", v)
    return v


# -------------------------------------------------------------- validation

_VIN_RE = re.compile(r"^[A-HJ-NPR-Z0-9]{17}$")   # no I, O or Q, by standard
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_BTAG_RE = re.compile(r"^.{3,12}#\d{4,6}$")

# Document metadata is the main producer of NAME seeds, and the Author and
# Creator fields are far more often the software that wrote the file than the
# person who wrote the document. Every one of these used to become a seed and
# then a dork: a search for "Microsoft Word" attached to the case.
#
# Placeholders from redacted whois land here too, for the same reason: the
# string is present, looks like a value, and names nobody.
_NAME_JUNK = re.compile(
    r"(?i)^\s*("
    r"redacted|redacted for privacy|privacy|private|protected|withheld|"
    r"n/?a|none|null|unknown|anonymous|no name|not disclosed|"
    r"user|users|admin|administrator|owner|author|guest|default|"
    r"microsoft|microsoft word|microsoft office|word|excel|powerpoint|"
    r"adobe|acrobat|adobe acrobat|indesign|photoshop|illustrator|"
    r"libreoffice|openoffice|google|google docs|docs|pages|canva|"
    r"skia|skia/pdf|chromium|chrome|safari|firefox|"
    r"pdfium|wkhtmltopdf|tcpdf|fpdf|ghostscript|quartz|latex|pdftex"
    r")\s*$")


def validate(kind: str, value: str) -> str | None:
    """Returns an error message, or None if the seed is usable."""
    if kind not in ALL_TYPES:
        return f"unknown seed type: {kind}"
    if not value:
        return "empty value"
    if kind == VIN and not _VIN_RE.match(value):
        return "a VIN needs 17 characters and never contains I, O or Q"
    if kind == EMAIL and not _EMAIL_RE.match(value):
        return "malformed email address"
    if kind == BATTLENET and not _BTAG_RE.match(value):
        return "a BattleTag looks like Name#1234"
    if kind == PHONE and len(re.sub(r"\D", "", value)) < 8:
        return "phone number too short"
    if kind == PLATE and not (2 <= len(value) <= 8):
        return "plate outside the expected length"
    if kind == IP:
        # Private, loopback and reserved addresses are nobody's lead. Tool
        # output is full of 127.0.0.1 and 192.168.x.x, and each one would
        # become an ASN lookup that does not exist. Worse: on a home lab, a
        # 192.168.x.x picked up by accident points back at your own network.
        import ipaddress
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return "invalid IP address"
        if not ip.is_global:
            return "private or reserved IP address, not a lead"
    if kind == NAME:
        # Two characters is allowed when every one of them is a letter.
        # "Wu", "Li", "Ng" and "Oh" are real surnames carried by hundreds of
        # millions of people; a flat three-character floor quietly erased
        # them. Anything shorter, or two characters that are not both
        # letters, is noise from a parser.
        if len(value) < 2 or (len(value) == 2 and not value.isalpha()):
            return "too short to be a person's name"
        if _NAME_JUNK.match(value):
            return (f"'{value}' is software or a placeholder, "
                    f"not a person's name")
        if not any(c.isalpha() for c in value):
            return "a person's name needs at least one letter"
    if kind == ADDRESS and len(value) < 6:
        return "address too short to be an address"
    return None


# -------------------------------------------------------------------- seed


@dataclass(frozen=True)
class Seed:
    kind: str
    value: str
    # where it came from: None for a seed you typed, otherwise the source name
    origin: str | None = None
    depth: int = 0
    # Weight of this lead, 1 to 100. Whoever produced the seed decides what it
    # is worth: a response from a verified API is worth a lot, a regex hit in
    # raw text is worth little. This is what lets the depth go up without the
    # queue exploding, because a weak lead still lands on the map but stops
    # generating queries once you are deep enough.
    #
    # 100 is the default because a seed YOU typed does not have to prove
    # anything: you vouched for it.
    confidence: int = 100
    seen_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )

    @classmethod
    def make(cls, kind: str, value: str, origin: str | None = None,
             depth: int = 0, confidence: int = 100):
        v = normalize(kind, value)
        err = validate(kind, v)
        if err:
            raise ValueError(f"{LABELS.get(kind, kind)}: {err}")
        return cls(kind=kind, value=v, origin=origin, depth=depth,
                   confidence=max(1, min(100, int(confidence))))

    @property
    def key(self) -> str:
        """Deduplication key. Type plus normalised value, nothing else."""
        return f"{self.kind}:{self.value}"

    def __str__(self) -> str:
        return f"{LABELS.get(self.kind, self.kind)}={self.value}"
