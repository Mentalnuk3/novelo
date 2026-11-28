"""
The source registry. One entry per platform.

Adding a platform means adding one Source below. The runner and the router are
generic and never need to know it exists.

The `verified` field says whether the endpoint was checked against real
documentation or written from memory. An unverified source runs the same, but
the report flags it. That field exists because memory produces wrong endpoints
with total confidence, and a confident wrong endpoint is worse than a missing
one: it returns 404 and you read that as "the person is not there".

Read the notes. Almost every one of them exists because something broke in a
real case, and the note says what broke.
"""
from __future__ import annotations

from dataclasses import dataclass

from seeds import (
    ADDRESS, BATTLENET, DOMAIN, EMAIL, INSTAGRAM, IP, MINECRAFT, NAME, PHONE,
    PLATE, PSN, ROBLOX, STEAM, TIKTOK, URL, USERNAME, VEHICLE, VIN, XBOX,
)

CLI, HTTP, DORKS = "cli", "http", "dorks"
HIGH, MEDIUM, LOW, MANUAL = "high", "medium", "low", "manual"


@dataclass(frozen=True)
class Source:
    name: str
    label: str
    accepts: tuple[str, ...]           # seed types this source takes
    kind: str                          # CLI | HTTP | DORKS
    confidence: str
    yields: tuple[str, ...] = ()       # seed types it usually returns
    command: str | None = None         # CLI template, {value} interpolated
    url: str | None = None             # HTTP template
    method: str = "GET"
    needs_key: str | None = None       # environment variable name

    # A file that must exist for this source to run, with ~ expanded.
    #
    # Exists because of GHunt, whose credential is not an environment variable
    # but a session written to disk by an interactive command. Without this
    # field it would be reported as "skipped, missing key" naming a key that
    # does not exist, or worse, it would run and fail looking like a network
    # error.
    needs_file: str | None = None

    # Weight of the leads this source's extractor produces, 1 to 100.
    #
    # Exists because the weight used to come from `verified`, and `verified`
    # means "HTTP endpoint checked against documentation". A command line tool
    # HAS NO endpoint, so it always landed on 65 and got cut at depth 2. On a
    # real case that quietly shelved the registrant name and their personal
    # email coming out of whois, which is the best thing that source produces.
    #
    # Leave as None to follow the default rule: 90 if verified, 65 if not.
    extractor_weight: int | None = None

    paid: bool = False
    verified: bool = False             # endpoint checked against the live API
    note: str = ""
    queries: tuple[str, ...] = ()      # DORKS only
    value_pattern: str | None = None   # regex the value must match
    key_param: str | None = None       # query parameter name for the value

    # This source returns data covered by the US Driver's Privacy Protection
    # Act, and its payload must be filtered BEFORE it is written to disk.
    #
    # A declared property rather than `if src.name == "plate_to_vin"` buried
    # in runner. The guard is the legal reason this source may be used at
    # all; if someone adds a second plate or registration lookup and the
    # check is a hardcoded name, the new source writes protected fields to
    # disk and nothing anywhere says it was supposed to.
    dppa_guard: bool = False

    # Seconds this source gets before runner kills its process group.
    # None means the global TIMEOUT_CLI.
    #
    # One ceiling for everything is wrong in both directions: whois answers
    # in under a second and should never hold a worker for ten minutes, while
    # maigret against a wide list legitimately needs several. Before this a
    # hung whois cost the same wall clock as a working maigret.
    timeout: int | None = None


REGISTRY: tuple[Source, ...] = (

    # ----------------------------------------------------------- username
    Source("sherlock", "Sherlock", (USERNAME,), CLI, HIGH,
           yields=(URL, USERNAME),
           command="sherlock {value} --print-found --no-color --folderoutput {outdir}",
           note="Hundreds of sites. The cheapest pivot there is."),

    Source("maigret", "Maigret", (USERNAME,), CLI, HIGH,
           yields=(URL, USERNAME, NAME, EMAIL),
           command="maigret {value} --folderoutput {outdir} --json simple",
           note="Covers more sites than Sherlock and extracts more fields."),

    Source("whatsmyname", "WhatsMyName", (USERNAME,), CLI, HIGH,
           yields=(URL,),
           command="python3 wmn.py {value}",
           timeout=90,
           note="The community repository is only the JSON list, with no "
                "executable. wmn.py consumes that list. Worth running next to "
                "Sherlock because the list is maintained by different people, "
                "and agreement between independent tools is worth more than "
                "one tool being sure."),

    Source("username_dorks", "Username: dork pack", (USERNAME,), DORKS, MANUAL,
           queries=(
               '"{value}"',
               '"{value}" (site:pastebin.com OR site:ghostbin.com OR site:justpaste.it)',
               '"{value}" (site:reddit.com OR site:x.com OR site:bsky.app)',
               '"{value}" ("gmail.com" OR "hotmail.com" OR "outlook.com")',
               '"{value}" (discord OR telegram OR whatsapp)',
               '"{value}" (site:github.com OR site:gitlab.com)',
           ),
           note="A handle is the cheapest pivot in existence: people reuse the "
                "same one everywhere for years. The query pairing the handle "
                "with mail providers is there because leaked signup data tends "
                "to show up indexed as 'handle plus address'."),

    # -------------------------------------------------------------- email
    Source("holehe", "Holehe", (EMAIL,), CLI, HIGH,
           yields=(USERNAME,),
           command="holehe {value} --only-used --no-color",
           timeout=120,
           note="Tells you which services the address is registered with, "
                "without alerting the owner."),

    Source("ghunt_email", "GHunt: Google account", (EMAIL,), CLI, HIGH,
           yields=(NAME, USERNAME, ADDRESS),
           command="python3 gh.py {value}",
           timeout=180,
           needs_file="~/.malfrats/ghunt/creds.m",
           extractor_weight=80, verified=True,
           note="Fills the Gmail hole. A public mail provider never becomes a "
                "domain seed, so until this existed a @gmail.com address got "
                "nothing but holehe and dorks, and Gmail is the most common "
                "provider there is. Returns the Gaia ID, profile photo, which "
                "Google services are in use, the Play Games profile, Maps "
                "reviews and public calendar. "
                "SHAPE CHECKED against a real response, with one caveat: the "
                "test profile had a null play_games block, so the field names "
                "in THAT block still come from reading the GHunt source rather "
                "than from a response. "
                "THE REAL NAME DOES NOT COME BACK, and that is confirmed: "
                "names.PROFILE.fullname exists and arrives EMPTY, which is why "
                "the line printing it is commented out inside GHunt itself. "
                "What pays here is the Play Games handle and the Maps places. "
                "NEEDS GHUNT FROM GIT, not from PyPI: release 2.3.4 dies with "
                "KeyError 'container' reading coverPhoto because Google changed "
                "that field's shape. Master fixed it and never cut a release. "
                "CREDENTIAL: cookies, OSIDs and an Android master token from a "
                "signed-in account. That is broad account access, not a scoped "
                "key. Throwaway account, always."),

    Source("email_dorks", "Email: dork pack", (EMAIL,), DORKS, MANUAL,
           queries=(
               '"{value}"',
               '"{value}" (site:pastebin.com OR site:ghostbin.com OR site:justpaste.it)',
               '"{value}" (breach OR leak OR dump OR combolist)',
               '"{value}" (resume OR cv OR "phone" OR "contact")',
               '"{value}" filetype:pdf OR filetype:xlsx OR filetype:csv',
               '"{value}" (site:olx.com.br OR site:mercadolibre.com OR '
               'site:milanuncios.com OR site:gumtree.com)',
           ),
           note="Old breach data stays indexed on paste sites for years. The "
                "file query catches signup spreadsheets published by accident, "
                "which usually carry a phone number and an address alongside. "
                "The last query covers a hole holehe has: it checks 144 "
                "services and not one of them is a regional marketplace, which "
                "is exactly where the same address shows up next to a phone "
                "number and a city in a three year old classified ad."),

    # ------------------------------------------------------------- domain
    Source("crt_sh", "crt.sh: certificate transparency", (DOMAIN,), HTTP, HIGH,
           yields=(DOMAIN, URL),
           url="https://crt.sh/?q=%25.{value}&output=json",
           verified=True,
           note="A certificate issued for a domain is a public record. Finds "
                "subdomains that never appeared in DNS or in a search engine. "
                "No key, no install, and it never touches the target."),

    Source("subfinder", "Subfinder", (DOMAIN,), CLI, HIGH,
           yields=(DOMAIN,),
           command="subfinder -d {value} -silent -all",
           timeout=180,
           note="Fast passive enumeration across dozens of sources. A Go "
                "binary, so no dependency conflict with the Python venv."),

    Source("amass", "Amass (OWASP)", (DOMAIN,), CLI, HIGH,
           yields=(DOMAIN, URL),
           command="amass enum -passive -d {value} -timeout 5",
           note="Digs deeper than subfinder and takes longer. Passive mode on "
                "purpose: active mode TOUCHES the target and can be seen."),

    Source("whois_domain", "whois", (DOMAIN,), CLI, HIGH,
           yields=(NAME, EMAIL),
           command="whois {value}",
           timeout=45,
           extractor_weight=85,
           note="Registrar, dates and registrant. GDPR redacted the contact on "
                "most European domains, but company domains and several "
                "country TLDs still carry the organisation and sometimes a "
                "personal address: on one real test it returned the technical "
                "contact's name and his personal Gmail. THE CREATION DATE is "
                "worth something on its own: a domain registered three weeks "
                "ago behind a scam tells the whole story."),

    Source("dns_a", "DNS: A record", (DOMAIN,), HTTP, HIGH,
           yields=(IP,),
           url="https://dns.google/resolve?name={value}&type=A",
           verified=True,
           note="DNS over HTTPS, no key. It goes out through whatever tunnel "
                "the box uses, unlike dig, which would hit the system "
                "resolver. Only type 1 records become seeds: type 5 is CNAME "
                "and its data field carries a NAME, not an address."),

    Source("domain_dorks", "Domain: dork pack", (DOMAIN,), DORKS, MANUAL,
           queries=(
               'site:{value}',
               'site:{value} (contact OR about OR team OR staff)',
               'site:{value} filetype:pdf',
               '"{value}" -site:{value}',
           ),
           note="crt.sh and subfinder find subdomains; a search engine finds "
                "CONTENT. The last query looks for whoever talks about the "
                "domain without being the domain, which is how you find "
                "partners, suppliers and customers."),

    # ----------------------------------------------------------------- ip
    Source("ripe_asn", "RIPEstat: who owns this IP", (IP,), HTTP, HIGH,
           url="https://stat.ripe.net/data/prefix-overview/data.json?resource={value}",
           verified=True,
           note="Prefix, autonomous system number and THE HOLDER'S NAME in a "
                "single call. No key, no signup. Useful for telling apart "
                "someone hosting on a mainstream cloud from someone hosting on "
                "a bulletproof provider, which is a signal by itself. It "
                "deliberately yields no seed: an ASN holder is an "
                "infrastructure company, not the person under investigation, "
                "and turning it into a name seed would only fill the case with "
                "dorks about Cloudflare."),

    # ------------------------------------------------------ social networks
    Source("instaloader", "Instaloader", (INSTAGRAM,), CLI, HIGH,
           yields=(NAME, URL, EMAIL),
           command="instaloader --no-posts --no-profile-pic "
                   "--dirname-pattern {outdir} profile {value}",
           note="Replaces Osintgram, which is dead and burns the account you "
                "use with it."),

    # TokIntel is deliberately absent: there is no installable package, only
    # forks of the same abandoned script. A registered source that never runs
    # is worse than a missing one, because it disappears into the error list
    # and nobody notices TikTok went uncovered. A dork pack promises only what
    # it delivers.
    Source("tiktok_dorks", "TikTok: dork pack", (TIKTOK,), DORKS, MANUAL,
           queries=(
               'site:tiktok.com/@{value}',
               '"{value}" site:tiktok.com',
               '"@{value}" (instagram OR snapchat OR discord OR telegram)',
               '"{value}" site:urlebird.com OR site:tiktokv.com',
               '"{value}" tiktok ("real name" OR "my name is")',
           ),
           note="TikTok blocks scraping without a browser. The mirrors "
                "(urlebird and friends) are indexed by search engines and "
                "sometimes still hold a post that was deleted on the original."),

    # -------------------------------------------------------------- phone
    Source("phoneinfoga", "PhoneInfoga", (PHONE,), CLI, MEDIUM,
           yields=(NAME, URL),
           command="phoneinfoga scan -n {value}",
           timeout=90,
           note="Carrier and region are reliable. The name, almost never."),

    Source("phone_dorks", "Phone: dork pack", (PHONE,), DORKS, MANUAL,
           queries=(
               '"{value}"',
               '"{value}" (site:facebook.com OR site:instagram.com)',
               '"{value}" (whatsapp OR telegram)',
               '"{value}" (classified OR "for sale" OR listing)',
               '"{value}" (resume OR cv OR contact)',
           ),
           note="PhoneInfoga gives you carrier and region, never a name. Names "
                "come from classified ads and resumes, which get indexed and "
                "stay online for years."),

    # ==================== GAMES: ONE SOURCE PER PLATFORM ==================

    Source("roblox_profile", "Roblox: profile", (ROBLOX,), HTTP, HIGH,
           yields=(USERNAME, NAME),
           url="https://users.roblox.com/v1/usernames/users",
           method="POST", verified=True,
           value_pattern=r"^(?!\d+$).+",
           note="Resolves a username to a numeric id. The id is stable, the "
                "name is not. The value_pattern refuses digit-only values, and "
                "that matters: without it, the id THIS SOURCE just produced "
                "comes back to it as if it were a handle, and Roblox returns "
                "A DIFFERENT PERSON whose name happens to be that number. A "
                "false lead that looks exactly like a legitimate chain."),

    Source("roblox_history", "Roblox: username history", (ROBLOX,), HTTP, HIGH,
           yields=(USERNAME, ROBLOX),
           url="https://users.roblox.com/v1/users/{value}/username-history",
           verified=True, value_pattern=r"^\d+$",
           note="THE PIVOT. Returns previous usernames UNCENSORED. Someone who "
                "changes their handle after being reported expects that to be "
                "the end of it, and this links the account back to what it did "
                "before."),

    Source("steam_resolve", "Steam: resolve vanity URL", (STEAM,), HTTP, HIGH,
           yields=(STEAM,),
           url="https://api.steampowered.com/ISteamUser/ResolveVanityURL/v1/",
           needs_key="STEAM_API_KEY",
           key_param="vanityurl", verified=True,
           value_pattern=r"^(?!\d{17}$).+",
           note="Custom URL to SteamID64. Parameter: vanityurl. Only takes a "
                "handle: a SteamID64 that is already resolved never comes back "
                "here. Without this source the whole Steam chain is dead, "
                "because summary and friends would receive the raw handle."),

    Source("steam_summary", "Steam: profile", (STEAM,), HTTP, HIGH,
           yields=(NAME, URL, USERNAME),
           url="https://api.steampowered.com/ISteamUser/GetPlayerSummaries/v2/",
           needs_key="STEAM_API_KEY",
           key_param="steamids", verified=True,
           value_pattern=r"^\d{17}$",
           note="Real name when filled in, country, account creation date. "
                "Parameter: steamids, plural. REQUIRES a 17 digit SteamID64: "
                "given a handle it returns an empty players list with HTTP "
                "200, which is a false success. Comes chained from "
                "steam_resolve."),

    Source("steam_friends", "Steam: friend list", (STEAM,), HTTP, HIGH,
           yields=(STEAM,),
           url="https://api.steampowered.com/ISteamUser/GetFriendList/v1/",
           needs_key="STEAM_API_KEY",
           key_param="steamid", verified=True,
           value_pattern=r"^\d{17}$",
           note="The only direct social graph in the whole set, when public. "
                "Parameter: steamid, singular. The three Steam endpoints use "
                "three different parameter names, and one fixed guess broke "
                "two of the three."),

    Source("xbox_profile", "Xbox: profile", (XBOX,), HTTP, MEDIUM,
           yields=(NAME, USERNAME),
           url="https://api.xbl.io/v2/search/{value}",
           needs_key="OPENXBL_KEY", verified=True,
           note="CHECKED with a real key. Shape: {code, content:{people:[45 "
                "fields]}}, with people NESTED inside content and not at the "
                "top level as the documentation suggests. The search is FUZZY: "
                "it returns 15 results, one right and fourteen with similar "
                "names, so the extractor only accepts an exact match. A "
                "gamertag CAN contain spaces, which is why the XBOX seed type "
                "preserves them during normalisation: stripping the space "
                "destroyed the query at the source and returned fourteen "
                "strangers who looked like findings."),

    Source("minecraft_uuid", "Minecraft: UUID", (MINECRAFT,), HTTP, HIGH,
           yields=(USERNAME,),
           url="https://api.mojang.com/users/profiles/minecraft/{value}",
           verified=True,
           note="200 with a UUID for a name that exists, 404 for one that does "
                "not. No key. Mojang removed name history in 2022, so this "
                "gives you the UUID and the current name only."),

    # There is no psn_profile source, and the reason is worth writing down.
    # An earlier version of this registry called a binary named
    # `psnawp-lookup`. That command does not exist: PSNAWP is a Python
    # LIBRARY, not a CLI, and no package by that name exists on PyPI at all.
    # It was written from memory and would have failed on every seed with
    # "tool missing" while looking like a real source in the registry.
    #
    # Doing it properly needs an `npsso` code lifted from a logged-in
    # PlayStation account, which expires roughly every two months. That is the
    # same trade GHunt asks for, with a shorter fuse, so it does not belong in
    # a default install. If you want it, add it deliberately.
    Source("psn_dorks", "PSN: dork pack", (PSN,), DORKS, MANUAL,
           queries=(
               '"{value}"',
               '"{value}" (site:reddit.com OR site:psnprofiles.com)',
               '"{value}" (site:truetrophies.com OR site:exophase.com)',
               '"{value}" (clan OR crew OR "looking for group" OR LFG)',
           ),
           note="PSN has no third party lookup without an authenticated "
                "session. The trophy tracking sites (psnprofiles, "
                "truetrophies, exophase) index public profiles and are "
                "reachable through a search engine, which covers most of what "
                "the API would have given you anyway."),

    Source("battlenet_dorks", "Battle.net: dork pack", (BATTLENET,), DORKS, MANUAL,
           queries=(
               '"{value}"',
               '"{value}" site:reddit.com',
               '"{value}" site:discord.com OR site:discordapp.com',
               '"{value}" site:battlefy.com OR site:esea.net',
               '"{value}" LFG OR "looking for group"',
           ),
           note="Blizzard's API only returns data about the authenticated user "
                "themselves. There is no third party lookup. A BattleTag is "
                "worth using as a SEARCH STRING, not as a query target."),

    Source("gamertag_dorks", "Game handle: dork pack",
           (ROBLOX, STEAM, XBOX, PSN, MINECRAFT), DORKS, MANUAL,
           queries=(
               '"{value}" (site:reddit.com OR site:discord.com)',
               '"{value}" (clan OR guild OR "looking for group" OR LFG)',
               '"{value}" (site:twitch.tv OR site:youtube.com)',
               '"{value}" (report OR banned OR cheating OR toxic)',
           ),
           note="Harassment inside a game leaves its trail OUTSIDE the game: a "
                "screenshot on Reddit, a clip on Twitch, a complaint on a clan "
                "forum. The report query is usually the one that pays, because "
                "another victim already wrote it down."),

    # ------------------------------------------------------------ vehicle
    Source("nhtsa_vin", "NHTSA: decode VIN", (VIN,), HTTP, HIGH,
           url="https://vpic.nhtsa.dot.gov/api/vehicles/DecodeVinValues/{value}?format=json",
           verified=True,
           note="Official, free, no key, no rate limit. Up to 140 attributes."),

    Source("nhtsa_recalls", "NHTSA: recalls", (VEHICLE,), HTTP, HIGH,
           url="https://api.nhtsa.gov/recalls/recallsByVehicle"
               "?make={p0}&model={p1}&modelYear={p2}",
           verified=True,
           note="Takes make, model and year, NOT the VIN. Comes chained from "
                "nhtsa_vin, which decodes the VIN first. Free, no key."),

    Source("plate_to_vin", "Plate to VIN", (PLATE,), HTTP, MEDIUM,
           yields=(VIN,),
           url="https://api.platetovin.com/convert",
           needs_key="PLATETOVIN_KEY", paid=True,
           dppa_guard=True,
           note="The ONLY paid hop in the chain. After it the VIN goes into "
                "NHTSA for free. An ALLOW-LIST runs on the response: only "
                "vehicle fields survive, owner fields are dropped on the way "
                "in, before anything reaches disk (DPPA, 18 U.S.C. 2721)."),

    # ============ DORKS ON DISCOVERED LEADS: where a case opens up =========
    #
    # These run on what the engine FOUND, not only on what you typed. Without
    # them a handle found by sherlock and an address found by holehe die
    # inside the source that produced them.

    Source("exif_meta", "File metadata (ExifTool)", (URL,), CLI, HIGH,
           yields=(NAME, ADDRESS),
           command="python3 meta.py {value}",
           timeout=60,
           extractor_weight=85,
           value_pattern=r"(?i)^https?://\S+\.(pdf|docx?|xlsx?|pptx?|rtf|"
                         r"jpe?g|tiff?|heic|mp4|mov)(\?\S*)?$",
           note="WARNING: the ONLY source that TOUCHES THE TARGET. Every other "
                "one reads a third party index. This downloads a file from the "
                "server of the person being investigated and shows up in their "
                "access log with a date, a time and your exit IP. In exchange: "
                "the Author field of a published document usually carries the "
                "real name of whoever wrote it rather than an account handle, "
                "and an untouched photo carries GPS coordinates. Nobody "
                "cleans metadata. Caps at 20 MB and deletes the file "
                "afterwards. The value_pattern is what stops it trying to "
                "download the 25 profile URLs sherlock just found: only "
                "document and media extensions get through."),

    Source("url_dorks", "Found URL: what else lives there", (URL,), DORKS, MANUAL,
           queries=(
               'site:{value}',
               'link:{value}',
               '"{value}"',
           ),
           note="A URL found by sherlock or maigret is only the front door. "
                "Asking a search engine what ELSE exists at that address "
                "usually turns up old posts the profile no longer shows."),

    # -------------------------------------------- no tool exists, dorks only
    Source("name_dorks", "Person name: dork pack", (NAME,), DORKS, MANUAL,
           queries=(
               '"{value}"',
               '"{value}" site:linkedin.com',
               '"{value}" site:facebook.com',
               '"{value}" filetype:pdf',
               '"{value}" ("obituary" OR "arrested" OR "lawsuit")',
           ),
           note="No CLI tool takes a person's name and returns anything "
                "useful. The engine hands you a ready query instead of "
                "pretending to run a tool."),

    Source("address_dorks", "Address: dork pack", (ADDRESS,), DORKS, MANUAL,
           queries=(
               '"{value}"',
               '"{value}" site:zillow.com OR site:realtor.com',
               '"{value}" ("property record" OR "county assessor")',
           ),
           note="Property records are held per county in the US and per "
                "municipality almost everywhere else. There is no national "
                "API."),
)

# ------------------------------------------------------------- routing

BY_SEED: dict[str, list[Source]] = {}
for _s in REGISTRY:
    for _k in _s.accepts:
        BY_SEED.setdefault(_k, []).append(_s)

BY_NAME: dict[str, Source] = {s.name: s for s in REGISTRY}


def by_name(name: str) -> dict:
    """
    Look a source up by name, as a plain dict. Returns {} for an unknown name.

    The report reads stored results, and the database keeps only the source
    NAME. An old case can reference a source that has since left the registry,
    and this has to come back empty rather than raise and take the whole report
    generation down with it.
    """
    s = BY_NAME.get(name)
    return {"kind": s.kind, "verified": s.verified, "label": s.label} if s else {}


def for_seed(kind: str) -> list[Source]:
    """Sources that accept this seed type."""
    return BY_SEED.get(kind, [])


def applicable(kind: str, value: str) -> list[Source]:
    """
    Sources that accept the type AND the shape of the value.

    A `roblox` seed can be a handle or a numeric id, and the history endpoint
    only takes an id: running it with a handle returns HTTP 400. Filtering here
    avoids a call that is already known to fail.
    """
    import re as _re
    return [s for s in BY_SEED.get(kind, [])
            if not s.value_pattern or _re.match(s.value_pattern, value)]


ENV_FILE_DEFAULT = "~/.novelo-env"


def load_env_file(path: str | None = None, env: dict | None = None) -> list[str]:
    """
    Read the keys apikey.sh wrote, into the environment. Returns the NAMES
    loaded, never the values.

    Until this existed, only the `ot` shell wrapper sourced ~/.novelo-env, so
    the keys reached Python purely by inheritance. Anything that started a
    worker another way got none of them: the case then recorded every keyed
    source as "skipped, missing environment variable STEAM_API_KEY" with the
    key sitting on disk the whole time. The report was honest about what
    happened and pointed at the wrong cause, which sent the reader off to
    create a key they already had.

    An existing variable always wins. Someone who exported a key for one run
    means it for that run, and a file read later must not quietly replace it.
    """
    import os

    target = env if env is not None else os.environ
    p = os.path.expanduser(path or os.environ.get("NOVELO_ENV")
                           or ENV_FILE_DEFAULT)
    loaded: list[str] = []
    try:
        with open(p, encoding="utf-8") as fh:
            lines = fh.readlines()
    except OSError:
        return loaded          # no file is the normal case, not an error

    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:]
        name, sep, value = line.partition("=")
        name, value = name.strip(), value.strip()
        if not sep or not name or not value:
            continue
        # Shell quoting: apikey.sh writes bare values, but a hand-edited file
        # is the likely one to go wrong, and a key carrying a stray quote
        # fails authentication in a way that looks like a revoked key.
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if target.get(name):
            continue
        target[name] = value
        loaded.append(name)
    return loaded


def missing_keys(srcs: list[Source], env: dict) -> list[str]:
    """API keys these sources need and do not have."""
    return sorted({s.needs_key for s in srcs
                   if s.needs_key and not env.get(s.needs_key)})


def missing_file(src: Source) -> str | None:
    """Path of the credential file this source requires and does not have."""
    if not src.needs_file:
        return None
    import os.path
    p = os.path.expanduser(src.needs_file)
    return None if os.path.isfile(p) else p
