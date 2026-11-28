"""
Report rendering, in HTML and TXT.

HTML: self contained, no external resources, so it opens on a phone and keeps
working once downloaded, offline included.

TXT: for pasting into an email, a case note or a formal request.

SECURITY: everything reaching this file came from a hostile source. A profile
bio can contain HTML and script. Escaping is not cosmetic here: it is what
stops the target executing code in the browser of whoever reads the report.
"""
from __future__ import annotations

import html
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlparse

from seeds import (
    ADDRESS, BATTLENET, EMAIL, INSTAGRAM, LABELS, MINECRAFT, NAME, PHONE,
    PLATE, PSN, ROBLOX, STEAM, TIKTOK, URL, USERNAME, VIN, XBOX,
)
from runner import ENGINES, build_dorks
import sources

E = html.escape


def _fmt(ts: str) -> str:
    try:
        return datetime.fromisoformat(ts).strftime("%d/%m/%Y %H:%M UTC")
    except (ValueError, TypeError):
        return ts or "-"


def _collect(store, cid: str) -> dict:
    case = store.get_case(cid)
    if not case:
        raise ValueError(f"unknown case: {cid}")
    seeds_ = store.db.execute(
        "SELECT * FROM seeds WHERE case_id=? ORDER BY depth, added_at", (cid,)).fetchall()
    results = store.results(cid)
    # Every source that produced each value, not only the first. Empty for a
    # case collected before the table existed; _findings falls back to the
    # seed's own weight so those still render.
    by_key = store.seed_sources(cid)
    return {
        "case": case,
        "seeds": seeds_,
        "findings": _findings(seeds_, by_key),
        "results": results,
        "prog": store.progress(cid),
        "typed_in": [s for s in seeds_ if not s["origin"]],
        "discovered": [s for s in seeds_ if s["origin"]],
        "dorks": [r for r in results if r["status"] == "manual"],
        # Only HTTP sources enter the provenance warning. That warning exists
        # for one specific risk: an endpoint written from memory and never
        # checked against documentation. A command line tool has no endpoint of
        # mine, and a dork pack calls nothing; listing both made the warning
        # cite sherlock, maigret and eight dork packs, and then nobody reads it.
        "unverified": sorted({
            r["source"] for r in results
            if not r["verified"]
            and (sources.by_name(r["source"]) or {}).get("kind") == sources.HTTP}),
        "errors": [r for r in results if r["status"] == "error"],
        "skipped": [r for r in results if r["status"] == "skipped"],
        # Ran, produced real findings, then died partway. Its own section,
        # because it is the one failure that LOOKS like a clean result: the
        # findings are genuine and the silence about everything it never
        # reached is not. Guarded with .keys() so a case collected before the
        # column existed still renders.
        "incomplete": [r for r in results
                       if "incomplete" in r.keys() and r["incomplete"]],
        "dppa": [r for r in results if r["dppa_dropped"]],
        # A lead that made it onto the map but was never chased, because its
        # weight was low this deep. It needs its own section: seeing the box on
        # the map makes you assume it already went to the sources. It did not.
        "noted": [s for s in seeds_ if s["state"] == "noted"],
    }


# ========================================================== cruzamentos

# Strength order. A name is what ties everything to a real person; email and
# phone are unique; a handle is cheap but repeats. Address and VIN come last
# because they only mean anything crossed with a name.
STRENGTH = (NAME, EMAIL, PHONE, USERNAME, INSTAGRAM, TIKTOK,
         ROBLOX, STEAM, XBOX, PSN, MINECRAFT, BATTLENET, ADDRESS, VIN, PLATE)
MAX_CROSSREFS = 15


def _crossrefs(seeds_: list) -> list[dict]:
    """
    A query combining TWO leads from the case.

    This is what an investigator does by hand and no tool does on its own:
    "Jane Doe" alone returns a million results and is worth nothing. "Jane
    Doe" + "bluegg" returns the person, or returns nothing, and that is
    informative too, because it means the two leads have never appeared
    together anywhere indexed.

    It crosses DIFFERENT types, and handle with handle: two distinct handles
    showing up on the same page is what proves they are the same person.
    """
    by_strength = {k: i for i, k in enumerate(STRENGTH)}
    strongest = sorted(
        [s for s in seeds_ if s["kind"] in by_strength],
        key=lambda s: (by_strength[s["kind"]], s["depth"]))[:8]

    seen, pairs = set(), []
    for i, a in enumerate(strongest):
        for b in strongest[i + 1:]:
            if a["kind"] == b["kind"] and a["kind"] not in (USERNAME,):
                continue          # two addresses together say nothing
            va, vb = str(a["value"]), str(b["value"])
            if va.lower() == vb.lower():
                continue
            key_ = tuple(sorted((va.lower(), vb.lower())))
            if key_ in seen:
                continue
            seen.add(key_)
            pairs.append((a, b, va, vb))
            if len(pairs) >= MAX_CROSSREFS:
                break
        if len(pairs) >= MAX_CROSSREFS:
            break

    out = []
    for a, b, va, vb in pairs:
        d = build_dorks(('"{a}" "{b}"',), {"a": va, "b": vb})[0]
        d["pair"] = (f"{LABELS.get(a['kind'], a['kind'])} + "
                    f"{LABELS.get(b['kind'], b['kind'])}")
        out.append(d)
    return out


# ========================================================= possiveis achados
#
# Why this section exists.
#
# The report used to print every lead in the order it was found, each with the
# weight of whatever produced it. On a real case that meant thirty-nine lines
# reading `weight: 45`, because every command line tool yields the same
# number. A score where everything scores the same ranks nothing, and a reader
# with no ranking reads the first five lines and stops.
#
# Two things were being thrown away, both measured on case a real case:
#
#   1. AGREEMENT. duolingo.com was found by sherlock, maigret AND whatsmyname;
#      four more platforms by two tools each. extract() suppressed every
#      repeat as a duplicate, so the report could not tell the difference
#      between three tools agreeing and one tool guessing.
#
#   2. The same account reached by different URLs. sherlock returns
#      `duolingo.com/profile/builderman` and whatsmyname returns the API URL
#      `duolingo.com/2017-06-30/users?username=...`. Same platform, same
#      handle, same account, counted as two unrelated findings.
#
# Both are fixed below, and the second is what makes the first work: the
# agreement is only visible once the URLs are consolidated.

# Bonus for independent agreement. Deliberately shallow, and capped well under
# 100, for a reason worth stating: sherlock, maigret and whatsmyname SHARE
# much of their site list. Three of them agreeing is three programs running
# similar checks against the same platform, not three independent witnesses.
# It is evidence, and it is weaker evidence than the count suggests.
CORROBORATION_BONUS = {1: 0, 2: 15}
CORROBORATION_BONUS_MANY = 25

# Nothing the engine found may score as high as something the investigator
# typed. A typed seed is 100 because you vouched for it.
MAX_DISCOVERED_SCORE = 95

# Path segments that are route furniture, never the handle. Taking the first
# segment after a known prefix got this wrong on real URLs:
# /users/profiles/minecraft/builderman gave "profiles" and
# /user/tools/users_rating/?username=builderman gave "tools". Reading from the
# END and skipping these gives the handle in both.
_GENERIC_SEGMENTS = frozenset({
    "u", "user", "users", "profile", "profiles", "people", "member",
    "members", "author", "authors", "account", "accounts", "channel",
    "channels", "id", "search", "query", "avatar", "original", "api",
    "index", "home", "about", "tools", "minecraft", "detail", "view",
})

# Query parameters that carry the handle explicitly. Checked first, because
# when one is present it is unambiguous.
_QUERY_KEYS = ("username", "user", "handle", "name", "q", "query")

_LOOKS_LIKE_HANDLE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{1,38}$")
_VERSION_SEGMENT = re.compile(r"^v\d+$|^\d{4}-\d{2}-\d{2}$")
# A UUID is an asset identifier, never somebody's handle. Without this, an
# avatar URL on an image CDN became a "profile" whose handle was the file's
# UUID. A purely numeric id is NOT excluded: wikimapia and Roblox name
# accounts that way and those are real profiles.
_UUID_SEGMENT = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
# A served file. The extension list is short on purpose: only what the tools
# actually emit as avatars and documents, so a handle that happens to end in
# a dotted word is not mistaken for one.
_FILENAME = re.compile(
    r".+\.(?:jpe?g|png|gif|webp|svg|bmp|ico|mp4|mov|webm|mp3|wav|pdf|docx?|"
    r"xlsx?|pptx?|zip|gz|tar|json|xml|txt|css|js|html?)$", re.I)


def _clean_handle(raw: str) -> str:
    """
    Normalise a handle for GROUPING only; the original URL is still printed.

    Trailing punctuation is stripped because it is never part of a handle and
    it was splitting real groups: a case run against the value "builderman..."
    produced URLs carrying the dots alongside tool output that had cleaned
    them, so the same account on the same platform landed in two groups.
    """
    h = raw.strip().lstrip("@").rstrip(".,;:!-_")
    return h.lower()


def _platform_and_handle(url: str) -> tuple[str, str] | None:
    """
    (platform, handle) for a profile URL, or None when it is not one.

    The platform is the host without `www.`, which is enough here: these URLs
    come from tools that check one site per entry, so two URLs on the same
    host carrying the same handle are the same account. Going further and
    parsing registrable domains would need the Public Suffix List, a
    dependency this project already refused once for the whois name servers.

    None is the honest answer for a URL with no handle in it, such as a bare
    host or a CDN asset. Inventing a handle from the last path segment turned
    an avatar URL into a profile called "original".
    """
    try:
        u = urlparse(url)
    except ValueError:
        return None
    host = (u.netloc or "").lower().split(":")[0]
    if host.startswith("www."):
        host = host[4:]
    if not host or "." not in host:
        return None

    # A URL whose last segment is a file is an asset, not a profile, and
    # walking back past it finds the directory: /img/photo.jpg answered
    # "img". Bail out rather than invent a handle from a folder name.
    segments = [s for s in (u.path or "").split("/") if s]
    if segments and _FILENAME.match(unquote(segments[-1])):
        return None

    for key in _QUERY_KEYS:
        m = re.search(rf"(?:^|&){re.escape(key)}=([^&]+)", u.query or "", re.I)
        if m:
            h = _clean_handle(unquote(m.group(1)))
            if _LOOKS_LIKE_HANDLE.match(h):
                return host, h

    for seg in reversed([s for s in (u.path or "").split("/") if s]):
        h = _clean_handle(unquote(seg))
        # No test for a dot here. There was one, reading "a dot means a
        # filename", and it threw away real handles: a run returned the
        # account "fulano.tal" and the report demoted it out of the
        # profile list. Dots are ordinary in handles. The filename case is
        # already handled above, by extension, before this loop starts.
        if (not h or h in _GENERIC_SEGMENTS or _VERSION_SEGMENT.match(h)
                or _UUID_SEGMENT.match(h)
                or not _LOOKS_LIKE_HANDLE.match(h)):
            continue
        return host, h
    return None


def _who(sources_: list) -> str:
    """
    Who reported it, said in a way that cannot be misread as certainty.

    "confirmed by" is reserved for more than one source. A single tool saying
    something is not a confirmation of anything, and labelling it as one is
    how a report starts overstating what it knows.
    """
    names = [s for s in sources_ if s]
    if not names:
        return "source not recorded"
    if len(names) == 1:
        return f"reported only by {names[0]}"
    return f"reported by {len(names)}: {', '.join(names)}"


def _score(base: int, n_sources: int) -> int:
    """Source strength, plus a shallow bonus for independent agreement."""
    bonus = CORROBORATION_BONUS.get(n_sources, CORROBORATION_BONUS_MANY)
    return max(1, min(MAX_DISCOVERED_SCORE, int(base) + bonus))


def _searched_handles(seeds_: list) -> set[str]:
    """Handles the investigator typed, normalised the way groups are."""
    kinds = {USERNAME, INSTAGRAM, TIKTOK, ROBLOX, STEAM, XBOX, PSN,
             MINECRAFT, BATTLENET}
    return {_clean_handle(str(s["value"])) for s in seeds_
            if not s["origin"] and s["kind"] in kinds}


def _handle_matches(handle: str, searched: set[str]) -> bool:
    """
    Is this the handle that was searched for, or a different one?

    Containment both ways, because the tools clean the value differently:
    a case run against "builderman..." produced both "builderman..." and "builderman".
    A platform answering with an unrelated handle is not necessarily wrong,
    it may be an alias, but it is a different claim and gets said out loud
    rather than scored down, which would bury a genuine alias.
    """
    if not handle or not searched:
        return True          # nothing to compare against: make no claim
    return any(handle == s or handle in s or s in handle for s in searched)


def _findings(seeds_: list, by_key: dict[str, list[dict]]) -> dict:
    """
    What the engine believes it found, grouped by type and ranked.

    `by_key` is store.seed_sources(): every source that produced each value,
    not just the first. It is empty for a case collected before that table
    existed, and the fallback is the seed's own weight, so an old case still
    renders, just without any agreement to show.
    """
    def contributors(s) -> list[dict]:
        rows = by_key.get(s["key"]) or []
        if rows:
            return rows
        w = s["confidence"] if s["confidence"] is not None else 100
        return [{"source": s["origin"], "weight": w}] if s["origin"] else []

    profiles: dict[tuple[str, str], dict] = {}
    plain: dict[str, list[dict]] = {}

    for s in seeds_:
        if not s["origin"]:
            continue                  # typed in: it has its own section
        rows = contributors(s)
        base = max([r["weight"] for r in rows], default=
                   s["confidence"] if s["confidence"] is not None else 50)
        names = {r["source"] for r in rows if r["source"]}

        pair = _platform_and_handle(str(s["value"])) if s["kind"] == URL else None
        if pair:
            g = profiles.setdefault(pair, {
                "platform": pair[0], "handle": pair[1],
                "urls": [], "sources": set(), "base": 0,
                "depth": s["depth"], "noted": True})
            g["urls"].append(str(s["value"]))
            g["sources"] |= names
            g["base"] = max(g["base"], base)
            g["depth"] = min(g["depth"], s["depth"])
            # A group counts as chased if ANY of its URLs was.
            g["noted"] = g["noted"] and s["state"] == "noted"
        else:
            plain.setdefault(s["kind"], []).append({
                "value": str(s["value"]),
                "sources": sorted(names),
                "score": _score(base, len(names)),
                "depth": s["depth"],
                "noted": s["state"] == "noted",
            })

    searched = _searched_handles(seeds_)
    grouped = []
    for (platform, handle), g in profiles.items():
        grouped.append({
            "platform": platform, "handle": handle,
            "urls": sorted(set(g["urls"])),
            "sources": sorted(g["sources"]),
            "score": _score(g["base"], len(g["sources"])),
            "depth": g["depth"], "noted": g["noted"],
            "other_handle": not _handle_matches(handle, searched),
        })
    grouped.sort(key=lambda g: (-g["score"], -len(g["sources"]), g["platform"]))
    for kind in plain:
        plain[kind].sort(key=lambda f: (-f["score"], f["value"]))

    return {
        "profiles": grouped,
        "plain": plain,
        # Agreement is the headline, so say how much of it there is.
        "corroborated": sum(1 for g in grouped if len(g["sources"]) > 1)
                        + sum(1 for v in plain.values()
                              for f in v if len(f["sources"]) > 1),
    }


# The order the groups are printed in: what identifies a person first, what
# only matters once crossed with something else last.
FINDING_ORDER = (NAME, EMAIL, PHONE, USERNAME, INSTAGRAM, TIKTOK, ROBLOX,
                 STEAM, XBOX, PSN, MINECRAFT, BATTLENET, ADDRESS, VIN, PLATE)


# ================================================================== grafo


GROUP_LIMIT = 4     # above this, identical siblings collapse into one node


def _group_leaves(seeds_: list) -> list[dict]:
    """
    Collapse repeated siblings into a single node.

    One username runs through sherlock, maigret and whatsmyname and comes back
    with 75 URLs. Drawing 75 boxes is not a link map, it is a wall: the chain
    that matters (VIN -> vehicle -> recall) disappears inside it. The graph
    exists to show STRUCTURE; the full list is already in the table below it.

    Only leaves are grouped. A node with children stays whole, otherwise the
    chain would break in the middle.
    """
    d = [dict(r) for r in seeds_]
    has_children = {r["parent"] for r in d if r.get("parent")}
    children: dict = {}
    for r in d:
        children.setdefault(r.get("parent"), []).append(r)

    out, swallowed = [], set()
    for parent_key, items in children.items():
        groups: dict = {}
        for r in items:
            if r["key"] in has_children:      # has children: never grouped
                continue
            groups.setdefault((r["kind"], r["origin"]), []).append(r)
        for (kind, origin_), members in groups.items():
            if len(members) <= GROUP_LIMIT:
                continue
            for r in members:
                swallowed.add(r["key"])
            out.append({
                "key": f"__grupo__{parent_key}|{kind}|{origin_}",
                "kind": kind, "origin": origin_, "parent": parent_key,
                "depth": members[0]["depth"],
                "added_at": members[0]["added_at"],
                "value": f"{len(members)} items",
                "grouped": True,
            })
    out += [r for r in d if r["key"] not in swallowed]
    return out


def _graph_svg(seeds_: list, E) -> str:
    """
    Link graph in plain SVG, with no library.

    No library on purpose: the report is opened through an SSH tunnel, on a box
    that serves nothing but the file itself. Any CDN <script src> would give
    you a broken page at exactly the moment you are out on the street.

    The X axis is depth, the Y axis is position within a level. A wide level
    grows DOWNWARD, because a phone screen scrolls down for free; growing
    sideways would mean dragging.

    Colour carries exactly one piece of information, and it is the most
    important one in the report: what you typed versus what the engine found
    on its own.
    """
    if not seeds_:
        return ""
    nodes = _group_leaves(seeds_)
    levels: dict[int, list] = {}
    for s in sorted(nodes, key=lambda r: (r["depth"], r["added_at"] or "")):
        levels.setdefault(s["depth"], []).append(s)

    COL_W, ROW_H, BOX_W, BOX_H = 250, 46, 200, 30
    PAD_X, PAD_Y = 14, 14
    w = PAD_X * 2 + COL_W * max(1, len(levels))
    h = PAD_Y * 2 + ROW_H * max(len(v) for v in levels.values())

    pos = {}
    for d, items in levels.items():
        for i, s in enumerate(items):
            pos[s["key"]] = (PAD_X + d * COL_W, PAD_Y + i * ROW_H)

    out = [f'<div class="graph"><svg width="{w}" height="{h}" '
           f'viewBox="0 0 {w} {h}" role="img" '
           f'aria-label="Link graph between the leads in this case">']

    # edges first, so they pass behind the boxes
    for s in nodes:
        parent_key = s["parent"]
        if not parent_key or parent_key not in pos or s["key"] not in pos:
            continue
        x1, y1 = pos[parent_key]
        x2, y2 = pos[s["key"]]
        x1 += BOX_W; y1 += BOX_H / 2; y2 += BOX_H / 2
        meio = (x1 + x2) / 2
        out.append(f'<path d="M{x1},{y1} C{meio},{y1} {meio},{y2} {x2},{y2}" '
                   f'fill="none" stroke="var(--line)" stroke-width="1.5"/>')
        if s["origin"]:
            out.append(f'<text x="{(x1+x2)/2:.0f}" y="{(y1+y2)/2 - 4:.0f}" '
                       f'text-anchor="middle" font-size="9" fill="var(--mut)" '
                       f'font-family="ui-monospace,monospace">'
                       f'{E(str(s["origin"])[:22])}</text>')

    for s in nodes:
        x, y = pos[s["key"]]
        is_discovered = bool(s["origin"])
        grouped = bool(s.get("grouped"))
        borda = "var(--ac)" if is_discovered else "var(--line)"
        tracejado = ' stroke-dasharray="4 3"' if grouped else ""
        fundo = "var(--card)"
        weight = "600" if not is_discovered else "400"
        label_ = LABELS.get(s["kind"], s["kind"])
        valor = str(s["value"])
        if len(valor) > 24:
            valor = valor[:23] + chr(8230)
        out.append(
            f'<g><rect x="{x}" y="{y}" width="{BOX_W}" height="{BOX_H}" '
            f'rx="4" fill="{fundo}" stroke="{borda}" stroke-width="1.5"{tracejado}/>'
            f'<text x="{x+8}" y="{y+12}" font-size="8.5" fill="var(--mut)" '
            f'font-family="ui-monospace,monospace">{E(label_.upper())}</text>'
            f'<text x="{x+8}" y="{y+24}" font-size="11.5" fill="var(--fg)" '
            f'font-weight="{weight}" font-family="ui-monospace,monospace">'
            f'{E(valor)}</text></g>')

    out.append('</svg></div>')
    out.append('<p class="leg"><i style="background:var(--card);'
               'border:1.5px solid var(--line)"></i> you typed'
               '<i style="background:var(--card);border:1.5px solid var(--ac)">'
               '</i> o motor descobriu'
               '<i style="background:var(--card);border:1.5px dashed var(--ac)">'
               '</i> grouped (a items completa esta na tabela)</p>')
    return "".join(out)


# ================================================================== HTML

CSS = """
:root{--bg:#fbfbfa;--fg:#1a1a18;--mut:#6b6b66;--line:#e0e0dc;--card:#fff;
--ac:#1B5FA8;--warn:#9a5b00;--bad:#a02020;--ok:#1d6b3f}
@media(prefers-color-scheme:dark){:root{--bg:#14151a;--fg:#e8e8e4;--mut:#9a9a94;
--line:#2b2d35;--card:#1c1e25;--ac:#6fa8dc;--warn:#d9a441;--bad:#e07a7a;--ok:#6fc48f}}
*{box-sizing:border-box}
body{margin:0;padding:1rem;background:var(--bg);color:var(--fg);
font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
overflow-wrap:anywhere}
h1{font-size:1.3rem;margin:0 0 .2rem}h2{font-size:1.05rem;margin:1.6rem 0 .6rem;
padding-bottom:.3rem;border-bottom:1px solid var(--line)}
.sub{color:var(--mut);font-size:.85rem;margin:0 0 1rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:6px;
padding:.7rem .8rem;margin:.5rem 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:.5rem}
.kpi{text-align:center}.kpi b{display:block;font-size:1.5rem;color:var(--ac)}
.kpi span{font-size:.72rem;color:var(--mut);text-transform:uppercase;letter-spacing:.04em}
.tag{display:inline-block;font-size:.7rem;padding:.1rem .45rem;border-radius:3px;
border:1px solid var(--line);color:var(--mut);margin-right:.3rem}
.warn{color:var(--warn);border-color:var(--warn)}
.bad{color:var(--bad);border-color:var(--bad)}
.ok{color:var(--ok);border-color:var(--ok)}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.78rem}
a{color:var(--ac)}
table{width:100%;border-collapse:collapse;font-size:.8rem;display:block;overflow-x:auto}
th,td{text-align:left;padding:.35rem .5rem;border-bottom:1px solid var(--line);
white-space:nowrap}
th{color:var(--mut);font-weight:500;text-transform:uppercase;font-size:.68rem}
details{margin:.4rem 0}summary{cursor:pointer;color:var(--ac);font-size:.85rem}
pre{background:var(--bg);border:1px solid var(--line);border-radius:4px;
padding:.6rem;overflow-x:auto;font-size:.72rem;max-height:22rem}
.dork{display:block;padding:.45rem 0;border-bottom:1px solid var(--line)}
.aviso{border-left:3px solid var(--warn);padding-left:.7rem;color:var(--mut);
font-size:.85rem}
.grafo{border:1px solid var(--line);border-radius:6px;background:var(--card);
overflow-x:auto;padding:.4rem}
.grafo svg{display:block}
.leg{font-size:.72rem;color:var(--mut);margin:.4rem 0 0}
.leg i{display:inline-block;width:.6rem;height:.6rem;border-radius:2px;
margin:0 .25rem 0 .8rem;vertical-align:baseline}
"""


def render_html(store, cid: str) -> str:
    d = _collect(store, cid)
    c, p = d["case"], d["prog"]
    o: list[str] = []
    a = o.append

    a(f'<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">'
      f'<meta name="viewport" content="width=device-width,initial-scale=1">'
      f'<title>Case {E(cid)}</title><style>{CSS}</style></head><body>')

    a(f'<h1>{E(c["label"] or "Untitled")}</h1>'
      f'<p class="sub mono">{E(cid)} &middot; opened {_fmt(c["created_at"])} '
      f'&middot; depth {c["max_depth"]}</p>')

    a('<div class="card grid">')
    for n, k in (("Leads", p.get("total", 0)), ("Discovered", len(d["discovered"])),
                 ("Collections", p.get("results", 0)), ("Errors", len(d["errors"]))):
        a(f'<div class="kpi"><b>{k}</b><span>{n}</span></div>')
    a('</div>')

    # ------------------------------------------ fontes que pararam no meio
    if d["incomplete"]:
        a('<div class="card aviso"><b>Sources that did not finish.</b> These '
          'produced real findings and then stopped. What they returned is '
          'good; what they did <b>not</b> return is unchecked, not absent. '
          'Read any gap as a question rather than an answer.<ul>')
        for r in d["incomplete"]:
            raw = (f' <span class="mono">({E(r["raw_path"])})</span>'
                   if r["raw_path"] else "")
            a(f'<li><b class="mono">{E(r["source"])}</b> &mdash; '
              f'{E(r["incomplete"])}{raw}</li>')
        a('</ul></div>')

    # ------------------------------------------- fontes que nem chegaram a rodar
    if d["skipped"]:
        a('<div class="card aviso"><b>Sources that never ran.</b> These were '
          'skipped for a missing API key. This report is not thin because '
          'nothing was found: they were never queried at all.<ul>')
        for r in d["skipped"]:
            a(f'<li class="mono">{E(r["source"])} &mdash; {E(r["error"] or "")}</li>')
        a('</ul><div class="sub">To fix, on the box: '
          '<span class="mono">engine/apikey.sh steam</span> ou '
          '<span class="mono">apikey.sh xbox</span>.</div></div>')

    # ------------------------------------------------ aviso de proveniencia
    if d["unverified"]:
        a('<div class="card aviso"><b>Provenance.</b> These sources use an endpoint '
          'that was never checked against official documentation. The data may be '
          'correct, but it was not validated at the source: <span class="mono">'
          + E(", ".join(d["unverified"])) + '</span></div>')

    if d["dppa"]:
        a('<div class="card aviso"><b>DPPA.</b> Owner fields were '
          'dropped on the way in, before anything reached disk, under '
          '18 U.S.C. &sect; 2721:<ul>')
        for r in d["dppa"]:
            a(f'<li class="mono">{E(r["source"])}: '
              f'{E(", ".join(json.loads(r["dppa_dropped"])))}</li>')
        a('</ul></div>')

    # --------------------------------------------------------------- grafo
    if len(d["seeds"]) > 1:
        a('<h2>Link map</h2>')
        a('<p class="sub">Who led to whom. Each line carries the name of the source that '
          'fez a ligacao.</p>')
        a(_graph_svg(d["seeds"], E))

    # ------------------------------------------------------------ sementes
    a('<h2>Starting point</h2>')
    for s in d["typed_in"]:
        a(f'<div class="card"><span class="tag">{E(LABELS.get(s["kind"], s["kind"]))}'
          f'</span> <b class="mono">{E(s["value"])}</b></div>')

    f = d["findings"]
    if f["profiles"] or f["plain"]:
        a('<h2>Possible findings</h2>'
          '<p class="sub">None of this was typed. Strongest first. The '
          '<b>score</b> measures <b>agreement</b>, not identity: it rises '
          'when more than one source reports the same thing. A high score '
          'means the tools agree a handle exists there. It does <b>not</b> '
          'mean the account belongs to your subject, and nothing here was '
          'opened or verified &mdash; this engine never touches the target. '
          'Read agreement cautiously: sherlock, maigret and whatsmyname '
          'share much of their site list, so three of them matching is '
          'three similar checks, not three independent witnesses.</p>')

        ordered = [k for k in FINDING_ORDER if f["plain"].get(k)]
        ordered += [k for k in sorted(f["plain"]) if k not in FINDING_ORDER]
        for kind in ordered:
            items = f["plain"][kind]
            a(f'<h3>{E(LABELS.get(kind, kind))} ({len(items)})</h3>'
              '<table><tr><th>Score</th><th>Value</th>'
              '<th>Reported by</th><th>Chased</th></tr>')
            for it in items:
                a(f'<tr><td class="mono"><b>{it["score"]}</b></td>'
                  f'<td class="mono">{E(it["value"][:120])}</td>'
                  f'<td>{E(_who(it["sources"]))}</td>'
                  f'<td>{"no, noted only" if it["noted"] else "yes"}</td></tr>')
            a('</table>')

        if f["profiles"]:
            a(f'<h3>Profiles ({len(f["profiles"])} platforms)</h3>'
              '<p class="sub">One row per platform. Two tools reaching the '
              'same handle by different URLs are one finding, not two.</p>'
              '<table><tr><th>Score</th><th>Platform</th><th>Handle</th>'
              '<th>Reported by</th><th>URLs</th></tr>')
            for g in f["profiles"]:
                flag = ('<br><span class="tag">different handle from the '
                        'one searched</span>' if g["other_handle"] else "")
                links = "<br>".join(
                    f'<span class="mono">{E(u[:110])}</span>'
                    for u in g["urls"])
                a(f'<tr><td class="mono"><b>{g["score"]}</b></td>'
                  f'<td class="mono">{E(g["platform"])}</td>'
                  f'<td class="mono">{E(g["handle"] or "-")}{flag}</td>'
                  f'<td>{E(_who(g["sources"]))}</td>'
                  f'<td>{links}</td></tr>')
            a('</table>')

    if d["discovered"]:
        a(f'<h2>Every lead, as it was found ({len(d["discovered"])})</h2>'
          '<p class="sub">The complete list, in collection order. The section '
          'above is the same material ranked and consolidated; this is what '
          'the case recorded, lead by lead. '
          'The <b>weight</b> says where the lead came from: 90 is a verified API '
          'response, 30 is a regex hit in raw text. A low weight does not mean '
          'wrong, it means unconfirmed.</p>'
          '<table><tr><th>Type</th><th>Value</th><th>Came from</th>'
          '<th>Depth</th><th>Weight</th><th>Chased</th></tr>')
        for s in d["discovered"]:
            weight = s["confidence"] if s["confidence"] is not None else 100
            is_noted = s["state"] == "noted"
            a(f'<tr><td>{E(LABELS.get(s["kind"], s["kind"]))}</td>'
              f'<td class="mono">{E(s["value"][:80])}</td>'
              f'<td class="mono">{E(s["origin"] or "")}</td><td>{s["depth"]}</td>'
              f'<td class="mono">{weight}</td>'
              f'<td>{"no, noted only" if is_noted else "yes"}</td></tr>')
        a('</table>')

    if d["noted"]:
        a(f'<div class="card aviso"><b>{len(d["noted"])} lead(s) made it '
          'onto the map but were NOT chased.</b> These are low weight leads that '
          f'appeared at depth 2 or deeper. The engine keeps every one of them and '
          'spends a query on none: that is what stops the queue exploding '
          'when you raise the depth. If one of them interests you, open a '
          'new case with it as the starting point, and it runs at full '
          'weight.<ul>')
        for s in d["noted"][:40]:
            a(f'<li class="mono">{E(LABELS.get(s["kind"], s["kind"]))}='
              f'{E(s["value"][:70])} &middot; weight {s["confidence"]} '
              f'&middot; from {E(s["origin"] or "")}</li>')
        if len(d["noted"]) > 40:
            a(f'<li class="sub">e mais {len(d["noted"]) - 40}</li>')
        a('</ul></div>')

    # --------------------------------------------------------------- dorks
    if d["dorks"]:
        a('<h2>Queries to run by hand</h2>'
          '<p class="sub">Names and addresses have no tool. These queries '
          'are ready: tap to open.</p>')
        for r in d["dorks"]:
            a(f'<div class="card"><div class="tag">{E(r["source"])}</div>')
            for q in json.loads(r["data_json"] or "[]"):
                a(f'<span class="dork"><span class="mono">{E(q["query"])}</span><br>'
                  + " &middot; ".join(
                      f'<a href="{E(q[nome])}">{E(nome.capitalize())}</a>'
                      for nome, _ in ENGINES) + '</span>')

            a('</div>')

    # -------------------------------------------------------- cruzamentos
    cruz = _crossrefs(d["seeds"])
    if cruz:
        a('<h2>Cross-references</h2>')
        a('<p class="sub">Two leads from the case in one query. A lead '
          'on its own gives noise; the pairing is what points at a person. An '
          'empty result is informative too: it means the two have never appeared '
          'juntas em nada indexado.</p>')
        for c in cruz:
            a(f'<div class="card"><div class="tag">{E(c["pair"])}</div>'
              f'<span class="mono">{E(c["query"])}</span><br>')
            a(" &middot; ".join(
                f'<a href="{E(c[nome])}">{E(nome.capitalize())}</a>'
                for nome, _ in ENGINES))
            a('</div>')

    # ---------------------------------------------------------- resultados
    a('<h2>Collections</h2>')
    for r in d["results"]:
        if r["status"] == "manual":
            continue
        cls = {"ok": "ok", "empty": "warn", "error": "bad",
               "skipped": "warn"}.get(r["status"], "")
        vt = '<span class="tag ok">endpoint verificado</span>' if r["verified"] \
            else '<span class="tag warn">unverified</span>'
        a(f'<div class="card"><span class="tag {cls}">{E(r["status"])}</span>'
          f'<span class="tag">{E(r["source"])}</span>{vt}<br>'
          f'<span class="mono" style="color:var(--mut)">{E(r["seed_key"])} '
          f'&middot; {_fmt(r["finished_at"])}</span>')
        if r["error"]:
            a(f'<div class="mono" style="color:var(--bad)">{E(r["error"])}</div>')
        if r["data_json"]:
            a(f'<details><summary>out bruta</summary><pre>'
              f'{E(r["data_json"][:20000])}</pre></details>')
        a('</div>')

    # ------------------------------------------------------ cadeia de custodia
    linhas = [r for r in d["results"] if r["sha256"]]
    if linhas:
        a('<h2>Chain of custody</h2>'
          '<p class="sub">Every collection recorded with a UTC timestamp and the '
          'SHA-256 of the raw file. Verify with <span class="mono">sha256sum</span>.</p>'
          '<p class="sub"><b>Provenance says what the hash covers, and it is not '
          'the same for every row.</b> '
          '<span class="mono">wire</span>: the exact bytes the endpoint or the '
          'tool produced. '
          '<span class="mono">wire+stderr</span>: stdout and stderr joined by '
          'this engine, so the hash covers that join rather than one stream. '
          '<span class="mono">generated</span>: built here and never '
          'transmitted, so there is no endpoint to check it against. '
          '<span class="mono">filtered</span>: rewritten before storage by the '
          'DPPA guard, so the stored bytes are deliberately NOT what the '
          'endpoint returned.</p>'
          '<table><tr><th>Collected at</th><th>Source</th><th>Provenance</th>'
          '<th>File</th><th>SHA-256</th></tr>')
        for r in linhas:
            keys = r.keys()
            prov = (r["provenance"] if "provenance" in keys and r["provenance"]
                    else "wire")
            cut = (' <b title="payload hit the size ceiling and was cut">'
                   '[truncated]</b>'
                   if "truncated" in keys and r["truncated"] else "")
            a(f'<tr><td class="mono">{_fmt(r["finished_at"])}</td>'
              f'<td>{E(r["source"])}</td>'
              f'<td class="mono">{E(prov)}{cut}</td>'
              f'<td class="mono">{E(r["raw_path"] or "")}</td>'
              f'<td class="mono">{E(r["sha256"])}</td></tr>')
        a('</table>')

    a(f'<p class="sub" style="margin-top:2rem">Gerado em '
      f'{datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC")}. '
      f'This report is derived: the source of truth is the <span class="mono">raw/</span> folder.</p>')
    a('</body></html>')
    return "\n".join(o)


# =================================================================== TXT


def render_txt(store, cid: str) -> str:
    d = _collect(store, cid)
    c, p = d["case"], d["prog"]
    L: list[str] = []
    bar = "=" * 68

    L += [bar, f"INVESTIGATION REPORT  {cid}", bar, "",
          f"Label       : {c['label']}",
          f"Opened      : {_fmt(c['created_at'])}",
          f"Depth       : {c['max_depth']}",
          f"Leads       : {p.get('total',0)}  ({len(d['discovered'])} discovered by the engine)",
          f"Collections : {p.get('results',0)}  ({len(d['errors'])} with errors)", ""]

    if d["incomplete"]:
        L += ["-" * 68, "SOURCES THAT DID NOT FINISH",
              "These produced real findings and then stopped. What they",
              "returned is good; what they did NOT return is unchecked, not",
              "absent. Read any gap below as a question, not an answer.", ""]
        for r in d["incomplete"]:
            L.append(f"  {r['source']}: {r['incomplete']}")
            if r["raw_path"]:
                L.append(f"      the full output, crash included: {r['raw_path']}")
        L.append("")

    cruz = _crossrefs(d["seeds"])
    if cruz:
        L += ["-" * 68, "CROSS-REFERENCES",
              "Two leads from the case in one query. A lead alone gives noise;",
              "the pairing is what points at a person. Empty is informative too.", ""]
        for c in cruz:
            L.append(f"  [{c['pair']}]")
            L.append(f"    {c['query']}")
            L.append(f"    google: {c['google']}")
            L.append(f"    yandex: {c['yandex']}")
        L.append("")

    if d["skipped"]:
        L += ["-" * 68, "SOURCES THAT NEVER RAN",
              "Skipped for a missing key. It is not that nothing was found:",
              "they were never queried at all."]
        for r in d["skipped"]:
            L.append(f"  {r['source']}: {r['error'] or ''}")
        L += ["", "  To fix, on the box:  engine/apikey.sh steam|xbox", ""]

    if d["unverified"]:
        L += ["-" * 68, "PROVENIENCIA",
              "Sources whose endpoint was never checked against documentation:",
              "  " + ", ".join(d["unverified"]), ""]

    if d["dppa"]:
        L += ["-" * 68, "DPPA (18 U.S.C. 2721)",
              "Campos de proprietario descartados antes da gravacao:"]
        for r in d["dppa"]:
            L.append(f"  {r['source']}: {', '.join(json.loads(r['dppa_dropped']))}")
        L.append("")

    L += ["-" * 68, "STARTING POINT"]
    for s in d["typed_in"]:
        L.append(f"  [{LABELS.get(s['kind'], s['kind'])}] {s['value']}")
    L.append("")

    f = d["findings"]
    if f["profiles"] or f["plain"]:
        L += ["-" * 68, "POSSIBLE FINDINGS",
              "Nothing here was typed by the investigator. Strongest first.",
              "",
              "  The score is AGREEMENT, not identity. It rises when more than",
              "  one source reports the same thing, and a high score means the",
              "  tools agree a handle exists there. It does NOT mean the",
              "  account belongs to your subject, and nothing below was opened",
              "  or verified: this engine never touches the target.",
              "",
              "  Treat agreement cautiously. sherlock, maigret and whatsmyname",
              "  share much of their site list, so three of them matching is",
              "  three similar checks, not three independent witnesses.",
              ""]

        for kind in FINDING_ORDER:
            items = f["plain"].get(kind)
            if not items:
                continue
            L.append(f"  {LABELS.get(kind, kind).upper()} ({len(items)})")
            for it in items:
                mark = "  [noted only, not chased]" if it["noted"] else ""
                L.append(f"    {it['score']:>3}  {it['value']}{mark}")
                L.append(f"         {_who(it['sources'])}")
            L.append("")

        # Anything with a kind outside the order above still has to appear.
        for kind, items in sorted(f["plain"].items()):
            if kind in FINDING_ORDER:
                continue
            L.append(f"  {LABELS.get(kind, kind).upper()} ({len(items)})")
            for it in items:
                L.append(f"    {it['score']:>3}  {it['value']}")
                L.append(f"         {_who(it['sources'])}")
            L.append("")

        if f["profiles"]:
            L += [f"  PROFILES ({len(f['profiles'])} platforms)",
                  "  One line per platform. Two tools reaching the same handle",
                  "  by different URLs are one finding, not two.", ""]
            for g in f["profiles"]:
                who = g["handle"] or "(no handle in the URL)"
                mark = "  [noted only, not chased]" if g["noted"] else ""
                if g["other_handle"]:
                    mark += "  [DIFFERENT HANDLE from the one searched]"
                L.append(f"    {g['score']:>3}  {g['platform']}   {who}{mark}")
                L.append(f"         {_who(g['sources'])}")
                for u in g["urls"]:
                    L.append(f"         {u}")
            L.append("")

    if d["discovered"]:
        L += ["-" * 68,
              f"EVERY LEAD, AS IT WAS FOUND ({len(d['discovered'])})",
              "The complete list, in collection order. The section above is",
              "the same material ranked and consolidated; this one is what",
              "the case actually recorded, lead by lead.", ""]
        for s in d["discovered"]:
            weight = s["confidence"] if s["confidence"] is not None else 100
            marca = "   [NOTED ONLY, not chased]" if s["state"] == "noted" else ""
            L.append(f"  [{LABELS.get(s['kind'], s['kind'])}] {s['value']}")
            L.append(f"      from: {s['origin']}   depth: {s['depth']}"
                     f"   weight: {weight}{marca}")
        L.append("")

    if d["noted"]:
        L += ["-" * 68,
              f"NOT CHASED ({len(d['noted'])})",
              "Low weight leads at depth 2 or deeper. They entered the map,",
              "they spent no query. This is what holds the queue together when",
              "the depth goes up. To chase one, open a new case with it.", ""]
        for s in d["noted"]:
            L.append(f"  [{LABELS.get(s['kind'], s['kind'])}] {s['value']}"
                     f"   weight {s['confidence']}   from {s['origin']}")
        L.append("")

    if d["dorks"]:
        L += ["-" * 68, "QUERIES TO RUN BY HAND"]
        for r in d["dorks"]:
            L.append(f"  {r['source']}:")
            for q in json.loads(r["data_json"] or "[]"):
                L.append(f"    {q['query']}")
        L.append("")

    linhas = [r for r in d["results"] if r["sha256"]]
    if linhas:
        try:
            rec = store.reconcile(cid)
        except Exception:
            rec = None
        if rec and (rec["orphans"] or rec["missing"]):
            L += ["-" * 68, "CUSTODY DISAGREEMENT", ""]
            for f in rec["orphans"]:
                L.append(f"  ORPHAN  capture on disk with no result row: {f}")
            for f in rec["missing"]:
                L.append(f"  MISSING row points at a capture that is gone: {f}")
            L += ["",
                  "  An orphan usually means the machine lost power between",
                  "  the capture being written and its row being committed.",
                  "  The bytes are still there and still hashable; what is",
                  "  missing is the record saying where they came from.",
                  ""]

        L += ["-" * 68, "CHAIN OF CUSTODY", "",
              "  provenance says what the hash covers:",
              "    wire         bytes the endpoint or tool produced",
              "    wire+stderr  stdout and stderr joined by this engine",
              "    generated    built here, never transmitted",
              "    filtered     rewritten before storage by the DPPA guard",
              ""]
        for r in linhas:
            keys = r.keys()
            prov = (r["provenance"] if "provenance" in keys and r["provenance"]
                    else "wire")
            if "truncated" in keys and r["truncated"]:
                prov += "  [TRUNCATED: payload hit the size ceiling]"
            L += [f"  {_fmt(r['finished_at'])}  {r['source']}",
                  f"      provenance: {prov}",
                  f"      file  : {r['raw_path']}",
                  f"      sha256: {r['sha256']}"]
        L.append("")

    L += [bar, f"Gerado em {datetime.now(timezone.utc).strftime('%d/%m/%Y %H:%M UTC')}",
          "This report is derived. The source of truth is the case raw/ folder.", bar]
    return "\n".join(L)


def write_reports(store, cid: str) -> tuple[Path, Path]:
    d = store.case_dir(cid)
    d.mkdir(parents=True, exist_ok=True)
    h, t = d / "report.html", d / "report.txt"
    h.write_text(render_html(store, cid), encoding="utf-8")
    t.write_text(render_txt(store, cid), encoding="utf-8")
    return h, t
