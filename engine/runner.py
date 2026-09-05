"""
Source execution.

Responsibilities, in this order:
  1. run the source against the seed
  2. FILTER what may not be stored (DPPA) BEFORE touching the disk
  3. write the raw output with a hash and a timestamp
  4. return a structured Result

Step 2 comes before step 3 on purpose. Write first and filter afterwards and
the forbidden data is already on disk: the filter became theatre.
"""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path

from seeds import Seed
from sources import CLI, DORKS, HTTP, Source

TIMEOUT_CLI = 600      # sherlock and maigret take minutes

# Where the tools actually live. The engine CANNOT depend on the caller's
# PATH: this whole project exists so you can start a case from a phone, close
# the connection, and have the worker carry on. A detached process (nohup,
# systemd, cron) never reads your shell profile, ends up without the venv on
# PATH, and every command line source fails with "tool not installed" while
# the tool sits there installed.
DIR_ENGINE = Path(__file__).resolve().parent
DIR_VENV_BIN = DIR_ENGINE.parent / "venv" / "bin"
# With no PATH at all, shutil.which falls back to os.defpath, which is only
# /bin:/usr/bin. That covers neither /usr/local/bin (phoneinfoga) nor
# ~/go/bin (subfinder, amass).
DIRS_EXTRA = (DIR_VENV_BIN, Path("/usr/local/bin"),
              Path.home() / "go" / "bin", Path("/usr/bin"), Path("/bin"))
TIMEOUT_HTTP = 30
UA = "novelo/1.0 (authorised investigation)"


# ============================================================ DPPA guard

# An ALLOW-list, not a block-list. An unknown field does not get through.
#
# With a block-list, the day the vendor adds a new field it walks straight in
# and you have collected something you had no right to, by accident. With an
# allow-list, a field nobody anticipated simply does not pass.
VEHICLE_ALLOWED = frozenset({
    "vin", "make", "model", "year", "modelyear", "trim", "series",
    "bodyclass", "bodytype", "vehicletype", "color", "exteriorcolor",
    "enginecylinders", "displacementl", "fueltypeprimary", "drivetype",
    "transmissionstyle", "doors", "plantcountry", "plantcity",
    "manufacturername", "gvwr", "plate", "state",
})


def dppa_filter(payload: dict) -> tuple[dict, list[str]]:
    """
    Let only vehicle fields through. Returns (kept, dropped).

    Plate lookup vendors routinely ship owner data in the same JSON. That is
    personal information under 18 U.S.C. 2721 and it does not enter the case.
    """
    kept, dropped = {}, []
    for k, v in payload.items():
        if k.lower().replace("_", "").replace(" ", "") in VEHICLE_ALLOWED:
            kept[k] = v
        else:
            dropped.append(k)
    return kept, dropped


# ================================================== lost sessions

# A tool that keeps a login cookie stops working without saying so clearly.
# Instagram takes down the account used for scraping and instaloader starts
# answering "profile not found" for everybody, which is indistinguishable from
# "this person does not exist". You close the case having concluded the
# opposite of the truth.
#
# The marker in the text is what separates the two. One entry per source,
# explicit.
AUTH_MARKERS = {
    "instaloader": ("login_required", "LoginRequiredException",
                    "401 Unauthorized", "challenge_required",
                    "Please wait a few minutes", "checkpoint_required",
                    "Login required", "not logged in"),
    "psn_profile": ("invalid npsso", "token expired", "authentication"),
}


def _auth_lost(src_name: str, text: str) -> bool:
    markers = AUTH_MARKERS.get(src_name)
    if not markers or not text:
        return False
    low = text.lower()
    return any(m.lower() in low for m in markers)


# ======================================================= semantic emptiness

# HTTP 200 with a body saying "nothing found" is not a success. The runner
# only knows how to check whether text came back, and
# {"response":{"players":[]}} has plenty of text in it. Without this, the
# report shows `ok` for a query the platform answered with nothing, and you
# conclude the person is not there when in fact the query was wrong.
#
# One entry per source, explicit. A source with no entry follows the old rule.
def _dig(d, *path):
    for c in path:
        if not isinstance(d, dict):
            return None
        d = d.get(c)
    return d


def _json_or_empty(d):
    """A CLI source hands back text. Turn it into a dict when it is JSON."""
    if isinstance(d, str):
        try:
            return json.loads(d)
        except json.JSONDecodeError:
            return {}
    return d if isinstance(d, dict) else {}


# HTTP codes that mean "it exists, but it is closed to you", not "it broke".
# A private friend list IS a finding: it says the account exists and hid its
# graph. Reporting that as an error throws the information away and makes the
# tool look like it failed.
PRIVATE = {
    "steam_friends": {401, 403},
    "xbox_profile":  {403},
}

EMPTY = {
    # success 42 means no vanity URL by that name
    "steam_resolve":  lambda d: _dig(d, "response", "success") != 1,
    # gh.py returns {"error": ...} whenever ghunt writes no JSON. Without this
    # entry that became `ok` in the report, because the output HAS text and the
    # CLI branch only checks whether text came back. Same trap as Steam's
    # success:42: "this address has no Google account" is a legitimate answer,
    # but it is not a finding, and marking it ok makes you believe the source
    # established something.
    "ghunt_email":    lambda d: bool(_json_or_empty(d).get("error")),
    "steam_summary":  lambda d: not _dig(d, "response", "players"),
    "steam_friends":  lambda d: not _dig(d, "friendslist", "friends"),
    "roblox_profile": lambda d: not _dig(d, "data"),
    "xbox_profile":   lambda d: not _dig(d, "content", "people"),
}


# ================================================================ result


@dataclass
class Result:
    source: str
    seed_key: str
    status: str                     # ok | empty | error | skipped | manual
    started_at: str
    finished_at: str
    verified_endpoint: bool
    raw_path: str | None = None
    sha256: str | None = None
    error: str | None = None
    data: object | None = None      # parsed when possible
    dppa_dropped: list[str] | None = None
    note: str = ""
    # The source lost its login or its key. Different from "found nothing":
    # whoever reads this (work_case) drops the source for the rest of the case
    # instead of running it against every remaining seed to collect the same
    # empty answer.
    auth_lost: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _write_raw(case_dir: Path, source: str, seed: Seed, blob: str) -> tuple[str, str]:
    """Write the raw output and return (relative path, sha256)."""
    raw = case_dir / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in seed.value)[:60]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = raw / f"{source}__{safe}__{stamp}.txt"
    data = blob.encode("utf-8", "replace")
    path.write_bytes(data)
    return str(path.relative_to(case_dir)), hashlib.sha256(data).hexdigest()


# ============================================================== execution


def _resolve(prog: str) -> str | None:
    """Absolute path of a tool: known directories first, then PATH."""
    for d in DIRS_EXTRA:
        cand = d / prog
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return shutil.which(prog)


def _run_cli(src: Source, seed: Seed, case_dir: Path) -> tuple[str, str | None]:
    """No shell. The seed value is never interpreted by a shell."""
    outdir = str(case_dir / "tools")
    (case_dir / "tools").mkdir(parents=True, exist_ok=True)
    argv = [tok.replace("{value}", seed.value).replace("{outdir}", outdir)
            for tok in shlex.split(src.command or "")]
    if not argv:
        return "", "empty command"

    path = _resolve(argv[0])
    if path is None:
        return "", (f"tool missing: {argv[0]} "
                    f"(looked in {DIR_VENV_BIN} and on PATH)")
    argv[0] = path
    # A script belonging to the engine, referenced without a path: make it
    # absolute, otherwise it only works when the cwd happens to be the engine
    # directory.
    for i, tok in enumerate(argv[1:], 1):
        if tok.endswith(".py") and "/" not in tok and (DIR_ENGINE / tok).is_file():
            argv[i] = str(DIR_ENGINE / tok)

    try:
        p = subprocess.run(argv, capture_output=True, text=True,
                           timeout=TIMEOUT_CLI, shell=False, cwd=str(DIR_ENGINE))
    except FileNotFoundError:
        return "", f"tool not executable: {argv[0]}"
    except subprocess.TimeoutExpired:
        return "", f"exceeded {TIMEOUT_CLI}s"
    out = (p.stdout or "") + (("\n--- stderr ---\n" + p.stderr) if p.stderr else "")
    return out, None if p.returncode == 0 or out.strip() else f"empty output (rc={p.returncode})"


def _run_http(src: Source, seed: Seed, env: dict) -> tuple[str, object | None, str | None]:
    url = src.url or ""
    if "{p0}" in url:
        # A compound value: "honda|accord|2003" becomes separate parameters.
        # Each part is escaped on its own, otherwise the & and = of the query
        # string would be encoded and the API would receive one meaningless
        # parameter.
        for i, part in enumerate(seed.value.split("|")):
            url = url.replace("{p%d}" % i, urllib.parse.quote(part, safe=""))
    else:
        url = url.replace("{value}", urllib.parse.quote(seed.value, safe=""))
    headers = {"User-Agent": UA, "Accept": "application/json"}
    body = None

    if src.needs_key:
        key = env.get(src.needs_key)
        if not key:
            return "", None, f"missing environment variable {src.needs_key}"
        # The key ALWAYS goes in a header, never in the URL. Steam accepts
        # both, but a query string leaks: it lands in proxy logs, in shell
        # history, in error reports and in anything that records a full URL.
        # Valve documents the x-webapi-key header for exactly this.
        #
        # The name of the VALUE parameter comes from the source: Steam's three
        # endpoints use three different names (vanityurl, steamid, steamids)
        # and one fixed guess broke two of the three.
        if "steampowered" in url:
            headers["x-webapi-key"] = key
            if src.key_param:
                sep = "&" if "?" in url else "?"
                url = (f"{url}{sep}{src.key_param}="
                       f"{urllib.parse.quote(seed.value)}")
        else:
            headers["X-Authorization"] = key

    if src.method == "POST":
        # Roblox resolves usernames over POST
        body = json.dumps({"usernames": [seed.value],
                           "excludeBannedUsers": False}).encode()
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=body, headers=headers, method=src.method)

    # 429 and 503 mean "come back later", not "does not exist". Without a
    # retry, a rate limit becomes a permanent error in the report and the data
    # is lost quietly, which is worse than taking longer. Roblox returns 429
    # readily once the chain fires several queries in a row.
    backoff = [2, 5, 12]
    for attempt in range(len(backoff) + 1):
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT_HTTP) as r:
                blob = r.read().decode("utf-8", "replace")
            break
        except urllib.error.HTTPError as e:
            if e.code in (429, 503) and attempt < len(backoff):
                wait = e.headers.get("Retry-After")
                try:
                    wait = min(int(wait), 60)
                except (TypeError, ValueError):
                    wait = backoff[attempt]
                time.sleep(wait)
                continue
            return "", None, (f"HTTP {e.code}" +
                              (" (rate limited, gave up after "
                               f"{len(backoff)} retries)" if e.code == 429 else ""))
        except Exception as e:  # network, TLS, DNS
            return "", None, f"{type(e).__name__}: {e}"

    try:
        return blob, json.loads(blob), None
    except json.JSONDecodeError:
        return blob, None, None


# Search engines. They are not interchangeable, and that is exactly why the
# same query is worth opening in several:
#   Google  indexes the most, but hides old results and filters by region
#   Bing    keeps pages Google has already dropped, and feeds DuckDuckGo
#   DDG     does not personalise: two people see the same thing
#   Yandex  the best on Russian and Eastern European content, and the only one
#           of the four with reverse image search worth using
ENGINES = (
    ("google", "https://www.google.com/search?q="),
    ("bing",   "https://www.bing.com/search?q="),
    ("ddg",    "https://duckduckgo.com/?q="),
    ("yandex", "https://yandex.com/search/?text="),
)


def build_dorks(queries, values: dict) -> list[dict]:
    """
    A ready-to-click query, on every engine.

    `values` is a dict so that CROSS-REFERENCE dorks work, combining two leads
    ({a} and {b}) rather than one. Crossing leads is what an investigator does
    by hand: a name alone returns a million results, a name plus a handle
    returns the target.
    """
    out = []
    for q in queries:
        query = q
        for key, v in values.items():
            query = query.replace("{" + key + "}", v)
        item = {"query": query}
        for name, base in ENGINES:
            item[name] = base + urllib.parse.quote(query)
        out.append(item)
    return out


def _run_dorks(src: Source, seed: Seed) -> list[dict]:
    """Runs nothing. Builds a query ready to click."""
    return build_dorks(src.queries, {"value": seed.value})


# ================================================================== door


def run(src: Source, seed: Seed, case_dir: Path, env: dict) -> Result:
    started = _now()
    base = dict(source=src.name, seed_key=seed.key, started_at=started,
                verified_endpoint=src.verified, note=src.note)

    # ------------------------------------------------------------- dorks
    if src.kind == DORKS:
        packs = _run_dorks(src, seed)
        blob = json.dumps(packs, ensure_ascii=False, indent=2)
        rel, digest = _write_raw(case_dir, src.name, seed, blob)
        return Result(status="manual", finished_at=_now(), raw_path=rel,
                      sha256=digest, data=packs, **base)

    # --------------------------------------------------------------- cli
    if src.kind == CLI:
        blob, err = _run_cli(src, seed, case_dir)
        if err and not blob:
            return Result(status="error", finished_at=_now(), error=err, **base)
        rel, digest = _write_raw(case_dir, src.name, seed, blob)
        if _auth_lost(src.name, blob + (err or "")):
            return Result(status="error", finished_at=_now(),
                          raw_path=rel, sha256=digest, auth_lost=True,
                          error="the tool's session or login died; this answer "
                                "does not count as 'found nothing'", **base)

        state = "ok" if blob.strip() else "empty"
        # Semantic emptiness applies to CLI too, not only to HTTP. A tool that
        # prints {"error": "no google account"} produced TEXT, so the
        # blob.strip() test says `ok` and the report claims the source
        # established something. It did establish something: that there is
        # nothing. Different thing, and the difference is what you read later.
        check = EMPTY.get(src.name)
        if state == "ok" and check is not None:
            try:
                if check(blob):
                    state = "empty"
            except Exception:
                pass          # shape changed: do not invent emptiness

        return Result(status=state,
                      finished_at=_now(), raw_path=rel, sha256=digest,
                      data=blob, error=err, **base)

    # -------------------------------------------------------------- http
    if src.kind == HTTP:
        blob, parsed, err = _run_http(src, seed, env)
        if err:
            code = None
            if err.startswith("HTTP "):
                try:
                    code = int(err.split()[1])
                except (IndexError, ValueError):
                    pass
            if code in PRIVATE.get(src.name, ()):
                return Result(status="empty", finished_at=_now(),
                              error=f"profile or list is private (HTTP {code})",
                              **base)
            # 401 and 403 on a source WITH a key is the key being refused, not
            # the person being private. The difference matters: a revoked key
            # or a blown quota returns this for EVERY remaining seed, and
            # without flagging it here the source spends the whole case
            # knocking on a closed door.
            if code in (401, 403) and src.needs_key:
                return Result(status="error", finished_at=_now(),
                              auth_lost=True,
                              error=f"HTTP {code}: the {src.needs_key} key was "
                                    f"refused (revoked, wrong, or out of quota)",
                              **base)
            return Result(status="error", finished_at=_now(), error=err, **base)

        dropped = None
        # DPPA GUARD: filter BEFORE writing, never after
        if src.name == "plate_to_vin" and isinstance(parsed, dict):
            parsed, dropped = dppa_filter(parsed)
            blob = json.dumps(parsed, ensure_ascii=False, indent=2)

        rel, digest = _write_raw(case_dir, src.name, seed, blob)

        state = "ok" if blob.strip() else "empty"
        check = EMPTY.get(src.name)
        if state == "ok" and check is not None:
            try:
                if check(parsed):
                    state = "empty"
            except Exception:
                pass          # shape changed: do not invent emptiness

        return Result(status=state,
                      finished_at=_now(), raw_path=rel, sha256=digest,
                      data=parsed if parsed is not None else blob,
                      dppa_dropped=dropped, **base)

    return Result(status="skipped", finished_at=_now(),
                  error=f"unknown source kind: {src.kind}", **base)
