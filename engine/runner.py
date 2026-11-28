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
import random
import shlex
import shutil
import signal
import subprocess
import tempfile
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
TIMEOUT_KILL = 10      # grace between SIGTERM and SIGKILL for a process group

# No exit code exists: the tool was never started, or was killed before it
# could set one. Distinct from 0, which means it ran and succeeded.
RC_NOT_RUN = -1

# Ceiling on anything we read into memory from a tool or an endpoint. Without
# it a single pathological response (an 80 MB JSON, a tool that loops printing)
# becomes 80 MB of RSS per worker and an 80 MB file on disk, for a payload that
# gets truncated to 200k before storage anyway. Hitting the cap is recorded on
# the Result rather than passing silently.
MAX_PAYLOAD = 8 * 1024 * 1024
MAX_STDERR = 256 * 1024        # a traceback is useful; a loop printing is not

# Hard ceiling on what a tool may write to disk, applied to the child itself.
#
# Redirecting output to a file bounds this worker's memory but not the disk:
# a runaway tool can still fill the partition, and sherlock and maigret write
# their own files into the case directory with no quota at all. RLIMIT_FSIZE
# makes the kernel stop the child with SIGXFSZ instead.
#
# Generous on purpose. It is a backstop against a tool gone mad, not a budget
# for a legitimately large maigret run.
MAX_CHILD_FILE = 256 * 1024 * 1024

try:
    import resource

    def _limit_child() -> None:
        """Runs in the child between fork and exec."""
        resource.setrlimit(resource.RLIMIT_FSIZE,
                           (MAX_CHILD_FILE, MAX_CHILD_FILE))
except ImportError:
    # Windows has no resource module. The engine only runs cases on Linux;
    # this keeps it importable so the suite can run anywhere.
    _limit_child = None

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
    # "psn_profile" used to be here. It is gone with the source: that entry
    # was written for a binary (psnawp-lookup) that does not exist anywhere,
    # from memory rather than from a package. A marker list for a source that
    # was removed is dead weight that reads like coverage.
    # test_markers_only_name_real_sources keeps it from coming back.
}


def _auth_lost(src_name: str, text: str) -> bool:
    markers = AUTH_MARKERS.get(src_name)
    if not markers or not text:
        return False
    low = text.lower()
    return any(m.lower() in low for m in markers)


# ===================================================== the network was down
#
# What a tool prints when it could not reach anything at all. Source-agnostic
# on purpose: every tool here goes out over the network, and they all surface
# the same handful of resolver and socket failures.
#
# Taken from a real capture, not from memory. The case that produced this fix
# recorded `sherlock: ok` over 877 bytes that were nothing but:
#
#   A problem occurred while checking for an update: ... Failed to resolve
#   'api.github.com' ([Errno -3] Temporary failure in name resolution)
#   ERROR: Problem while attempting to access data file URL ...
#
# A dead VPN kill switch had blocked everything but port 22, so the tool never
# checked a single site, and the report said `Collections: 1 (0 with errors)`
# with a sha256 certifying it.
NET_BROKEN = (
    "temporary failure in name resolution",
    "name or service not known",
    "failed to resolve",
    "could not resolve host",
    "nodename nor servname provided",
    "max retries exceeded",
    "network is unreachable",
    "no route to host",
    "connection refused",
)


def _net_broken(text: str) -> bool:
    """
    Does this output show the network failing?

    The answer is only ever acted on together with "and the source established
    nothing" (see `run`). On its own it would be a bad test: a tool that checks
    four hundred sites can legitimately report one refused connection in the
    middle of a perfectly good run, and turning that into a failed source
    would trade a false success for a false error.
    """
    if not text:
        return False
    low = text.lower()
    return any(m in low for m in NET_BROKEN)


# ===================================================== a run that stopped
#
# A tool that DIED rather than finished. Not the same as one that ran and
# reported nothing, and not the same as one that exits non-zero by design.
#
# The case that prompted this: a handle that genuinely ends in three dots made
# sherlock build the hostname "<handle>....<site>", whose empty DNS label
# urllib3 refuses with LocationParseError. sherlock does not catch it, so it
# died partway through its site list after printing five hits. The engine
# recorded `ok`, and the report showed five findings with nothing to suggest
# the remaining several hundred sites were never checked.
#
# A partial run is the worst thing an investigation can be handed, because it
# reads exactly like a complete one. "Not found" is a finding. "I stopped
# early and did not say so" is a false finding.
CRASHED = (
    "traceback (most recent call last)",
    "fatal error:",
    "panic: ",
    "segmentation fault",
)


def _crashed(text: str) -> bool:
    """
    Evidence IN THE OUTPUT that the tool died rather than finished.

    Deliberately not "rc != 0". whois exits 1 on a perfectly good NXDOMAIN
    answer, measured at 2255 bytes of correct response, and treating that as
    a crash would mark every non-existent domain as a broken source. A
    traceback is direct evidence; an exit code on its own is not, which is
    the same reasoning that keeps _net_broken from being used alone.
    """
    if not text:
        return False
    low = text.lower()
    return any(m in low for m in CRASHED)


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
    # sherlock runs with --print-found, so a hit is a "[+] Site: url" line and
    # nothing else prints one. No such line means it established nothing,
    # whatever else is in the output: a banner, an update notice, or two
    # paragraphs of resolver failure.
    #
    # Measured both ways on the VM rather than assumed: a healthy run of
    # `sherlock builderman` printed 96 of these lines and zero network errors;
    # the same run with the network cut printed none and exited 1.
    "sherlock":       lambda d: "[+]" not in (d if isinstance(d, str) else ""),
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
    # What the sha256 actually covers. A hash is only evidence when the reader
    # knows what was hashed:
    #   wire      - the exact bytes the network or the tool produced
    #   generated - built locally by this engine, never transmitted (dorks)
    #   filtered  - deliberately rewritten before storage (DPPA guard), so the
    #               stored bytes are NOT what the endpoint returned
    # Without this field the report claims wire provenance for all three.
    provenance: str = "wire"
    truncated: bool = False         # payload hit MAX_PAYLOAD and was cut
    # The tool produced real output AND then died. The findings above it are
    # genuine, so this is not an error and the leads are kept; what is false
    # is the impression that the source was exhausted. Says why, in a sentence
    # the report prints. See _crashed.
    incomplete: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _write_raw(case_dir: Path, source: str, seed: Seed,
               payload: bytes, provenance: str = "wire") -> tuple[str, str]:
    """
    Write the raw payload and return (relative path, sha256 of those bytes).

    Takes bytes, not str, and that is the whole point. The previous version
    took an already-decoded string, re-encoded it with errors="replace" and
    hashed the result: any byte sequence that is not valid UTF-8 became U+FFFD
    BEFORE hashing, so the digest described a rewrite of the response rather
    than the response. A hash that does not match what the endpoint sent is
    worthless the moment someone disputes the capture.

    The digest also goes in the filename. The timestamp has one-second
    resolution, so re-running the same source against the same seed inside the
    same second used to overwrite the earlier capture while the old row in the
    database kept pointing at the path with its own, now wrong, hash.
    """
    raw = case_dir / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(payload).hexdigest()
    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in seed.value)[:60]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = raw / f"{source}__{safe}__{stamp}__{digest[:8]}.bin"

    # fsync: without it the directory entry can reach the disk before the
    # contents do. A power cut then leaves a zero-byte file whose hash is
    # already recorded in the database, which looks like tampering.
    with open(path, "wb") as f:
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())
    return str(path.relative_to(case_dir)), digest


# ============================================================== execution


def _resolve(prog: str) -> str | None:
    """Absolute path of a tool: known directories first, then PATH."""
    for d in DIRS_EXTRA:
        cand = d / prog
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return shutil.which(prog)


def _kill_tree(p: subprocess.Popen) -> None:
    """
    Stop the tool and everything it spawned, politely then not.

    The group matters: a plain p.kill() reaps only the process started here,
    and amass and subfinder fan out into children that outlive it, keep
    hammering upstream APIs and keep holding CPU. After a few timeouts the
    box is saturated by orphans nothing is waiting on.

    os.killpg is POSIX. On Windows there is no process group to signal, so
    fall back to killing the one process: cases are run on Linux and this
    only keeps the engine usable elsewhere instead of raising AttributeError
    from inside the timeout handler, which is the worst place to discover a
    portability problem.
    """
    has_pg = hasattr(os, "killpg") and hasattr(os, "getpgid")

    def _signal(sig) -> None:
        if has_pg:
            os.killpg(os.getpgid(p.pid), sig)
        elif sig == signal.SIGTERM:
            p.terminate()
        else:
            p.kill()

    try:
        _signal(signal.SIGTERM)
        p.wait(timeout=TIMEOUT_KILL)
        return
    except subprocess.TimeoutExpired:
        pass
    except (ProcessLookupError, PermissionError, OSError):
        return                      # already gone

    try:
        _signal(signal.SIGKILL if has_pg else signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        pass
    try:
        p.wait(timeout=TIMEOUT_KILL)
    except subprocess.TimeoutExpired:
        pass                        # unkillable: let the caller report it


def _run_cli(src: Source, seed: Seed,
             case_dir: Path) -> tuple[bytes, str | None, int]:
    """
    No shell. The seed value is never interpreted by a shell.

    Returns the payload, a fatal error, and the EXIT CODE. The exit code used
    to be read here and thrown away, which left the caller with no way to tell
    a tool that answered from a tool that could not run. That is how a sherlock
    whose DNS was dead got recorded as `ok`: it printed two error lines, the
    payload was not empty, and non-empty payload was the whole test.

    It is returned rather than judged here on purpose. `rc != 0` does NOT mean
    failure on its own, and measuring that was what stopped this fix from
    becoming a worse bug: `whois` on a domain that does not exist exits 1 while
    printing a perfectly good 2.2 kB "No match" answer. Only the caller knows
    whether the source also established nothing, and it takes both.
    """
    outdir = str(case_dir / "tools")
    (case_dir / "tools").mkdir(parents=True, exist_ok=True)
    argv = [tok.replace("{value}", seed.value).replace("{outdir}", outdir)
            for tok in shlex.split(src.command or "")]
    if not argv:
        return b"", "empty command", RC_NOT_RUN

    path = _resolve(argv[0])
    if path is None:
        return b"", (f"tool missing: {argv[0]} "
                     f"(looked in {DIR_VENV_BIN} and on PATH)"), RC_NOT_RUN
    argv[0] = path
    # A script belonging to the engine, referenced without a path: make it
    # absolute, otherwise it only works when the cwd happens to be the engine
    # directory.
    for i, tok in enumerate(argv[1:], 1):
        if tok.endswith(".py") and "/" not in tok and (DIR_ENGINE / tok).is_file():
            argv[i] = str(DIR_ENGINE / tok)

    limit = getattr(src, "timeout", None) or TIMEOUT_CLI

    # Output goes to temporary FILES, not to pipes read with communicate().
    #
    # communicate() buffers both streams in memory before anything can look
    # at them, so a tool that prints 500 MB costs 500 MB of RSS in this
    # worker. Trimming the result to MAX_PAYLOAD afterwards caps what gets
    # stored and does nothing at all for the peak, which is the number that
    # kills the box. Through a file the kernel holds it and we read back only
    # the ceiling.
    killed = False
    with tempfile.TemporaryFile() as fout, tempfile.TemporaryFile() as ferr:
        try:
            p = subprocess.Popen(
                argv, stdout=fout, stderr=ferr,
                shell=False, cwd=str(DIR_ENGINE),
                start_new_session=True,
                preexec_fn=_limit_child if _limit_child else None)
        except FileNotFoundError:
            return b"", f"tool not executable: {argv[0]}", RC_NOT_RUN

        try:
            p.wait(timeout=limit)
        except subprocess.TimeoutExpired:
            killed = True
            _kill_tree(p)

        fout.seek(0)
        ferr.seek(0)
        out_b = fout.read(MAX_PAYLOAD + 1)
        err_b = ferr.read(MAX_STDERR)

    payload = (out_b or b"")
    if err_b:
        payload += b"\n--- stderr ---\n" + err_b
    if len(payload) > MAX_PAYLOAD:
        payload = payload[:MAX_PAYLOAD] + b"\n--- truncated by engine ---\n"

    rc = p.returncode if p.returncode is not None else RC_NOT_RUN
    if killed:
        return payload, f"exceeded {limit}s (process group killed)", rc
    return payload, (None if rc == 0 or payload.strip()
                     else f"empty output (rc={rc})"), rc


def _run_http(src: Source, seed: Seed, env: dict
              ) -> tuple[bytes, object | None, str | None, str | None]:
    """Return (wire bytes, parsed, error, note). `error` means the call
    failed; `note` is a non-fatal annotation (truncation, TLS downgrade) that
    must NOT be mistaken for failure by the caller."""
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
            return b"", None, f"missing environment variable {src.needs_key}", None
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
    note = ""
    for attempt in range(len(backoff) + 1):
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT_HTTP) as r:
                # Read with a ceiling instead of r.read(). An unbounded read
                # trusts the far end about how much memory this worker spends.
                wire = r.read(MAX_PAYLOAD + 1)
                if len(wire) > MAX_PAYLOAD:
                    wire = wire[:MAX_PAYLOAD]
                    note = "truncated at MAX_PAYLOAD"

                # urlopen follows up to 10 redirects on its own. A 302 from
                # https to http downgrades the transport silently, which for a
                # tool that stamps evidence with a hash is a fact the report
                # has to carry rather than swallow.
                final = r.geturl()
                if url.startswith("https://") and not final.startswith("https://"):
                    note = (note + "; " if note else "") + \
                           f"TLS DOWNGRADE on redirect to {final}"
            break
        except urllib.error.HTTPError as e:
            if e.code in (429, 503) and attempt < len(backoff):
                wait = e.headers.get("Retry-After")
                try:
                    wait = min(int(wait), 60)
                except (TypeError, ValueError):
                    wait = backoff[attempt]
                # Jitter. A fixed ladder puts every worker that tripped the
                # same rate limit back on the wire in the same instant, which
                # is how one 429 becomes a stampede of them.
                time.sleep(wait * (0.5 + random.random()))
                continue
            return b"", None, (f"HTTP {e.code}" +
                               (" (rate limited, gave up after "
                                f"{len(backoff)} retries)" if e.code == 429 else "")), None
        except Exception as e:  # network, TLS, DNS
            return b"", None, f"{type(e).__name__}: {e}", None

    # Decode only to parse. The bytes above are what gets hashed and stored.
    text = wire.decode("utf-8", "replace")
    try:
        return wire, json.loads(text), None, (note or None)
    except json.JSONDecodeError:
        return wire, None, None, (note or None)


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
        text = json.dumps(packs, ensure_ascii=False, indent=2)
        # "generated": built here, never crossed a network. The hash proves
        # the file was not edited afterwards; it says nothing about any
        # endpoint, and the report must not imply that it does.
        rel, digest = _write_raw(case_dir, src.name, seed,
                                 text.encode("utf-8"), "generated")
        return Result(status="manual", finished_at=_now(), raw_path=rel,
                      sha256=digest, data=packs,
                      provenance="generated", **base)

    # --------------------------------------------------------------- cli
    if src.kind == CLI:
        wire, err, rc = _run_cli(src, seed, case_dir)
        if err and not wire:
            return Result(status="error", finished_at=_now(), error=err, **base)
        # "wire+stderr", not "wire": the payload is stdout and stderr joined
        # by this engine, so the hash covers that join and not a single
        # stream the tool actually emitted. Close enough to matter, different
        # enough to say.
        prov = "wire+stderr" if b"--- stderr ---" in wire else "wire"
        rel, digest = _write_raw(case_dir, src.name, seed, wire, prov)
        # Decode only to inspect. `wire` stays the thing that was hashed.
        blob = wire.decode("utf-8", "replace")
        truncated = b"--- truncated by engine ---" in wire
        if _auth_lost(src.name, blob + (err or "")):
            return Result(status="error", finished_at=_now(),
                          raw_path=rel, sha256=digest, auth_lost=True,
                          error="the tool's session or login died; this answer "
                                "does not count as 'found nothing'",
                          truncated=truncated, provenance=prov, **base)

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

        # "Found nothing" and "never ran" are not the same answer, and until
        # now they produced the same row.
        #
        # The test needs BOTH halves. A non-zero exit on its own is not a
        # failure: `whois` on a domain that does not exist exits 1 and prints
        # a correct answer, so trusting rc alone would have turned every
        # NXDOMAIN into an error. A network marker on its own is not a failure
        # either: a tool checking hundreds of sites can report one refused
        # connection mid-run. Together they are unambiguous, because a source
        # that established nothing AND could not reach the network did not
        # establish that there is nothing there. It established nothing at all.
        #
        # This is also what keeps the junk out of the queue: extract() refuses
        # to run on anything whose status is not ok, so a result that lands
        # here can no longer have its own error text mined for leads. The case
        # that prompted this had sherlock's resolver failure in the report
        # under "DISCOVERED BY THE ENGINE".
        if state == "empty" and (rc != 0 or _net_broken(blob)):
            return Result(
                status="error", finished_at=_now(), raw_path=rel,
                sha256=digest, truncated=truncated, provenance=prov,
                error=err or (f"{src.name} established nothing and its output "
                              f"shows the network failing (rc={rc}); this does "
                              f"not count as 'found nothing'"),
                **base)

        # The tool got somewhere and then fell over. Its findings are real and
        # are kept, so this is NOT an error: downgrading it would throw away
        # genuine leads and extract() would refuse the result entirely. What
        # has to go is the silence. A source that checked five sites out of
        # five hundred and crashed looks, in a report, exactly like one that
        # checked all five hundred and found five.
        incomplete = None
        if rc != 0 and _crashed(blob):
            incomplete = (f"{src.name} crashed after producing output "
                          f"(rc={rc}). What it returned is real but PARTIAL: "
                          f"it stopped early, so anything it did not reach is "
                          f"unchecked, not absent.")

        return Result(status=state,
                      finished_at=_now(), raw_path=rel, sha256=digest,
                      data=blob, error=err, truncated=truncated,
                      provenance=prov, incomplete=incomplete, **base)

    # -------------------------------------------------------------- http
    if src.kind == HTTP:
        blob, parsed, err, http_note = _run_http(src, seed, env)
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
        provenance = "wire"
        # DPPA GUARD: filter BEFORE writing, never after.
        # This deliberately replaces the payload, so what lands on disk is NOT
        # what the endpoint returned. That is the correct behaviour (the
        # protected fields must never be stored) but it means the hash covers
        # a redaction, and the report has to say so instead of implying the
        # bytes came off the wire intact.
        if getattr(src, "dppa_guard", False) and isinstance(parsed, dict):
            parsed, dropped = dppa_filter(parsed)
            blob = json.dumps(parsed, ensure_ascii=False, indent=2).encode("utf-8")
            provenance = "filtered"

        rel, digest = _write_raw(case_dir, src.name, seed, blob, provenance)

        text = blob.decode("utf-8", "replace")
        state = "ok" if text.strip() else "empty"
        check = EMPTY.get(src.name)
        if state == "ok" and check is not None:
            try:
                if check(parsed):
                    state = "empty"
            except Exception:
                pass          # shape changed: do not invent emptiness

        if http_note:
            base["note"] = (base.get("note", "") + f" [{http_note}]").strip()

        return Result(status=state,
                      finished_at=_now(), raw_path=rel, sha256=digest,
                      data=parsed if parsed is not None else text,
                      dppa_dropped=dropped, provenance=provenance,
                      truncated=bool(http_note and "truncated" in http_note),
                      **base)

    return Result(status="skipped", finished_at=_now(),
                  error=f"unknown source kind: {src.kind}", **base)
