#!/usr/bin/env python3
"""
GHunt against an email address, with JSON on stdout.

    python3 gh.py target@gmail.com

Why a wrapper instead of calling ghunt directly: `ghunt email` writes its JSON
to a FILE (--json) and sends a colourful human-readable panel to stdout. The
engine needs the opposite. This script asks for the file, reads it, prints it
and deletes it.

GHunt lives in its own venv (`venv-ghunt`). It pins httpx, rich, protobuf and a
dozen more packages at exact versions; in the shared venv those fight with
sherlock and maigret. A dependency conflict is what removed theHarvester from
this project, and it is not worth repeating to fit something else in.

CREDENTIAL: ghunt requires cookies, OSIDs and an Android master token from a
signed-in Google account, stored at ~/.malfrats/ghunt/creds.m. That is broad
account access, not a scoped key. USE A THROWAWAY ACCOUNT. Without the file
this script exits with a clear message instead of dumping a traceback, because
"no credential" and "found nothing" have to stay distinguishable in the report.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

VENV = Path(__file__).resolve().parent.parent / "venv-ghunt"
GHUNT = VENV / "bin" / "ghunt"
CREDS = Path.home() / ".malfrats" / "ghunt" / "creds.m"
TIMEOUT = 180      # it queries several Google services in sequence


def _diagnose(text: str) -> dict:
    """
    Translate ghunt's screen output when it writes no JSON at all.

    This was born from a real test: the script reported "no result" and, as
    the detail, TEN LINES OF ASCII ART from the banner. The cut was `[-600:]`
    and the entire output fitted in 600 characters, so the banner came along
    and pushed out the only line that mattered, which was the last one.

    ghunt marks every status line with [+], [-] or [!]. Filtering on that
    throws the banner away and keeps the diagnosis.

    The important distinction is between TWO things that look identical:
      - "The target wasn't found" means the address has no public Google
        account. That is a FINDING, not an error.
      - an invalid session means the credential died. That answer does not
        count as "found nothing", and the engine has to drop the source.
    """
    lines = [l.strip() for l in text.splitlines()
             if l.strip().startswith(("[+]", "[-]", "[!]"))]
    joined = " ".join(lines)

    if "InvalidSession" in text or "ghunt login" in text:
        return {"error": "invalid session",
                "auth": False,
                "detail": "the ghunt credential died; run `ghunt login` again "
                          "with the throwaway account"}
    if "wasn't found" in joined or "does not match a public Google Account" in joined:
        return {"error": "no google account",
                "detail": "the address exists as text but has no public Google "
                          "account attached to it"}
    return {"error": "no result", "detail": " | ".join(lines)[-500:]}


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: gh.py <email>", file=sys.stderr)
        return 2
    email = argv[1]

    if not GHUNT.is_file():
        print(json.dumps({"error": f"ghunt not installed at {VENV}"}))
        return 1
    if not CREDS.is_file():
        # Exits 0 on purpose: this is not an execution failure, it is a missing
        # credential. The engine reads this key and turns it into a SKIPPED
        # source in the report, which is a different thing from a source that
        # ran and found nothing.
        print(json.dumps({
            "error": "no credential",
            "detail": f"{CREDS} does not exist. Run this ONCE, WITH A "
                      f"THROWAWAY ACCOUNT:  {GHUNT} login"}))
        return 0

    fd, out = tempfile.mkstemp(prefix="ghunt-", suffix=".json")
    os.close(fd)
    try:
        p = subprocess.run([str(GHUNT), "email", "--json", out, email],
                           capture_output=True, text=True, timeout=TIMEOUT)
        raw = Path(out).read_text(encoding="utf-8", errors="replace")
        if not raw.strip():
            print(json.dumps(_diagnose((p.stdout or "") + (p.stderr or "")),
                             ensure_ascii=False))
            return 0
        print(raw)
    except subprocess.TimeoutExpired:
        print(json.dumps({"error": f"ghunt exceeded {TIMEOUT}s"}))
        return 1
    finally:
        try:
            os.unlink(out)
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
