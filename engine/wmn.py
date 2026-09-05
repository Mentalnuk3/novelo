#!/usr/bin/env python3
"""
WhatsMyName runner.

The community repository is only the `wmn-data.json` list, with no executable.
This script consumes that list and tests the username site by site.

Why it exists when Sherlock and Maigret are already installed:
  - the WhatsMyName list is maintained by different people and updates faster
  - it covers niches the other two ignore (forums, games, regional services)
  - agreement between independent tools is worth more than one tool saying yes

Usage:
    wmn.py USERNAME [--data PATH] [--workers N] [--timeout S]

Output: one line per hit, as "FOUND<TAB>category<TAB>url".
The engine pulls the URLs out of that with the generic extractor.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

# Sits next to the engine, inside the clone, put there by install.sh
DEFAULT_LIST = Path(__file__).resolve().parent.parent / "whatsmyname" / "wmn-data.json"
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")


def load_list(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    return d.get("sites", d if isinstance(d, list) else [])


def probe(site: dict, user: str, tmo: float) -> tuple[str, str, str] | None:
    """
    Returns (category, name, url) on a hit.

    Detection uses the list's own criteria: the expected status code AND the
    expected string being present. Requiring both kills a lot of false
    positives, because a site answering 200 with a "not found" page is
    extremely common.
    """
    uri = (site.get("uri_check") or "").replace("{account}", user)
    if not uri:
        return None
    req = urllib.request.Request(uri, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=tmo) as r:
            code = r.status
            body = r.read(200_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        code, body = e.code, ""
    except Exception:
        return None

    if code != site.get("e_code", 200):
        return None
    expected = site.get("e_string")
    if expected and expected not in body:
        return None
    # absence string present means no hit, even with the right code
    absent = site.get("m_string")
    if absent and absent in body:
        return None
    return (site.get("cat", "?"), site.get("name", "?"), uri)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("user")
    ap.add_argument("--data", default=os.environ.get("WMN_DATA", str(DEFAULT_LIST)))
    ap.add_argument("--workers", type=int, default=24)
    ap.add_argument("--timeout", type=float, default=8.0)
    a = ap.parse_args()

    path = Path(a.data)
    if not path.exists():
        print(f"list not found: {path}", file=sys.stderr)
        return 2

    sites = load_list(path)
    print(f"# {len(sites)} sites in the list, user '{a.user}'", file=sys.stderr)

    found = 0
    with cf.ThreadPoolExecutor(max_workers=a.workers) as pool:
        futures = {pool.submit(probe, s, a.user, a.timeout): s for s in sites}
        for fut in cf.as_completed(futures):
            try:
                r = fut.result()
            except Exception:
                continue
            if r:
                cat, name, uri = r
                print(f"FOUND\t{cat}\t{uri}")
                found += 1

    print(f"# {found} hit(s)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
