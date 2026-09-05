#!/usr/bin/env python3
"""
Metadata of a public file: download it, read it with exiftool, delete it.

    python3 meta.py https://example.com/report.pdf

It exists because a document published on the internet almost always leaves
Word, InDesign or a camera with its metadata intact. The Author field usually
carries the real name of whoever wrote it rather than an account handle, and an
untouched photo carries GPS coordinates. Nobody cleans this.

THREE WARNINGS, and the third one changes what the tool is:

1. There is a size ceiling. Without it, a link to a 4 GB ISO fills the disk and
   takes the whole case down with it.

2. The file is deleted in the `finally` block. Keeping somebody else's file on
   your disk is a liability that buys you nothing: the metadata is the point.

3. THIS TOUCHES THE TARGET. Every other source in the engine is passive: it
   reads a third party index, a public API or a certificate log. This one makes
   a request to the server of the person being investigated, and lands in their
   access log with a date, a time and your exit IP. Use it knowing that.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import urllib.request

MAX_BYTES = 20 * 1024 * 1024      # 20 MB
TIMEOUT = 30
UA = "novelo/1.0 (authorised investigation)"

# Only what actually carries metadata. Worth keeping short: every type here is
# one more request to the target's server.
ALLOWED_TYPES = (
    "application/pdf", "image/jpeg", "image/tiff", "image/png", "image/heic",
    "application/msword", "application/vnd.openxmlformats-officedocument",
    "application/vnd.ms-excel", "application/vnd.ms-powerpoint",
    "application/rtf", "video/mp4", "video/quicktime",
)

# The fields worth having. An ALLOW-list: a PDF returns over 100 fields, nearly
# all of them renderer junk, and dumping everything into the report buries what
# matters in noise.
ALLOWED_FIELDS = (
    "Author", "Creator", "Producer", "Company", "LastModifiedBy",
    "Artist", "Copyright", "OwnerName", "CameraOwnerName",
    "Make", "Model", "Software", "CreateDate", "ModifyDate",
    "GPSLatitude", "GPSLongitude", "GPSPosition", "GPSAltitude",
    "Title", "Subject", "Keywords", "Description",
)


def download(url: str) -> tuple[str | None, str | None]:
    """Returns (temp file path, error)."""
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            ctype = (r.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if not any(ctype.startswith(t) for t in ALLOWED_TYPES):
                return None, f"file type carries no useful metadata: {ctype or 'unknown'}"

            # Content-Length is a hint, not a guarantee: servers lie and
            # sometimes omit it entirely. The real cut happens in the read loop.
            declared = r.headers.get("Content-Length")
            if declared and declared.isdigit() and int(declared) > MAX_BYTES:
                return None, f"file too large: {int(declared)} bytes"

            suffix = os.path.splitext(url.split("?")[0])[1][:6] or ".bin"
            fd, path = tempfile.mkstemp(prefix="novelo-meta-", suffix=suffix)
            read_so_far = 0
            with os.fdopen(fd, "wb") as f:
                while True:
                    chunk = r.read(64 * 1024)
                    if not chunk:
                        break
                    read_so_far += len(chunk)
                    if read_so_far > MAX_BYTES:
                        os.unlink(path)
                        return None, f"exceeded {MAX_BYTES} bytes while reading"
                    f.write(chunk)
            return path, None
    except Exception as e:
        return None, f"{type(e).__name__}: {e}"


def read_meta(path: str) -> tuple[dict, str | None]:
    try:
        p = subprocess.run(["exiftool", "-j", "-n", path],
                           capture_output=True, text=True, timeout=60)
    except FileNotFoundError:
        return {}, "exiftool not installed (apt-get install libimage-exiftool-perl)"
    except subprocess.TimeoutExpired:
        return {}, "exiftool exceeded 60s"
    try:
        raw = json.loads(p.stdout)[0]
    except (json.JSONDecodeError, IndexError, KeyError):
        return {}, "exiftool returned no JSON"
    return {k: v for k, v in raw.items() if k in ALLOWED_FIELDS}, None


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: meta.py <url>", file=sys.stderr)
        return 2
    url = argv[1]

    path, err = download(url)
    if err:
        print(json.dumps({"url": url, "error": err}, ensure_ascii=False))
        return 0          # not an engine failure: the file simply is not useful

    try:
        fields, err = read_meta(path)
        if err:
            print(json.dumps({"url": url, "error": err}, ensure_ascii=False))
            return 1
        print(json.dumps({"url": url, "metadata": fields},
                         ensure_ascii=False, indent=2))
    finally:
        # always delete: on error, on exception, on Ctrl+C mid-read
        try:
            os.unlink(path)
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
