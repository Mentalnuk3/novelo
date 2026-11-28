#!/usr/bin/env python3
"""
Detached worker. Runs a case to the end with no terminal attached to it.

It exists because cli.py used to promise "you can close the connection" and
then not deliver: work_case ran in the foreground of the SSH session, so a
dropped 4G signal killed the process halfway through. This whole project was
built to investigate from the street, where the connection does drop, so the
promise had to become true.

Not meant to be called by hand. cli.py launches it under setsid, which takes
the process out of the terminal's group: the SIGHUP from a dropped connection
never reaches it, and neither does the Ctrl+C of whoever is watching the log.

    worker.py <case-id>
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import report             # noqa: E402
import sources            # noqa: E402
import store as db        # noqa: E402

# The keys apikey.sh stored. Only the `ot` shell wrapper used to source them,
# so a worker started any other way skipped every keyed source and blamed a
# missing key that was on disk all along. Names are logged, never values.
_KEYS_LOADED = sources.load_env_file()

ROOT = Path(os.environ.get("NOVELO_CASES",
                           Path(__file__).resolve().parent.parent / "cases"))


def main(cid: str) -> int:
    st = db.Store(ROOT)
    if not st.get_case(cid):
        print(f"unknown case: {cid}", flush=True)
        return 1

    pid_file = st.case_dir(cid) / "worker.pid"
    pid_file.parent.mkdir(parents=True, exist_ok=True)
    pid_file.write_text(str(os.getpid()), encoding="utf-8")

    def say(msg):
        # flush every line: whoever is tailing the log needs to see it now,
        # not when the buffer happens to fill
        print(msg, flush=True)

    if _KEYS_LOADED:
        # Names only. Printing a key into a log file that gets tailed over a
        # dropped 4G link, and copied into a case folder, is how a key ends
        # up somewhere nobody remembers putting it.
        say(f"keys loaded from the env file: {', '.join(_KEYS_LOADED)}")

    try:
        db.work_case(st, cid, os.environ, on_event=say)
        h, t = report.write_reports(st, cid)
        say("")
        say(f"HTML : {h}")
        say(f"TXT  : {t}")
        say("__END__")
        return 0
    except Exception as e:
        say(f"WORKER ERROR: {type(e).__name__}: {e}")
        say("__END__")
        return 1
    finally:
        # The pid file only goes away at the end, whatever happens. An orphaned
        # pid makes cli.py believe a worker is still alive and refuse to launch
        # another one, which leaves the case unfinishable.
        try:
            pid_file.unlink()
        except OSError:
            pass
        # Checkpoint the WAL and close, so cases.db is a file you can copy
        # and read on its own instead of one that needs -wal and -shm with it.
        st.close()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
