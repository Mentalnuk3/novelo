#!/usr/bin/env python3
"""
OSINT engine menu.

Asks what you have, picks the tools by type, runs them and gives you a
report. Sized for a phone terminal over SSH: narrow column, numbered menu,
short prompts.

Interface em ingles, codigo e comentario em portugues: a interface e usada na
rua, o codigo e mantido aqui.

  ot                 main menu (stays open until you quit)
  ot list            recent cases
  ot status <id>     case progress
  ot resume <id>     drain what is left in the queue
  ot report <id>     rebuild HTML and TXT

Calling ./cli.py directly also works.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import store as db          # noqa: E402
import report              # noqa: E402
import seeds               # noqa: E402
import sources             # noqa: E402

# The `ot` wrapper sources ~/.novelo-env before calling this, and for a long
# time it was the only thing that did. Running cli.py directly, which the
# usage text allows, then reported every keyed source as missing its key
# while the key sat on disk. Loading here makes the entry points agree; an
# already exported variable still wins.
sources.load_env_file()

ROOT = Path(os.environ.get("NOVELO_CASES", Path(__file__).parent.parent / "cases"))
W = 58


def linha(c="-"):
    print(c * W)


def titulo(t):
    print()
    linha("=")
    print(t)
    linha("=")


# Types you type in. URL and DOMAIN only ever appear as derivations,
# so offering them here would invite a lead the engine handles better
# on its own.
MENU = [
    seeds.NAME, seeds.USERNAME, seeds.EMAIL, seeds.PHONE, seeds.ADDRESS,
    seeds.INSTAGRAM, seeds.TIKTOK,
    seeds.ROBLOX, seeds.STEAM, seeds.XBOX, seeds.MINECRAFT, seeds.PSN,
    seeds.BATTLENET,
    seeds.VIN, seeds.PLATE,
]


def _tools(kind: str) -> str:
    fs = sources.for_seed(kind)
    if not fs:
        return "no source"
    nomes = [f.name for f in fs]
    return ", ".join(nomes[:3]) + (f" +{len(nomes)-3}" if len(nomes) > 3 else "")


def cmd_new() -> int:
    titulo("NEW CASE")
    label = input("Case label: ").strip() or "unlabeled"

    st = db.Store(ROOT)
    collected: list[seeds.Seed] = []

    while True:
        print()
        print("What do you have?")
        for i, k in enumerate(MENU, 1):
            print(f" {i:>2}  {seeds.LABELS[k]:<22} {_tools(k)}")
        print("  0  done, start running")

        choice = input("\nOption: ").strip()
        if choice in ("0", ""):
            break
        if not choice.isdigit() or not (1 <= int(choice) <= len(MENU)):
            print("  invalid option")
            continue

        kind = MENU[int(choice) - 1]
        val = input(f"{seeds.LABELS[kind]}: ").strip()
        if not val:
            continue
        try:
            s = seeds.Seed.make(kind, val)
        except ValueError as e:
            print(f"  rejected: {e}")
            continue
        if any(x.key == s.key for x in collected):
            print("  already added")
            continue
        collected.append(s)
        print(f"  + {s}")

    if not collected:
        print("\nNo seeds. Nothing to do.")
        return 1

    # warn about a missing key BEFORE creating the case, so you are not
# told about it only once the report comes back thin
    faltando: set[str] = set()
    for s in collected:
        for k in sources.missing_keys(sources.for_seed(s.kind), os.environ):
            faltando.add(k)
    if faltando:
        print()
        linha()
        print("WARNING: missing environment variables.")
        print("Sources that need them will be skipped:")
        for k in sorted(faltando):
            print(f"  {k}")

    print()
    depth = input("Chaining depth [1]: ").strip() or "1"
    depth = int(depth) if depth.isdigit() else 1
    if depth > 2:
        print("  warning: above 2 the queue explodes. Going ahead anyway.")

    cid = st.new_case(label, max_depth=depth)
    for s in collected:
        st.add_seed(cid, s)

    titulo(f"CASE {cid}")
    print(f"{len(collected)} seed(s), depth {depth}")
    print("Running. You can close the connection: the worker keeps going.")
    print(f"To come back:  ot status {cid}")
    linha()

    log = _launch(st, cid)
    _follow(log, cid)
    if _alive(st, cid) is None:
        _finish(st, cid)
    _pause()
    return 0


DIR = Path(__file__).resolve().parent


def _alive(st: db.Store, cid: str) -> int | None:
    """PID of this case's worker, if one is running."""
    f = st.case_dir(cid) / "worker.pid"
    try:
        pid = int(f.read_text().strip())
    except (OSError, ValueError):
        return None
    try:
        os.kill(pid, 0)          # signal 0 kills nothing, it only asks whether the pid exists
        return pid
    except OSError:
        f.unlink(missing_ok=True)   # orphaned pid: the worker died without cleaning up
        return None


def _launch(st: db.Store, cid: str) -> Path:
    """
    Solta o worker fora do terminal e devolve o caminho do log.

    setsid takes the process out of the terminal's group. Without it, the
    SIGHUP from a dropped connection kills the worker halfway through,
    which was exactly the defect this whole design exists to fix.
    """
    log = st.case_dir(cid) / "worker.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    with open(log, "ab", buffering=0) as fh:
        subprocess.Popen(
            ["setsid", sys.executable, str(DIR / "worker.py"), cid],
            stdout=fh, stderr=fh, stdin=subprocess.DEVNULL,
            start_new_session=True, cwd=str(DIR))
    return log


def _follow(log: Path, cid: str) -> None:
    """
    Show the live log. Ctrl+C leaves this view and does NOT stop the worker.

    That is the difference that matters on the street: you look, you close
    maquina continua sozinha.
    """
    print("Following. Ctrl+C exits WITHOUT stopping the worker.")
    linha()
    pos = 0
    try:
        while True:
            try:
                with open(log, "r", encoding="utf-8", errors="replace") as fh:
                    fh.seek(pos)
                    for l in fh:
                        if l.strip() == "__END__":
                            return
                        print(l.rstrip())
                    pos = fh.tell()
            except FileNotFoundError:
                pass
            time.sleep(1)
    except KeyboardInterrupt:
        print()
        linha()
        print("You left the view. The worker IS STILL running.")
        print(f"To come back:  ot status {cid}")


def _finish(st: db.Store, cid: str) -> int:
    p = st.progress(cid)
    h, t = report.write_reports(st, cid)
    titulo("DONE")
    print(f"seeds    : {p.get('total',0)}   collected: {p.get('results',0)}"
          f"   errors: {p.get('error',0)}")
    print(f"HTML     : {h}")
    print(f"TXT      : {t}")
    return 0


def _paginate(texto: str, per_page: int = 18) -> None:
    """
    Show the text in chunks. Without this, a long report scrolls a phone
    a phone screen all at once and you lose the top, which is where the
    warnings are.
    """
    lines = texto.splitlines()
    i = 0
    while i < len(lines):
        for l in lines[i:i + per_page]:
            print(l)
        i += per_page
        if i >= len(lines):
            break
        r = input(f"-- {i}/{len(lines)} --  Enter for more, q to quit: ").strip().lower()
        if r == "q":
            break


def _pause(msg: str = "Enter to go back to the menu: ") -> None:
    print()
    input(msg)


def _view_one(st: db.Store, cid: str) -> None:
    # regenerate before showing: if the case kept running after the last
    # generation, the file on disk is stale and you would read old data
    h, t = report.write_reports(st, cid)
    try:
        texto = Path(t).read_text(encoding="utf-8")
    except OSError as e:
        print(f"  could not read: {e}")
        return
    titulo(f"REPORT {cid}")
    _paginate(texto)
    linha()
    print("Files on disk:")
    print(f"  TXT : {t}")
    print(f"  HTML: {h}")
    print()
    # Host and user are read from the running system, never hardcoded: this
    # line used to carry the author's own address into every install.
    import getpass
    import socket
    quem = f"{getpass.getuser()}@{socket.gethostname()}"
    print("To open the HTML in a phone browser, exit and reconnect with:")
    print(f"  ssh -L 8080:127.0.0.1:8080 {quem}")
    print(f"  cd {Path(h).parent} && python3 -m http.server 8080 --bind 127.0.0.1")
    print("  then open  http://127.0.0.1:8080/report.html")
    _pause()


def _when(iso: str) -> str:
    """A date in words, not digits. "Today" is found faster than "09-04"."""
    from datetime import datetime, timezone, timedelta
    try:
        d = datetime.fromisoformat(iso).astimezone()
    except (ValueError, TypeError):
        return "UNDATED"
    hoje = datetime.now().astimezone().date()
    dias = (hoje - d.date()).days
    if dias == 0:
        return "TODAY"
    if dias == 1:
        return "YESTERDAY"
    if dias < 7:
        return d.strftime("%A").upper()
    if d.year == hoje.year:
        return d.strftime("%b %d").upper()
    return d.strftime("%b %d, %Y").upper()


def _short_origin(origin: list, width: int = 46) -> str:
    """What was searched for, which is a case's real name."""
    if not origin:
        return "(no seeds)"
    partes = []
    for kind, value in origin:
        v = value if len(value) <= 22 else value[:21] + chr(8230)
        partes.append(v)
    txt = "  ".join(partes)
    return txt if len(txt) <= width else txt[:width - 1] + chr(8230)


def _matches_filter(c: dict, term: str) -> bool:
    if not term:
        return True
    t = term.lower()
    if t in (c.get("label") or "").lower() or t in c["id"].lower():
        return True
    return any(t in v.lower() or t in k.lower() for k, v in c["started_from"])


def cmd_reports() -> int:
    st = db.Store(ROOT)
    flt = ""
    while True:
        everything = st.case_summaries()
        cases = [c for c in everything if _matches_filter(c, flt)]

        titulo("REPORTS")
        if flt:
            print(f"filter: \"{flt}\"   ({len(cases)} of {len(everything)})")
        elif everything:
            print(f"{len(everything)} case(s)")
        if not everything:
            print()
            print("no cases yet")
            _pause()
            return 0
        if not cases:
            print()
            print("nothing matches. press f to change the filter.")

        group = None
        for i, c in enumerate(cases, 1):
            g = _when(c["created_at"])
            if g != group:
                group = g
                print()
                print(f"  {g}")
            mark = ""
            if c["pending"]:
                mark = f"  ({c['pending']} pending)"
            findings = c["findings"] or 0
            # the number on the left is what you type; the rest is for reading
            print(f" {i:>2}  {(c['label'] or 'unlabeled')[:34]:<34}"
                  f"{findings:>3} found{mark}")
            print(f"     {_short_origin(c['started_from'])}")

        print()
        print("  f  filter     r  re-run     d  delete     0  back")
        choice = input("Option: ").strip().lower()

        if choice in ("0", ""):
            return 0
        if choice == "f":
            flt = input("filter (empty clears): ").strip()
            continue
        if choice == "r":
            _redo(st, cases)
            continue
        if choice == "d":
            _delete(st, cases)
            continue
        if choice.isdigit() and 1 <= int(choice) <= len(cases):
            _view_one(st, cases[int(choice) - 1]["id"])
        else:
            print("  invalid option")


def _redo(st: db.Store, cases: list) -> None:
    """Run the case again on today's engine, keeping its id and label."""
    e = input("re-run which number? ").strip()
    if not e.isdigit() or not (1 <= int(e) <= len(cases)):
        print("  invalid number")
        return
    c = cases[int(e) - 1]
    if _alive(st, c["id"]):
        print("  a worker is already running for this case")
        return
    print()
    print(f"  case  : {c['id']}")
    print(f"  seeds : {_short_origin(c['started_from'], 60)}")
    print(f"  discards the {c['findings']} previous finding(s) and runs again.")
    print("  raw files stay on disk. Only the case record is rebuilt.")
    if input('  type "yes" to re-run: ').strip().lower() != "yes":
        print("  cancelled")
        return
    n = st.redo_case(c["id"])
    print(f"  {n} seed(s) back in the queue")
    log = _launch(st, c["id"])
    _follow(log, c["id"])
    if _alive(st, c["id"]) is None:
        _finish(st, c["id"])
    _pause()


def _delete(st: db.Store, cases: list) -> None:
    """
    Delete a case. Confirms by showing WHAT is about to disappear.

    Confirming means typing "yes" in full, not pressing Enter. Enter is the
    key you hit most often in this menu, and deleting an investigation by
    accident has no undo.
    """
    e = input("delete which number? ").strip()
    if not e.isdigit() or not (1 <= int(e) <= len(cases)):
        print("  invalid number")
        return
    c = cases[int(e) - 1]
    print()
    print(f"  case   : {c['id']}")
    print(f"  label  : {c['label'] or 'unlabeled'}")
    print(f"  seeds  : {_short_origin(c['started_from'], 60)}")
    print(f"  found  : {c['findings']}")
    print()
    print("  the raw files stay on disk; only the case record is removed.")
    if input('  type "yes" to delete: ').strip().lower() != "yes":
        print("  cancelled")
        return
    st.delete_case(c["id"])
    print("  deleted")


def cmd_list() -> int:
    st = db.Store(ROOT)
    rows = st.list_cases()
    if not rows:
        print("no cases yet")
        return 0
    titulo("RECENT CASES")
    for r in rows:
        p = st.progress(r["id"])
        print(f"{r['id']}  {r['status']:<8} {p.get('total',0):>3} leads "
              f"{p.get('results',0):>3} collected")
        print(f"   {(r['label'] or '')[:48]}")
    return 0


def cmd_status(cid: str) -> int:
    st = db.Store(ROOT)
    c = st.get_case(cid)
    if not c:
        print(f"unknown case: {cid}")
        return 1
    p = st.progress(cid)
    titulo(f"CASE {cid}")
    print(f"label  : {c['label']}")
    print(f"state  : {c['status']}")
    linha()
    for k in ("total", "pending", "running", "done", "error", "results"):
        if k in p:
            print(f"  {k:<9} {p[k]}")
    pid = _alive(st, cid)
    if pid:
        print()
        print(f"worker running, pid {pid}. To watch:  ot resume {cid}")
    elif p.get("pending"):
        print(f"\nStill pending. Run:  ot resume {cid}")
    return 0


def cmd_resume(cid: str) -> int:
    st = db.Store(ROOT)
    if not st.get_case(cid):
        print(f"unknown case: {cid}")
        return 1
    pid = _alive(st, cid)
    if pid:
        print(f"a worker is already running (pid {pid}). Following.")
        _follow(st.case_dir(cid) / "worker.log", cid)
        return 0
    log = _launch(st, cid)
    _follow(log, cid)
    if _alive(st, cid) is None:
        _finish(st, cid)
    return 0


def cmd_report(cid: str) -> int:
    st = db.Store(ROOT)
    if not st.get_case(cid):
        print(f"unknown case: {cid}")
        return 1
    h, t = report.write_reports(st, cid)
    print(f"HTML: {h}")
    print(f"TXT : {t}")
    return 0


def main_menu() -> int:
    """Stay in the menu until told to quit. Every action returns here."""
    while True:
        titulo("OSINT ENGINE")
        print(" 1  New case")
        print(" 2  View reports")
        print(" 3  Cases and progress")
        print(" 4  Resume a stalled case")
        print(" 0  Quit")
        print()
        choice = input("Option: ").strip().lower()
        if choice in ("0", "q", "sair"):
            print("bye")
            return 0
        if choice == "1":
            cmd_new()
        elif choice == "2":
            cmd_reports()
        elif choice == "3":
            cmd_list()
            _pause()
        elif choice == "4":
            _menu_stalled()
        else:
            print("  invalid option")


def _menu_stalled() -> None:
    st = db.Store(ROOT)
    rows = [r for r in st.list_cases() if st.progress(r["id"]).get("pending")]
    if not rows:
        print()
        print("no case has pending seeds")
        _pause()
        return
    titulo("STALLED CASES")
    for i, r in enumerate(rows, 1):
        pr = st.progress(r["id"])
        print(f" {i:>2}  {r['id']}  {pr.get('pending')} pendente(s)  "
              f"{(r['label'] or '')[:30]}")
    print("  0  voltar")
    print()
    e = input("Option: ").strip()
    if e.isdigit() and 1 <= int(e) <= len(rows):
        cmd_resume(rows[int(e) - 1]["id"])
        _pause()


def main(argv: list[str]) -> int:
    if not argv:
        return main_menu()
    cmd, *rest = argv
    if cmd == "list":
        return cmd_list()
    if cmd in ("status", "resume", "report"):
        if not rest:
            print(f"usage: ot {cmd} <case-id>")
            return 1
        return {"status": cmd_status, "resume": cmd_resume,
                "report": cmd_report}[cmd](rest[0])
    print(__doc__)
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except EOFError:
        # stdin closed in the middle of a question. This happens when the
        # phone connection drops with the menu open. Exit cleanly, with no
        # traceback: the case is already in the database and the worker, if
        # there is one, is running detached.
        print()
        print("connection closed. Any running case keeps going on the VM.")
        sys.exit(0)
    except KeyboardInterrupt:
        print("\ninterrupted. The case is saved, use 'ot resume <id>'.")
        sys.exit(130)
