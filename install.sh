#!/usr/bin/env bash
#
# Novelo installer. Debian 13 / Ubuntu 24.04.
#
#   git clone https://github.com/Mentalnuk3/novelo.git
#   cd novelo && ./install.sh
#
# Idempotent: safe to run again. The clone IS the installation. Everything it
# creates (venvs, cases) lands inside this directory and is git-ignored.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
VENV="$ROOT/venv"
VENV_GHUNT="$ROOT/venv-ghunt"

# GHunt is installed from a pinned commit, not from PyPI. The 2.3.4 release
# crashes with KeyError 'container' while parsing coverPhoto, because Google
# changed the shape of that field after the release. Upstream master fixed it
# with a get(..., "unknown") and never cut a new version. Bump this SHA to
# update.
GHUNT_SHA=5ee893929c51c7a8a665b199bbae04ce85a662b4

# Everything else this script fetches is pinned too, for the same reason the
# SHA above exists: an unpinned dependency is a change you did not make,
# arriving on a machine you reach from the road.
#
# These are the versions the engine was verified against. Bumping one is a
# deliberate act: change the line, run ./run-tests.sh, and add a fixture if
# the tool's output shape moved.
SUBFINDER_VER=v2.16.0
AMASS_VER=v4.2.0
PHONEINFOGA_VER=v2.11.0
# sha256 of phoneinfoga_Linux_x86_64.tar.gz, from the release's own
# phoneinfoga_checksums.txt
PHONEINFOGA_SHA=6173dfc4ec009a6fe688068bac5a250646f5a8f56409098f5edcc7e404b12a52

say() { printf '\n\033[1m== %s\033[0m\n' "$1"; }

say "1. SYSTEM PACKAGES"
sudo apt-get update -qq
# whois     : the whois_domain source (registrar, dates, registrant)
# exiftool  : the exif_meta source, through meta.py (PDF Author, photo GPS)
sudo apt-get install -y -qq \
    python3 python3-venv python3-pip git curl jq \
    whois libimage-exiftool-perl golang-go ca-certificates
echo "  done"

say "2. ISOLATED PYTHON ENVIRONMENT"
# A venv and not global pip. These OSINT tools have dependencies that conflict
# with each other, and breaking the system Python on a box you reach from the
# road is a problem you discover at the worst possible moment.
python3 -m venv "$VENV"
"$VENV/bin/pip" install --quiet --upgrade pip wheel
echo "  $VENV"

say "3. OSINT TOOLS"
# theHarvester is deliberately absent. The PyPI package under that name is an
# abandoned 2011 stub, and the real project needs Python 3.14, which Debian 13
# does not ship. Its ground is covered by crt.sh, subfinder and amass.
"$VENV/bin/pip" install --quiet -r "$ROOT/requirements.txt"
echo "  from requirements.txt (pinned): sherlock, maigret, holehe, instaloader"

say "4. WHATSMYNAME LIST"
# Deliberately NOT pinned, unlike everything else this script fetches.
#
# It is a community list of sites and their account-check URLs, and its whole
# value is being current: a pinned copy goes stale and starts reporting that
# accounts do not exist on sites whose URL simply moved. That failure is
# invisible, which is the kind this engine is built to avoid.
#
# The trade is real and worth stating: this is unreviewed third-party DATA,
# refreshed on every install. It is data and not code (the engine reads the
# JSON, never executes it), and a poisoned entry costs a wrong lookup rather
# than a shell. If that stops being acceptable, pin it and accept the staleness.
if [ ! -d "$ROOT/whatsmyname" ]; then
    git clone -q --depth 1 https://github.com/WebBreacher/WhatsMyName.git "$ROOT/whatsmyname"
fi
echo "  community list cloned"

say "5. PHONEINFOGA"
# Downloaded from a pinned release and checked against a known sha256,
# instead of piping a script off a moving branch straight into bash.
#
# `curl .../master/support/scripts/install | bash` hands whoever can write to
# that branch, or to anything between here and it, a root shell on this box.
# It is the only step in the whole install that executed unreviewed remote
# code, and this project exists to be trusted about provenance.
if ! command -v phoneinfoga >/dev/null 2>&1; then
    TARBALL="phoneinfoga_Linux_x86_64.tar.gz"
    TMP="$(mktemp -d)"
    URL="https://github.com/sundowndev/phoneinfoga/releases/download/${PHONEINFOGA_VER}/${TARBALL}"
    if curl -sSL --fail -o "$TMP/$TARBALL" "$URL"; then
        GOT="$(sha256sum "$TMP/$TARBALL" | cut -d' ' -f1)"
        if [ "$GOT" = "$PHONEINFOGA_SHA" ]; then
            tar -xzf "$TMP/$TARBALL" -C "$TMP" phoneinfoga
            sudo install -m 755 "$TMP/phoneinfoga" /usr/local/bin/phoneinfoga
            echo "  ${PHONEINFOGA_VER}, sha256 verified"
        else
            echo "  CHECKSUM MISMATCH, refusing to install"
            echo "    expected $PHONEINFOGA_SHA"
            echo "    got      $GOT"
            echo "  Either the pin is stale or the download was tampered with."
            echo "  Do not 'fix' this by updating the hash without checking why."
        fi
    else
        echo "  download failed; the phone sources will be skipped"
    fi
    rm -rf "$TMP"
fi
command -v phoneinfoga >/dev/null 2>&1 && echo "  ok" || echo "  MISSING"

say "6. SUBFINDER AND AMASS"
# Go binaries: no dependency conflict with the Python venv.
#
# Pinned, not @latest and not @master. `go install ...@master` installs
# whatever was pushed to that branch in the last five minutes, unreviewed,
# onto the machine that runs your cases.
export PATH="$PATH:$HOME/go/bin"
[ -x "$HOME/go/bin/subfinder" ] || \
    go install "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@${SUBFINDER_VER}"
[ -x "$HOME/go/bin/amass" ] || \
    go install "github.com/owasp-amass/amass/v4/...@${AMASS_VER}"
echo "  subfinder ${SUBFINDER_VER}, amass ${AMASS_VER} in ~/go/bin"

say "7. GHUNT (SEPARATE VENV)"
# Its own venv on purpose. GHunt pins httpx, rich, protobuf and a dozen more
# at exact versions, which fight with sherlock and maigret in a shared venv.
[ -d "$VENV_GHUNT" ] || python3 -m venv "$VENV_GHUNT"
"$VENV_GHUNT/bin/pip" install --quiet --upgrade pip wheel
"$VENV_GHUNT/bin/pip" install --quiet "git+https://github.com/mxrch/GHunt.git@$GHUNT_SHA"
echo "  ghunt at ${GHUNT_SHA:0:8}"
if [ -f "$HOME/.malfrats/ghunt/creds.m" ]; then
    chmod 700 "$HOME/.malfrats" "$HOME/.malfrats/ghunt" 2>/dev/null || true
    chmod 600 "$HOME/.malfrats/ghunt/creds.m"
    echo "  session present (mode 600)"
else
    echo "  no session. The ghunt_email source will be skipped and the report says so."
    echo "  To enable it, ONE TIME, WITH A THROWAWAY GOOGLE ACCOUNT:"
    echo "      $VENV_GHUNT/bin/ghunt login"
    echo "  It stores cookies, OSIDs and an Android master token. That is broad"
    echo "  account access, not a scoped API key. Never use a real account."
fi

say "8. THE ot LAUNCHER"
# A script and not a shell alias. An alias only exists in an interactive shell,
# so it would not work over `ssh host ot`, inside another script, or in a phone
# SSH app that does not open a login shell.
sudo tee /usr/local/bin/ot >/dev/null <<EOL
#!/usr/bin/env bash
# Novelo. Opens the menu from any directory.
#   ot                 main menu
#   ot list            recent cases
#   ot status <id>     case progress
#   ot resume <id>     drain what is left
#   ot report <id>     rebuild HTML and TXT
set -u
[ -f "\$HOME/.novelo-env" ] && . "\$HOME/.novelo-env"
DIR="\${NOVELO_ENGINE:-$ROOT/engine}"
if [ ! -f "\$DIR/cli.py" ]; then
    echo "engine not found at \$DIR" >&2
    exit 1
fi
PY="$VENV/bin/python3"
[ -x "\$PY" ] || PY="\$(command -v python3)"
exec "\$PY" "\$DIR/cli.py" "\$@"
EOL
sudo chmod 755 /usr/local/bin/ot
echo "  /usr/local/bin/ot"

say "9. ENVIRONMENT FILE"
ENVF="$HOME/.novelo-env"
if [ ! -f "$ENVF" ]; then
cat > "$ENVF" <<EOENV
# API keys. Fill in what you plan to use. A source without its key is skipped
# and the report tells you which one and why.
# export STEAM_API_KEY=""     # free: steamcommunity.com/dev/apikey
# export OPENXBL_KEY=""       # free: xbl.io
# export PLATETOVIN_KEY=""    # paid, the only paid hop in the chain
export NOVELO_CASES="$ROOT/cases"
export PATH="$VENV/bin:\$PATH"
EOENV
    grep -q 'novelo-env' "$HOME/.bashrc" || \
        echo '[ -f ~/.novelo-env ] && . ~/.novelo-env' >> "$HOME/.bashrc"
fi
# holds API keys: must not be born world readable
chmod 600 "$ENVF"
mkdir -p "$ROOT/cases"
echo "  $ENVF"

say "VERIFICATION"
. "$ENVF"
export PATH="$PATH:$HOME/go/bin"

# The list is DERIVED FROM THE REGISTRY, not hardcoded here. That matters: an
# earlier version of sources.py called a binary named `psnawp-lookup` that does
# not exist anywhere. It was written from memory and sat in the registry
# looking like a working source. A hardcoded checklist would never have caught
# it, because nobody thinks to list the tool they forgot to install.
#
# It also runs with env -i, which is the environment the detached worker
# actually gets: no venv on PATH, no shell profile read.
env -i HOME="$HOME" /usr/bin/python3 - "$ROOT" <<'PYCHECK'
import sys
from pathlib import Path

root = Path(sys.argv[1])
sys.path.insert(0, str(root / "engine"))
import sources
import runner

missing = 0
print("  every tool the source registry actually calls:")
for s in sources.REGISTRY:
    if s.kind != sources.CLI or not s.command:
        continue
    prog = s.command.split()[0]
    if prog == "python3":
        prog = s.command.split()[1]
        ok = (root / "engine" / prog).is_file()
        where = "engine/" + prog if ok else "MISSING"
    else:
        path = runner._resolve(prog)
        ok = path is not None
        where = path or "MISSING"
    if not ok:
        missing += 1
    print("    %-14s %-15s %s" % (prog, s.name, where))

# what the wrappers shell out to
for prog, who in (("exiftool", "(meta.py)"),):
    path = runner._resolve(prog)
    if not path:
        missing += 1
    print("    %-14s %-15s %s" % (prog, who, path or "MISSING"))

print()
if missing:
    print("  %d tool(s) MISSING. Those sources are skipped with a clear error" % missing)
    print("  in the report, never silently.")
else:
    print("  all present, resolved with NO PATH at all.")
PYCHECK

printf '\n\033[1mReady. From anywhere:\033[0m\n  ot\n\n'
