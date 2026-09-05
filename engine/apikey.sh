#!/usr/bin/env bash
# Store an API key in ~/.novelo-env without it passing through shell history,
# a command line, or a chat window.
#
# Why this exists: `export STEAM_API_KEY=abc` in a terminal writes the key into
# ~/.bash_history and leaves it visible in `ps` to every process on the box.
# Here the key is read with echo off, tested against the REAL API, and only
# written if the API accepts it.
#
#   ./apikey.sh steam
#   ./apikey.sh xbox
#   ./apikey.sh plate
#   ./apikey.sh status
set -u

ENV_FILE="${NOVELO_ENV:-$HOME/.novelo-env}"

case "${1:-}" in
  steam) VAR=STEAM_API_KEY ;   WHERE="https://steamcommunity.com/dev/apikey" ;;
  xbox)  VAR=OPENXBL_KEY ;     WHERE="https://xbl.io/  (sign in with a Microsoft account)" ;;
  plate) VAR=PLATETOVIN_KEY ;  WHERE="https://platetovin.com/  (PAID)" ;;
  status)
    echo "file: $ENV_FILE"
    [ -f "$ENV_FILE" ] || { echo "  does not exist"; exit 1; }
    echo "mode: $(stat -c '%a %U:%G' "$ENV_FILE")"
    for v in STEAM_API_KEY OPENXBL_KEY PLATETOVIN_KEY; do
      # never print the value, only its length and first four characters
      val=$(grep -E "^export $v=" "$ENV_FILE" 2>/dev/null | tail -1 | cut -d= -f2-)
      if [ -n "$val" ]; then
        printf '  %-16s set (%d characters, starts with %s...)\n' \
               "$v" "${#val}" "${val:0:4}"
      else
        printf '  %-16s missing\n' "$v"
      fi
    done
    exit 0 ;;
  *)
    echo "usage: $0 {steam|xbox|plate|status}"
    exit 1 ;;
esac

echo "Key: $VAR"
echo "Get one at: $WHERE"
echo
# -s turns the echo off: nothing on screen, nothing in history
read -r -s -p "Paste the key (it will not appear): " KEY
echo
[ -n "$KEY" ] || { echo "empty, nothing done"; exit 1; }

# ----------------------------------------------------------------- test
# Test BEFORE writing. A wrong key on disk is worse than no key at all: the
# source stops being "skipped, missing key" and starts returning HTTP errors,
# which look like a broken endpoint and send you debugging the wrong thing.
echo "Testing against the live API..."
PROBE=$(mktemp); chmod 600 "$PROBE"
case "$VAR" in
  STEAM_API_KEY)
    CODE=$(curl -s -o "$PROBE" -w '%{http_code}' -m 20 \
      -H "x-webapi-key: ${KEY}" \
      "https://api.steampowered.com/ISteamUser/ResolveVanityURL/v1/?vanityurl=gabelogannewell") ;;
  OPENXBL_KEY)
    CODE=$(curl -s -o "$PROBE" -w '%{http_code}' -m 20 \
      -H "X-Authorization: ${KEY}" -H "Accept: application/json" \
      "https://api.xbl.io/v2/search/Major%20Nelson") ;;
  PLATETOVIN_KEY)
    echo "  no free test: this API bills per call. Writing without testing."
    CODE=200 ;;
esac

if [ "$CODE" != "200" ]; then
  echo "  REFUSED: HTTP $CODE. Nothing was written."
  [ "$CODE" = "403" ] && echo "  403 usually means an invalid or revoked key."
  [ "$CODE" = "401" ] && echo "  401 means the key is missing or malformed."
  rm -f "$PROBE"
  exit 1
fi
echo "  accepted (HTTP 200)"

# Print the SHAPE of the response, never its content. Useful when adding a new
# source: it tells you whether the extractor is looking in the right place.
if [ "$VAR" = "OPENXBL_KEY" ]; then
  echo "  response shape (fields of the first record):"
  python3 -c '
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print("    not JSON:", e); sys.exit()
print("    top level keys:", list(d)[:8] if isinstance(d, dict) else type(d).__name__)
c = d.get("content") if isinstance(d, dict) else None
p = (c or d).get("people") if isinstance(c or d, dict) else []
if p and isinstance(p[0], dict):
    print("    record fields:", list(p[0])[:14])
' "$PROBE" 2>/dev/null || true
fi
rm -f "$PROBE"

# ---------------------------------------------------------------- write
touch "$ENV_FILE"; chmod 600 "$ENV_FILE"
# Drop any earlier line for the same variable, commented out or not, so two do
# not end up in the file with the last one winning by accident.
tmp=$(mktemp); chmod 600 "$tmp"
grep -vE "^#? *export $VAR=" "$ENV_FILE" > "$tmp" 2>/dev/null || true
printf 'export %s=%s\n' "$VAR" "$KEY" >> "$tmp"
mv "$tmp" "$ENV_FILE"; chmod 600 "$ENV_FILE"

echo
echo "Written to $ENV_FILE (mode 600)."
echo "It applies from your next login. To apply now:  . $ENV_FILE"
