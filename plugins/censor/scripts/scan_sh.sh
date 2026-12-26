#!/usr/bin/env bash
# scan_sh.sh — Stage 2 (shell). Runs shellcheck over shell scripts for the
# SECURITY_BASELINE §16 Shell items (unquoted expansions, eval on input, etc.).
# Read-only. Degrades gracefully if shellcheck isn't installed.
#
# shellcheck is a general linter. Printed are errors and warnings; the JSON also holds the
# info and style notes, which scan_results.py only counts. The JSON also names the scripts that
# shellcheck read. What it says of a line is left out, because that can quote the script and any
# secret in it: a finding has its SC number and its place.
#
# scan_results.py decides which files are shell scripts, and names those that were not read.
#
# Usage: scan_sh.sh <source-path> [--json <file>] [--trust-source-ignores]
# --trust-source-ignores honours the project's own .shellcheckrc, for owners.
# Exit: 0 scanned or shellcheck not installed, 2 bad usage, 4 not everything was scanned (the JSON
# holds what shellcheck could read, or is empty if it did not run)
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
. "$SCRIPT_DIR/common.sh"

SRC=""; JSON_OUT=""
OPTS=(--norc)
while [ $# -gt 0 ]; do
  case "$1" in
    --json) need_value "$@"; JSON_OUT=$2; shift 2 ;;
    --trust-source-ignores) OPTS=()
      echo "scan_sh.sh: --trust-source-ignores is ON: the project's own .shellcheckrc is honoured."; shift ;;
    -*) echo "scan_sh.sh: unknown option: $(arg_name "$1")" >&2; exit 2 ;;
    *) SRC="$1"; shift ;;
  esac
done
[ -n "$SRC" ] || { echo "usage: scan_sh.sh <source-path> [--json <file>] [--trust-source-ignores]" >&2; exit 2; }
refuse_network "$SRC"
refuse_link "$JSON_OUT"
[ -d "$SRC" ] || [ -f "$SRC" ] || { echo "scan_sh.sh: not found: $SRC" >&2; exit 2; }

[ -n "$JSON_OUT" ] && [ -s "$JSON_OUT" ] && : > "$JSON_OUT"   # an old report must not pass for a new one
FULL=$(full_source "$SRC") || { echo "scan_sh.sh: cannot follow the path: $SRC" >&2; exit 2; }
SRC=$(native "$SRC"); JSON_OUT=$(native "$JSON_OUT")
find_python
temp_folder; TMP=$TEMP_FOLDER
found=0
if [ -n "$PY" ] && "$PY" -I "$SCRIPT_DIR/scan_results.py" scripts --tool shellcheck --source "$SRC" --form nul > "$TMP/names"; then
  found=1
fi
files=()
while IFS= read -r -d '' f; do files+=("$f"); done < <(cat "$TMP/names" 2>/dev/null)

if ! command -v shellcheck >/dev/null 2>&1; then
  n="The"; [ "$found" = 1 ] && n=${#files[@]}
  echo "scan_sh.sh: shellcheck not installed — shell scan skipped. $n shell script(s) were not read." >&2
  echo "  install: winget install koalaman.shellcheck  (win) | brew install shellcheck (mac) | apt-get install shellcheck (linux)" >&2
  exit 0
fi
if [ "$found" = 0 ]; then
  echo "scan_sh.sh: the shell scripts could not be listed (this needs Python 3.9+). They were NOT checked." >&2
  exit 4
fi
if [ "${#files[@]}" -eq 0 ]; then
  echo "scan_sh.sh: no shell scripts under $SRC — nothing to scan."
  exit 0
fi

echo "Running shellcheck against ${#files[@]} shell script(s) under: $SRC"

# check <name>...: 0 is clean and 1 means findings. 2 means that some files could not be read:
# then each is tried alone, to know which. 3 and more mean that shellcheck did not run.
: > "$TMP/reports"; : > "$TMP/read"
check() {
  local paths=() name rc
  for name in "$@"; do
    if [ -d "$FULL" ]; then paths+=("${FULL%/}/$name"); else paths+=("$FULL"); fi
  done
  shellcheck ${OPTS[@]+"${OPTS[@]}"} --severity=style --format=json1 "${paths[@]}" > "$TMP/one" 2>/dev/null; rc=$?
  if [ "$rc" -eq 2 ] && [ $# -gt 1 ]; then
    for name in "$@"; do check "$name"; done
    return
  fi
  if [ "$rc" -gt 2 ]; then
    echo "scan_sh.sh: shellcheck failed (exit $rc). The scripts were NOT checked; this is not a clean result." >&2
    exit 4
  fi
  cat "$TMP/one" >> "$TMP/reports"; echo >> "$TMP/reports"
  if [ "$rc" -lt 2 ]; then printf '%s\0' "$@" >> "$TMP/read"; fi
  # shellcheck cannot be told to disregard these comments, so say that they are there.
  quiet=$((quiet + $(grep -lE '^[[:space:]]*#[[:space:]]*shellcheck[[:space:]].*disable=' "${paths[@]}" 2>/dev/null | wc -l)))
}
quiet=0
for ((at = 0; at < ${#files[@]}; at += 50)); do check "${files[@]:at:50}"; done
[ "$quiet" = 0 ] || echo "  $quiet script(s) switch some checks off with their own 'shellcheck disable' comments."

out=(); [ -n "$JSON_OUT" ] && out=(--out "$JSON_OUT")
"$PY" -I "$SCRIPT_DIR/scan_results.py" script-report --source "$SRC" --scanned-as "$FULL" \
  --reports "$TMP/reports" --read "$TMP/read" ${out[@]+"${out[@]}"}; rc=$?
case "$rc" in
  0) : ;;
  4) echo "scan_sh.sh: shellcheck could not read some files; they were NOT checked." >&2 ;;
  *) [ -n "$JSON_OUT" ] && : > "$JSON_OUT"
     echo "scan_sh.sh: shellcheck's result could not be read. The scripts were NOT checked." >&2; rc=4 ;;
esac
[ -n "$JSON_OUT" ] && [ -s "$JSON_OUT" ] && echo "  JSON: $JSON_OUT"
exit "$rc"
