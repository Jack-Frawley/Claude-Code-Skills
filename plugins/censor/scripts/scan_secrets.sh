#!/usr/bin/env bash
# scan_secrets.sh — Stage 2 (secrets). Runs gitleaks against a source path to
# find committed / in-tree secrets. Read-only. The JSON, the SARIF and the output here hold
# the rule and the place of a secret, never the line it stands in: gitleaks hides the secret it
# found, but not another one beside it. Its own reports stay in a temporary folder.
#
# The audited project cannot switch the scan off: its .gitleaks.toml, .gitleaksignore and
# "gitleaks:allow" comments are not used. --trust-source-ignores honours them, for owners
# who scan their own code. The scan always names files by their full path, so an allowed
# path that starts with "^" matches nothing then.
#
# gitleaks leaves package folders out by name. The files in them that git tracks are copied to a
# temporary folder and scanned there. If git cannot say what it tracks, a package folder with code in it
# is named as not checked, unless --exclude <folder> leaves it out.
#
# Usage: scan_secrets.sh <source-path> [--json <out.json>] [--sarif <out.sarif>]
#                        [--exclude <package folder>]... [--trust-source-ignores]
# Exit: 0 everything was scanned, 2 bad usage, 3 gitleaks not installed, 4 not everything
# was scanned (the JSON holds what was, or is empty if gitleaks failed)
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RULES="$(cd "$SCRIPT_DIR/../rules" 2>/dev/null && pwd)" || {
  echo "scan_secrets.sh: rules directory not found beside $SCRIPT_DIR" >&2; exit 4; }
# shellcheck source=common.sh
. "$SCRIPT_DIR/common.sh"

SRC=""; JSON_OUT=""; SARIF_OUT=""; TRUST=0
while [ $# -gt 0 ]; do
  case "$1" in
    --json)  need_value "$@"; JSON_OUT=$2; shift 2 ;;
    --sarif) need_value "$@"; SARIF_OUT=$2; shift 2 ;;
    --exclude) need_value "$@"; add_exclude "$2"; shift 2 ;;
    --trust-source-ignores) TRUST=1; shift ;;
    -h|--help) SRC=""; break ;;
    -*) echo "scan_secrets.sh: unknown option: $(arg_name "$1")" >&2; exit 2 ;;
    *) SRC=$1; shift ;;
  esac
done
if [ -z "$SRC" ]; then
  echo "usage: scan_secrets.sh <source-path> [--json <out.json>] [--sarif <out.sarif>] [--exclude <package folder>]... [--trust-source-ignores]" >&2
  exit 2
fi
refuse_network "$SRC"
if [ ! -e "$SRC" ]; then
  echo "scan_secrets.sh: path not found: $SRC" >&2
  exit 2
fi
for _f in "$JSON_OUT" "$SARIF_OUT"; do
  if [ -n "$_f" ]; then refuse_link "$_f"; fi
done
[ -n "$JSON_OUT" ] && JSON_OUT=$(native "$(abs_path "$JSON_OUT")")
[ -n "$SARIF_OUT" ] && SARIF_OUT=$(native "$(abs_path "$SARIF_OUT")")
for _f in "$JSON_OUT" "$SARIF_OUT"; do   # an old report must not pass for a new one
  if [ -n "$_f" ] && [ -s "$_f" ]; then : > "$_f"; fi
done
FULL=$(full_source "$SRC") || { echo "scan_secrets.sh: cannot follow the path: $SRC" >&2; exit 2; }
SRC=$(native "$SRC")
find_python
check_exclude "$SRC"

if ! command -v gitleaks >/dev/null 2>&1; then
  echo "scan_secrets.sh: gitleaks not installed — secret scan skipped." >&2
  echo "  install: https://github.com/gitleaks/gitleaks/releases  (or)  brew install gitleaks" >&2
  echo "  (the semgrep 'hardcoded-secret-define' rule + the LLM review partially compensate)" >&2
  exit 3
fi

echo "Running gitleaks against: $SRC"
echo "(reports locations only; rotate anything it flags — never paste values into the advisory)"
echo

# --exit-code 0 covers leaks, so any other exit means that gitleaks did not finish.
scan_failed() {
  [ -n "$JSON_OUT" ] && : > "$JSON_OUT"
  echo "scan_secrets.sh: gitleaks failed (exit $1). Secrets were NOT checked; this is not a clean result. Its own message is not shown, because it can quote the source." >&2
  exit 4
}

# --no-git scans the files on disk and not git history. It also keeps gitleaks from running
# git in the audited project: "git log -p" would start a textconv program named there.
# It runs from the plugin's own folder, for the reason given in scan_rules.sh.
run_gitleaks() {   # <folder or file> <options>
  local at=$1; shift
  # $RULES holds no .gitleaksignore
  local opts=(detect --no-git --redact --no-banner --no-color --exit-code 0 --gitleaks-ignore-path "$RULES")
  if [ "$TRUST" = 0 ]; then opts+=(--ignore-gitleaks-allow -c "$RULES/gitleaks.toml")
  elif [ -f "$FULL/.gitleaks.toml" ]; then opts+=(-c "$FULL/.gitleaks.toml")
  else opts+=(-c "$RULES/gitleaks.toml"); fi
  (cd "$RULES" && gitleaks "${opts[@]}" --source "$at" "$@" 2>&1)
}
[ "$TRUST" = 1 ] && echo "scan_secrets.sh: --trust-source-ignores is ON: the project's own settings and comments are honoured."

echo "Not looked at, by gitleaks' own fixed list: lock files, images, PDFs, fonts, folders of installed packages and similar. It does not look inside archives and office files."

temp_folder; TMP=$TEMP_FOLDER
RAW=$(native "$TMP")
part=""; nothing=0
partly() { part="${part:+$part; }$1"; }
# gitleaks opens this file itself, and a named pipe would never end
if [ -e "$FULL/.gitleaksignore" ] && [ ! -f "$FULL/.gitleaksignore" ]; then
  echo "scan_secrets.sh: the project's .gitleaksignore is not a regular file." >&2; scan_failed 0
fi
# Only the messages about files and the sum: others, as one about a broken .gitleaks.toml, can quote the project.
say() { printf '%s\n' "$1" | grep -E '(^|[[:space:]])(INF|WRN|ERR)([[:space:]]|$)' | plain; }
log=$(run_gitleaks "$FULL" --report-format json --report-path "$RAW/raw.json"); rc=$?
say "$log"
[ "$rc" -eq 0 ] || scan_failed "$rc"
raws=("$RAW/raw.json"); staged=(); own=$log; mkdir "$TMP/stage"
if [ -z "$PY" ]; then
  if [ -n "$(find "$FULL" -type d \( -name node_modules -o -name bower_components -o -name site-packages -o -name vendor \) -prune -print 2>/dev/null | head -n 1)" ]; then
    partly "there are package folders, and without Python 3.9+ nobody can tell which files in them are the project's own"
  fi
elif [ "$TRUST" = 0 ]; then
  "$PY" -I "$SCRIPT_DIR/scan_results.py" stage --source "$SRC" --tool gitleaks --to "$RAW/stage" --map "$RAW/map"; rc=$?
  case "$rc" in
    0) : ;;
    4) partly "files in package folders, as named above" ;;
    *) scan_failed 0 ;;
  esac
  if [ -n "$(ls -A "$TMP/stage")" ]; then
    staged=(--map "$RAW/map" --staged-as "$RAW/stage"); raws+=("$RAW/raw2.json")
    log2=$(run_gitleaks "$RAW/stage" --report-format json --report-path "$RAW/raw2.json"); rc=$?
    say "$log2"
    [ "$rc" -eq 0 ] || scan_failed "$rc"
    log="$log
$log2"
  fi
fi
if printf '%s\n' "$log" | grep -qE '(^|[[:space:]])(ERR|WRN skipping)([[:space:]]|$)'; then
  partly "gitleaks reported an error for some files, or skipped them"   # and it ends normally then
fi

# It also ends normally when it read nothing at all. That is right only for a source that holds
# nothing but empty files and version-control data, which gitleaks passes over.
if printf '%s\n' "$own" | grep -qE 'scanned ~0 bytes' && [ "${#raws[@]}" -eq 1 ] \
   && [ -n "$(find "$FULL" \( -name .git -o -name .svn -o -name .hg \) -prune -o \( -type f -size +0 -o -type l \) -print 2>/dev/null | head -n 1)" ]; then
  if [ "$TRUST" = 1 ] && [ -f "$FULL/.gitleaks.toml" ]; then   # an owner may leave everything out
    nothing=1
  else partly "gitleaks read nothing, but the source has files"; fi
fi

# gitleaks always reads .gitleaksignore in the source as well. The scan uses the full path,
# so only a line that names the full path can hide anything.
if [ "$TRUST" = 0 ] && [ -f "$FULL/.gitleaksignore" ]; then
  if tr '\\' '/' < "$FULL/.gitleaksignore" | grep -qiF -- "$FULL/"; then
    partly "the project's .gitleaksignore names full paths, which gitleaks cannot be told to disregard"
  fi
fi

# relabel <report to write> <raw report>...
relabel() {
  local out=$1; shift
  if [ -z "$PY" ]; then
    # one key on each line, and never the last one of its object
    echo "scan_secrets.sh: no Python 3.9+, so the report holds full paths." >&2
    grep -vE '^[[:space:]]*"(Match|Secret|Line)":' "$1" > "$out"; return
  fi
  # gitleaks would not match the project's list with the full paths, so it is applied here.
  local ignore=()
  if [ "$TRUST" = 1 ] && [ -f "$FULL/.gitleaksignore" ]; then ignore=(--ignore "$FULL/.gitleaksignore"); fi
  "$PY" -I "$SCRIPT_DIR/scan_results.py" relabel --source "$SRC" --scanned-as "$FULL" ${ignore[@]+"${ignore[@]}"} \
    ${staged[@]+"${staged[@]}"} --out "$out" "$@"
}
if [ -n "$JSON_OUT" ]; then
  relabel "$JSON_OUT" "${raws[@]}" || scan_failed 0
  if [ "$nothing" = 1 ] && [ -n "$PY" ]; then   # an empty list would look like a clean result
    "$PY" -I "$SCRIPT_DIR/scan_results.py" nothing-read --source "$SRC" --file "$JSON_OUT" || scan_failed 0
  fi
  echo; echo "JSON written to: $JSON_OUT"
fi
if [ -n "$SARIF_OUT" ] && [ -z "$PY" ]; then
  partly "no SARIF could be written, because that needs Python 3.9+"
elif [ -n "$SARIF_OUT" ]; then
  sarifs=("$RAW/raw.sarif"); run_gitleaks "$FULL" --report-format sarif --report-path "$RAW/raw.sarif" >/dev/null; rc=$?
  if [ "$rc" -eq 0 ] && [ "${#staged[@]}" -gt 0 ]; then
    sarifs+=("$RAW/raw2.sarif"); run_gitleaks "$RAW/stage" --report-format sarif --report-path "$RAW/raw2.sarif" >/dev/null; rc=$?
  fi
  [ "$rc" -eq 0 ] && relabel "$SARIF_OUT" "${sarifs[@]}" || { : > "$SARIF_OUT"; partly "no SARIF could be written"; }
fi
if [ "$nothing" = 1 ] && { [ -z "$JSON_OUT" ] || [ -z "$PY" ]; }; then
  echo "scan_secrets.sh: NOT CHECKED: gitleaks read no file. The project's own .gitleaks.toml was used, and may leave every file out."
fi
if [ -n "$part" ]; then
  echo "scan_secrets.sh: NOT CHECKED, or only in part: $part." >&2
  exit 4
fi
exit 0
