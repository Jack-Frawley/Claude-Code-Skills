#!/usr/bin/env bash
# scan_rules.sh — Stage 2 (rules). Runs the bundled semgrep baseline ruleset
# against a source path. Read-only static analysis. Lists the findings and what was
# not checked, and (optionally) writes JSON and SARIF.
#
# semgrep quotes the source in its reports and messages, and with it any secret in that line. Its
# own output therefore stays in a temporary folder. scan_results.py makes the JSON and the SARIF
# from it, without the quotes, and only when a scan has finished. That needs Python 3.9+.
#
# The audited project cannot switch the rules off: its .semgrepignore and "nosemgrep"
# comments are not used, and a file that semgrep did not read is named.
# --trust-source-ignores honours them, for owners who scan their own code. Files whose ending
# semgrep does not know are always scanned: .inc and similar with PHP in them, .mts, .cts, .pyw,
# and endings in upper case.
# Folders of installed packages are left out, but not the files in them that git tracks: those are
# copied to a temporary folder and scanned there. If git cannot say what it tracks, a package folder
# with code in it is named as not checked, unless --exclude <folder> leaves it out.
# Code that no rule reads is counted by ending. If there is code and none was scanned, the
# exit is 4. Scripts have scans of their own, so with scripts there it is not decided here.
#
# Usage: scan_rules.sh <source-path> [--json <out.json>] [--sarif <out.sarif>]
#                      [--exclude <package folder>]... [--trust-source-ignores]
# Exit: 0 everything was scanned, 2 bad usage, 3 semgrep not installed, 4 not everything
# was scanned (the JSON holds what was, or is empty if semgrep failed)
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RULES="$(cd "$SCRIPT_DIR/../rules" 2>/dev/null && pwd)" || {
  echo "scan_rules.sh: rules directory not found beside $SCRIPT_DIR" >&2; exit 4; }
# shellcheck source=common.sh
. "$SCRIPT_DIR/common.sh"

# Load ONLY the top-level rule files. Do NOT point --config at the rules DIR:
# semgrep recurses and loads every *.yml, including the fixtures under tests/ and
# corpus/ (e.g. actions_ci.yml, clean_workflow.yml are GitHub Actions workflows,
# not semgrep rules). One un-loadable yml makes semgrep declare the whole config
# invalid and return ZERO findings — a silent false-clean, in which a vulnerable
# target looks safe.
# New language rulesets dropped at the top level are still picked up automatically.
RULE_FILES=()
for _f in "$RULES"/*.yml; do [ -f "$_f" ] && RULE_FILES+=("$(basename "$_f")"); done

SRC=""; JSON_OUT=""; SARIF_OUT=""; TRUST=0
while [ $# -gt 0 ]; do
  case "$1" in
    --json)  need_value "$@"; JSON_OUT=$2; shift 2 ;;
    --sarif) need_value "$@"; SARIF_OUT=$2; shift 2 ;;
    --exclude) need_value "$@"; add_exclude "$2"; shift 2 ;;
    --trust-source-ignores) TRUST=1; shift ;;
    -h|--help) SRC=""; break ;;
    -*) echo "scan_rules.sh: unknown option: $(arg_name "$1")" >&2; exit 2 ;;
    *) SRC=$1; shift ;;
  esac
done
if [ -z "$SRC" ]; then
  echo "usage: scan_rules.sh <source-path> [--json <out.json>] [--sarif <out.sarif>] [--exclude <package folder>]... [--trust-source-ignores]" >&2
  exit 2
fi
refuse_network "$SRC"
if [ ! -e "$SRC" ]; then
  echo "scan_rules.sh: path not found: $SRC" >&2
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
FULL=$(full_source "$SRC") || { echo "scan_rules.sh: cannot follow the path: $SRC" >&2; exit 2; }
SRC=$(native "$SRC")
if ! command -v semgrep >/dev/null 2>&1 && ! command -v docker >/dev/null 2>&1; then
  echo "scan_rules.sh: semgrep not installed (and no Docker fallback) — Stage 2 rule scan skipped." >&2
  echo "  install: pipx install semgrep | pip install semgrep | brew install semgrep" >&2
  echo "  (Install: pip install semgrep — runs natively on Windows/Mac/Linux; or use Docker.)" >&2
  exit 3
fi
if ! find_python; then
  echo "scan_rules.sh: no Python 3.9+, which takes the quoted source out of semgrep's report. The rules were NOT checked." >&2
  exit 4
fi
check_exclude "$SRC"

# --no-git-ignore: otherwise semgrep runs git in the audited project, whose own settings
# can make git run a command. Files that git ignores are then scanned too. The rules are
# local files, so nothing needs the network. The size limit is our choice, not semgrep's
# 1 MB; scan_results.py knows the same number and names the files above it.
SEMGREP_OPTS=(--quiet --no-git-ignore --metrics=off --disable-version-check --max-target-bytes=5000000)
if [ "$TRUST" = 1 ]; then
  echo "scan_rules.sh: --trust-source-ignores is ON: the project's own ignore file and comments are honoured."
else
  SEMGREP_OPTS+=(--disable-nosem --x-ignore-semgrepignore-files --exclude '*.min.js')
  STAGED_OPTS=("${SEMGREP_OPTS[@]}")
  # Folders of other people's packages. With the project's ignore file and semgrep's own
  # list out of use, these are the only names left out, and a folder that merely has such
  # a name is scanned.
  if [ ! -d "$SRC" ]; then
    names=""
  else
    names=$("$PY" -I "$SCRIPT_DIR/scan_results.py" skip-names --source "$SRC" | tr -d '\r')
  fi
  for _n in $names; do SEMGREP_OPTS+=(--exclude "$_n"); done
fi

# Without --error semgrep exits 0 whatever it finds, so anything else means it did not finish.
scan_failed() {
  [ -n "$JSON_OUT" ] && : > "$JSON_OUT"
  # semgrep stops at a file that it may not open, without always naming it
  "$PY" -I "$SCRIPT_DIR/scan_results.py" unreadable --source "$SRC" >&2
  echo "scan_rules.sh: semgrep failed (exit $1). The rules were NOT checked; this is not a clean result." >&2
  echo "  Its own message is not shown, because it can quote the source. selftest.sh tells whether semgrep works here." >&2
  exit 4
}

# run_semgrep <folder> <rule file>... -- <options and targets>: with these rule files. It
# runs from their folder, because on Windows a program in the current folder can start in
# place of the one that semgrep calls. semgrep looks for .semgrepignore in the source,
# wherever it runs.
run_semgrep() {
  local folder=$1 cfg=(); shift
  while [ "$1" != -- ]; do cfg+=(--config "$folder/$1"); shift; done; shift
  (cd "$folder" && semgrep "${SEMGREP_OPTS[@]}" "${cfg[@]}" "$@")
}

run_docker() {
  # Best-effort fallback when native semgrep isn't on PATH (semgrep now installs
  # natively on Windows via pip, so this is rarely needed — see check_deps.sh).
  # If the mounts fail on Windows, run Censor from WSL or install semgrep there.
  local rules=$1 mount="$FULL" cfg=(); shift
  while [ "$1" != -- ]; do cfg+=(--config "/rules/$1"); shift; done; shift
  if [ ! -d "$FULL" ]; then mount=$(dirname "$FULL"); fi
  if command -v cygpath >/dev/null 2>&1; then
    rules=$(cygpath -m "$rules")   # the mount has this form already
  fi
  # MSYS_NO_PATHCONV: Git Bash would turn /src into a Windows path.
  MSYS_NO_PATHCONV=1 docker run --rm --network none -v "$rules:/rules:ro" -v "$mount:/src:ro" \
    -v "$STAGE:/staged:ro" \
    semgrep/semgrep semgrep "${SEMGREP_OPTS[@]}" "${cfg[@]}" "$@"
}

# scan <--json|--sarif>: the source, the copies of tracked files from package folders, and then the files that semgrep does not know by
# their ending, 50 at a time. These are named one by one, with the rules of their own
# language only, because semgrep would try every language on them. The reports follow each
# other, and scan_results.py makes them one.
scan() {
  local form=$1 language name last="" names=()
  attempt "$RULES" "${RULE_FILES[@]}" -- "$form" "$SCANNED_AS" || return $?
  if [ ! -f "$OWN_RULES/names" ]; then
    "$PY" -I "$SCRIPT_DIR/scan_results.py" names --source "$FULL" > "$OWN_RULES/names" || return 1
  fi
  while IFS= read -r -d '' language && IFS= read -r -d '' name; do
    if [ "$language" != "$last" ] || [ "${#names[@]}" -ge 50 ]; then
      scan_names || return $?
      last=$language; names=()
    fi
    if [ -d "$FULL" ]; then names+=("$SCANNED_AS/$name"); else names+=("$SCANNED_AS"); fi
  done < "$OWN_RULES/names"
  scan_names || return $?
  [ -n "$(ls -A "$OWN_RULES/stage")" ] || return 0
  # The copies, without the names of folders to leave out: the temporary folder may lie below one.
  local SEMGREP_OPTS=("${STAGED_OPTS[@]}")
  attempt "$RULES" "${RULE_FILES[@]}" -- "$form" "$STAGED_AS"
}
# scan_names: the names that scan() has collected, with the rules of the language in $last
scan_names() {
  [ "${#names[@]}" -gt 0 ] || return 0
  if [ ! -s "$OWN_RULES/$last.yml" ]; then
    "$PY" -I "$SCRIPT_DIR/scan_results.py" language-rules --language "$last" > "$OWN_RULES/$last.yml" || return 1
  fi
  attempt "$OWN_RULES" "$last.yml" -- "$form" --scan-unknown-extensions "${names[@]}"
}
# attempt: run semgrep. What it says beside the report can quote the project.
attempt() { $RUN "$@" 2>/dev/null; }
temp_folder; OWN_RULES=$TEMP_FOLDER
SEMGREP_LOG_FILE=$(native "$OWN_RULES/log"); export SEMGREP_LOG_FILE   # its log is in the home folder otherwise
mkdir "$OWN_RULES/stage"; STAGE=$(native "$OWN_RULES/stage")
if command -v semgrep >/dev/null 2>&1; then
  RUN=run_semgrep; SCANNED_AS=$FULL; STAGED_AS=$STAGE
else
  echo "Running semgrep via Docker (semgrep/semgrep) — native semgrep not found."
  RUN=run_docker; SCANNED_AS=/src; STAGED_AS=/staged
  [ -d "$FULL" ] || SCANNED_AS="/src/$(basename "$FULL")"
  if [ -n "$SARIF_OUT" ]; then
    echo "scan_rules.sh: SARIF needs a native semgrep; none was written." >&2; SARIF_OUT=""
  fi
fi

echo "Running semgrep baseline rules against: $SRC"
echo "Ruleset: $RULES (${#RULE_FILES[@]} files)"
echo

[ "$TRUST" = 1 ] && trust=(--trust) || trust=()
# "//src" reaches Python as "/src" under Git Bash, which would turn "/src" into a Windows path.
LABEL=$SCANNED_AS; staged=()
if [ "$RUN" = run_docker ] && command -v cygpath >/dev/null 2>&1; then LABEL="/$SCANNED_AS"; fi
if [ "$TRUST" = 0 ]; then
  "$PY" -I "$SCRIPT_DIR/scan_results.py" stage --source "$SRC" --tool semgrep --to "$STAGE" --map "$OWN_RULES/map" || scan_failed $?
  staged=(--map "$OWN_RULES/map" --staged-as "$STAGED_AS")
  if [ "$LABEL" != "$SCANNED_AS" ]; then staged=(--map "$OWN_RULES/map" --staged-as "/$STAGED_AS"); fi
fi
out=(); [ -n "$JSON_OUT" ] && out=(--out "$JSON_OUT")
scan --json > "$OWN_RULES/raw.json" || scan_failed $?
"$PY" -I "$SCRIPT_DIR/scan_results.py" rules --source "$SRC" --scanned-as "$LABEL" --file "$OWN_RULES/raw.json" \
  ${staged[@]+"${staged[@]}"} ${out[@]+"${out[@]}"} ${trust[@]+"${trust[@]}"}; rc=$?
case "$rc" in
  0|4) [ -n "$JSON_OUT" ] && { echo; echo "JSON written to: $JSON_OUT"; } ;;
  *) echo "scan_rules.sh: semgrep's result could not be read." >&2; scan_failed 0 ;;
esac

if [ -n "$SARIF_OUT" ]; then
  scan --sarif > "$OWN_RULES/raw.sarif" \
    && "$PY" -I "$SCRIPT_DIR/scan_results.py" relabel --source "$SRC" --scanned-as "$LABEL" ${staged[@]+"${staged[@]}"} --out "$SARIF_OUT" "$OWN_RULES/raw.sarif" \
    || { : > "$SARIF_OUT"; echo "scan_rules.sh: no SARIF could be written." >&2; rc=4; }
fi
exit "$rc"
