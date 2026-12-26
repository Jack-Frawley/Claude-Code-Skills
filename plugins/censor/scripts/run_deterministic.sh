#!/usr/bin/env bash
# run_deterministic.sh — run ALL of Censor's deterministic (no-LLM) stages against
# a target in one shot and collect the results as JSON artifacts. Read-only; never
# executes or modifies the target. The skill's Stage-3 LLM review layers on top of
# these outputs.
#
# Usage:
#   run_deterministic.sh --source <path> [--url <base-url>] [--out-dir <dir>]
#   run_deterministic.sh --url <base-url> [--out-dir <dir>]         # black-box only
#   ... --exclude <package folder>    leave out a folder such as node_modules; may be repeated
#
# Exit: 0 done (with --fail-on: nothing at that level), 2 bad usage, 3 the gate tripped,
# 4 the gate could not decide: Python is missing, or a part of the run did not finish.
#
# One rule for the gate: a part that was requested and did not finish means no verdict.
# --allow-incomplete accepts that, and prints which parts they were. A part that was not
# requested does not count, nor do the PowerShell and shell scans when their tool is not
# installed: the number of scripts that nobody read is then printed next to the verdict. semgrep and gitleaks do count: --source asks for both. A file that a scanner
# left out or could not read counts as not finished too, and so does a source with code in it
# of which nothing was scanned.
#
# PowerShell and shell findings do NOT fail the gate. Their number is printed next to the
# verdict, with the file to read them in.
#
# The audited project cannot mute anything with its scanners' own ignore files or comments.
# --trust-source-ignores honours those and .censorignore, for owners who gate their own
# code. Without it .censorignore is for the advisory only, and what it names is counted.
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
. "$SCRIPT_DIR/common.sh"
SRC=""; URL=""; OUT="./censor-out"
SARIF=0            # --sarif: also emit SARIF (GitHub code-scanning / VS Code)
FAIL_ON=""         # --fail-on error|high : exit non-zero if a finding at/above it (CI gate)
BASELINE=""        # --baseline <file> : gate on findings NEW since this snapshot only
ALLOW_INCOMPLETE=0 # --allow-incomplete : gate on what there is, and print what is missing
TRUST=0            # --trust-source-ignores : honour the project's own ignore files and comments
UPDATE_BASELINE=0  # --update-baseline : (re)write the snapshot from this run, accept current state

WEBROOT="${WEBROOT:-}"
CENSOR_EXCLUDE=""; export CENSOR_EXCLUDE   # filled by --exclude alone

# pwsh is a Windows program under Git Bash; convert MSYS paths to Windows paths for it.
winpath() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }

while [ $# -gt 0 ]; do
  case "$1" in
    --source)  need_value "$@"; SRC=$2; shift 2 ;;
    --url)     need_value "$@"; URL=$2; shift 2 ;;
    --webroot) need_value "$@"; WEBROOT=$2; shift 2 ;;
    --out-dir) need_value "$@"; OUT=$2; shift 2 ;;
    --sarif)   SARIF=1; shift ;;
    --fail-on) need_value "$@"
               FAIL_ON="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"; shift 2 ;;
    --baseline) need_value "$@"; BASELINE=$2; shift 2 ;;
    --update-baseline) UPDATE_BASELINE=1; shift ;;
    --allow-incomplete) ALLOW_INCOMPLETE=1; shift ;;
    --exclude) need_value "$@"; add_exclude "$2"; shift 2 ;;
    --trust-source-ignores) TRUST=1; shift ;;
    -h|--help) echo "usage: run_deterministic.sh [--source <path>] [--url <base-url>] [--webroot <document-root>] [--out-dir <dir>] [--sarif] [--fail-on error|high] [--baseline <file>] [--update-baseline] [--allow-incomplete] [--exclude <package folder>]... [--trust-source-ignores]"; exit 2 ;;
    -*) echo "unknown option: $(arg_name "$1")" >&2; exit 2 ;;
    *) echo "an argument without an option before it" >&2; exit 2 ;;
  esac
done

if [ -z "$SRC" ] && [ -z "$URL" ] && [ -z "${WEBROOT:-}" ]; then
  echo "run_deterministic.sh: need --source and/or --url and/or --webroot" >&2
  exit 2
fi
if [ -n "$URL" ]; then check_target "$URL"; fi
if [ -n "$SRC" ]; then refuse_network "$SRC"; fi
if [ -n "$SRC" ] && [ ! -e "$SRC" ]; then
  echo "run_deterministic.sh: --source not found: $SRC" >&2; exit 2
fi
if [ -n "$WEBROOT" ] && [ ! -d "$WEBROOT" ]; then
  echo "run_deterministic.sh: --webroot is not a folder: $WEBROOT" >&2; exit 2
fi
if [ "$UPDATE_BASELINE" = 1 ] && [ -z "$BASELINE" ]; then
  echo "run_deterministic.sh: --update-baseline needs --baseline <file>" >&2; exit 2
fi
if [ -n "$CENSOR_EXCLUDE" ] && [ -z "$SRC" ]; then
  echo "run_deterministic.sh: --exclude needs --source" >&2; exit 2
fi
case "$FAIL_ON" in
  ""|error|high) : ;;
  *) echo "run_deterministic.sh: --fail-on must be error or high" >&2; exit 2 ;;
esac
# The output folder may lie in the audited project, where a planted link would lead a write
# to some other file. A second name (hard link) for a file does the same.
while [ "${OUT%/}" != "$OUT" ] && [ "$OUT" != / ]; do OUT="${OUT%/}"; done
if [ -L "$OUT" ]; then
  echo "run_deterministic.sh: the output folder is a link; give a real folder: $OUT" >&2; exit 2
fi
if [ -L "$BASELINE" ]; then
  echo "run_deterministic.sh: the baseline file is a link; give a real file: $BASELINE" >&2; exit 2
fi
# The same goes for a link in a folder above them.
for _root in "$SRC" "$WEBROOT"; do
  [ -d "$_root" ] || continue
  for _f in "$OUT" "$BASELINE"; do
    if [ -n "$_f" ] && link_below "$_f" "$_root"; then
      echo "run_deterministic.sh: $LINK is a link inside the audited project; refusing to write through it" >&2
      exit 2
    fi
  done
done
if [ "$UPDATE_BASELINE" = 1 ] && [ -n "$(find "$BASELINE" -prune -type f -links +1 2>/dev/null)" ]; then
  echo "run_deterministic.sh: the baseline file has a second name (hard link); give a file of its own: $BASELINE" >&2
  exit 2
fi
mkdir -p "$OUT" || { echo "run_deterministic.sh: cannot make the output folder: $OUT" >&2; exit 2; }
if [ -d "$SRC" ] && is_below "$OUT" "$SRC"; then
  echo "run_deterministic.sh: WARNING: the output folder is inside the source, so a later run scans these results too. Use --out-dir with a folder outside it." >&2
fi
SRC=$(native "$SRC"); OUT=$(native "$OUT"); BASELINE=$(native "$BASELINE")
find_python
if [ -n "$SRC" ]; then check_exclude "$SRC"; fi
RESULT_FILES="deps.txt probe.json webroot.json rules.json secrets.json ps.json sh.json semgrep.sarif gitleaks.sarif"
for _f in $RESULT_FILES; do
  if [ -L "$OUT/$_f" ] || [ -n "$(find "$OUT/$_f" -prune -type f -links +1 2>/dev/null)" ]; then
    echo "run_deterministic.sh: $OUT/$_f is a link; remove it, or use a new output folder" >&2; exit 2
  fi
done
# Empty the results of an earlier run: they must not pass for new ones when a scan fails.
for _f in $RESULT_FILES; do
  if [ -f "$OUT/$_f" ]; then : > "$OUT/$_f"; fi
done
FAILED=""   # parts that were requested and did not finish
UNREAD=""   # parts that finished, but left out files that their report names
# settle <report> <name>: a scan ended with exit 4. A scan that failed has emptied
# its report; otherwise the gate compares the files it names with the baseline.
settle() { if [ -s "$1" ]; then UNREAD="$UNREAD $2"; else FAILED="$FAILED $2"; fi; }

# json_has <file> <check>... : does the report hold a finding with one of these names?
json_has() {
  local file=$1 name; shift
  for name in "$@"; do grep -qF "\"check\":\"$name\"" "$file" 2>/dev/null && return 0; done
  return 1
}

echo "================================================================"
echo " Censor — deterministic pipeline (read-only)"
echo " source: ${SRC:-<none>}   url: ${URL:-<none>}
 webroot: ${WEBROOT:-<none>}   out: $OUT"
echo "================================================================"
echo

echo "--- dependencies ---"
bash "$SCRIPT_DIR/check_deps.sh" | tee "$OUT/deps.txt" | grep -E '^\s{2}\[|^AVAILABLE|^OS:' || true
echo

if [ -n "$URL" ]; then
  echo "--- Stage 1: probe ($URL) ---"
  bash "$SCRIPT_DIR/probe.sh" "$URL" --out "$OUT/probe.json" || FAILED="$FAILED probe"
  if json_has "$OUT/probe.json" headers.reachability exposed_path.no_answer exposed_path.partial; then
    FAILED="$FAILED probe(no-answer)"
  fi
  echo
fi

if [ -n "${WEBROOT:-}" ]; then
  echo "--- Stage 1.5: web-root inventory ($WEBROOT) ---"
  bash "$SCRIPT_DIR/scan_webroot.sh" "$WEBROOT" --out "$OUT/webroot.json" || FAILED="$FAILED web-root"
  if json_has "$OUT/webroot.json" incomplete; then FAILED="$FAILED web-root(unread-folders)"; fi
  echo
fi

if [ -n "$SRC" ]; then
  echo "--- Stage 2: baseline rules (semgrep) ---"
  scan=(); [ "$TRUST" = 1 ] && scan=(--trust-source-ignores)
  # SARIF is for GitHub code scanning and the VS Code SARIF viewer.
  rules_sarif=(); secrets_sarif=()
  if [ "$SARIF" = 1 ]; then
    rules_sarif=(--sarif "$OUT/semgrep.sarif"); secrets_sarif=(--sarif "$OUT/gitleaks.sarif")
  fi
  bash "$SCRIPT_DIR/scan_rules.sh" "$SRC" --json "$OUT/rules.json" \
    ${rules_sarif[@]+"${rules_sarif[@]}"} ${scan[@]+"${scan[@]}"} || settle "$OUT/rules.json" semgrep
  if [ "$SARIF" = 1 ] && command -v semgrep >/dev/null 2>&1 && [ ! -s "$OUT/semgrep.sarif" ]; then
    FAILED="$FAILED semgrep-sarif"
  fi
  echo
  echo "--- Stage 2: secrets (gitleaks) ---"
  bash "$SCRIPT_DIR/scan_secrets.sh" "$SRC" --json "$OUT/secrets.json" \
    ${secrets_sarif[@]+"${secrets_sarif[@]}"} ${scan[@]+"${scan[@]}"} || FAILED="$FAILED gitleaks"
  echo

  # scan_results.py is the only one that looks for scripts. Without a number, nobody knows
  # whether there are any.
  scripts_for() {
    local n=""
    [ -n "$PY" ] && n=$("$PY" -I "$SCRIPT_DIR/scan_results.py" scripts --tool "$1" --source "$SRC" --form count | tr -d '\r')
    case "$n" in ""|*[!0-9]*) return 1 ;; esac
    printf '%s' "$n"
  }
  ps_files=$(scripts_for PSScriptAnalyzer) && sh_files=$(scripts_for shellcheck) \
    || { ps_files=0; sh_files=0; FAILED="$FAILED scripts(not-listed)"; }
  if [ "$ps_files" -gt 0 ] && command -v pwsh >/dev/null 2>&1; then
    echo "--- Stage 2: PowerShell (PSScriptAnalyzer) ---"
    ps_scan=(); [ "$TRUST" = 1 ] && ps_scan=(-TrustSourceIgnores)
    pwsh -NoProfile -File "$(winpath "$SCRIPT_DIR/scan_ps.ps1")" -Path "$(winpath "$SRC")" \
      -Json "$(winpath "$OUT/ps.json")" ${ps_scan[@]+"${ps_scan[@]}"}; ps_rc=$?
    # 3: PSScriptAnalyzer is not installed. The script said so, and that is not a failure.
    case "$ps_rc" in 0|3) : ;; *) settle "$OUT/ps.json" powershell ;; esac
    echo
  fi
  if [ "$sh_files" -gt 0 ] && command -v shellcheck >/dev/null 2>&1; then
    echo "--- Stage 2: Shell (shellcheck) ---"
    bash "$SCRIPT_DIR/scan_sh.sh" "$SRC" --json "$OUT/sh.json" ${scan[@]+"${scan[@]}"} || settle "$OUT/sh.json" shell
    echo
  fi
  # rules_say <pattern>: does the rule scan's report hold this line?
  rules_say() { grep -q "$1" "$OUT/rules.json" 2>/dev/null; }
  # No rule read any code, there are scripts, and the tools that read those did not run.
  if rules_say '"code_scanned": 0' && rules_say '"\(powershell\|shell\)_files": [1-9]' \
     && [ ! -s "$OUT/ps.json" ] && [ ! -s "$OUT/sh.json" ]; then
    FAILED="$FAILED scripts(no-scanner)"
  fi
fi

echo "================================================================"
echo " Deterministic stages complete. Artifacts in: $OUT/"
echo "   probe.json  rules.json  secrets.json  ps.json  sh.json  webroot.json  deps.txt"
[ "$SARIF" = "1" ] && echo "   semgrep.sarif  gitleaks.sarif   (upload to GitHub code scanning)"
notes=""   # printed here, and right before every verdict
say_notes() { if [ -n "$notes" ]; then printf '%s\n' "$notes" | sed 's/^/  /'; fi; }
if [ -n "$SRC" ]; then
  trusted=(); [ "$TRUST" = 1 ] && trusted=(--trust)
  notes=$([ -n "$PY" ] && "$PY" -I "$SCRIPT_DIR/scan_results.py" notes --out-dir "$OUT" --source "$SRC" ${trusted[@]+"${trusted[@]}"}) \
    || notes="code that no rule reads, scripts that no tool read, and PowerShell and shell findings, could not be counted"
  notes=$(printf '%s' "$notes" | tr -d '\r')
fi
say_notes
[ -n "$FAILED$UNREAD" ] && echo " NOT CHECKED, or only in part:$FAILED$UNREAD. That is not a clean result; see above."
[ -n "$CENSOR_EXCLUDE" ] && echo " Left out with --exclude, and so NOT checked: $(printf '%s' "$CENSOR_EXCLUDE" | tr '\n' ' ' | tr -d '\000-\037')"
[ "$TRUST" = 1 ] && echo " --trust-source-ignores was ON: the project's own ignore files and comments hid what they name."
if [ -n "$SRC" ]; then
  { [ -n "$PY" ] && "$PY" -I "$SCRIPT_DIR/scan_results.py" muted --out-dir "$OUT" --source "$SRC"; } \
    || echo "  muted by .censorignore: could not be counted"
fi
echo " Next (skill Stage 3): read these + the flagged files for the LLM review,"
echo " leave out what .censorignore mutes, but say how many, and write the advisory."
echo " The gate does not use .censorignore, unless --trust-source-ignores is given."
echo "================================================================"

# ── CI gate + baseline diff ────────────────────────────────────────────────
# --fail-on error : fail on a semgrep ERROR / any secret / web-root CRITICAL /
#                   probe HIGH.  --fail-on high : + semgrep WARNING / web-root HIGH.
# --baseline <f>  : gate only on findings NEW since snapshot <f> (each finding has
#                   a stable fingerprint, so line drift does not resurrect it).
#                   Lets a team turn the gate on over an existing backlog: accept
#                   the backlog once (--update-baseline), then only new issues fail.
#                   The snapshot also holds the files that could not be scanned, with
#                   the reason and a hash: a file that changes is new again.
# --update-baseline : (re)write <f> from this run and accept the current state.
if [ -n "$FAIL_ON" ] || [ -n "$BASELINE" ] || [ "$UPDATE_BASELINE" = "1" ]; then
  echo
  # scan_results.py builds a fingerprint per finding, writes or compares the baseline,
  # prints "MSG ..." lines, and ends with "GATE <n>" for the shell to act on.
  # NOTE: semgrep CE's extra.fingerprint is the placeholder "requires login" (a
  # gated platform feature) — useless for identity — so fingerprints are built
  # from rule:path below the source:line. Line-based means editing a file can make baselined
  # findings look new; that errs toward FAILING (safe for a security gate), and
  # you re-baseline after intentional edits.
  if [ -n "$FAILED$UNREAD" ] && [ "$ALLOW_INCOMPLETE" = 1 ]; then
    echo "CI gate: INCOMPLETE, accepted with --allow-incomplete. Not finished:$FAILED$UNREAD" >&2
  fi
  gate_error() { say_notes; echo "CI gate: ERROR — $1. This is not a pass." >&2; exit 4; }
  [ -n "$PY" ] || gate_error "no Python 3.9+ found, so the results could not be read"
  if [ -n "$FAILED" ] && [ "$ALLOW_INCOMPLETE" != 1 ]; then
    gate_error "not finished:$FAILED. Use --allow-incomplete to accept partial results"
  fi
  need=""
  [ -n "$SRC" ] && need="$need rules.json secrets.json"
  [ -n "$URL" ] && need="$need probe.json"
  [ -n "${WEBROOT:-}" ] && need="$need webroot.json"
  opts=(--out-dir "$OUT" --level "${FAIL_ON:-none}")
  [ -n "$SRC" ] && opts+=(--source "$SRC")
  [ -n "$BASELINE" ] && opts+=(--baseline "$BASELINE")
  [ "$UPDATE_BASELINE" = 1 ] && opts+=(--update-baseline)
  [ "$ALLOW_INCOMPLETE" = 1 ] && opts+=(--partial)
  [ "$TRUST" = 1 ] && opts+=(--trust)
  [ -n "$UNREAD" ] && opts+=(--some-unread)
  # shellcheck disable=SC2086  # a list of plain names
  gate_out=$("$PY" -I "$SCRIPT_DIR/scan_results.py" gate "${opts[@]}" $need); gate_rc=$?
  gate_out=$(printf '%s' "$gate_out" | tr -d '\r')
  echo "$gate_out" | grep '^MSG ' | sed 's/^MSG /  /'
  gate=$(echo "$gate_out" | sed -n 's/^GATE //p')
  [ "$gate_rc" -eq 5 ] && gate_error "the baseline was refused. Write it again with --update-baseline"
  if [ "$gate_rc" -eq 3 ]; then
    gate_error "see above. --update-baseline accepts unscanned files one by one, --allow-incomplete accepts any"
  fi
  [ "$gate_rc" -eq 0 ] || gate_error "the results could not be read"
  case "$gate" in
    -1) : ;;
    ""|*[!0-9]*) gate_error "no result from the gate" ;;
  esac
  say_notes
  if [ "$gate" = "-1" ]; then
    :  # baseline snapshot run — not a gate
  elif [ -n "$FAIL_ON" ]; then
    if [ "$gate" = "0" ]; then
      echo "CI gate (--fail-on $FAIL_ON${BASELINE:+, new-since-baseline}): PASS"
    else
      echo "CI gate (--fail-on $FAIL_ON${BASELINE:+, new-since-baseline}): FAIL — ${gate} finding(s) at/above '$FAIL_ON'." >&2
      exit 3
    fi
  fi
fi
