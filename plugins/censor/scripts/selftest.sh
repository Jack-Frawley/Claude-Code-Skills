#!/usr/bin/env bash
# selftest.sh — prove Censor actually works IN THIS ENVIRONMENT.
#
# Runs the REAL scan path (not only the rules' fixtures, which can pass while the scan's
# own config fails to load and silently returns 0 findings) against a bundled known-BAD
# corpus and asserts the expected rules fire, then against the known-GOOD corpus
# and asserts silence. A recipient runs this once after install to confirm the
# tool is functioning — CI-green on someone else's repo does not guarantee it.
#
# Exit: 0 all checks pass; 1 a check failed; 2 a required tool is missing.
set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
. "$HERE/common.sh"
RULES="$HERE/../rules"
KB="$RULES/known_bad"
GOOD="$RULES/corpus"
cd "$HERE" || exit 1   # Windows starts a program from the current folder first
temp_folder
ERR="$TEMP_FOLDER/err"   # what semgrep said, shown when a check fails
SEMGREP=(semgrep --quiet --metrics=off --disable-version-check)
pass=0; fail=0
ok(){ printf '  [PASS] %s\n' "$1"; pass=$((pass+1)); }
failed=""
bad(){ printf '  [FAIL] %s\n' "$1"; fail=$((fail+1)); failed="$failed
    $1"; }

echo "Censor selftest — verifying the scan pipeline in this environment"
echo "=================================================================="

find_python
if [ -z "$PY" ]; then
  echo "  Python 3.9+ not found — results cannot be read, and coverage and evidence cannot be checked." >&2
  exit 2
fi

if ! command -v semgrep >/dev/null 2>&1; then
  echo "  semgrep not found — Stage 2 cannot run. Install: pip install semgrep" >&2
  echo "  (probe + web-root + gitleaks + LLM review still work without it.)" >&2
  exit 2
fi

# Build config from TOP-LEVEL rule files only (never --config the dir: it would
# recurse into tests/ + corpus/ + known_bad/ .yml fixtures and invalidate the load).
CFG=(); for f in "$RULES"/*.yml; do [ -f "$f" ] && CFG+=(--config "$f"); done
echo "  loaded ${#CFG[@]} rule files"

# Rule-ids the known-bad corpus MUST surface (one representative per language +
# the taint path). If the config fails to load, NONE appear -> every check fails.
EXPECT="phpinfo-call cookie-as-identity echo-request-unescaped php-taint-command-exec \
py-hardcoded-secret py-sqli-format py-odbc-trust-server-cert js-eval-dynamic js-jwt-alg-none \
java-native-deserialization csharp-insecure-deserializer dockerfile-unpinned-base-latest \
dockerfile-secret-in-env-arg actions-pull-request-target actions-untrusted-input-in-run"

echo "-- Stage 2 fires on known-bad code --"
got=$("${SEMGREP[@]}" "${CFG[@]}" "$KB" --json 2>"$ERR" \
      | "$PY" -I -c "import json,sys; print(' '.join(sorted({r['check_id'].split('.')[-1] for r in json.load(sys.stdin).get('results',[])})))" 2>/dev/null)
if [ -z "$got" ]; then
  bad "known-bad scan produced NO findings — the ruleset failed to LOAD (this is the silent-false-clean failure mode)"
  head -20 "$ERR"
else
  miss=""
  for r in $EXPECT; do case " $got " in *" $r "*) : ;; *) miss="$miss $r" ;; esac; done
  if [ -z "$miss" ]; then
    ok "all ${EXPECT// /,} representative rules fired ($(echo "$got" | wc -w) distinct rules total)"
  else
    bad "expected rule(s) did NOT fire:$miss"
  fi
fi

echo "-- Stage 2 stays SILENT on known-good code --"
if [ -d "$GOOD" ]; then
  n=$("${SEMGREP[@]}" "${CFG[@]}" "$GOOD" --json 2>"$ERR" \
      | "$PY" -I -c "import json,sys; print(len(json.load(sys.stdin).get('results',[])))" 2>/dev/null)
  [ "${n:-1}" = "0" ] && ok "FP-corpus clean (0 findings)" || { bad "FP-corpus: ${n:-no result} finding(s) on known-good code"; head -20 "$ERR"; }
fi

echo "-- the audited project cannot switch the scan off --"
tmp="$TEMP_FOLDER/hostile"; mkdir "$tmp"
printf '*\n' > "$tmp/.semgrepignore"
printf '<?php echo $_GET["q"]; // nosemgrep\n' > "$tmp/a.php"
if bash "$HERE/scan_rules.sh" "$tmp" --json "$tmp/r.json" >"$ERR" 2>&1 && grep -q 'echo-request-unescaped' "$tmp/r.json"; then
  ok "scan_rules.sh reads the source despite .semgrepignore and nosemgrep"
else
  bad "scan_rules.sh: the project's own files switched the scan off, or the scan failed"
  head -20 "$ERR"
fi

echo "-- secret scan --"
if command -v gitleaks >/dev/null 2>&1; then
  # a plainly-fake secret gitleaks catches (the AWS "AKIAIOSFODNN7EXAMPLE" key is
  # allowlisted by gitleaks, so it can't be used as a positive control).
  tmp="$TEMP_FOLDER/secret"; mkdir "$tmp"; printf 'stripe_key = "sk_live_%s"\n' "9f8e7d6c5b4a3210deadbeefcafef00d" > "$tmp/s.txt"
  gitleaks detect --source "$tmp" --no-git --redact --report-format json --report-path "$tmp/r.json" --exit-code 0 >/dev/null 2>&1 || true
  # count with grep (a bash/MSYS tool) — Windows python cannot resolve a Git-Bash
  # /tmp/... path, so read the report with a tool that shares the shell's view of it.
  gl=$(grep -c '"RuleID"' "$tmp/r.json" 2>/dev/null || echo 0)
  [ "${gl:-0}" -ge 1 ] 2>/dev/null && ok "gitleaks fires on a planted secret" || bad "gitleaks did not flag a planted secret"
else
  printf '  [SKIP] gitleaks not installed (winget install Gitleaks.Gitleaks)\n'
fi

echo "-- review coverage + evidence checks --"
tmp="$TEMP_FOLDER/review"; mkdir -p "$tmp/src" "$tmp/reviews"
printf 'def show(order_id):\n    return load_order(order_id)\n' > "$tmp/src/orders.py"
printf 'def close(order_id):\n    return close_order(order_id)\n' > "$tmp/src/close.py"
cat > "$tmp/findings.json" <<'EOF'
{"findings": [
  {"id": "t-1", "kind": "code", "severity": "High", "title": "real quote", "file": "orders.py",
   "line": 2, "end_line": 2, "evidence": "    return load_order(order_id)",
   "baseline": "6", "exploit": "x", "fix": "x", "reviewer": "t"},
  {"id": "t-2", "kind": "code", "severity": "High", "title": "invented quote", "file": "orders.py",
   "line": 1, "end_line": 1, "evidence": "return delete_every_order()",
   "baseline": "6", "exploit": "x", "fix": "x", "reviewer": "t"}
]}
EOF
printf '%s\n' '{"batch": "batch-001", "round": 1, "dimensions": ["access control"],' \
  ' "files": [{"file": "orders.py", "status": "reviewed", "note": ""}]}' > "$tmp/reviews/batch-001-t-r1.json"

out=$("$PY" "$HERE/check_evidence.py" --source "$tmp/src" --findings "$tmp/findings.json" \
      --out "$tmp/checked.json" 2>&1); rc=$?
if [ "$rc" -eq 1 ] && printf '%s\n' "$out" | grep -q '^finding 2: no-match' \
   && ! printf '%s\n' "$out" | grep -q '^finding 1:'; then
  ok "check_evidence.py catches an invented quote and accepts a real one"
else
  bad "check_evidence.py: expected only finding 2 to fail, with exit 1 (exit was $rc)"
fi

"$PY" "$HERE/coverage.py" plan --source "$tmp/src" --out "$tmp/coverage.json" >/dev/null 2>&1; rc=$?
out=$("$PY" "$HERE/coverage.py" check --coverage "$tmp/coverage.json" --reviews "$tmp/reviews" 2>/dev/null); rc2=$?
if [ "$rc" -eq 0 ] && [ "$rc2" -eq 1 ] && printf '%s\n' "$out" | grep -q 'reviewed 1/2 files' \
   && printf '%s\n' "$out" | grep -q 'close.py (not-mentioned)'; then
  ok "coverage.py reports an unreviewed file as a gap"
else
  bad "coverage.py: expected 1 of 2 files reviewed and a gap, exits 0 and 1 (were $rc and $rc2)"
fi

echo "-- other stages load --"
bash "$HERE/probe.sh" --selftest >/dev/null 2>&1 && ok "probe.sh" || bad "probe.sh selftest"
bash "$HERE/scan_webroot.sh" --selftest >/dev/null 2>&1 && ok "scan_webroot.sh" || bad "scan_webroot.sh selftest"

echo "=================================================================="
echo "selftest: $pass passed, $fail failed$failed"
[ "$fail" -eq 0 ] && { echo "Censor is functioning in this environment."; exit 0; } \
                  || { echo "Censor is NOT fully functioning — see failures above." >&2; exit 1; }
