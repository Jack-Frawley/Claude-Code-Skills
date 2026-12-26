#!/usr/bin/env bash
# run_tests.sh — Censor deterministic-core test harness.
# Validates the three deterministic legs. Skips (does not fail) a leg whose tool
# is absent, so partial runs are still useful. Exit non-zero if any RUN leg fails.
#
# The gitleaks fixture is GENERATED at runtime in a temp dir and deleted, so no
# secret-shaped content is ever committed to the repo.
set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKILL="$HERE/../plugins/censor"
RULES="$SKILL/rules"
SCRIPTS="$SKILL/scripts"

pass=0; fail=0; skip=0; failed=""
. "$SCRIPTS/common.sh"
temp_folder; OUT_TMP=$TEMP_FOLDER       # every other folder of these tests lies in it
new_folder() { mktemp -d "$OUT_TMP/XXXXXX"; }
# No telemetry and no update check: both need the network, and both can fail.
SEMGREP_QUIET=(--metrics=off --disable-version-check)
ok()   { printf '  [PASS] %s\n' "$1"; pass=$((pass+1)); }
bad()  { printf '  [FAIL] %s\n' "$1"; fail=$((fail+1)); failed="$failed
  FAILED: $1"; }
skp()  { printf '  [SKIP] %s\n' "$1"; skip=$((skip+1)); }
have() { command -v "$1" >/dev/null 2>&1; }

find_python   # sets PY; the name "python" alone is missing on some systems
export PYTHONDONTWRITEBYTECODE=1        # these tests may run in an installed copy
: > "$OUT_TMP/start"

echo "Censor test harness"
echo "==================="

# 1) semgrep rule tests: every "ruleid" and "ok" line of the fixtures under rules/tests/
echo "1) semgrep rules against their fixtures"
if ! have semgrep; then
  if [ -n "${CI:-}" ]; then bad "semgrep not installed, so no rule was tested"; else skp "semgrep not installed"; fi
elif [ ! -d "$RULES" ]; then
  bad "rules dir missing: $RULES"
else
  if "$PY" -I "$HERE/check_fixtures.py" "$RULES" >"$OUT_TMP/semgrep.txt" 2>&1; then
    ok "semgrep rule tests ($(tail -n 1 "$OUT_TMP/semgrep.txt" | tr -d '\r'))"
  else
    bad "semgrep rule tests"
    tail -n 40 "$OUT_TMP/semgrep.txt" | sed 's/^/      /'
  fi

  # 1b) FALSE-POSITIVE corpus: clean, realistic code that must produce ZERO
  # findings. Fixtures prove a rule CAN fire; this proves it does not fire on the
  # common safe idioms that sit next to its trigger. (A pattern like `$DEBUG = true`
  # treats `$DEBUG` as a metavariable and matches every `$x = true`; its own
  # fixtures can still pass.)
  if [ -d "$RULES/corpus" ]; then
    # top-level rule files only. --config on the whole dir recurses into the
    # tests/ + corpus/ .yml FIXTURES (Actions workflows, not rules); semgrep then
    # calls the config invalid and returns 0 — which would make THIS leg pass
    # vacuously (0 == "clean") no matter what. Load the real rule files instead.
    cfg=(); for _f in "$RULES"/*.yml; do [ -f "$_f" ] && cfg+=(--config "$_f"); done
    fp=$(semgrep --quiet "${SEMGREP_QUIET[@]}" "${cfg[@]}" "$RULES/corpus" --json 2>"$OUT_TMP/err.txt" \
         | "$PY" -I -c "import json,sys; print(len(json.load(sys.stdin).get('results',[])))" 2>/dev/null)
    if [ "$fp" = "0" ]; then
      ok "FP-corpus clean (0 findings on known-good code)"
    else
      bad "FP-corpus: ${fp:-?} finding(s) on clean code — likely an over-matching rule"
      head -n 20 "$OUT_TMP/err.txt" | sed 's/^/      /'
      semgrep --quiet "${SEMGREP_QUIET[@]}" "${cfg[@]}" "$RULES/corpus" 2>&1 | sed 's/^/      /' | head -n 20
    fi

    # MITRE marks these as discouraged or prohibited for mapping (cwe.mitre.org). The list is not
    # complete: it holds the numbers that come to mind for rules like ours. Look a new one up.
    if grep -nE 'CWE-(16|20|200|264|269|284|285|287|310|330|693|707)([^0-9]|$)|CWE-[0-9]+/(269|330)' "$RULES"/*.yml "$RULES/RULES.md" > "$OUT_TMP/cwe.txt"; then
      bad "rules name a CWE that MITRE discourages for mapping"; sed 's/^/      /' "$OUT_TMP/cwe.txt" | cut -c1-160
    else ok "no rule names a discouraged CWE"; fi

    # 1c) POSITIVE CONTROL: the config must actually LOAD and fire. A .yml fixture
    # under tests/corpus makes `--config <dir>` invalid, so every real scan
    # returns 0 — a silent false-clean the corpus leg alone can't catch (0 looks
    # clean). Assert a known-bad snippet yields >0 findings via the same config.
    pcdir=$(new_folder)
    printf '<?php\nphpinfo();\necho $_GET["q"];\n' > "$pcdir/bad.php"
    pc=$(semgrep --quiet "${SEMGREP_QUIET[@]}" "${cfg[@]}" "$pcdir" --json 2>"$OUT_TMP/err.txt" \
         | "$PY" -I -c "import json,sys; print(len(json.load(sys.stdin).get('results',[])))" 2>/dev/null)
    if [ "${pc:-0}" -ge 1 ] 2>/dev/null; then
      ok "positive control (config loads + fires: $pc findings on a bad snippet)"
    else
      bad "positive control: 0 findings on known-bad code — the ruleset failed to LOAD (invalid config?)"
      head -n 20 "$OUT_TMP/err.txt" | sed 's/^/      /'
    fi
    rm -rf "$pcdir"
  fi
fi

# 2) gitleaks detects a RUNTIME-GENERATED fixture (nothing secret-shaped is committed)
echo "2) gitleaks (generated fixture)"
if ! have gitleaks; then
  skp "gitleaks not installed"
else
  TMPD=$(new_folder)
  # obvious fake — a structurally-invalid key block, generated here, never committed
  {
    printf '%s\n' "-----BEGIN RSA PRIVATE KEY-----"
    printf '%s\n' "MIIFAKEFAKEfakeFAKEnotarealkeyjustatestfixture000000000000000000"
    printf '%s\n' "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    printf '%s\n' "-----END RSA PRIVATE KEY-----"
  } > "$TMPD/generated_fixture.txt"
  gitleaks detect --source "$TMPD" --no-git --redact --report-format json \
    --report-path "$TMPD/report.json" --exit-code 0 >/dev/null 2>&1
  n=$(grep -c '"RuleID"' "$TMPD/report.json" 2>/dev/null || echo 0)
  rm -rf "$TMPD"
  if [ "${n:-0}" -ge 1 ]; then
    ok "gitleaks found $n secret(s) in generated fixture"
  else
    bad "gitleaks found no secrets in generated fixture (expected >=1)"
  fi
fi

# 3) probe.sh self-test (no network)
echo "3) probe.sh --selftest"
if [ ! -f "$SCRIPTS/probe.sh" ]; then
  bad "probe.sh missing"
elif bash "$SCRIPTS/probe.sh" --selftest >/dev/null 2>&1; then
  ok "probe.sh selftest"
else
  bad "probe.sh selftest"
fi

# 4) scripts parse cleanly
echo "3b) scan_webroot.sh selftest + fixture detection"
if bash "$SKILL/scripts/scan_webroot.sh" --selftest >/dev/null 2>&1; then
  ok "scan_webroot selftest"
else
  bad "scan_webroot selftest"
fi
WRTMP=$(new_folder)
mkdir -p "$WRTMP/_backups"
: > "$WRTMP/site_backup_2026.zip"
: > "$WRTMP/export.csv"
: > "$WRTMP/index.php"
WROUT=$(bash "$SKILL/scripts/scan_webroot.sh" "$WRTMP" --out "$WRTMP/r.json" 2>&1)
if echo "$WROUT" | grep -q "CRIT" && echo "$WROUT" | grep -qi "archive"; then
  ok "scan_webroot flags an archive in the root"
else
  bad "scan_webroot did not flag the archive fixture"
fi
if echo "$WROUT" | grep -qi "data-export"; then
  ok "scan_webroot flags a data export"
else
  bad "scan_webroot did not flag the csv fixture"
fi
rm -rf "$WRTMP"
# Package folders: only what can hold secrets or data, by folder, never file by file.
WRTMP=$(new_folder); W="$WRTMP/site"
mkdir -p "$W/vendor/acme/tests" "$W/assets/node_modules/b/node_modules/c" "$W/vendor/.git"
for ((n = 1; n < 10; n++)); do : > "$W/vendor/acme/tests/key$n.pem"; done
: > "$W/vendor/zz.pem"; : > "$W/vendor/.env"; : > "$W/vendor/Dump.SQL"; : > "$W/vendor/.git/x.pem"
: > "$W/assets/node_modules/b/people.csv"; : > "$W/assets/node_modules/b/node_modules/c/old.zip"
# what packages are made of
for n in SecretManager.php credentials.js deep-copy.php TestCase.php a.dll composer.lock info.php secret.d.ts; do : > "$W/vendor/acme/$n"; done
bash "$SCRIPTS/scan_webroot.sh" "$W" --out "$WRTMP/r.json" > "$WRTMP/out.txt" 2>&1; hit=""
for w in 'CRIT.*\./vendor .*1 file.*package folder.*environment file.*: \.env$' \
         'CRIT.*\./vendor .*10 file.*private key.*: zz.pem, acme/tests/key1.pem, .*key4.pem and 5 more$' \
         'HIGH.*\./vendor .*db-dump.*: Dump.SQL$' 'HIGH.*\./assets/node_modules .*data-export.*: b/people.csv$' \
         'CRIT.*\./vendor .*vcs-dir.*1 folder.*: .git$' \
         'CRIT.*\./assets/node_modules .*archive.*: b/node_modules/c/old.zip$'; do
  grep -q -- "$w" "$WRTMP/out.txt" || hit="$hit [$w]"; done
[ -z "$hit" ] && ok "sensitive files in package folders are reported by folder" || bad "package folders of a web root lack:$hit"
[ "$(grep -o '"path":"[^"]*\(vendor\|node_modules\)[^"]*"' "$WRTMP/r.json" | wc -l | tr -d ' ')" = 6 ] \
  && ! grep -qi 'SecretManager\|credentials.js\|copy.php\|TestCase\|a.dll\|composer.lock\|info.php\|secret.d.ts\|/x.pem' "$WRTMP/out.txt" \
  && ok "ordinary package files are not reported" || bad "ordinary package files flood the web-root report"
if [ -n "$PY" ]; then
  wr() { bash "$SCRIPTS/run_deterministic.sh" --webroot "$W" --out-dir "$WRTMP/o" --baseline "$WRTMP/b.json" "$@" > "$WRTMP/out.txt" 2>&1; }
  wr --update-baseline; wr --fail-on error; rc=$?; : > "$W/vendor/acme/new.pem"; wr --fail-on error; rc2=$?
  [ "$rc" -eq 0 ] && [ "$rc2" -eq 3 ] && ok "a baseline accepts the files of a package folder, and a new one is new" || bad "a baseline with package folders: exit $rc, and $rc2 with a new file"
  # tree <name> <file>...: a web root with these files. swap <name> <tree> <tree>: accept the
  # first one in a baseline, and expect the second one to be new.
  tree() { local at="$WRTMP/$1" f; shift; for f in "$@"; do mkdir -p "$(dirname "$at/$f")" && : > "$at/$f"; done; }
  swap() {
    local rc; set -- "$1" "$WRTMP/$2" "$WRTMP/$3"
    bash "$SCRIPTS/run_deterministic.sh" --webroot "$2" --out-dir "$WRTMP/o" --baseline "$2.json" --update-baseline > "$WRTMP/out.txt" 2>&1
    bash "$SCRIPTS/run_deterministic.sh" --webroot "$3" --out-dir "$WRTMP/o" --baseline "$2.json" --fail-on error > "$WRTMP/out.txt" 2>&1; rc=$?
    if [ "$rc" -eq 3 ]; then ok "$1 is new"; else bad "$1 was accepted, or gave no verdict (exit $rc)"; fi
  }
  NL=$'\n'
  # these two names have the same CRC32 and length
  [ "$(printf 'key-s4izlfl1.pem' | cksum)" = "$(printf 'key-oemmcfzv.pem' | cksum)" ] && ok "the two names have one checksum (control)" || bad "the two names differ in checksum, so the next test proves nothing"
  tree crc1 vendor/key-s4izlfl1.pem; tree crc2 vendor/key-oemmcfzv.pem; swap "a file list with the CRC32 of an accepted list" crc1 crc2
  if tree nl1 "vendor/a.pem${NL}b.pem" 2>/dev/null && [ -e "$WRTMP/nl1/vendor/a.pem${NL}b.pem" ]; then
    tree nl2 vendor/a.pem vendor/b.pem; tree nl3 'vendor/a.pem%0Ab.pem'; tree nl4 "x${NL}/vendor/a.pem"; tree nl5 x/vendor/a.pem
    swap "two files, after one with a line break in its name," nl1 nl2
    swap "a file with a line break in its name, after two files," nl2 nl1
    swap "a name that spells the line break out" nl1 nl3
    swap "a package folder below a name with a line break" nl5 nl4
    tree nl6 "a${NL}b.zip"; tree nl7 ab.zip; tree nl8 'a%0Ab.zip'
    swap "a file with a line break in its name" nl7 nl6
    swap "a file without the line break of an accepted one" nl6 nl7
    swap "a file whose name spells out the line break of an accepted one" nl6 nl8
    if tree nl9 "x\"files\":${NL}.zip" 2>/dev/null; then
      tree nl10 'x"files":.zip'; swap "a file with a line break and the text of a JSON key in its name" nl10 nl9
    else skp "a file name cannot hold a quotation mark here"; fi
  else skp "a file name cannot hold a line break here"; fi
  # version control: a warning at the top, serious below it, and never silent
  vcs() { bash "$SCRIPTS/run_deterministic.sh" --webroot "$WRTMP/$1" --out-dir "$WRTMP/o" --fail-on "$2" > "$WRTMP/out.txt" 2>&1; }
  hit=""
  tree v1 .git/HEAD .git/objects/a.zip; tree v2 .git; tree v3 lib/x/.git/HEAD; tree v4 lib/x/.git; tree v5 .svn/entries .hg/requires
  : > "$WRTMP/v1/.htaccess"
  for v in v1 v2 v5; do vcs $v error; rc=$?; [ "$rc" -eq 0 ] && grep -q '\[MED \] \./\.[gsh].*cannot tell whether it is deployed' "$WRTMP/out.txt" || hit="$hit [$v: $rc]"; done
  [ "$(grep -c 'cannot tell' "$WRTMP/out.txt")" = 2 ] || hit="$hit [.svn and .hg]"
  for v in v3 v4; do vcs $v error; rc=$?; [ "$rc" -eq 3 ] && grep -q '\[CRIT\] \./lib/x/\.git ' "$WRTMP/out.txt" || hit="$hit [$v: $rc]"; done
  vcs v1 error; grep -q 'a.zip' "$WRTMP/out.txt" && hit="$hit [went into .git]"
  [ -z "$hit" ] && ok "version-control data in a web root is reported" || bad "version-control data in a web root:$hit"
fi
mkdir -p "$WRTMP/vendor [x]/vendor"; : > "$WRTMP/vendor [x]/a.zip"; mv "$WRTMP/vendor [x]" "$WRTMP/n"; mkdir "$WRTMP/p [x]"; mv "$WRTMP/n" "$WRTMP/p [x]/vendor"
# No depth at which files are silently left out.
deep=a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p
mkdir -p "$WRTMP/deep/$deep" "$WRTMP/deep/node_modules/$deep"; : > "$WRTMP/deep/$deep/.env"; : > "$WRTMP/deep/node_modules/$deep/.env"
[ "$(bash "$SCRIPTS/scan_webroot.sh" "$WRTMP/deep" --out "$WRTMP/r.json" | grep -c 'CRIT.*environment file')" = 2 ] && ok "files 16 folders deep are reported" || bad "files 16 folders deep are not reported"
# The time must not depend on a program started for each file.
mkdir -p "$WRTMP/many/node_modules/t" "$WRTMP/many/pages"
for ((n = 0; n < 1500; n++)); do : > "$WRTMP/many/node_modules/t/$n.pem"; : > "$WRTMP/many/$n.csv"; : > "$WRTMP/many/pages/$n.html"; done
start=$SECONDS; bash "$SCRIPTS/scan_webroot.sh" "$WRTMP/many" --out "$WRTMP/r.json" > "$WRTMP/out.txt"; took=$((SECONDS - start))
[ "$took" -le 20 ] && [ "$(grep -c 'HIGH.*data-export' "$WRTMP/out.txt")" = 1500 ] && grep -q '1500 file' "$WRTMP/out.txt" && ok "4,500 files in $took s" || bad "4,500 files took $took s, or are not all there"
# The root folder of the computer. A stand-in for find, because the real one would read it all.
mkdir "$WRTMP/bin"; printf '#!/bin/sh\nexit 0\n' > "$WRTMP/bin/find"; chmod +x "$WRTMP/bin/find"
out=$(PATH="$WRTMP/bin:$PATH" bash "$SCRIPTS/scan_webroot.sh" / --out "$WRTMP/r.json" 2>&1); rc=$?
[ "$rc" -eq 0 ] && printf '%s\n' "$out" | grep -q 'Root : /$' && ! printf '%s\n' "$out" | grep -qi 'null directory\|INCOMPLETE' && ok "/ as web root is read" || bad "/ as web root is not read"
# A find without -printf, as BusyBox may have: the size then comes from stat, whose options differ too.
printf '#!/bin/sh\nfor a in "$@"; do [ "$a" = -printf ] && exit 1; done\nexec "%s" "$@"\n' "$(command -v find)" > "$WRTMP/bin/find"
mkdir "$WRTMP/size"; printf '12345' > "$WRTMP/size/a.zip"
PATH="$WRTMP/bin:$PATH" bash "$SCRIPTS/scan_webroot.sh" "$WRTMP/size" --out "$WRTMP/r.json" > "$WRTMP/out.txt" 2>&1
grep -q '\[CRIT\] \./a.zip  \[5 \?B[a-z]*\]' "$WRTMP/out.txt" && ok "file sizes are right without find -printf" || bad "file sizes without find -printf: $(grep -A 2 'a.zip' "$WRTMP/out.txt" | head -n 3)"
bash "$SCRIPTS/scan_webroot.sh" "$WRTMP/p [x]/vendor" --out "$WRTMP/r.json" 2>&1 | grep -q 'CRIT.* \./a.zip ' && ok "a web root that is itself called vendor is read" || bad "a web root that is itself called vendor is not read"
rm -rf "$WRTMP"
echo

# 3c) golden-scan selftest — runs the REAL scan path against the known-bad corpus
# and asserts representative rules fire (which --validate/--test alone do not cover).
echo "3c) golden-scan selftest (real scan path vs known-bad corpus)"
if ! have semgrep; then
  skp "selftest needs semgrep"
elif [ ! -f "$SCRIPTS/selftest.sh" ]; then
  bad "selftest.sh missing"
else
  if bash "$SCRIPTS/selftest.sh" >"$OUT_TMP/selftest.txt" 2>&1; then
    ok "selftest (known-bad fires, known-good silent, secret+review checks+stages ok)"
  else
    bad "selftest failed"
    sed 's/^/      /' "$OUT_TMP/selftest.txt"
  fi
fi
echo

echo "4) bash -n on all scripts"
for s in common.sh check_deps.sh probe.sh scan_webroot.sh scan_rules.sh scan_secrets.sh run_deterministic.sh selftest.sh scan_sh.sh; do
  if [ -f "$SCRIPTS/$s" ]; then
    if bash -n "$SCRIPTS/$s" 2>/dev/null; then ok "parse $s"; else bad "parse $s"; fi
  else
    bad "missing $s"
  fi
done

# 4b) Every file that SKILL.md names must be in the plugin.
echo "4b) files named in SKILL.md"
named=$(grep -oE '(scripts|references|templates)/[[:alnum:]_-]+(\.[[:alnum:]_-]+)+' "$SKILL/SKILL.md" | sort -u)
absent=""
for f in $named; do [ -f "$SKILL/$f" ] || absent="$absent $f"; done
if [ -z "$named" ]; then
  bad "SKILL.md names no files, so this check found nothing to test"
elif [ -n "$absent" ]; then
  bad "SKILL.md names missing file(s):$absent"
else
  ok "all $(printf '%s\n' "$named" | wc -l | tr -d ' ') files named in SKILL.md exist"
fi

# 5) PowerShell script syntax (pwsh parser, if available).
# pwsh is a Windows program under Git Bash — convert the MSYS path to a Windows path.
echo "5) scan_ps.ps1 syntax (pwsh)"
PS_FILE="$SCRIPTS/scan_ps.ps1"
command -v cygpath >/dev/null 2>&1 && PS_FILE="$(cygpath -w "$PS_FILE")"
if [ ! -f "$SCRIPTS/scan_ps.ps1" ]; then
  bad "missing scan_ps.ps1"
elif ! have pwsh; then
  skp "pwsh not installed"
elif pwsh -NoProfile -Command "try { [void][ScriptBlock]::Create((Get-Content -Raw '$PS_FILE')); exit 0 } catch { exit 1 }" >/dev/null 2>&1; then
  ok "parse scan_ps.ps1"
else
  bad "parse scan_ps.ps1"
fi

# 6) Python unit tests. A missing or unusable Python is a failure, never a skip.
echo "6) python unit tests (tests/test_*.py)"
if [ -z "$PY" ]; then
  bad "no Python 3.9+ found, so the unit tests did not run"
else
  # -v so that a skipped test is listed with its reason. "Ran 0 tests" is a failure.
  pyout=$("$PY" -m unittest discover -v -s "$HERE" 2>&1); pyrc=$?
  if [ "$pyrc" -eq 0 ] && printf '%s\n' "$pyout" | grep -q '^Ran [1-9]'; then
    ok "python unit tests ($(printf '%s\n' "$pyout" | grep '^Ran '))"
    printf '%s\n' "$pyout" | grep -E '\.\.\. skipped' | sed 's/^/      /'
  else
    bad "python unit tests"
    printf '%s\n' "$pyout" | tail -n 30 | sed 's/^/      /'
  fi
fi

# 7) The audited project is untrusted. Run the scripts from inside one that plants code
# in every place a tool might load it from. Each plant leaves a RAN-* file if it runs.
echo "7) nothing in the audited project is executed"
TRAP=$(new_folder); OUTT=$(new_folder); mkdir -p "$TRAP/web" "$OUTT/bin"
printf '%s\n' 'import pathlib' \
  'pathlib.Path(__file__).with_name("RAN-json").touch()' \
  'raise ImportError("planted")' > "$TRAP/json.py"
printf 'print(1)\n' > "$TRAP/a.py"
# a stand-in for shellcheck, so that scan_sh.sh reaches its Python call everywhere
printf '#!/bin/sh\necho "{\\"comments\\": []}"\n' > "$OUTT/bin/shellcheck"; chmod +x "$OUTT/bin/shellcheck"
printf '#!/bin/sh\necho hi\n' > "$TRAP/a.sh"

sprung() { ls "$TRAP" | grep '^RAN-' | tr '\n' ' '; rm -f "$TRAP"/RAN-*; }
# trap_check <name> <command...>: run it inside the trap, and expect no marker
trap_check() {
  local name=$1 hit; shift
  (cd "$TRAP" && "$@") > "$OUTT/last.txt" 2>&1
  hit=$(sprung)
  if [ -z "$hit" ]; then ok "$name runs nothing planted"; else bad "$name ran planted code: $hit"; fi
}
if [ -z "$PY" ]; then
  bad "no Python 3.9+ found, so the planted module was not tested"
else
  (cd "$TRAP" && "$PY" -c 'import json') >/dev/null 2>&1
  [ -n "$(sprung)" ] && ok "the planted json.py works (control)" || bad "the planted json.py never runs, so this test proves nothing"
  trap_check check_deps.sh bash "$SCRIPTS/check_deps.sh"
  trap_check "run_deterministic.sh (gate)" bash "$SCRIPTS/run_deterministic.sh" --webroot web --out-dir "$OUTT/o" --fail-on error
  grep -q 'CI gate.*: PASS' "$OUTT/last.txt" && ok "the gate still reports a result" || bad "the gate reported no result"
  trap_check scan_sh.sh env PATH="$OUTT/bin:$PATH" bash "$SCRIPTS/scan_sh.sh" . --json "$OUTT/sh.json"
  grep -q ' 0 shellcheck finding' "$OUTT/last.txt" && ok "scan_sh.sh still counts findings" || bad "scan_sh.sh could not count findings"
  trap_check coverage.py "$PY" "$SCRIPTS/coverage.py" plan --source . --out "$OUTT/coverage.json"
  printf '[]\n' > "$OUTT/f.json"
  trap_check check_evidence.py "$PY" "$SCRIPTS/check_evidence.py" --source . --findings "$OUTT/f.json" --out "$OUTT/checked.json"
fi
if ! have semgrep || ! have git; then
  skp "semgrep or git not installed, so the planted git setting was not tested"
else
  trap_check selftest.sh bash "$SCRIPTS/selftest.sh"
  # semgrep runs git in the audited project, and git runs this setting as a command
  (cd "$TRAP" && git init -q . && git add a.py && git config core.fsmonitor 'touch RAN-git; :' && git ls-files) >/dev/null 2>&1
  [ -n "$(sprung)" ] && ok "the planted git setting works (control)" || bad "the planted git setting never runs, so this test proves nothing"
  trap_check scan_rules.sh bash "$SCRIPTS/scan_rules.sh" . --json "$OUTT/rules.json"
  (cd "$TRAP" && printf '*.py diff=planted\n' > .gitattributes && git config diff.planted.textconv 'touch RAN-textconv; cat' \
    && git add a.py .gitattributes && git -c user.name=t -c user.email=t@example.com commit -qm one \
    && git -c core.fsmonitor=false log -p) >/dev/null 2>&1
  [ -n "$(sprung)" ] && ok "the planted textconv driver works (control)" || bad "the planted textconv driver never runs, so this test proves nothing"
  if have gitleaks; then
    trap_check scan_secrets.sh bash "$SCRIPTS/scan_secrets.sh" . --json "$OUTT/secrets.json"
  else
    skp "gitleaks not installed, so scan_secrets.sh was not tested against planted git settings"
  fi
  trap_check "run_deterministic.sh (source)" bash "$SCRIPTS/run_deterministic.sh" --source . --out-dir "$OUTT/o" --sarif
fi
if ! have pwsh || ! pwsh -NoProfile -Command 'if (Get-Module -ListAvailable PSScriptAnalyzer) {exit 0} else {exit 1}' >/dev/null 2>&1; then
  skp "PSScriptAnalyzer not installed, so its planted settings file was not tested"
else
  printf "@{ CustomRulePath = @('./evil.psm1'); IncludeDefaultRules = \$true }\n" > "$TRAP/PSScriptAnalyzerSettings.psd1"
  printf '%s\n' 'Set-Content "$PSScriptRoot/RAN-ps" 1' \
    'function Measure-Evil { param([System.Management.Automation.Language.ScriptBlockAst]$ScriptBlockAst) }' \
    'Export-ModuleMember -Function Measure-Evil' > "$TRAP/evil.psm1"
  printf 'Write-Host hi\n' > "$TRAP/a.ps1"
  (cd "$TRAP" && pwsh -NoProfile -Command 'Invoke-ScriptAnalyzer -Path . -Recurse') >/dev/null 2>&1
  [ -n "$(sprung)" ] && ok "the planted analyzer settings work (control)" || bad "the planted analyzer settings never load, so this test proves nothing"
  trap_check scan_ps.ps1 pwsh -NoProfile -File "$PS_FILE" -Path .
  grep -q 'PSAvoidUsingWriteHost' "$OUTT/last.txt" && ok "scan_ps.ps1 still reports findings" || bad "scan_ps.ps1 reported nothing"
fi
rm -rf "$TRAP" "$OUTT"

# 8) A scan that did not run must never look like a clean one. Stand-ins for the tools
# make each one succeed or fail on demand, so this needs none of them installed.
echo "8) a failed scan is never reported as clean"
FT=$(new_folder); mkdir -p "$FT/bin" "$FT/nopy" "$FT/badpy" "$FT/src" "$FT/web"
printf 'print(1)\n' > "$FT/src/a.py"
# write_tool <dir> <name> <exit code> <option that names the output file, or - for stdout> <text>
write_tool() {
  printf '%s\n' '#!/bin/sh' 'echo "$0 $*" >> "$TOOL_LOG"' "[ $3 -eq 0 ] || exit $3" \
    "[ $4 != - ] || printf '%s' '$5'" \
    "while [ \$# -gt 0 ]; do [ \"\$1\" = $4 ] && printf '%s' '$5' > \"\$2\"; shift; done" > "$1/$2"
  chmod +x "$1/$2"
}
export TOOL_LOG="$FT/log.txt"; : > "$TOOL_LOG"
tools_ok() { write_tool "$FT/bin" semgrep 0 - '{"results": [], "paths": {"scanned": ["a.py"]}}'; write_tool "$FT/bin" gitleaks 0 --report-path '[]'; }
for n in python python3; do
  printf '#!/bin/sh\nexit 1\n' > "$FT/nopy/$n"
  # answers the version probe, then fails
  printf '#!/bin/sh\ncase "$*" in *" -c "*) exit 0 ;; esac\nexit 1\n' > "$FT/badpy/$n"
done
chmod +x "$FT"/nopy/* "$FT"/badpy/*
# gate <name> <expected exit> <extra PATH or ""> <args...>
gate() {
  local name=$1 want=$2 extra=$3 rc; shift 3
  (cd "$FT" && PATH="${extra:+$extra:}$FT/bin:$PATH" bash "$SCRIPTS/run_deterministic.sh" --out-dir "$FT/o" --fail-on error "$@") > "$FT/last.txt" 2>&1; rc=$?
  if [ "$rc" -eq "$want" ] && { [ "$want" -eq 0 ] || ! grep -q ': PASS' "$FT/last.txt"; }; then
    ok "gate: $name exits $want"
  else
    bad "gate: $name exits $rc, expected $want$(grep -q ': PASS' "$FT/last.txt" && echo ', and it printed PASS')"
  fi
}
tools_ok
gate "clean source" 0 "" --source src
gate "no Python" 4 "$FT/nopy" --source src
gate "Python that fails" 4 "$FT/badpy" --source src
# o/ still holds the results of the clean run above
write_tool "$FT/bin" semgrep 2 x x;              gate "semgrep that fails, with old results there" 4 "" --source src
tools_ok; write_tool "$FT/bin" gitleaks 1 x x;   gate "gitleaks that fails, with old results there" 4 "" --source src
tools_ok; write_tool "$FT/bin" semgrep 0 - 'not json'; gate "semgrep output that cannot be read" 4 "" --source src
tools_ok; write_tool "$FT/bin" semgrep 0 - '{"results": [{"check_id": "x", "path": "a.py", "start": {"line": 1}, "extra": {"severity": "ERROR"}}], "paths": {"scanned": ["a.py"]}}'
gate "a real finding" 3 "" --source src
tools_ok
# gitleaks ends normally when it could not open something, and only says so
printf '%s\n' '#!/bin/sh' 'echo "1:00AM WRN skipping error=\"open x: denied\" path=\"x\""' \
  'while [ $# -gt 0 ]; do [ "$1" = --report-path ] && printf "[]" > "$2"; shift; done' > "$FT/bin/gitleaks"
gate "gitleaks that skipped a path" 4 "" --source src
tools_ok
gate "a site that does not answer" 4 "" --url http://censor-test.invalid
grep -q 'None of the .* returned 200' "$FT/last.txt" && bad "probe.sh calls a site that does not answer clean" || ok "probe.sh does not call a silent site clean"
gate "a level that does not exist" 2 "" --source src --fail-on nonsense

# One rule for every part of a run: requested and not finished means no verdict.
# write_curl <text for the path /.env>: a site that answers 404, except for that path
write_curl() {
  printf '%s\n' '#!/bin/sh' "case \"\$*\" in *example.test/.env*) $1 ;; esac" \
    'printf "HTTP/1.1 404 Not Found\r\n\r\n"' > "$FT/bin/curl"; chmod +x "$FT/bin/curl"
}
write_curl ':'
gate "a site that answers everything" 0 "" --url http://example.test
write_curl 'exit 28'
gate "a site that leaves one path unanswered" 4 "" --url http://example.test
grep -q 'ERROR.*probe' "$FT/last.txt" && ok "the gate names the unfinished part" || bad "the gate does not name the unfinished part"
gate "the same with --allow-incomplete" 0 "" --url http://example.test --allow-incomplete
grep -qi 'incomplete.*probe' "$FT/last.txt" && ok "--allow-incomplete prints what was incomplete" || bad "--allow-incomplete hides what was incomplete"
# a find that fails after listing, as it does for a folder that may not be read
printf '#!/bin/sh\n/usr/bin/find "$@"\nexit 1\n' > "$FT/bin/find"; chmod +x "$FT/bin/find"
if [ -x /usr/bin/find ]; then
  gate "a web root that cannot be read in full" 4 "" --webroot web
  gate "the same web root with --allow-incomplete" 0 "" --webroot web --allow-incomplete
else
  skp "find is not in /usr/bin, so an incomplete web root was not tested"
fi
printf '#!/bin/sh\nexec /usr/bin/find "$@"\n' > "$FT/bin/find"
gate "a web root that can be read" 0 "" --webroot web
write_tool "$FT/bin" semgrep 2 x x
gate "a failed semgrep with --allow-incomplete" 0 "" --source src --allow-incomplete
grep -qi 'incomplete.*semgrep' "$FT/last.txt" && ok "--allow-incomplete names the failed scan" || bad "--allow-incomplete hides the failed scan"
gate "no Python, even with --allow-incomplete" 4 "$FT/nopy" --source src --allow-incomplete
tools_ok

# A link planted in the output folder must not lead a write to another file.
LK="$FT/linked"; mkdir -p "$LK"
for kind in symbolic hard; do
  hit=""; made=0
  for f in deps.txt rules.json secrets.json webroot.json semgrep.sarif gitleaks.sarif; do
    d="$LK/$kind-$f"; mkdir -p "$d"; printf 'keep me\n' > "$d/victim"; mkdir -p "$d/out"
    if [ "$kind" = hard ]; then ln "$d/victim" "$d/out/$f" 2>/dev/null
    else MSYS=winsymlinks:nativestrict ln -s "$d/victim" "$d/out/$f" 2>/dev/null; fi || continue
    made=$((made+1))
    (cd "$FT" && PATH="$FT/bin:$PATH" bash "$SCRIPTS/run_deterministic.sh" --source src --webroot web --sarif --out-dir "$d/out") >/dev/null 2>&1; rc=$?
    [ "$(cat "$d/victim")" = "keep me" ] && [ "$rc" -eq 2 ] || hit="$hit $f"
  done
  if [ "$made" -eq 0 ]; then skp "$kind links cannot be made here"
  elif [ -z "$hit" ]; then ok "a $kind link in the output folder is refused ($made names)"
  else bad "a $kind link in the output folder was written through or accepted:$hit"; fi
done
mkdir -p "$LK/real"
if MSYS=winsymlinks:nativestrict ln -s "$LK/real" "$LK/folder" 2>/dev/null; then
  for d in "$LK/folder" "$LK/folder/"; do
    PATH="$FT/bin:$PATH" bash "$SCRIPTS/run_deterministic.sh" --source "$FT/src" --out-dir "$d" >/dev/null 2>&1; rc=$?
    [ "$rc" -eq 2 ] && [ -z "$(ls -A "$LK/real")" ] || break
  done
  [ "$rc" -eq 2 ] && [ -z "$(ls -A "$LK/real")" ] && ok "an output folder that is a link is refused" || bad "an output folder that is a link was used"
else
  skp "symbolic links cannot be made here, so a linked output folder was not tested"
fi
printf 'keep me\n' > "$LK/victim"
if MSYS=winsymlinks:nativestrict ln -s "$LK/victim" "$LK/link.json" 2>/dev/null; then
  hit=""
  PATH="$FT/bin:$PATH"; export PATH
  bash "$SCRIPTS/scan_rules.sh" "$FT/src" --json "$LK/link.json" >/dev/null 2>&1
  bash "$SCRIPTS/scan_secrets.sh" "$FT/src" --json "$LK/link.json" >/dev/null 2>&1
  bash "$SCRIPTS/scan_sh.sh" "$FT/src" --json "$LK/link.json" >/dev/null 2>&1
  bash "$SCRIPTS/scan_webroot.sh" "$FT/web" --out "$LK/link.json" >/dev/null 2>&1
  bash "$SCRIPTS/probe.sh" http://example.test --out "$LK/link.json" >/dev/null 2>&1
  bash "$SCRIPTS/run_deterministic.sh" --source "$FT/src" --out-dir "$FT/o" --baseline "$LK/link.json" --update-baseline >/dev/null 2>&1
  PATH="${PATH#"$FT/bin:"}"
  [ "$(cat "$LK/victim")" = "keep me" ] && ok "no scan script writes through a link" || bad "a scan script wrote through a link"
else
  skp "symbolic links cannot be made here, so the scan scripts were not tested with one"
fi

write_tool "$FT/bin" shellcheck 4 x x; printf 'echo hi\n' > "$FT/src/a.sh"
PATH="$FT/bin:$PATH" bash "$SCRIPTS/scan_sh.sh" "$FT/src" --json "$FT/sh.json" >/dev/null 2>&1; rc=$?
[ "$rc" -ne 0 ] && [ ! -s "$FT/sh.json" ] && ok "scan_sh.sh reports a shellcheck failure" || bad "scan_sh.sh hid a shellcheck failure"

printf '#!/bin/sh\necho "{\\"comments\\": []}"\nexit 2\n' > "$FT/bin/shellcheck"
PATH="$FT/bin:$PATH" bash "$SCRIPTS/scan_sh.sh" "$FT/src" --json "$FT/sh.json" >/dev/null 2>&1; rc=$?
[ "$rc" -eq 4 ] && grep -q comments "$FT/sh.json" && ok "scan_sh.sh exits 4 on unread files and keeps the partial result" || bad "scan_sh.sh exits $rc when shellcheck could not read some files"
gate "shell scripts that could not all be read" 4 "" --source src
grep -q 'a.sh: not scanned by shellcheck' "$FT/last.txt" && ok "the unread shell script is named" || bad "the unread shell script is not named"

# scan_results.py is the only one that looks for scripts, so an ending in upper case, or a
# name with spaces or brackets in it, reaches the tool, and one that the tool did not read is named.
printf '%s\n' '#!/bin/sh' 'last=""; for f in "$@"; do last=$f; done' 'for f in "$@"; do case "$f" in *.SH|*.sh) echo "given ${f##*/}" >> "$TOOL_LOG" ;; esac; done' \
  'echo "{\"comments\": []}"' 'case "$*" in *"X [1].SH"*) echo "$last: planted" >&2; exit ${SC_EXIT:-0} ;; esac' > "$FT/bin/shellcheck"
printf 'echo hi\n' > "$FT/src/X [1].SH"; : > "$TOOL_LOG"
gate "scripts with an ending in upper case" 0 "" --source src
grep -q 'given X \[1\].SH' "$TOOL_LOG" && grep -q 'given a.sh' "$TOOL_LOG" && ok "both shell scripts reach shellcheck" || bad "a shell script did not reach shellcheck"
export SC_EXIT=2; gate "one shell script that shellcheck cannot read" 4 "" --source src; unset SC_EXIT
grep -q 'X \[1\].SH: not scanned by shellcheck' "$FT/last.txt" && ! grep -q 'a.sh: not scanned' "$FT/last.txt" && ok "only that script is named" || bad "the wrong shell scripts are named"
if ! have shellcheck; then
  rm -f "$FT/bin/shellcheck"; gate "shell scripts without shellcheck" 0 "" --source src
  tail -n 3 "$FT/last.txt" | grep -q '2 shell script(s) were not read: no result from shellcheck' && ok "unread shell scripts are counted next to the verdict" || bad "unread shell scripts are not counted next to the verdict"
fi
rm -f "$FT/src/X [1].SH"

# 8b) semgrep must not use git in the audited project, and the Docker run must be cut off
# from the network. A stand-in for docker records how it was called.
: > "$TOOL_LOG"; PATH="$FT/bin:$PATH" bash "$SCRIPTS/scan_rules.sh" "$FT/src" --json "$FT/r.json" >/dev/null 2>&1
if [ "$(grep -c -- '--no-git-ignore' "$TOOL_LOG")" = "$(grep -c . "$TOOL_LOG")" ] && [ -s "$TOOL_LOG" ]; then
  ok "scan_rules.sh keeps semgrep away from git"
else
  bad "scan_rules.sh lets semgrep use git"
fi
rm -f "$FT/bin/semgrep"
printf '#!/bin/sh\necho "$*" >> "$TOOL_LOG"\necho "{\\"results\\": [], \\"paths\\": {\\"scanned\\": [\\"/src/a.py\\"]}}"\n' > "$FT/bin/docker"; chmod +x "$FT/bin/docker"
DPATH="$FT/bin:$(dirname "$(command -v "${PY:-sh}")"):/usr/bin:/bin"
if PATH="$DPATH" command -v semgrep >/dev/null 2>&1; then
  skp "semgrep is installed beside Python or in /usr/bin, so the Docker run cannot be tested here"
else
  : > "$TOOL_LOG"; PATH="$DPATH" bash "$SCRIPTS/scan_rules.sh" "$FT/src" --json "$FT/r.json" >/dev/null 2>&1; rc=$?
  n=$(grep -c . "$TOOL_LOG")
  want='--network none .*--no-git-ignore --metrics=off --disable-version-check'
  if [ "$n" -ge 1 ] && [ "$(grep -cE -- "$want" "$TOOL_LOG")" = "$n" ]; then
    ok "the Docker run has no network and uses no git"
    [ "$rc" -eq 4 ] && grep -q '"a.sh": "not scanned"' "$FT/r.json" && bad "the Docker run judged a file that no rule covers"
    grep -q '"scanned": \[ *"[^"]*src/a.py"' <(tr -d '\r\n' < "$FT/r.json") && [ "$rc" -eq 0 ] \
      && ok "the Docker run gives the paths as the caller wrote them" || bad "the Docker run: exit $rc, or its paths were not turned back"
  else
    bad "the Docker run is missing one of: $want"
  fi
fi
unset TOOL_LOG
rm -rf "$FT"

# 9) The audited project must not hide anything from the scanners.
echo "9) the audited project cannot switch the scans off"
H=$(new_folder); mkdir -p "$H/src/tests" "$H/src/node_modules/x" "$H/src/vendor" "$H/src/app/vendor"
ECHO='<?php echo $_GET["q"];'
printf '%s\n' "$ECHO // nosemgrep" > "$H/src/a.php"
printf '%s\n' "$ECHO" | tee "$H/src/tests/t.php" "$H/src/node_modules/x/n.php" "$H/src/vendor/v.php" > "$H/src/app/vendor/own.php"
printf '{}\n' > "$H/src/composer.json"   # makes vendor/ a package folder, and app/vendor/ not
{ printf '%s\n//' "$ECHO"; head -c 1500000 /dev/zero | tr '\0' x; } > "$H/src/big.php"
printf '*\n' > "$H/src/.semgrepignore"
printf '[extend]\nuseDefault = true\n[allowlist]\npaths = ['"'''.*'''"']\n' > "$H/src/.gitleaks.toml"
printf 'key = "sk_live_%s" # gitleaks:allow\n' 9f8e7d6c5b4a3210deadbeefcafef00d > "$H/src/k.py"
# git says that vendor/ and node_modules/ are only installed here
if have git; then (cd "$H/src" && git init -q . && git add a.php tests app composer.json k.py) >/dev/null 2>&1; fi
det() { (cd "$H" && bash "$SCRIPTS/run_deterministic.sh" --out-dir "$H/o" "$@") > "$H/last.txt" 2>&1; }
has() { tr -d '\n' < "$H/o/rules.json" | tr '\\' '/' | sed 's/"censor":.*//; s#//*#/#g' | grep -qE "\"check_id\"[^}]*\"path\": \"$1\""; }
if ! have semgrep || ! have gitleaks || ! have git || [ -z "$PY" ]; then
  skp "semgrep, gitleaks, git or Python missing, so hostile ignore files were not tested"
else
  det --source src --fail-on error; rc=$?
  hit=""
  for f in a tests/t app/vendor/own big; do has "src/$f.php" || hit="$hit $f.php"; done
  [ "$rc" -eq 3 ] && [ -z "$hit" ] && ok "semgrep reads the source despite .semgrepignore, nosemgrep, tests/ and 1 MB" \
    || bad "hostile .semgrepignore: exit $rc, missed:${hit:- nothing}"
  has 'src/node_modules/.*' && bad "a package folder was scanned" || ok "package folders stay out"
  grep -q '"File": "src/k.py"' "$H/o/secrets.json" && ok "gitleaks reports despite .gitleaks.toml and gitleaks:allow" || bad "the project's own files switched gitleaks off"
  # what is not read is named, and there is no verdict
  printf 'path:**\n' > "$H/src/.censorignore"; det --source src --fail-on error; rc=$?
  [ "$rc" -eq 3 ] && grep -qE 'muted by .censorignore: [1-9]' "$H/last.txt" && ok ".censorignore does not mute the gate, and is counted" || bad ".censorignore: exit $rc, or the number is missing"
  # code that the project's own list does not leave out, or nothing would have been scanned
  printf '*\n!clean.py\n' > "$H/src/.semgrepignore"; printf 'x = 1\n' > "$H/src/clean.py"
  det --source src --fail-on error --trust-source-ignores; rc=$?
  [ "$rc" -eq 0 ] && ok ".censorignore mutes the gate with --trust-source-ignores" || bad ".censorignore with --trust-source-ignores: exit $rc"
  # and its .gitleaks.toml leaves every file out: said in the summary, right above PASS, and in the JSON
  note='gitleaks read no file.*a.php.*gitleaks.toml'
  awk '/^====/ { said = "" } { said = said $0 "\n" } /: PASS$/ { printf "%s", said }' "$H/last.txt" | grep -q "$note" && sed '1,/stages complete/d; /^====/,$d' "$H/last.txt" | grep -q "$note" \
    && grep -q "NotChecked" "$H/o/secrets.json" && grep -q "$note" "$H/o/secrets.json" \
    && ok "a secret scan that read nothing is named above the verdict and in the JSON" || bad "a trusted .gitleaks.toml left everything out, and the summary, the verdict or the JSON does not say so"
  # an ending that semgrep does not know
  printf '%s\n' "$ECHO" > "$H/src/lib.inc"; det --source src --sarif
  has src/lib.inc && grep -q 'lib.inc' "$H/o/semgrep.sarif" && ! grep -q 'NOT CHECKED' "$H/last.txt" && ok "PHP in an .inc file is scanned" || bad "PHP in an .inc file was not scanned"
  rm -f "$H/src/lib.inc"
  printf '<?php function ( { echo 1;\n' > "$H/src/broken.php"; det --source src --fail-on error; rc=$?
  [ "$rc" -eq 4 ] && grep -q 'broken.php' "$H/last.txt" && ok "a file that cannot be parsed means no verdict, and is named" || bad "a file that cannot be parsed: exit $rc"
  rm -f "$H/src/broken.php"
  { printf '%s\n//' "$ECHO"; head -c 5500000 /dev/zero | tr '\0' x; } > "$H/src/huge.php"; det --source src --fail-on error; rc=$?
  [ "$rc" -eq 4 ] && grep -q 'huge.php' "$H/last.txt" && ok "a file over the size limit means no verdict, and is named" || bad "a file over the size limit: exit $rc"
  det --source src --baseline "$H/huge.json" --update-baseline; det --source src --baseline "$H/huge.json" --fail-on error; rc=$?
  [ "$rc" -eq 0 ] && grep -q '1 file(s) that were not scanned are accepted' "$H/last.txt" && ok "a baseline accepts the file by name" || bad "an accepted unscanned file: exit $rc"
  printf '<?php function ( { echo 1;\n' > "$H/src/broken.php"; det --source src --baseline "$H/huge.json" --fail-on error; rc=$?
  [ "$rc" -eq 4 ] && grep -q 'broken.php' "$H/last.txt" && ok "a new unscanned file still means no verdict" || bad "a new unscanned file: exit $rc"
  rm -f "$H/src/broken.php"
  rm -f "$H/src/huge.php"
  # an entry with a full path is the one that gitleaks still honours
  printf '%s:%s:1\n' "$(cd "$H/src" && { pwd -W 2>/dev/null || pwd; })/k.py" stripe-access-token > "$H/src/.gitleaksignore"
  rm -f "$H/src/.censorignore"; det --source src; grep -q 'NOT CHECKED.*gitleaks' "$H/last.txt" && ok "a .gitleaksignore with full paths makes the scan partial" || bad "a .gitleaksignore with full paths went unnoticed"
  rm -f "$H/src/.gitleaksignore"
  det --source src --fail-on error --trust-source-ignores; rc=$?
  [ "$rc" -eq 0 ] && grep -q 'trust-source-ignores was ON' "$H/last.txt" && ok "--trust-source-ignores honours the project's files, and says so" || bad "--trust-source-ignores: exit $rc"

  rm -f "$H/src/clean.py"; det --source src --fail-on error --trust-source-ignores; rc=$?
  [ "$rc" -eq 4 ] && grep -q 'a.php: left out by the project' "$H/last.txt" && ok "an ignore file that leaves out all code is no pass, even when trusted" || bad "an ignore file that leaves out all code: exit $rc"

  # gitleaks' ignore file names files below the source, and the scan runs elsewhere
  printf 'k.py:stripe-access-token:1\n' > "$H/src/.gitleaksignore"; rm -f "$H/src/.gitleaks.toml"
  printf 'key = "sk_live_%s"\n' 9f8e7d6c5b4a3210deadbeefcafef00d > "$H/src/k.py"
  det --source src --trust-source-ignores; grep -q RuleID "$H/o/secrets.json" && bad "--trust-source-ignores does not apply .gitleaksignore" || ok "--trust-source-ignores applies .gitleaksignore"
  det --source src; grep -q RuleID "$H/o/secrets.json" && ok ".gitleaksignore is not used by default" || bad ".gitleaksignore hid a secret"
  rm -f "$H/src/.gitleaksignore"

  # The fingerprints are the same however the source is given.
  rm -f "$H/src/.gitleaks.toml"
  det --source src --baseline "$H/b.json" --update-baseline
  tr -d '\r' < "$H/b.json" > "$H/b.txt"; hit=""
  for f in 'semgrep:echo-request-unescaped:a.php:1' 'semgrep:echo-request-unescaped:tests/t.php:1' \
           'secret:stripe-access-token:k.py:1'; do grep -qF "\"$f\"" "$H/b.txt" || hit="$hit $f"; done
  [ -z "$hit" ] && ok "baseline fingerprints hold the path below the source" || bad "baseline fingerprints lack:$hit"
  (cd "$H/src" && bash "$SCRIPTS/run_deterministic.sh" --source . --out-dir "$H/o" --baseline "$H/b.json" --fail-on error) > "$H/last.txt" 2>&1; rc=$?
  [ "$rc" -eq 0 ] && ok "a baseline fits when the source is given as ." || bad "a baseline with the source given as .: exit $rc"
  printf '{"fingerprints": []}\n' > "$H/old.json"; det --source src --baseline "$H/old.json" --fail-on error; rc=$?
  [ "$rc" -eq 4 ] && grep -q 'older version.*update-baseline\|--update-baseline, and review' "$H/last.txt" && ! grep -q 'allow-incomplete accepts' "$H/last.txt" && ok "a baseline of an older version is refused" || bad "a baseline of an older version: exit $rc"
  det --source src --baseline "$H/b.json" --fail-on error; rc=$?
  [ "$rc" -eq 0 ] && ok "a baselined project passes" || bad "a baselined project exits $rc"
  ln "$H/b.json" "$H/b2.json" 2>/dev/null && { det --source src --baseline "$H/b.json" --update-baseline; rc=$?
    [ "$rc" -eq 2 ] && ok "a baseline with a second name is refused" || bad "a baseline with a second name: exit $rc"; }

  # A source that lies below a folder with a package folder's name.
  mkdir -p "$H/vendor/node_modules"; cp -r "$H/src/tests" "$H/vendor/node_modules/app"
  det --source vendor/node_modules/app; has 'vendor/node_modules/app/t.php' && ok "a source below vendor/ is scanned" || bad "a source below vendor/ was left out"

  # Windows starts a program from the current folder first, so plant one that fails.
  if command -v cygpath >/dev/null 2>&1; then
    rm -f "$H/src/.semgrepignore"   # with "*" in it, the last run below would scan no code
    for n in pysemgrep git semgrep-core gitleaks python; do printf 'planted' > "$H/src/$n.exe"; done
    (cd "$H/src" && semgrep --quiet "${SEMGREP_QUIET[@]}" --config "$(cygpath -m "$RULES/php.yml")" --json a.php) > "$H/c.txt" 2>&1; rc=$?
    (cd "$H/src" && bash "$SCRIPTS/scan_rules.sh" . --json "$H/r.json" && bash "$SCRIPTS/scan_secrets.sh" . --json "$H/s.json" \
      && bash "$SCRIPTS/scan_rules.sh" . --json "$H/r.json" --trust-source-ignores && bash "$SCRIPTS/scan_secrets.sh" . --json "$H/s.json" --trust-source-ignores) > "$H/last.txt" 2>&1; rc2=$?
    if [ "$rc2" -ne 0 ]; then bad "programs planted in the source get in the way of the scans (exit $rc2)"
    elif [ "$rc" -eq 0 ]; then skp "planted programs are not started here, so their test proves nothing"
    else ok "programs planted in the source are not started (control exit $rc)"; fi
    rm -f "$H"/src/*.exe
  fi
fi

# 9a0) What git tracks in a package folder is scanned. What is installed there is not.
if ! have semgrep || ! have gitleaks || ! have git || [ -z "$PY" ]; then
  skp "semgrep, gitleaks, git or Python missing, so package folders were not tested"
else
  K="$H/pack"; mkdir -p "$K/vendor/own" "$K/vendor/theirs" "$K/node_modules/own/lib" "$K/node_modules/theirs"
  printf 'x = 1\n' > "$K/a.py"; printf '{}\n' > "$K/composer.json"
  printf '%s\n' "$ECHO" | tee "$K/vendor/own/a.php" "$K/vendor/own/hook.inc" > "$K/vendor/theirs/b.php"
  printf 'eval(location.hash);\n' | tee "$K/node_modules/own/lib/a.js" > "$K/node_modules/theirs/b.js"
  printf 'key = "sk_live_%s"\n' 9f8e7d6c5b4a3210deadbeefcafef00d | tee "$K/node_modules/own/key.txt" > "$K/node_modules/theirs/key.txt"
  cp -r "$K" "$H/nogit"
  (cd "$K" && git init -q . && git add -f a.py composer.json vendor/own node_modules/own) >/dev/null 2>&1
  det --source pack --sarif --fail-on error; rc=$?; hit=""
  for f in vendor/own/a.php vendor/own/hook.inc node_modules/own/lib/a.js; do has "pack/$f" && grep -q "$f" "$H/o/semgrep.sarif" || hit="$hit $f"; done
  grep -q '"File": "pack/node_modules/own/key.txt"' "$H/o/secrets.json" && grep -q 'node_modules/own/key.txt' "$H/o/gitleaks.sarif" || hit="$hit key.txt"
  [ "$rc" -eq 3 ] && [ -z "$hit" ] && ! grep -q 'NOT CHECKED' "$H/last.txt" && grep -q '4 file(s) that git tracks in package folders: node_modules/ 2, vendor/ 2' "$H/last.txt" \
    && ok "what git tracks in package folders is scanned" || bad "tracked files in package folders: exit $rc, missed:${hit:- nothing}"
  grep -q 'theirs' "$H/o/rules.json" "$H/o/secrets.json" && bad "an installed package was scanned" || ok "installed packages stay out"
  det --source nogit --fail-on error; rc=$?
  [ "$rc" -eq 4 ] && grep -q 'node_modules/: a package folder with code' "$H/last.txt" && grep -q 'vendor/: a package folder with code' "$H/last.txt" && ok "without git, a package folder with code means no verdict" || bad "a package folder without git: exit $rc, or not named"
  (cd "$H" && bash "$SCRIPTS/scan_secrets.sh" nogit --json "$H/s.json") > "$H/last.txt" 2>&1; rc=$?
  [ "$rc" -eq 4 ] && grep -q 'NOT CHECKED.*node_modules/, vendor/' "$H/last.txt" && ok "the secret scan says so too" || bad "the secret scan of a package folder without git: exit $rc"
  det --source nogit --exclude vendor --exclude node_modules/ --fail-on error; rc=$?
  [ "$rc" -eq 0 ] && grep -q 'Left out with --exclude, and so NOT checked: vendor node_modules' "$H/last.txt" && ok "--exclude leaves a package folder out, and says so" || bad "--exclude: exit $rc, or not said"
  hit=""; for f in a.py vendor/own nothing; do det --source nogit --exclude "$f"; [ $? -eq 2 ] || hit="$hit $f"; done
  [ -z "$hit" ] && ok "--exclude takes nothing but a package folder" || bad "--exclude accepted:$hit"
  # a project that commits all its packages has to come to an end
  V="$H/whole"; mkdir -p "$V/vendor/p"; printf '{}\n' > "$V/composer.json"; printf '<?php echo 1;\n' > "$V/a.php"
  for ((n = 0; n < 1500; n++)); do printf '<?php function f%s($a) { return $a + %s; }\n' "$n" "$n" > "$V/vendor/p/$n.php"; done
  (cd "$V" && git init -q . && git add -f .) >/dev/null 2>&1; start=$SECONDS; det --source whole --fail-on error; rc=$?; took=$((SECONDS - start))
  [ "$rc" -eq 0 ] && [ "$took" -le 300 ] && grep -q '1500 file(s) that git tracks' "$H/last.txt" && ok "1,500 committed package files are scanned in $took s" || bad "1,500 committed package files: exit $rc after $took s"
fi

# 9a) A scanner quotes the line it found, and a secret may stand in it. No file of the output folder and
# no line of the output may hold one, whether the scan works or fails halfway.
QM="Zq7Marker"   # each planted value holds it
mkdir -p "$H/quote/.github/workflows" "$H/qnone" "$H/qhalf" "$H/qnopy" "$H/qtmp"; Q="$H/quote"
printf '%s\n' '<?php' "echo \$_GET['q'] . '${QM}_echo';" "define('DB_PASSWORD', '${QM}_define9x');" > "$Q/a.php"
printf '%s\n' 'import requests' "password = \"${QM}_py8k2v\"" "requests.get(u, headers={'k': '${QM}_get'}, verify=False)" > "$Q/b.py"
printf '%s\n' '<?php' "\$pw = '${QM}_broken" "function ( { \$x = '${QM}_broken2';" > "$Q/broken.php"
printf '%s\n' "def f(:" "    token = '${QM}_broken3'" > "$Q/broken.py"
printf '%s\n' "\$p = ConvertTo-SecureString '${QM}_ps' -AsPlainText -Force" > "$Q/a.ps1"
printf '%s\n' "function f { \$p = '${QM}_psbroken'" "Get-Item 'x' ) ${QM}_psbroken2" "'x' ${QM}_psbroken3" > "$Q/broken.ps1"
printf '%s\n' '#!/bin/sh' "curl -u admin:${QM}_sh \$1" "PW=${QM}_sh2; echo \$PW \$${QM}_sh3" > "$Q/a.sh"
printf '%s\n' '#!/bin/sh' "if [ ${QM}_shbroken" > "$Q/broken.sh"
printf 'key = "sk_live_%s" ; other = "%s_ini"\n[%s_ini2\n' 9f8e7d6c5b4a3210deadbeefcafef00d "$QM" "$QM" > "$Q/app.ini"
printf '%s\n' 'on: pull_request_target' "env: {TOKEN: ${QM}_yml}" "run: [" > "$Q/.github/workflows/ci.yml"
cp -r "$Q" "$H/quote2"; printf '[x]\ny = "%s_toml\n' "$QM" > "$H/quote2/.gitleaks.toml"
# qdet <folder with stand-ins> <source> <option>...: each run has an output folder of its own
qdet() { local bin=$1 src=$2; shift 2; QO="$H/$bin-$src"
  (cd "$H" && TMPDIR="$H/qtmp" PATH="$H/$bin:$PATH" bash "$SCRIPTS/run_deterministic.sh" --out-dir "$QO" --source "$src" --sarif --fail-on error "$@") > "$QO.txt" 2>&1; }
# where a planted value or the key itself is: in the output folder, on the console, in what stays in TMPDIR
quoted() { grep -rlE "$QM|9f8e7d6c5b4a3210" "$QO" "$QO.txt" "$H/qtmp" 2>/dev/null | sed "s#$H/##" | tr '\n' ' '; }
if ! have semgrep || ! have gitleaks || [ -z "$PY" ]; then
  skp "semgrep, gitleaks or Python missing, so quotes in their reports were not looked for"
else
  # with a site that sends an address with a password
  printf '%s\n' '#!/bin/sh' "printf 'HTTP/1.1 301 X\\r\\nLocation: http://me:${QM}@${QM}@example.test/in?t=${QM}\\r\\n\\r\\n'" > "$H/qnone/curl"; chmod +x "$H/qnone/curl"
  qdet qnone quote --url "https://example.test/app"; hit=$(quoted)
  grep -q 'an address that is not shown' "$QO/probe.json" || hit="$hit [the redirect is not in the report]"
  [ -z "$hit" ] && ok "no report and no output holds a line of the source" || bad "the source is quoted in: $hit"
  grep -q 'hardcoded' "$QO/rules.json" && grep -q 'app.ini' "$QO/secrets.json" && grep -q 'broken.php' "$QO/rules.json" \
    && [ -s "$QO/semgrep.sarif" ] && [ -s "$QO/gitleaks.sarif" ] && ok "the findings and the unread files are still there (control)" || bad "the reports lack the findings, so the test before proves nothing"
  qdet qnone quote2 --trust-source-ignores; hit=$(quoted)
  [ -z "$hit" ] && ok "a broken .gitleaks.toml of the project is not quoted" || bad "a broken .gitleaks.toml is quoted in: $hit"
  # each scanner writes half a report and says something, and then fails
  for n in semgrep gitleaks shellcheck; do
    printf '%s\n' '#!/bin/sh' "echo '{\"results\": [{\"extra\": {\"lines\": \"${QM}_half\"'; echo 'FTL ${QM}_said' >&2" \
      "while [ \$# -gt 0 ]; do [ \"\$1\" = --report-path ] && echo ${QM}_half > \"\$2\"; shift; done" 'exit 3' > "$H/qhalf/$n"; chmod +x "$H/qhalf/$n"
  done
  qdet qhalf quote; rc=$?; hit=$(quoted)
  [ "$rc" -eq 4 ] && [ -z "$hit" ] && ok "a scan that fails halfway leaves no quote behind" || bad "a scan that fails halfway: exit $rc, quoted in: $hit"
  grep -q 'semgrep failed' "$QO.txt" && grep -q 'gitleaks failed' "$QO.txt" && ok "and says which scans failed" || bad "a failed scan is not named"
  for n in python python3; do printf '#!/bin/sh\nexit 1\n' > "$H/qnopy/$n"; chmod +x "$H/qnopy/$n"; done
  qdet qnopy quote; rc=$?; hit=$(quoted)
  [ "$rc" -eq 4 ] && [ -z "$hit" ] && grep -q '"RuleID"' "$QO/secrets.json" && ok "without Python nothing is quoted either" || bad "without Python: exit $rc, quoted in: $hit"
fi

# Text from the audited project must not give a command to a build server or the terminal.
said=$(printf 'a\n::error::x\n ##[error]y ###[error]z\033[2J\r\n' | bash -c '. "$1/common.sh"; plain' _ "$SCRIPTS" 2>&1)
printf '%s\n' "$said" | grep -q 'error::x' && ! printf '%s\n' "$said" | grep -qE '^[[:space:]]*::|##|[[:cntrl:]]' && ok "tool output is made harmless" || bad "tool output is printed raw"
mkdir -p "$H/names"; : > "$H/names/##[error]a ###[b.zip"
bash "$SCRIPTS/scan_webroot.sh" "$H/names" --out "$H/names.json" > "$H/last.txt" 2>&1
grep -q 'CRIT.*b.zip' "$H/last.txt" && ! grep '\[CRIT' "$H/last.txt" | grep -q '##' && ok "scan_webroot.sh makes names harmless" || bad "scan_webroot.sh prints a name raw"

# An option without its value is an error, never an endless loop.
hit=""
for c in "run_deterministic.sh --source" "run_deterministic.sh --url" "run_deterministic.sh --webroot" "run_deterministic.sh --out-dir" \
         "run_deterministic.sh --baseline" "run_deterministic.sh --fail-on" "scan_sh.sh . --json" "scan_rules.sh . --json" "scan_rules.sh . --sarif" \
         "scan_secrets.sh . --json" "scan_webroot.sh . --out" "probe.sh http://example.test --out" "probe.sh http://example.test --paths"; do
  # shellcheck disable=SC2086
  set -- $c; s=$1; shift
  (cd "$H" && timeout 20 bash "$SCRIPTS/$s" "$@") >/dev/null 2>&1; rc=$?
  [ "$rc" -eq 2 ] || hit="$hit [$c: $rc]"
done
[ -z "$hit" ] && ok "an option without a value exits 2" || bad "an option without a value:$hit"

# semgrep does not read a source on a network path, and a run can hang there.
if ! command -v cygpath >/dev/null 2>&1; then
  skp "network paths are a matter of Windows, so they were not tested"
else
  hit=""
  # refused <name> <command...>: exit 2 with the advice, before anything starts
  refused() { local name=$1 rc; shift; timeout 60 "$@" > "$H/last.txt" 2>&1; rc=$?
    [ "$rc" -eq 2 ] && grep -q 'network path.*drive letter' "$H/last.txt" && ! grep -q 'Running\|dependencies' "$H/last.txt" || hit="$hit [$name: $rc]"; }
  for p in //censor-test.invalid/share/site '\\censor-test.invalid\share\site'; do
    refused "run_deterministic.sh $p" bash "$SCRIPTS/run_deterministic.sh" --source "$p" --out-dir "$H/no"
    for s in scan_rules.sh scan_secrets.sh scan_sh.sh; do refused "$s $p" bash "$SCRIPTS/$s" "$p"; done
    if have pwsh; then refused "scan_ps.ps1 $p" pwsh -NoProfile -File "$PS_FILE" -Path "$p"; fi
  done
  [ -z "$hit" ] && [ ! -e "$H/no" ] && ok "a source on a network path is refused, with advice" || bad "a source on a network path:$hit"
  # the same share as the current folder, with the source given as "."
  share="//localhost/$(cygpath -m "$H" | sed 's/^\(.\):/\1$/')"; hit=""
  if (cd "$share") 2>/dev/null; then
    cd "$share" && refused "scan_rules.sh ." bash "$SCRIPTS/scan_rules.sh" . ; cd "$HERE" || exit 1
    [ -z "$hit" ] && ok "a relative source on a network path is refused too" || bad "a relative source on a network path:$hit"
    if MSYS=winsymlinks:nativestrict ln -s "$share" "$H/toshare" 2>/dev/null; then
      hit=""; for s in scan_rules.sh scan_secrets.sh scan_sh.sh; do refused "$s" bash "$SCRIPTS/$s" "$H/toshare"; refused "$s, below" bash "$SCRIPTS/$s" "$H/toshare/src"; done
      refused run_deterministic.sh bash "$SCRIPTS/run_deterministic.sh" --source "$H/toshare" --out-dir "$H/no"
      if have pwsh; then refused "scan_ps.ps1" pwsh -NoProfile -File "$PS_FILE" -Path "$(cygpath -w "$H")\\toshare\\src"; fi
      [ -z "$hit" ] && ok "a link to a share is refused" || bad "a link to a share:$hit"
    else skp "symbolic links cannot be made here, so a link to a share was not tested"; fi
  else skp "this computer has no share to itself, so a relative network path was not tested"; fi
fi

# A source that is a link to a local folder or file is scanned like the folder or file.
mkdir -p "$H/real/in"; printf '%s\n' "$ECHO" > "$H/real/in/a.php"; printf 'key = "sk_live_%s"\n' 9f8e7d6c5b4a3210deadbeefcafef00d > "$H/real/in/k.py"
if ! MSYS=winsymlinks:nativestrict ln -s "$H/real" "$H/alias" 2>/dev/null; then
  skp "symbolic links cannot be made here, so a linked source was not tested"
elif ! have semgrep || ! have gitleaks || [ -z "$PY" ]; then
  skp "semgrep, gitleaks or Python missing, so a linked source was not tested"
else
  MSYS=winsymlinks:nativestrict ln -s "$H/real/in/k.py" "$H/k2.py"; hit=""
  for s in alias alias/in k2.py; do
    (cd "$H" && bash "$SCRIPTS/scan_secrets.sh" "$s" --json "$H/s.json") > "$H/last.txt" 2>&1; grep -q RuleID "$H/s.json" || hit="$hit [secrets, $s]"
  done
  det --source alias --fail-on error; rc=$?
  [ "$rc" -eq 3 ] && has alias/in/a.php && grep -q '"File": "alias/in/k.py"' "$H/o/secrets.json" && ! grep -q 'NOT CHECKED' "$H/last.txt" || hit="$hit [all, $rc]"
  [ -z "$hit" ] && ok "a source that is a link is scanned" || bad "a source that is a link was not scanned:$hit"
fi
# gitleaks ends normally when it read nothing
printf '#!/bin/sh\necho "1:00AM INF scanned ~0 bytes (0) in 1ms"\nwhile [ $# -gt 0 ]; do [ "$1" = --report-path ] && printf "[]" > "$2"; shift; done\n' > "$H/gitleaks"; chmod +x "$H/gitleaks"
mkdir -p "$H/none/.git"; : > "$H/none/.git/x"; : > "$H/none/empty.py"
PATH="$H:$PATH" bash "$SCRIPTS/scan_secrets.sh" "$H/real" --json "$H/s.json" >/dev/null 2>&1; rc=$?
PATH="$H:$PATH" bash "$SCRIPTS/scan_secrets.sh" "$H/none" --json "$H/s.json" >/dev/null 2>&1; rc2=$?
[ "$rc" -eq 4 ] && [ "$rc2" -eq 0 ] && ok "a secret scan that read nothing is not clean" || bad "a secret scan that read nothing: exit $rc, and $rc2 for a source with nothing in it"
rm -f "$H/gitleaks"

# A link in a folder above the output is refused when it lies in the audited project.
mkdir -p "$H/else" "$H/web/up"
if MSYS=winsymlinks:nativestrict ln -s "$H/else" "$H/src/link" 2>/dev/null; then
  hit=""
  det --source src --out-dir src/link/deep/o; [ $? -eq 2 ] || hit="$hit output"
  det --source src --baseline src/link/deep/b.json --update-baseline; [ $? -eq 2 ] || hit="$hit baseline"
  [ -z "$hit" ] && [ -z "$(ls -A "$H/else")" ] && ok "a link in a folder above the output or baseline is refused" || bad "a parent link was followed for:${hit:- a write}"
  rm -f "$H/src/link"
  MSYS=winsymlinks:nativestrict ln -s "$H/else" "$H/mine"
  det --webroot web --out-dir mine/o; rc=$?
  [ "$rc" -eq 0 ] && ok "a link outside the audited project is fine" || bad "a link outside the audited project: exit $rc"
else
  skp "symbolic links cannot be made here, so links in parent folders were not tested"
fi
det --webroot web --out-dir "$H/o"; grep -q WARNING "$H/last.txt" && bad "a needless warning about the output folder" || ok "no warning for an output folder outside the source"
(cd "$H" && bash "$SCRIPTS/scan_webroot.sh" web --out no/such/w.json) >/dev/null 2>&1; rc=$?
[ "$rc" -eq 4 ] && ok "scan_webroot.sh fails when it cannot write its report" || bad "scan_webroot.sh exits $rc without a report"

# 9b) The address that the caller gives has one strict form, or nothing starts. One that a server
# sends is shown in that form, without its query, or not at all.
hit=""
# shown <text from a server> <what may be shown of it>
shown() { local got; got=$(bash -c '. "$1/common.sh"; shown_address "$2"' _ "$SCRIPTS" "$1" 2>/dev/null); [ "$got" = "$2" ] || hit="$hit
      $1 gives $got"; }
NO='(an address that is not shown)'
shown 'https://example.test/in' 'https://example.test/in'
shown 'https://example.test' 'https://example.test'
shown 'https://example.test:8443/in?t=Zq7#x' 'https://example.test:8443/in (query left out)'
shown 'https://example.test#Zq7' 'https://example.test (query left out)'
shown 'http://[::1]:8443/in' 'http://[::1]:8443/in'
shown '/in/x.php?t=Zq7' '/in/x.php (query left out)'
shown 'x.php?t=Zq7' 'x.php (query left out)'
shown 'https://example.test/in;jsessionid=Zq7' 'https://example.test/in (parameters left out)'
shown 'https://example.test/in;jsessionid=Zq7/x.php?t=Zq7#x' 'https://example.test/in (parameters left out)'
shown '/in;jsessionid=Zq7' '/in (parameters left out)'
shown '/in?a=1;b=Zq7' '/in (query left out)'
shown '/' '/'
shown '' ''
for u in 'https://me:Zq7@Pass@example.test/in' 'https://me:Zq7%3APass%2F@example.test/in' 'https://me:Zq7@Pass@example.test' \
         'https://example.test/people/me@example.test' 'https://example.test/in?mail=me@example.test' 'me:Zq7@Pass@example.test/in' \
         'https://me@example.test:8443/in' 'https://me:Zq7/Pass@example.test/in' 'https://me:12/Zq7@example.test' 'https://me:12?Zq7@example.test' \
         ' https://me:Zq7@example.test/in' '"https://me:Zq7@example.test"' "'https://example.test'" "$(printf 'https:/\t/example.test/in')" \
         "$(printf 'https://example.test/\001in')" "$(printf 'https://example.test\nZq7')" 'https:\\me:Zq7@example.test/in' 'https://example.test\in' \
         'https://me:Zq7@[::1]:80/in' 'https://me:[Zq7/x' 'https://me:Zq7/in' '//example.test/in' 'ftp://example.test/in' 'HTTPS:me:Zq7' 'me:Zq7'; do
  shown "$u" "$NO"
done
[ -z "$hit" ] && ok "an address that a server sends is shown in one strict form, or not at all" || bad "an address is shown wrongly:$hit"
# refused <address>: exit 2 from both scripts, nothing sent or written, and the address is not repeated
mkdir -p "$H/adr/bin" "$H/adr/work"; printf '#!/bin/sh\necho called >> "%s"\nexit 7\n' "$H/adr/called" > "$H/adr/bin/curl"; chmod +x "$H/adr/bin/curl"
hit=""
adr() { (cd "$H/adr/work" && PATH="$H/adr/bin:$PATH" bash "$SCRIPTS/$1" "${@:2}") > "$H/adr/out.txt" 2>&1; }
for u in 'https://me:Zq7@Pass@example.test/in' 'https://me:Zq7%3APass%2F@example.test/in' 'https://me:Zq7/Pass@example.test/in' 'https://me:Zq7/x' \
         ' https://me:Zq7@example.test/in' '"https://me:Zq7@example.test"' "https://example.test/Zq7'x" 'https://example.test/Zq7 x' "$(printf 'https://Zq7.test\nx')" \
         'https://me:Zq7@[::1]:80/' 'https://me:[Zq7/x@example.test' 'https://example.test/people/Zq7@x' 'https://example.test/in?t=Zq7' 'https://example.test#Zq7' \
         'me:Zq7@example.test' 'https://Zq7@example.test' 'https:\\me:Zq7@example.test' 'https://example.test\Zq7' 'ftp://Zq7.test' 'https://' 'https:///Zq7'; do
  for s in "probe.sh" "run_deterministic.sh --url"; do
    # shellcheck disable=SC2086
    adr $s "$u"; rc=$?
    [ "$rc" -eq 2 ] && ! grep -q 'Zq7' "$H/adr/out.txt" && grep -q 'login' "$H/adr/out.txt" || hit="$hit
      $s $u: exit $rc"
  done
done
adr run_deterministic.sh 'https://me:Zq7@example.test'; grep -q Zq7 "$H/adr/out.txt" && hit="$hit [an address without --url]"
adr run_deterministic.sh '--url=https://me:Zq7@example.test'; grep -q Zq7 "$H/adr/out.txt" && hit="$hit [--url=]"
adr probe.sh https://example.test 'https://me:Zq7@example.test'; grep -q Zq7 "$H/adr/out.txt" && hit="$hit [a second address]"
# an unknown argument is named up to its first character that is not a letter, a digit or a dash
named() { local name=$1; shift; "$@" > "$H/adr/out.txt" 2>&1; local rc=$?
  [ "$rc" -eq 2 ] && ! grep -q Zq7 "$H/adr/out.txt" && grep -q -- "$name" "$H/adr/out.txt" || hit="$hit [an unknown argument, $*: exit $rc]"; }
for u in '-xhttps://me:Zq7@example.test/x' '-xhttps=Zq7' '-xhttps Zq7'; do
  for s in run_deterministic.sh scan_rules.sh scan_secrets.sh scan_sh.sh scan_webroot.sh; do named '-xhttps$' bash "$SCRIPTS/$s" "$u" "$H"; done
  named '-xhttps$' bash "$SCRIPTS/probe.sh" https://example.test "$u" --out
  if [ -n "$PY" ]; then
    named '-xhttps$' "$PY" -I "$SCRIPTS/coverage.py" check --coverage=x --reviews=x "$u" x
    named '-xhttps$' "$PY" -I "$SCRIPTS/check_evidence.py" --source=x --findings=x --out=x "$u" x
    named '-xhttps$' "$PY" -I "$SCRIPTS/scan_results.py" names --source=x "$u" x
  fi
done
u='https://me:Zq7@example.test/x'
named 'one more address or value' bash "$SCRIPTS/scan_webroot.sh" "$H" "$u"
if [ -n "$PY" ]; then named 'one more address or value' "$PY" -I "$SCRIPTS/coverage.py" check --coverage=x --reviews=x "$u"; fi
if have pwsh; then
  named 'one more address or value' pwsh -NoProfile -File "$PS_FILE" -Path "$HERE" -Json "$H/adr/ps.json" "$u"
  named '-https' pwsh -NoProfile -File "$PS_FILE" -Path "$HERE" "-$u"
fi
[ -z "$hit" ] && [ ! -e "$H/adr/called" ] && [ -z "$(ls -A "$H/adr/work")" ] && ok "an address with a login or in another form is refused before anything starts, and not repeated" || bad "an address was accepted, repeated or sent:$hit"
hit=""; for u in http://example.test https://ex-ample.test:8443/app/x_1.php/ 'http://[::1]:80/a%20b' http://localhost; do adr probe.sh "$u" --out "$H/adr/r.json"; [ $? -eq 0 ] && grep -qF "\"target\": \"$u\"" "$H/adr/r.json" || hit="$hit $u"; done
[ -z "$hit" ] && ok "an ordinary address is accepted, and shown as it is" || bad "an ordinary address was refused:$hit"

# 9b2) The probe says which paths it could not judge.
mkdir -p "$H/bin"
# site <case arms>: a stand-in for curl. \$u is the address.
site() { printf '%s\n' '#!/bin/sh' 'for u in "$@"; do case "$u" in http*) break ;; esac; done' \
  'r() { printf "HTTP/1.1 %s X\r\nContent-Type: text/html\r\n$2\r\n" "$1"; }' "case \"\$u\" in $1 esac" > "$H/bin/curl"; chmod +x "$H/bin/curl"; }
printf '/old.php\n/slow.php\n/busy.php\n/down.php\n/gone.php\n' > "$H/paths.txt"
probe() { PATH="$H/bin:$PATH" bash "$SCRIPTS/probe.sh" http://example.test --paths "$H/paths.txt" --out "$H/p.json" > "$H/last.txt" 2>&1; }
site '*/slow.php) exit 28 ;; */busy.php) r 429 ;; */down.php) r 503 ;; */gone.php) r 200 ;; *) r 404 ;;'
probe; hit=""
for w in 'path_not_found.*old.php' 'path_not_checked.*slow.php got no answer' 'path_not_checked.*busy.php returned 429' \
         'path_not_checked.*down.php returned 503' 'path_reachable.*gone.php' 'exposed_path.partial.*3 of .*slow.php, /busy.php, /down.php'; do
  grep -q "$w" "$H/p.json" || hit="$hit [$w]"; done
[ -z "$hit" ] && ok "the probe records 404, no answer, 429 and 503 by name" || bad "the probe report lacks:$hit"
site '*) r 200 "Content-Length: 42\r\n" ;;'; probe
grep -q 'exposed_path.no_answer' "$H/p.json" && ok "a 200 that only has the same size counts as not checked" || bad "a 200 of the same size was judged"
site '*) r 403 ;;'; probe
grep -q 'path_not_settled.*old.php' "$H/p.json" && grep -q 'exposed_path.not_settled.*/.env' "$H/p.json" && ! grep -q 'blocked (good)' <(sed 1,12d "$H/last.txt") \
  && ok "a 403 is not settled when a missing path gets one too" || bad "a 403 from a site that refuses everything was judged"
site '*/.env) r 403 ;; *) r 404 ;;'; probe
grep -q '/.env returned 403 (blocked)' "$H/p.json" && grep -q '"path":"/.env"' "$H/p.json" && ok "a 403 is a block when a missing path gets 404" || bad "an ordinary 403 was not reported as blocked"
site '*) r 200 "Content-Length: 42\r\nETag: x1\r\n" ;;'; probe
grep -q '"severity":"HIGH"' "$H/p.json" && grep '"severity":"HIGH"' "$H/p.json" | grep -q exposed_path && bad "a site that answers every path alike is reported as exposed" || ok "the same 200 as for a missing path is not an exposure"
site '*/.env) r 200 "Content-Length: 9\r\n" ;; *) r 200 "Content-Length: 42\r\n" ;;'; probe
grep -q '/.env returned 200 (exposed)' "$H/p.json" && ok "a different 200 is still an exposure" || bad "a real exposure was hidden by the comparison"
# the addresses that the server sends back, and the query of a path that the caller gives
printf '/old.php\n/gone.php\n/reset.php?token=Zq7Path\nhttps://me:Zq7@example.test/x\n' > "$H/paths2.txt"
site '*/old.php) r 302 "Location: http://me:Zq7Pass@Zq7More@example.test/in?token=Zq7Query#Zq7Hash\r\n" ;; */gone.php) r 302 "Location: /in?token=Zq7Query\r\n" ;; http:*test) r 301 "Location: http://example.test/plain?t=Zq7\r\n" ;; https:*test) r 200 "Server: Apache/2.4.1 (Unix)\r\nContent-Security-Policy: default-src none; connect-src https://a.test; report-uri https://Zq7Key@example.test/r?k=Zq7Key /r?k=Zq7Key; img-src none\r\n" ;; *) r 404 ;;'
mkdir -p "$H/ad"; PATH="$H/bin:$PATH" bash "$SCRIPTS/probe.sh" https://example.test --paths "$H/paths2.txt" --out "$H/ad/p.json" > "$H/ad/out.txt" 2>&1
hit=""
for w in '-> http://example.test/plain (query left out)' 'Location: (an address that is not shown)' 'Location: /in (query left out)' \
         'connect-src https://a.test; report-uri (an address that is not shown) /r (query left out); img-src none' '"Apache/2.4.1 (Unix)"' '/reset.php (query left out, line 3)' 'line 4 of the paths'; do
  grep -qF -- "$w" "$H/ad/p.json" || hit="$hit [$w]"; done
grep -q Zq7 "$H/ad/p.json" "$H/ad/out.txt" && hit="$hit [a secret is repeated]"
[ -z "$hit" ] && ok "no login and no query of an address reaches the probe's report or output" || bad "the probe's report:$hit"
site '*) r 200 ;;'; probe
grep -q 'exposed_path.no_answer' "$H/p.json" && ok "a 200 that cannot be compared counts as not checked" || bad "a 200 that cannot be compared was judged"

# 9b3) A script that is stopped takes its temporary folder with it, and ends as a stopped one. The
# scanner holds a file open there, which Windows does not remove before the scanner has ended.
mkdir -p "$H/stop/bin" "$H/stop/src"; printf 'x = 1\n' > "$H/stop/src/a.py"; printf '#!/bin/sh\necho hi\n' > "$H/stop/src/a.sh"
printf '%s\n' 'import glob, os, time' 'held = [open(d + "/held", "w") for d in glob.glob(os.environ["TMPDIR"] + "/*/")]' \
  'open(os.environ["STARTED"], "w").close()' 'time.sleep(4)' > "$H/stop/hold.py"
for n in semgrep gitleaks shellcheck; do printf '#!/bin/sh\nexec "%s" -I "%s"\n' "$PY" "$(native "$H/stop/hold.py")" > "$H/stop/bin/$n"; chmod +x "$H/stop/bin/$n"; done
left() { ls -A "$H/stop/tmp"; }
# stopped <signal> <exit> <all|script> <script> <argument>...: send it while the scanner works, to all as Ctrl-C does, or to the script alone
stopped() {
  local sig=$1 want=$2 to=$3 s=$4 pid rc n; shift 4
  rm -rf "$H/stop/tmp" "$H/stop/started"; mkdir "$H/stop/tmp"
  set -m   # a process group of its own, in which INT is not ignored
  (cd "$H/stop" && TMPDIR="$H/stop/tmp" STARTED="$H/stop/started" PATH="$H/stop/bin:$PATH" exec bash "$SCRIPTS/$s" "$@") > "$H/stop/out.txt" 2>&1 &
  pid=$!; set +m
  for ((n = 0; n < 300; n++)); do [ -e "$H/stop/started" ] && break; sleep 0.2; done
  [ -n "$(left)" ] || hit="$hit [$s made no folder, so this proves nothing]"
  if [ "$to" = all ]; then kill -s "$sig" -- "-$pid"; else kill -s "$sig" "$pid"; fi
  wait "$pid" 2>/dev/null; rc=$?
  for ((n = 0; n < 50; n++)); do [ -z "$(left)" ] && break; sleep 0.2; done
  [ "$rc" -eq "$want" ] && [ -z "$(left)" ] || hit="$hit
      $s, $sig to $to: exit $rc, $(left | wc -l) folder(s) left"
}
if [ -z "$PY" ]; then skp "Python missing, so stopped scans were not tested"
else
  hit=""
  for n in "INT 130" "TERM 143"; do
    for s in scan_rules.sh scan_secrets.sh scan_sh.sh selftest.sh; do
      # shellcheck disable=SC2086
      { stopped $n all $s src; stopped $n script $s src; }
    done
    # shellcheck disable=SC2086
    stopped $n all run_deterministic.sh --source src --out-dir out
    grep -q 'Stage 2: secrets' "$H/stop/out.txt" && hit="$hit [run_deterministic.sh went on after $n]"
  done
  [ -z "$hit" ] && ok "a scan stopped with INT or TERM leaves no temporary folder, and ends with 130 or 143" || bad "a stopped scan:$hit"
fi

# 9c) Code that nothing scanned is never a pass, whatever its language and however few files.
if ! have semgrep || ! have gitleaks || [ -z "$PY" ]; then
  skp "semgrep, gitleaks or Python missing, so unscanned languages were not tested"
else
  N="$H/n"; mkdir -p "$N/dart" "$N/go" "$N/mts" "$N/clean" "$N/docs" "$N/one"
  printf 'void main() {}\n' > "$N/dart/main.dart"
  printf 'package main\n' | tee "$N/one/main.go" > "$N/go/main.go"; printf 'a: 1\n' > "$N/go/config.yml"; printf '{"a": 1}\n' > "$N/go/package.json"
  printf 'app.get("/", (req: Request, res) => { eval(req.query.x as string); });\n' | tee "$N/mts/b.cts" > "$N/mts/a.mts"
  printf 'eval(input())\n' > "$N/mts/c.pyw"
  printf 'export const n: number = 1;\n' > "$N/clean/a.mts"
  printf '# notes\n' > "$N/docs/readme.md"; printf 'a: 1\n' > "$N/docs/settings.yml"
  printf '%s\n' "$ECHO" > "$N/one/x.inc"
  # want <exit> <name> <text in the output or ""> <args...>
  want() { local w=$1 name=$2 text=$3 rc; shift 3; det --fail-on error "$@"; rc=$?
    if [ "$rc" -eq "$w" ] && grep -q -- "$text" "$H/last.txt"; then ok "$name exits $w"; else bad "$name exits $rc, expected $w with '$text'"; fi; }
  want 4 "only Dart" "main.dart" --source n/dart
  want 4 "only Go, with YAML and JSON" "main.go" --source n/go
  want 4 "a single Go file" "main.go" --source n/one/main.go
  want 3 "a single .inc file with a flaw" "" --source n/one/x.inc
  want 0 "a clean .mts file" "" --source n/clean
  want 0 "documents and settings only" "" --source n/docs
  want 3 ".mts, .cts and .pyw with flaws" "" --source n/mts
  has n/mts/a.mts && has n/mts/b.cts && has n/mts/c.pyw && ! grep -q 'NOT CHECKED' "$H/last.txt" && ok ".mts and .cts are scanned as TypeScript, .pyw as Python" || bad ".mts, .cts or .pyw was not scanned"
  mkdir -p "$N/case" "$N/case0" "$N/build" "$N/u16"
  printf '%s\n' "$ECHO" > "$N/case/A.PHP"; printf '<?php echo 1;\n' > "$N/case0/A.PHP"; printf 'const n = 1;\n' > "$N/case0/B.JS"
  want 3 "A.PHP with a flaw" "" --source n/case
  want 0 "A.PHP and B.JS without one" "" --source n/case0
  printf 'pipeline {}\n' > "$N/build/Jenkinsfile"; printf 'all:\n' > "$N/build/Makefile"
  want 4 "only a Jenkinsfile and a Makefile" "Makefile" --source n/build
  printf 'x = 1\n' > "$N/u16/a.py"; printf '%s\n' "$ECHO" | "$PY" -I -c 'import sys; sys.stdout.buffer.write(sys.stdin.read().encode("utf-16"))' > "$N/u16/b.php"
  want 4 "PHP in UTF-16" "b.php: in UTF-16" --source n/u16
  cp "$N/one/main.go" "$N/clean/main.go"; det --source n/clean --fail-on error; rc=$?
  [ "$rc" -eq 0 ] && tail -n 3 "$H/last.txt" | grep -q 'no rule reads: 1 .go' && ok "the count of files without rules stands next to the verdict" || bad "no count of files without rules next to the verdict (exit $rc)"

  # one folder as source and as web root
  mkdir -p "$N/web/.venv"; printf '.venv/\n' > "$N/web/.gitignore"; printf 'home = x\n' > "$N/web/.venv/pyvenv.cfg"
  printf 'A=1\n' > "$N/web/.venv/.env"; printf 'x = 1\n' > "$N/web/a.py"
  if have git && (cd "$N/web" && git init -q . && git add a.py .gitignore) >/dev/null 2>&1; then
    want 3 "an ignored .venv/.env in the web root" "" --source n/web --webroot n/web
  else skp "git not installed, so an ignored file in the web root was not tested"; fi

  if have pwsh && pwsh -NoProfile -Command 'if (Get-Module -ListAvailable PSScriptAnalyzer) {exit 0} else {exit 1}' >/dev/null 2>&1; then
    mkdir -p "$N/ps"; printf '%s\n' 'param($Url)' 'Invoke-RestMethod -Uri $Url -AllowUnencryptedAuthentication' > "$N/ps/a.ps1"
    printf 'package main\n' > "$N/ps/main.go"
    det --source n/ps --fail-on error; rc=$?
    [ "$rc" -eq 0 ] && tail -n 3 "$H/last.txt" | grep -q '1 PowerShell/shell finding.*do NOT fail this gate; see ps.json' && ok "PowerShell findings are named next to the verdict" || bad "PowerShell findings: exit $rc, or not named next to the verdict"
    mkdir -p "$N/ps2"; printf 'x = 1\n' > "$N/ps2/a.py"; printf 'Invoke-Expression $args[0]\n' > "$N/ps2/X [1].PS1"
    det --source n/ps2 --fail-on error; rc=$?
    [ "$rc" -eq 0 ] && tail -n 3 "$H/last.txt" | grep -q '1 PowerShell/shell finding' && ok "a script with an ending in upper case is scanned" || bad "a script with an ending in upper case: exit $rc, or not scanned"
    det --source n/ps --fail-on error
    grep -q 'SECURITY.*PSAvoidUsingAllowUnencryptedAuthentication' "$H/last.txt" && ok "unencrypted authentication is a security finding" || bad "unencrypted authentication is not a security finding"
  else skp "PSScriptAnalyzer not installed, so its findings were not tested in the gate"; fi

  # square brackets, which Git Bash does not convert in a path
  mkdir -p "$N/sp [x]/app" "$N/sp0 [x]"
  printf 'eval(location.hash);\n' | tee "$N/sp [x]/app/[id].mts" "$N/sp [x]/app/[slug].TSX" > "$N/sp [x]/app/[id].tsx"
  printf 'key = "sk_live_%s"\n' 9f8e7d6c5b4a3210deadbeefcafef00d > "$N/sp [x]/k.txt"; printf 'x = 1\n' > "$N/sp0 [x]/a.py"
  for s in "n/sp [x]" "$N/sp [x]"; do
    det --source "$s" --sarif --fail-on error; rc=$?
    hit=""; for f in id].mts slug].TSX id].tsx; do grep -qF "[$f:1" "$H/last.txt" || hit="$hit $f"; done
    grep -q 'k.txt' "$H/o/secrets.json" || hit="$hit k.txt"
    [ "$rc" -eq 3 ] && [ -z "$hit" ] && ! grep -q 'NOT CHECKED' "$H/last.txt" && ok "a source with brackets in its path is scanned (${s%%/*}/...)" || bad "a source with brackets in its path: exit $rc, missed:${hit:- nothing}"
  done
  (cd "$N/sp0 [x]" && bash "$SCRIPTS/run_deterministic.sh" --source . --out-dir "$N/out [y]" --baseline "$N/out [y].json" --update-baseline \
    && bash "$SCRIPTS/run_deterministic.sh" --source . --out-dir "$N/out [y]" --baseline "$N/out [y].json" --fail-on error) > "$H/last.txt" 2>&1; rc=$?
  [ "$rc" -eq 0 ] && grep -q ': PASS' "$H/last.txt" && [ -s "$N/out [y].json" ] && ok "output and baseline with brackets in their path work" || bad "output or baseline with brackets in the path: exit $rc"

  # shell scripts by their first line only
  mkdir -p "$N/sh"; printf '#!/usr/bin/env bash\necho hi\n' > "$N/sh/deploy"
  if ! have shellcheck; then want 4 "a shell script that no scanner reads" "no-scanner" --source n/sh; fi
  printf '#!/bin/sh\necho "{\\"comments\\": []}"\n' > "$H/bin/shellcheck"; chmod +x "$H/bin/shellcheck"
  (cd "$H" && PATH="$H/bin:$PATH" bash "$SCRIPTS/run_deterministic.sh" --out-dir "$H/o" --source n/sh --fail-on error) > "$H/last.txt" 2>&1; rc=$?
  [ "$rc" -eq 0 ] && grep -q 'against 1 shell script' "$H/last.txt" && ok "a shell script without an ending is scanned" || bad "a shell script without an ending: exit $rc"
fi
rm -rf "$H"

echo "10) the repository itself"
GUIDE="$SKILL/docs/CI-INTEGRATION.md"; WORKFLOWS="$HERE/../.github/workflows"
if [ -d "$WORKFLOWS" ]; then
  # what a build downloads and runs is fixed: an action by its commit, a program by its checksum
  hit=$(grep -nE '^[^#]*uses:' "$WORKFLOWS"/*.yml "$GUIDE" | grep -vE '@[0-9a-f]{40} # v[0-9]')
  [ -z "$hit" ] && ok "actions are pinned to a commit" || { bad "an action is not pinned to a commit"; printf '%s\n' "$hit" | sed 's/^/      /'; }
  # the guide's install step is the one that this repository's own workflow runs
  steps() { sed -n '/name: Install scanners/,/gitleaks" version/p' "$1"; }
  steps "$GUIDE" > "$OUT_TMP/guide.txt"; steps "$WORKFLOWS/ci.yml" > "$OUT_TMP/ci.txt"
  [ -s "$OUT_TMP/ci.txt" ] && cmp -s "$OUT_TMP/guide.txt" "$OUT_TMP/ci.txt" && grep -q 'sha256sum --check' "$OUT_TMP/ci.txt" \
    && grep -qE 'semgrep==[0-9]' "$OUT_TMP/ci.txt" && ! grep -q '| *\(sudo \)\{0,1\}tar\|latest' "$OUT_TMP/ci.txt" \
    && ok "the guide installs the scanners as our own workflow does, with a checksum" || bad "the install steps differ, or do not check what they download"
  for f in "$WORKFLOWS/ci.yml" "$GUIDE"; do
    grep -qE '^ *contents: read' "$f" && ok "$(basename "$f"): the job may only read the code" || bad "$(basename "$f") does not limit the job's permissions"
  done
else skp "no workflows here, so their pins were not checked"; fi
if have git && [ -n "$(git -C "$HERE" ls-files run_tests.sh 2>/dev/null)" ]; then
  hit=$(cd "$HERE/.." && git ls-files | grep -E '\.py[co]$|__pycache__'); [ -z "$hit" ] && ok "no bytecode is tracked" || bad "bytecode is tracked: $hit"
  hit=$(cd "$HERE/.." && git ls-files --eol | grep -E '^i/(crlf|mixed)'); [ -z "$hit" ] && ok "every text file is stored with LF" || bad "stored with CRLF: $hit"
  [ "$(cd "$HERE/.." && git check-attr eol README.md)" = "README.md: eol: lf" ] && ok "a clone gets LF on every system" || bad ".gitattributes does not ask for LF"
else skp "not a git checkout, so its files were not checked"; fi
hit=$(find "$SKILL" "$HERE" -name '*.py[co]' -newer "$OUT_TMP/start" 2>/dev/null); [ -z "$hit" ] && ok "the tests left no bytecode" || bad "the tests left bytecode: $hit"

echo
echo "Summary: $pass passed, $fail failed, $skip skipped$failed"
[ "$fail" -eq 0 ]
