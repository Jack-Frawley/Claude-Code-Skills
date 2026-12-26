#!/usr/bin/env bash
# check_deps.sh — report which Censor scanning tools are available, and the
# OS-appropriate way to install the missing ones. READ-ONLY: it never installs
# anything itself; it only reports. The skill offers to run the install commands
# (with the user's confirmation).
#
# Output contract for the skill:
#   - a human-readable report
#   - one "AVAILABLE: <tools>" line
#   - one "OS: <windows|mac|linux|unknown>" line
#   - one "PYTHON: <python3|python|none>" line: the name that runs Python 3.9+ here
#   - an "=== INSTALL COMMANDS ===" block: "<tool><TAB><command>" per missing tool.
#     Every command is directly runnable (or prefixed "MANUAL:" when it isn't).
#     (semgrep now installs natively on Windows via pip; the old
#     WINDOWS-SEMGREP "use WSL/Docker" token is retired.)
set -u

# Away from the audited project: Windows starts a program from the current folder first.
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 1

case "$(uname -s 2>/dev/null)" in
  MINGW*|MSYS*|CYGWIN*|Windows_NT) OS=windows ;;
  Darwin) OS=mac ;;
  Linux)  OS=linux ;;
  *)      OS=unknown ;;
esac

have() { command -v "$1" >/dev/null 2>&1; }

# install_cmd <tool> -> the OS-appropriate install command (or a GUIDANCE token)
install_cmd() {
  case "$1:$OS" in
    gitleaks:windows) echo "winget install Gitleaks.Gitleaks" ;;
    gitleaks:mac)     echo "brew install gitleaks" ;;
    gitleaks:linux)   echo "brew install gitleaks   # or download: https://github.com/gitleaks/gitleaks/releases" ;;
    semgrep:windows)  echo "pip install semgrep   # runs natively on Windows" ;;
    semgrep:mac)      echo "brew install semgrep   # or: pipx install semgrep" ;;
    semgrep:linux)    echo "pipx install semgrep   # or: pip install semgrep" ;;
    shellcheck:windows) echo "winget install koalaman.shellcheck" ;;
    shellcheck:mac)     echo "brew install shellcheck" ;;
    shellcheck:linux)   echo "sudo apt-get install -y shellcheck   # or: sudo dnf install -y ShellCheck" ;;
    python:windows)   echo "winget install Python.Python.3.13" ;;
    python:mac)       echo "brew install python" ;;
    python:linux)     echo "sudo apt-get install -y python3   # or: sudo dnf install -y python3" ;;
    curl:windows)     echo "MANUAL: bundled with Git for Windows (reinstall Git if missing)" ;;
    curl:mac)         echo "brew install curl" ;;
    curl:linux)       echo "sudo apt-get install -y curl   # or: sudo dnf install -y curl" ;;
    openssl:windows)  echo "MANUAL: bundled with Git for Windows" ;;
    openssl:mac)      echo "brew install openssl" ;;
    openssl:linux)    echo "sudo apt-get install -y openssl   # or: sudo dnf install -y openssl" ;;
    *)                echo "MANUAL: see the tool's project page" ;;
  esac
}

echo "Censor dependency check   (OS: $OS)"
echo "------------------------------------"

MISSING=()
check() {
  # $1 tool  $2 purpose
  if have "$1"; then
    printf '  [ok]      %-9s %s\n' "$1" "$2"
  else
    printf '  [MISSING] %-9s %s\n' "$1" "$2"
    MISSING+=("$1")
    printf '            install: %s\n' "$(install_cmd "$1")"
  fi
}

check curl     "Stage 1 probe (headers/TLS/exposed-paths)"
check semgrep  "Stage 2 rule scan (baseline patterns)"
check gitleaks "Stage 2 secret scan"
check openssl  "Stage 1 TLS cert-expiry (optional)"

# shellcheck source=common.sh
. ./common.sh
find_python
PYTHON="${PY:-none}"
if [ "$PYTHON" != none ]; then
  printf '  [ok]      %-9s %s\n' "python" "rule scan, review coverage + evidence checks (run as: $PYTHON)"
else
  printf '  [MISSING] %-9s %s\n' "python" "rule scan, review coverage + evidence checks (needs 3.9+)"
  MISSING+=("python")
  printf '            install: %s\n' "$(install_cmd python)"
fi

have docker && echo "  [info]    docker    present — usable as a semgrep fallback, though native (pip) semgrep is simpler"

# shellcheck (optional Stage-2 leg, only used for shell scripts)
if have shellcheck; then
  printf '  [ok]      %-9s %s\n' "shellcheck" "Stage 2 shell scan (shell scripts present)"
else
  printf '  [info]    %-9s %s\n' "shellcheck" "not present — shell scan skipped (only needed for .sh targets)"
  printf '            install: %s\n' "$(install_cmd shellcheck)"
fi

# PowerShell (optional Stage-2 leg, only used for .ps1/.psm1 targets)
if have pwsh; then
  if pwsh -NoProfile -Command "if (Get-Module -ListAvailable PSScriptAnalyzer) {exit 0} else {exit 1}" >/dev/null 2>&1; then
    printf '  [ok]      %-9s %s\n' "psa" "Stage 2 PowerShell scan (PSScriptAnalyzer present)"
  else
    printf '  [MISSING] %-9s %s\n' "psa" "Stage 2 PowerShell scan (pwsh present, module missing)"
    printf '            install: pwsh -c "Install-Module PSScriptAnalyzer -Scope CurrentUser -Force"\n'
  fi
else
  echo "  [info]    pwsh      not present — PowerShell scan skipped (only needed for .ps1/.psm1 targets)"
fi

# ── machine-readable block for the skill ──────────────────────────────────────
present=""
for t in curl semgrep gitleaks openssl; do have "$t" && present="$present $t"; done
echo
echo "AVAILABLE:${present:- none}"
echo "OS: $OS"
echo "PYTHON: $PYTHON"
echo "=== INSTALL COMMANDS ==="
for t in "${MISSING[@]:-}"; do
  [ -z "$t" ] && continue
  printf '%s\t%s\n' "$t" "$(install_cmd "$t")"
done
echo "=== END ==="
echo
echo "Any missing tool degrades gracefully — Censor leans on the LLM review for what a"
echo "missing scanner would have caught, and says so in the coverage note."
