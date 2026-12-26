# shellcheck shell=bash
# common.sh — small helpers that the scan scripts source. Not run on its own.

# find_python: sets PY to the name that runs Python 3.9+, or to "". Each name is run,
# because Windows ships a "python3" that is only a Store stub.
find_python() {
  local c
  PY=""
  for c in python3 python; do
    if "$c" -I -c 'import sys; sys.exit(sys.version_info < (3, 9))' >/dev/null 2>&1; then
      PY="$c"; return 0
    fi
  done
  return 1
}

# need_value "$@": the option in $1 must be followed by a value. Without this check a
# "shift 2" on the last argument does nothing, and the loop never ends.
need_value() {
  if [ $# -lt 2 ] || [ -z "$2" ]; then
    echo "$(basename "$0"): $1 needs a value" >&2; exit 2
  fi
}

# arg_name <argument>: how to name one that is not known. An address with a login can stick to it.
arg_name() {
  local LC_ALL=C
  case "$1" in -*) printf '%s' "${1%%[!A-Za-z0-9-]*}" ;; *) printf 'one more address or value' ;; esac
}

# temp_folder: sets TEMP_FOLDER to a new folder, which is removed when the script ends. Call it once.
# With INT and TERM trapped, bash first waits for the program it runs: on Windows a folder with a
# file that is still open cannot be removed.
temp_folder() {
  TEMP_FOLDER=""
  trap 'remove_temp' EXIT
  trap 'stopped_by INT 130' INT; trap 'stopped_by TERM 143' TERM
  TEMP_FOLDER=$(mktemp -d) || { echo "$(basename "$0"): no temporary folder could be made" >&2; exit 4; }
}
remove_temp() { if [ -n "$TEMP_FOLDER" ]; then rm -rf "$TEMP_FOLDER"; fi; }
# stopped_by <signal> <exit>: end by the same signal, so that a script that called this one ends too
stopped_by() { remove_temp; trap - EXIT "$1"; kill -s "$1" $$; exit "$2"; }

# abs_path <path>: a full path, also for something that does not exist yet
abs_path() {
  case "$1" in
    /*|[A-Za-z]:*|\\\\*) printf '%s' "$1" ;;
    *) printf '%s/%s' "$PWD" "$1" ;;
  esac
}

# native <path>: a full path in the form that Windows programs know, C:/x and not /c/x. Git
# Bash converts paths for them, but not one with square brackets in it.
native() {
  case "$1" in
    /*) if command -v cygpath >/dev/null 2>&1; then cygpath -m -- "$1"; else printf '%s\n' "$1"; fi ;;
    *) printf '%s\n' "$1" ;;
  esac
}

# full_source <path>: where an existing file or folder really is, with every link on the way
# followed, in the native form. The scanners get this path: they do not enter a source that is
# a link, and say nothing about it.
full_source() {
  local at=$1 to folder turns=0
  if command -v cygpath >/dev/null 2>&1; then
    # In Git Bash "pwd -P" does not follow a Windows link in the middle of a path.
    at=$(readlink -f -- "${at//\\//}") || return 1
    native "$at"; return
  fi
  if [ -d "$at" ]; then folder=$(CDPATH='' cd "$at" && pwd -P) || return 1; native "$folder"; return; fi
  while [ -L "$at" ]; do
    turns=$((turns + 1)); [ "$turns" -le 40 ] || return 1
    to=$(readlink "$at") || return 1
    case "$to" in /*) at=$to ;; *) at="$(dirname "$at")/$to" ;; esac
  done
  folder=$(CDPATH='' cd "$(dirname "$at")" 2>/dev/null && pwd -P) || return 1
  folder=$(native "$folder"); printf '%s/%s\n' "${folder%/}" "$(basename "$at")"
}

# refuse_network <source>: stop at //server/share, also when a link leads there. semgrep reads
# nothing there, and a run can hang. Call it before anything touches the path, because looking up
# the server can hang too. Elsewhere than on Windows, two slashes mean the same as one.
refuse_network() {
  command -v cygpath >/dev/null 2>&1 || return 0
  local at=${1//\\//}
  case "$at" in //*) : ;; *) at=$(full_source "$1") ;; esac   # a path that does not exist gives nothing
  case "$at" in //*)
    echo "$(basename "$0"): the source is on a network path, which the scanners do not read: copy the source to a local disk first, or, if that is not possible, try a mapped drive letter (not tested): $1" >&2
    exit 2 ;;
  esac
}

# The one form of an address that Censor takes or shows. It has no room for a login: no "@", no blank,
# no quote, no backslash. Anything else is refused, or not shown. Nothing tries to repair it.
ADDRESS='https?://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]+)?(/[]A-Za-z0-9._~!$&()*+,;=:%/[-]*)?'

# check_target <address>: stop, without repeating the address, if it does not have that form
check_target() {
  local LC_ALL=C
  [[ $1 =~ ^$ADDRESS$ ]] && return
  echo "$(basename "$0"): this address cannot be used (it is not shown, because it may hold a secret). Give http:// or https://, a host, a port if needed and a path: no login, no query, no blanks or quotes." >&2
  exit 2
}

# shown_address <address from a server>: without its query and what follows a ";", a relative one as its path
shown_address() {
  local LC_ALL=C at=${1%%[?#;]*} left="" form='[[:alnum:]._~%-]*(/[[:alnum:]._~!$&()*+,;=:%-]+)*/?'
  case "$1" in "$at") : ;; "$at;"*) left=" (parameters left out)" ;; *) left=" (query left out)" ;; esac
  if [[ $1 != *@* ]] && [[ $at =~ ^($ADDRESS|$form)$ ]]; then printf '%s%s' "$at" "$left"
  else printf '(an address that is not shown)'; fi
}

# shown_header <value>: a header with each address in it shown like that
shown_header() {
  local words word end out=""
  read -r -a words <<< "$1"
  for word in ${words[@]+"${words[@]}"}; do
    end=""; case "$word" in *[,\;]) end=${word: -1}; word=${word%?} ;; esac
    case "$word" in *[/?#@\\]*) word=$(shown_address "$word") ;; esac
    out="$out${out:+ }$word$end"
  done
  printf '%s' "$out"
}

# add_exclude <folder>: a package folder to leave out. scan_results.py reads the list from the environment.
add_exclude() { CENSOR_EXCLUDE="${CENSOR_EXCLUDE:+$CENSOR_EXCLUDE
}$1"; export CENSOR_EXCLUDE; }
# check_exclude <source>: stop if the list holds anything else than package folders of the source
check_exclude() {
  [ -n "${CENSOR_EXCLUDE:-}" ] && [ -n "$PY" ] || return 0
  "$PY" -I "$SCRIPT_DIR/scan_results.py" check-exclude --source "$1" || exit 2
}

# refuse_link <file>: stop rather than write through a link
refuse_link() {
  if [ -L "$1" ]; then
    echo "$(basename "$0"): the output file is a link; refusing to write through it: $1" >&2; exit 2
  fi
}

# is_below <folder> <root>: is the existing folder the root, or inside it?
is_below() {
  local folder root
  folder=$(cd "$1" 2>/dev/null && pwd -P) || return 1
  root=$(cd "$2" 2>/dev/null && pwd -P) || return 1
  # In lower case, because Windows and Mac folders may be given in either.
  folder=$(printf '%s/' "$folder" | tr '[:upper:]' '[:lower:]')
  root=$(printf '%s/' "${root%/}" | tr '[:upper:]' '[:lower:]')
  case "$folder" in "$root"*) return 0 ;; *) return 1 ;; esac
}

# link_below <path> <root>: sets LINK to a link on the way to path that lies inside root.
# The owner of an audited project decides where such a link leads. Links elsewhere are the
# machine's own, such as /tmp on a Mac.
link_below() {
  local at next
  at=$(abs_path "$1"); LINK=""
  while :; do
    while [ "${at%/}" != "$at" ] && [ "$at" != / ]; do at="${at%/}"; done
    if [ -L "$at" ] && is_below "$(dirname "$at")" "$2"; then LINK=$at; return 0; fi
    next=$(dirname "$at")
    [ "$next" = "$at" ] && return 1
    at=$next
  done
}

# plain: print text that can hold names or code of the audited project, line by line. Behind
# "| " no line can pass for a command of a build server, and nothing can steer the terminal.
plain() { LC_ALL=C tr -d '\000-\010\013-\037\177' | LC_ALL=C sed 's/##/# #/g; s/##/# #/g; s/^/  | /'; }
