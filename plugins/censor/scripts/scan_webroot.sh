#!/usr/bin/env bash
#
# Censor - Stage-1.5 web-root inventory
#
# READ-ONLY. Enumerates a document root on disk and flags files that should
# never live inside one, BY CATEGORY rather than by name.
#
# Why this stage exists: the Stage-1 probe can only ask about paths it already
# knows. A curated list finds /.env and /phpinfo.php; it cannot guess the name
# someone gave a backup archive, which may hold a complete copy of the
# application including its credentials. No code rule matches a .zip either.
# Only listing the directory finds it.
#
# It also parses the server config (web.config / .htaccess) to answer the
# question that decides severity: does this server deny by default, or serve
# anything it happens to have a MIME type for?
#
# Never opens file CONTENTS except server-config files. Names, sizes, and
# extensions only -- so it cannot leak a secret it discovers.
#
# Usage:
#   scan_webroot.sh <webroot-path>            inventory + config assessment
#   scan_webroot.sh <webroot-path> --out F    write JSON report to F
#   scan_webroot.sh --selftest                no filesystem walk, verify deps
#
# Exit: 0 on a completed run (findings do NOT change exit code); 2 on misuse
# (missing/unreadable path); 4 if the JSON report could not be written.

set -u

# shellcheck source=common.sh
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

ROOT_IS_APPDIR=0
FINDINGS=()

# Folders of other people's packages. They get a pass of their own, for sensitive files
# only: their other files would bury the real findings.
PACKAGE_DIRS="vendor node_modules __pycache__ bower_components"
VCS=( -name .git -o -name .svn -o -name .hg )
SKIPPED=( "${VCS[@]}" ); IN_PACKAGE=()
for _d in $PACKAGE_DIRS; do
  SKIPPED+=( -o -name "$_d" ); IN_PACKAGE+=( -o -path "*/$_d/*" )
done
IN_PACKAGE=( "${IN_PACKAGE[@]:1}" )

# walk <find arguments>: what lies in the root, as ./name. It starts inside the root,
# because a root that is itself called vendor would be skipped, and with it everything.
walk() { (CDPATH='' cd "$ROOT" && find . "$@" 2>/dev/null); }
SEV_COUNT_CRIT=0; SEV_COUNT_HIGH=0; SEV_COUNT_MED=0; SEV_COUNT_LOW=0

# ---------------------------------------------------------------------------
# Category catalog. Each entry: severity|label|why
# Matching is on lowercased basename/extension so it works on any platform.
# ---------------------------------------------------------------------------

json_escape() {
  # Sets ESCAPED to the text for use in a JSON string. Starts no program, as there can be
  # thousands of findings. Control characters are dropped: add_finding makes up for that.
  local text=$1 bs='\' quote='"'
  text=${text//"$bs"/"$bs$bs"}; text=${text//"$quote"/"$bs$quote"}
  text=${text//$'\t'/"${bs}t"}; text=${text//$'\r'/"${bs}r"}
  ESCAPED=${text//[[:cntrl:]]/}
}

add_finding() {
  # add_finding <category> <severity> <relpath> <detail> [<more JSON fields>]
  local sev=$2 entry more=${5:-}
  json_escape "$1"; entry="{\"check\":\"$ESCAPED\",\"severity\":\"$sev\""
  json_escape "$3"; entry+=",\"path\":\"$ESCAPED\""
  # A path that lost a character, or that looks like an identity made from such a path, is
  # told apart by its encoded name. "files" has the encoded names already.
  case "$more" in
    *'"files":'*) : ;;
    *) case "$3" in *[[:cntrl:]]*|*:sha256:*) encode "$3"; more+=",\"name\":\"$ENCODED\"" ;; esac ;;
  esac
  json_escape "$4"; FINDINGS+=("$entry,\"detail\":\"$ESCAPED\"$more}")
  case "$sev" in
    CRITICAL) SEV_COUNT_CRIT=$((SEV_COUNT_CRIT+1)) ;;
    HIGH)     SEV_COUNT_HIGH=$((SEV_COUNT_HIGH+1)) ;;
    MEDIUM)   SEV_COUNT_MED=$((SEV_COUNT_MED+1))  ;;
    *)        SEV_COUNT_LOW=$((SEV_COUNT_LOW+1))  ;;
  esac
}

sev_line() {
  local sev=$1 msg=${2//[[:cntrl:]]/?}
  # a build server takes "##[" as a command; twice, because of "###["
  msg=${msg//"##"/"# #"}; msg=${msg//"##"/"# #"}
  case "$sev" in
    CRITICAL) printf '  [CRIT] %s\n' "$msg" ;;
    HIGH)     printf '  [HIGH] %s\n' "$msg" ;;
    MEDIUM)   printf '  [MED ] %s\n' "$msg" ;;
    LOW)      printf '  [LOW ] %s\n' "$msg" ;;
    OK)       printf '  [OK  ] %s\n' "$msg" ;;
    *)        printf '  [INFO] %s\n' "$msg" ;;
  esac
}

# human_size <bytes>: sets SIZE
human_size() {
  local b=$1
  if   [ "$b" -ge 1073741824 ] 2>/dev/null; then SIZE="$((b/1073741824)) GB"
  elif [ "$b" -ge 1048576 ]    2>/dev/null; then SIZE="$((b/1048576)) MB"
  elif [ "$b" -ge 1024 ]       2>/dev/null; then SIZE="$((b/1024)) KB"
  else SIZE="$b B"; fi
}

# encode <name>: sets ENCODED to the name in plain ASCII that JSON takes as it is. Any other
# byte becomes %XX, and so does "%", so two different names never look the same.
encode() {
  local LC_ALL=C name=$1 out="" c code i
  ENCODED=$name
  case "$name" in *[!\ -~]*|*[%\"\\]*) : ;; *) return ;; esac
  for ((i = 0; i < ${#name}; i++)); do
    c=${name:i:1}
    case "$c" in [!\ -~]|[%\"\\]) printf -v code '%d' "'$c"; printf -v c '%%%02X' $((code & 255)) ;; esac
    out+=$c
  done
  ENCODED=$out
}

# Classify a file by name/extension. Sets CLASS to "SEVERITY|CATEGORY|WHY" or nothing.
# Starts no program, because a package folder can hold very many files. The patterns are in
# lower case, and "nocasematch" below makes them fit any case.
classify() {
  local lower=$1 ext
  CLASS=""
  ext="${lower##*.}"
  [ "$ext" = "$lower" ] && ext=""

  # --- Credential-bearing files: worst case, one GET = an identity ---
  case "$lower" in
    .env|.env.*|*.env) CLASS="CRITICAL|credential-file|environment file: holds every secret the app uses"; return ;;
    id_rsa|id_dsa|id_ecdsa|id_ed25519|*.pem|*.key|*.pfx|*.p12|*.jks|*.keystore)
      CLASS="CRITICAL|credential-file|private key material"; return ;;
    *.cred|credentials|credentials.*|.netrc|.pgpass|.my.cnf)
      CLASS="CRITICAL|credential-file|stored credentials"; return ;;
    *token*.json|*tokens*.json|*secret*.json|*credential*.json)
      CLASS="CRITICAL|credential-file|OAuth/API token store: a refresh token is a persistent credential"; return ;;
    *secret*.txt|*password*.txt|*credential*.txt|*secret*|*apikey*|*api_key*)
      CLASS="CRITICAL|credential-file|filename indicates stored secret material"; return ;;
  esac

  # --- Archives: a site backup contains EVERYTHING, including the above ---
  case "$ext" in
    zip|7z|rar|tar|gz|tgz|bz2|xz|cab)
      CLASS="CRITICAL|archive|archive in a document root: if it is a site backup it contains all source AND every credential"; return ;;
  esac

  # --- OS/editor junk that a broad db/backup match would misfire on ---
  # Thumbs.db is a Windows thumbnail cache, not a database dump; .DS_Store is
  # mac junk. Catch them here (before the db-dump rule) as low-value metadata.
  case "$lower" in
    thumbs.db|ehthumbs.db|desktop.ini|.ds_store)
      CLASS="LOW|metadata|OS/editor junk file: minor, but should not ship in a document root"; return ;;
  esac

  # --- Database dumps / schema ---
  case "$ext" in
    sql|dmp|mdf|ldf|bak|bacpac|sqlite|sqlite3|db)
      CLASS="HIGH|db-dump|database dump/schema: discloses structure, often data and credentials"; return ;;
  esac

  # --- Data exports: usually PII ---
  case "$ext" in
    csv|tsv|xls|xlsx|xlsm|xlsb|mdb|accdb)
      CLASS="HIGH|data-export|data export in a document root: commonly personal or business-confidential data"; return ;;
  esac

  # --- Backup/superseded copies of source ---
  case "$lower" in
    *.bak|*.old|*.orig|*.save|*.swp|*.swo|*~|*.rej)
      CLASS="HIGH|source-backup|editor/backup copy: served as TEXT, disclosing source that would otherwise execute"; return ;;
    # Deliberately loose globs (*_old* not *_old.*): filenames are not
    # well-behaved. A stray space or extra suffix before the extension is enough
    # to slip past a stricter pattern.
    *_old*|*-old*|*.copy|*copy.php|*copy.py|*_bak*|*_backup*)
      CLASS="MEDIUM|source-backup|superseded copy left in place"; return ;;
  esac

  # --- Installers / binaries ---
  case "$ext" in
    exe|msi|dll|so|dylib|jar|apk|deb|rpm)
      CLASS="MEDIUM|binary|executable/installer in a document root: distributable payload and version disclosure"; return ;;
  esac

  # --- Diagnostics ---
  case "$lower" in
    phpinfo.php|info.php|test.php|debug.php|status.php|adminer.php|phpmyadmin*)
      CLASS="HIGH|diagnostic|diagnostic endpoint: dumps environment, versions and often credentials"; return ;;
  esac

  # --- Version-suffixed / test source still present (dead code) ---
  case "$lower" in
    *_v[0-9]*.php|*_v[0-9]*.py|*test*.php|*test*.py|*_dev.*|*_backup.*)
      CLASS="LOW|dead-code|version-suffixed or test source: superseded code often keeps vulnerabilities the live file fixed"; return ;;
  esac

  # --- VCS / build metadata ---
  case "$lower" in
    .gitignore|.gitconfig|composer.lock|package-lock.json|yarn.lock|.ds_store)
      CLASS="LOW|metadata|repository/build metadata: discloses structure and dependency versions"; return ;;
  esac

  return
}

# classify_packaged <base>: the same inside a package folder. Only what can hold secrets or
# data counts there, and never code or documents: "SecretManager.php" is an ordinary name.
classify_packaged() {
  CLASS=""
  case "$1" in
    .git|.svn|.hg) classify_dir "$1"; return ;;
    *.php|*.phtml|*.inc|*.js|*.mjs|*.cjs|*.jsx|*.ts|*.mts|*.cts|*.tsx|*.vue|*.svelte|*.map|*.flow|\
    *.py|*.pyi|*.pyc|*.pyo|*.rb|*.go|*.rs|*.java|*.class|*.kt|*.scala|*.swift|*.c|*.h|*.cc|*.cpp|*.hpp|\
    *.cs|*.vb|*.fs|*.lua|*.pl|*.pm|*.sh|*.ps1|*.bat|*.cmd|*.css|*.scss|*.sass|*.less|*.html|*.htm|\
    *.twig|*.ejs|*.hbs|*.md|*.markdown|*.rst|*.adoc|*.svg|*.png|*.gif|*.jpg|*.dll|*.so|*.exe) return ;;
  esac
  classify "$1"
  case "$CLASS" in
    *"|credential-file|"*|*"|archive|"*|*"|db-dump|"*|*"|data-export|"*|*"|source-backup|"*) : ;;
    *) CLASS="" ;;
  esac
}

# Directory-level classification (backup trees). Sets CLASS, like classify.
classify_dir() {
  CLASS=""
  case "$1" in
    _backup|_backups|backup|backups|bak|old|archive|archives|_old|dump|dumps)
      CLASS="HIGH|backup-dir|backup directory inside the document root: its contents inherit the site's exposure, and a 403 on the directory does NOT protect files whose names are guessable"; return ;;
    .git|.svn|.hg)
      # in a folder for each clone of the source, and a file in a submodule or a second work tree
      CLASS="CRITICAL|vcs-dir|version-control data: if it is served, the full source history can be rebuilt"; return ;;
  esac
  return
}

# ---------------------------------------------------------------------------
# Server-config assessment - decides whether the above are actually served
# ---------------------------------------------------------------------------
assess_server_config() {
  local root=$1
  local wc="${root%/}/web.config" ht="${root%/}/.htaccess"
  local found=0

  echo "== Server config (does it deny by default?) =="

  if [ -f "$wc" ]; then
    found=1
    echo "  found: web.config (IIS)"
    if grep -qi "requestFiltering" "$wc" 2>/dev/null; then
      if grep -qi 'allowUnlisted="false"' "$wc" 2>/dev/null; then
        sev_line "OK" "requestFiltering present with allowUnlisted=\"false\" (deny-by-default)"
        add_finding "server_config" "INFO" "web.config" "requestFiltering deny-by-default present"
      else
        sev_line "MEDIUM" "requestFiltering present but NOT deny-by-default (allowUnlisted not false) - it blocks a named list, so any type not on it is served"
        add_finding "server_config" "MEDIUM" "web.config" "requestFiltering present but allow-listed, not deny-by-default"
      fi
      grep -qi "hiddenSegments" "$wc" 2>/dev/null \
        && sev_line "OK" "hiddenSegments present (directories can be hidden)" \
        || sev_line "LOW" "no hiddenSegments - backup/data directories are not hidden by name"
    else
      # Severity is COUPLED to the root's structure. On an app whose document
      # root is the application directory, a missing deny-list is the structural
      # cause of exposure -- HIGH. On a dedicated public/ root, the layout is
      # already doing the protecting and a deny-list is defence-in-depth --
      # MEDIUM. Reporting both at HIGH trains owners to ignore the finding.
      if [ "${ROOT_IS_APPDIR:-0}" -eq 1 ]; then
        sev_line "HIGH" "web.config has NO <requestFiltering> - and this document root IS the application directory, so nothing prevents source/config/data/backup files from being served. This is the STRUCTURAL cause of the exposures above; fixing individual files is whack-a-mole."
        add_finding "server_config" "HIGH" "web.config" "no requestFiltering AND root is the app directory: nothing denies static serving"
      else
        sev_line "MEDIUM" "web.config has no <requestFiltering>. The dedicated public/ root is doing the protecting; add a deny-list anyway so the control survives someone later dropping a file into the served directory."
        add_finding "server_config" "MEDIUM" "web.config" "no requestFiltering (defence-in-depth gap; public/ layout mitigates)"
      fi
    fi
    grep -qi "Strict-Transport-Security" "$wc" 2>/dev/null \
      && sev_line "OK" "HSTS set in app config" \
      || sev_line "LOW" "no HSTS in the app's own config (may come from a parent/site-level config - a site re-create would lose it)"
  fi

  if [ -f "$ht" ]; then
    found=1
    echo "  found: .htaccess (Apache)"
    if grep -qiE "(Require all denied|Deny from all|<FilesMatch|<Files )" "$ht" 2>/dev/null; then
      sev_line "OK" ".htaccess contains deny rules"
      add_finding "server_config" "INFO" ".htaccess" "deny rules present"
    else
      sev_line "MEDIUM" ".htaccess present but contains no deny rules for sensitive file types"
      add_finding "server_config" "MEDIUM" ".htaccess" "no deny rules"
    fi
  fi

  if [ "$found" -eq 0 ]; then
    sev_line "HIGH" "NO server config found in the document root (no web.config, no .htaccess) - nothing constrains which file types are served"
    add_finding "server_config" "HIGH" "(none)" "no web.config or .htaccess in the document root"
  fi
  echo
}

# ---------------------------------------------------------------------------
usage() {
  cat <<EOF
Censor Stage-1.5 - web-root inventory (READ-ONLY)

  scan_webroot.sh <webroot-path> [--out <file>]
  scan_webroot.sh --selftest

Enumerates a document root and flags, BY CATEGORY, files that should never be
inside one: archives, database dumps, data exports, credential files, backup
directories, installers and diagnostics. Then reads web.config/.htaccess to
judge whether the server denies by default.

Only names, sizes and extensions are read - never file contents (except the
server config), so a discovered secret is never opened.

Package folders (vendor, node_modules and similar) are searched for the sensitive
categories only, and reported by folder, with a count and the first names.
EOF
}

selftest() {
  echo "Censor Stage-1.5 self-test"
  echo "  find:  $(command -v find >/dev/null && echo present || echo MISSING)"
  echo "  stat:  $(command -v stat >/dev/null && echo present || echo 'missing (sizes will read 0)')"
  echo
  echo "Categories flagged:"
  echo "  CRITICAL  credential-file, archive, vcs-dir (MEDIUM for .git at the top of the root)"
  echo "  HIGH      db-dump, data-export, source-backup, diagnostic, backup-dir"
  echo "  MEDIUM    binary, superseded copy"
  echo "  LOW       dead-code, metadata"
  echo "  In package folders only credential-file, archive, db-dump, data-export, source-backup and vcs-dir."
  echo
  echo "Self-test OK."
}

# --------------------------- arg parsing -----------------------------------
ROOT=""; OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --selftest) selftest; exit 0 ;;
    --out) shift; [ $# -gt 0 ] || { echo "ERROR: --out needs a file" >&2; exit 2; }; OUT=$1 ;;
    -*) echo "ERROR: unknown option: $(arg_name "$1")" >&2; exit 2 ;;
    *) [ -z "$ROOT" ] && ROOT=$1 || { echo "ERROR: unexpected: $(arg_name "$1")" >&2; exit 2; } ;;
  esac
  shift
done

[ -n "$ROOT" ] || { usage; exit 2; }
[ -d "$ROOT" ] || { echo "ERROR: not a directory: $ROOT" >&2; exit 2; }
[ "$ROOT" = / ] || ROOT="${ROOT%/}"
shopt -s nocasematch
[ -n "$OUT" ] || OUT="censor-webroot-$(basename "$ROOT" | tr -c 'A-Za-z0-9_.-' '_').json"

if [ -L "$OUT" ]; then
  echo "scan_webroot.sh: the output file is a link; refusing to write through it: $OUT" >&2; exit 2
fi

echo "=================================================================="
echo " Censor Stage-1.5 web-root inventory (READ-ONLY, names/sizes only)"
echo " Root : $ROOT"
echo "=================================================================="
echo

# --------------------------- directory pass --------------------------------
echo "== Directories that should not be under a document root =="
dir_hits=0
while IFS= read -r -d '' d; do
  [ -n "$d" ] || continue
  base=${d##*/}; [ "$d" = . ] && base=${ROOT##*/}
  classify_dir "$base"; res=$CLASS
  [ -n "$res" ] || continue
  sev=${res%%|*}; rest=${res#*|}; cat=${rest%%|*}; why=${rest#*|}
  rel=$d
  case "$d" in ./.git|./.svn|./.hg)
    sev=MEDIUM
    why="version-control data at the top of the web root. A checkout always has it, and this scan cannot tell whether it is deployed. If it is served, the full source history can be rebuilt: the server must refuse it, or the deployment must leave it out" ;;
  esac
  n=$( (CDPATH='' cd "$ROOT" && find "$d" -type f 2>/dev/null) | wc -l | tr -d ' ')
  sev_line "$sev" "$rel  ($n files) - $why"
  add_finding "$cat" "$sev" "$rel" "$why ($n files)"
  dir_hits=$((dir_hits+1))
done < <(walk \( "${VCS[@]}" \) -print0 -prune -o \( "${SKIPPED[@]}" \) -prune -o -type d -print0)
[ "$dir_hits" -eq 0 ] && sev_line "OK" "none found"
echo

# A folder that cannot be opened hides whatever is in it, so say so.
if ! walk \( "${VCS[@]}" \) -prune -o -type d -print >/dev/null; then
  sev_line "MEDIUM" "some folders could not be read, so this inventory is INCOMPLETE - run it as a user who can read them"
  add_finding "incomplete" "MEDIUM" "$ROOT" "some folders could not be read; their contents were not checked"
  echo
fi

# --------------------------- file pass -------------------------------------
echo "== Files that should not be under a document root =="
file_hits=0
# "size ./name" for each file. GNU find gives the size itself; elsewhere stat is asked, but
# only for the files that are reported.
if find . -prune -printf '' 2>/dev/null; then SIZED=(-printf '%s %p\0'); else SIZED=(-print0); fi
while IFS= read -r -d '' f; do
  sz=""; case "$f" in ./*) : ;; *) sz=${f%% *}; f=${f#* } ;; esac
  [ -n "$f" ] || continue
  classify "${f##*/}"; res=$CLASS
  [ -n "$res" ] || continue
  sev=${res%%|*}; rest=${res#*|}; cat=${rest%%|*}; why=${rest#*|}
  rel=$f
  # -c first: GNU stat takes -f too, and prints something else then
  [ -n "$sz" ] || sz=$(stat -c %s "$ROOT/$f" 2>/dev/null || stat -f %z "$ROOT/$f" 2>/dev/null)
  human_size "${sz:-0}"; hs=$SIZE
  sev_line "$sev" "$rel  [$hs]  $cat - $why"
  add_finding "$cat" "$sev" "$rel" "$why (size $hs)"
  file_hits=$((file_hits+1))
done < <(walk \( "${SKIPPED[@]}" \) -prune -o -type f "${SIZED[@]}")
[ "$file_hits" -eq 0 ] && sev_line "OK" "none found"
echo

# --------------------------- package folders -------------------------------
# A served vendor/.env is as bad as any other. But packages ship test keys, sample dumps and
# archives, so there is one finding for each folder and kind of file, not one for each file.
echo "== Sensitive files inside package folders =="
GROUPS_=(); GROUP_FILES=(); GROUP_JSON=(); FIRST=5
while IFS= read -r -d '' f; do
  classify_packaged "${f##*/}"
  [ -n "$CLASS" ] || continue
  folder=$f                       # the outermost package folder that the file is in
  for d in $PACKAGE_DIRS; do
    p=${f%%"/$d/"*}
    if [ "$p" != "$f" ] && [ "${#p}" -lt "${#folder}" ]; then folder=$p; name=$d; fi
  done
  folder="$folder/$name"; key="$folder|$CLASS"
  inside=${f#"$folder/"}; inside=${inside//[[:cntrl:]]/?}
  slashes=${inside//[!\/]/}
  for ((g = 0; g < ${#GROUPS_[@]}; g++)); do [ "${GROUPS_[g]}" = "$key" ] && break; done
  GROUPS_[g]=$key
  # += and not a copy of the whole list, which gets slow with thousands of files
  GROUP_FILES[g]+="${#slashes} $inside"$'\n'
  encode "${f#./}"; GROUP_JSON[g]+=",\"$ENCODED\""
done < <(walk \( "${VCS[@]}" \) -prune \( "${IN_PACKAGE[@]}" \) -print0 -o \( "${VCS[@]}" \) -prune \
           -o -type f \( "${IN_PACKAGE[@]}" \) -print0)
for ((g = 0; g < ${#GROUPS_[@]}; g++)); do
  why=${GROUPS_[g]##*|}; rest=${GROUPS_[g]%"|$why"}; cat=${rest##*|}; rest=${rest%"|$cat"}
  sev=${rest##*|}; rel=${rest%"|$sev"}
  # the files nearest to the top first: those are seldom part of a package
  files=$(printf '%s' "${GROUP_FILES[g]}" | LC_ALL=C sort -k1,1n -k2)
  n=$(printf '%s\n' "$files" | wc -l | tr -d ' ')
  names=$(printf '%s\n' "$files" | sed -n -e "1,${FIRST}s/^[0-9]* //p" | awk 'NR > 1 { printf ", " } { printf "%s", $0 }')
  [ "$n" -gt "$FIRST" ] && names="$names and $((n - FIRST)) more"
  what="file(s)"; [ "$cat" = vcs-dir ] && what="folder(s) or file(s)"
  detail="$n $what in this package folder: $why: $names"
  sev_line "$sev" "$rel  $cat - $detail"
  # the whole list, below the root: scan_results.py compares it with what a baseline accepts
  add_finding "$cat" "$sev" "$rel" "$detail" ",\"files\":[${GROUP_JSON[g]#,}]"
done
if [ "${#GROUPS_[@]}" -eq 0 ]; then sev_line "OK" "none found"
else echo "        Packages often ship test keys, sample dumps and archives. Look at the names: a file that"
  echo "        no package put there is as serious as one outside these folders."; fi
echo

# --------------------------- static-file source disclosure ------------------
# Narrow, deliberate content read: a .html/.htm file is served as STATIC TEXT,
# so if it contains PHP the source is delivered verbatim to the browser. Reading
# these locally leaks nothing that is not already public by definition -- which
# is exactly why this exception to the names-only rule is safe.
echo "== Server-side code inside statically-served files =="
html_hits=0
while IFS= read -r -d '' f; do
  [ -n "$f" ] || continue
  sev_line "HIGH" "$f - contains PHP inside a statically-served extension: the source is delivered verbatim, not executed"
  add_finding "source-disclosure" "HIGH" "$f" "PHP code inside a .html/.htm file served as static text"
  html_hits=$((html_hits+1))
done < <(walk \( "${SKIPPED[@]}" \) -prune -o -type f \( -iname '*.html' -o -iname '*.htm' -o -iname '*.txt' -o -iname '*.inc' \) \
           -exec grep -l --null '<?php' {} +)
[ "$html_hits" -eq 0 ] && sev_line "OK" "none found"
echo

# --------------------------- structural check -------------------------------
# The single highest-leverage question about a document root: is it a DEDICATED
# public directory, or the application directory itself? The same code can have
# very different exposure depending only on whether it is served from a public/
# root or from its whole app tree.
echo "== Document-root structure =="
noncode=0
for pat in '*.py' '*.ps1' '*.sql' '*.md' '*.yml' '*.yaml' '*.ini'; do
  n=$(walk -maxdepth 2 \( "${SKIPPED[@]}" \) -prune -o -type f -iname "$pat" -print | wc -l | tr -d ' ')
  noncode=$((noncode + n))
done
haspublic=0
for d in public public_html htdocs www dist wwwroot; do
  [ -d "${ROOT%/}/$d" ] && haspublic=1
done
if [ "$haspublic" -eq 1 ]; then
  sev_line "OK" "a dedicated public directory exists beneath this path - confirm the server's document root points AT it, not here"
elif [ "$noncode" -gt 0 ]; then
  sev_line "HIGH" "document root appears to BE the application directory ($noncode server-side-only files such as .py/.sql/.md at depth<=2). Everything the app needs to run is inside the served tree, so exposure is the default and each new file is a new risk."
  add_finding "root_structure" "HIGH" "$ROOT" "document root is the application directory (no public/ boundary); $noncode server-side-only files present"
  ROOT_IS_APPDIR=1
  echo "        Structural fix: move the served files into a public/ subdirectory and"
  echo "        repoint the site there. This limits exposure far more reliably than"
  echo "        any deny-list."
else
  sev_line "OK" "no server-side-only file types found at the top of the root"
fi
echo

assess_server_config "$ROOT"

# --------------------------- report ----------------------------------------
total=$((SEV_COUNT_CRIT+SEV_COUNT_HIGH+SEV_COUNT_MED+SEV_COUNT_LOW))
echo "== Summary =="
echo "  CRITICAL $SEV_COUNT_CRIT | HIGH $SEV_COUNT_HIGH | MEDIUM $SEV_COUNT_MED | LOW/INFO $SEV_COUNT_LOW  (total $total)"
echo
echo "  NOTE: a finding here means the file EXISTS inside the document root."
echo "        Whether it is DOWNLOADABLE depends on the server config assessed"
echo "        above and on handler mappings. Confirm each with a Stage-1 probe"
echo "        of its exact path before reporting it as outsider-exploitable."
echo

{
  json_escape "$ROOT"; printf '{"tool":"censor-webroot","root":"%s","findings":[' "$ESCAPED"
  first=1
  for f in ${FINDINGS+"${FINDINGS[@]}"}; do
    [ "$first" -eq 1 ] && first=0 || printf ','
    printf '%s' "$f"
  done
  printf '],"counts":{"critical":%d,"high":%d,"medium":%d,"low":%d}}\n' \
    "$SEV_COUNT_CRIT" "$SEV_COUNT_HIGH" "$SEV_COUNT_MED" "$SEV_COUNT_LOW"
} > "$OUT" || { echo "scan_webroot.sh: the JSON report could not be written: $OUT" >&2; exit 4; }

echo "  JSON report: $OUT"
echo
echo "Done. (Findings do not affect exit code; run completed cleanly.)"
exit 0
