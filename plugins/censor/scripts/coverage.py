#!/usr/bin/env python3
"""Split an app's source between reviewers, then measure what they reviewed.

    python coverage.py plan --source <root> --out <coverage.json> [--batch-kb 60]
                            [--exclude <path>]... [--skip-docs] [--skip-tests]
    python coverage.py check --coverage <coverage.json> --reviews <dir> [--json <path>]
                             [--complete] [--hits <hits.json>]

"plan" puts every source file in exactly one batch or records why not:

    {"source", "listing": "git" | "walk", "batch_kb",
     "note" (only if needed: what could not be known, which nested projects are in),
     "options": {"exclude": [path], "skip_docs", "skip_tests"},
     "batches": [{"id", "files", "group": "app" | "tests" | "docs",
                  "priority": 1 entry point, 2 auth, 3 API, 4 database, 5 other}],
     "sha256": {file in a batch: hash of its content},
     "skipped": [{"file", "reason", "files" (some folders: a count, or "10000+")}]}

A folder of installed packages (node_modules, vendor and such) is skipped as "vendor", but the
files in it that git tracks are the project's to answer for: they are in the plan, after the
others. If git cannot say which these are and the folder holds code, the folder is a gap,
"package-unverified", until --exclude leaves it out.

The folders on disk are walked, never through a link. "listing" is "git" when the
.gitignore files were applied, and "walk" when nothing is treated as ignored.
A git project nested in the source is reviewed like any other folder; only its
.git is skipped.

The reasons are vendor, binary, minified, ignored, secret-name, too-large, link,
unreadable, unsafe-name, missing, vcs, excluded, docs and tests. A skipped name
ending in "/" is a whole folder. Batches never mix groups; app comes first.

"check" reads every *.json file in --reviews, each shaped

    {"batch", "round" (whole number, default 1), "dimensions": [...],
     "files": [{"file", "status": "reviewed" | "not-reviewed", "note"}]}

For each file only its highest round counts, and within it one "not-reviewed"
makes a gap. The source is listed again with the plan's options, so a file the
plan does not hold is a gap too, and so is one that is unreadable or unsafe-name. One
that is gone, or that is not what the plan saw, is a gap whatever the reviews say.
An ignored name is a gap, "ignored-unverified", when git may be tracking it: the
index cannot be used, or the name is in a nested project. It is never opened, as it
may hold secrets.
It prints the result, and --json writes it:

    {"total", "reviewed", "full",
     "groups": {"app" | "tests" | "docs": {"total", "reviewed"}},
     "options", "skipped": {reason: count}, "skipped_entries": [as in the plan],
     "gaps": [{"batch": id | "not-in-plan" | "not-openable",
               "files": [{"file", "why": "not-reviewed" | "not-mentioned"
                                         | "not-in-plan" | "unreadable"
                                         | "no-findings-file" | "dimensions-missing"
                                         | "changed-since-plan" | "missing-since-plan"
                                         | "unsafe-name"
                                         | "ignored-unverified"
                                         | "package-unverified"}]}],
     "jobs": [{"job", "why"}], "unanswered_hits": [as in hits.json, and "why"],
     "not_checked": [{"from": file name, "what"}],
     "conflicts": [file], "outside_batch": [{"file", "batch", "review"}],
     "unknown": [{"file", "review"}]}

With --complete the review's other files must be there too, or its work is lost
without a trace:
  - findings/<name> for every review file <name>, though its list may be empty. Without
    it the review's claims do not count (no-findings-file);
  - for every file, all the dimensions of references/dimensions.md, named as there, in
    the reviews of its latest round (dimensions-missing);
  - the access-control reviewer's findings/app-*.json (app-scan-* is the scanner's) and
    routes/app-*.md. What is missing is listed under "jobs".
A review or findings file may hold "not_checked": [text], which is passed on as it is.

--hits takes the file that scan_results.py hits wrote. Every hit in it must be answered
in the "hits" object of a review or findings file: "finding <id>", with the id of one that
exists, or "harmless: <why>". A scan that gave no result is listed under "jobs".

Exit status: plan 0 written, 2 failed or nothing to review. check 0 every file
reviewed, 1 gaps, missing jobs or unanswered hits, 2 bad input.

The audited source is untrusted. coverage_git.py keeps git away from its repository
settings. Files that hold secrets are never opened.
Python 3.9+, standard library only.
"""
import argparse
import bisect
import collections
import hashlib
import json
import os
import pathlib
import re
import signal
import stat
import sys
import tempfile
import time

# Python does not look beside the script when it is run with -I or loaded by a test.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.dont_write_bytecode = True  # leave nothing in the plugin's folder
from coverage_git import (  # noqa: E402
    NoGit, git_kind, is_git_folder, is_inside, is_link, is_pointer, key, open_project)

MAX_BYTES = 1024 * 1024
# A script or stylesheet bigger than this, with lines this long on average, is minified.
MINIFIED_MIN_BYTES = 5000
MINIFIED_LINE = 500
COUNT_CAP = 10000
LIST_CAP = 50
NESTED_CAP = 10
# Skipped, but still owed a review.
NOT_OPENABLE = ("unreadable", "unsafe-name")

# Never an app's own code.
ALWAYS_VENDOR = {"node_modules", "__pycache__", "bower_components", "site-packages"}
# Also ordinary words, so these need a package manager's sign (see is_vendor).
MAYBE_VENDOR = {"vendor", "venv", ".venv"}
VCS = {".git", ".hg", ".svn"}

SECRET_STEMS = {"secrets", "credentials"}
SECRET_DATA = {"json", "yml", "yaml", "ini", "toml", "xml", "env", "conf", "local",
               "config", "cfg", "properties", "txt", "csv", "psd1", "php", "py",
               "rb", "js", "ts", "ps1"}
SECRET_SUFFIXES = (".pem", ".key", ".pfx", ".p12", ".ppk", ".jks", ".keystore")
SECRET_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".htpasswd",
                ".pgpass", ".netrc", ".npmrc", "auth.json"}
BACKUP_ENDINGS = r"(\.(bak|old|orig|save|backup|disabled|swp|swo|swn)|~)+$"
EXAMPLE_WORDS = {"example", "sample", "dist", "template"}

# A NUL byte does not make these binary: a server or build still runs them.
CODE_SUFFIXES = (
    ".php", ".php3", ".php4", ".php5", ".php7", ".php8", ".phps", ".pht", ".phtml",
    ".inc", ".asp", ".aspx", ".ascx", ".ashx", ".asmx", ".asax", ".master",
    ".cshtml", ".razor", ".cs", ".vb", ".java", ".kt", ".kts", ".scala", ".groovy",
    ".gradle", ".jsp", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".vue",
    ".svelte", ".py", ".rb", ".pl", ".lua", ".ex", ".exs", ".erl", ".clj", ".go",
    ".rs", ".swift", ".c", ".h", ".cpp", ".hpp", ".sh", ".ps1", ".psm1", ".bat",
    ".cmd", ".sql", ".html", ".htm", ".twig", ".json", ".xml", ".config", ".conf",
    ".ini", ".toml", ".properties", ".env", ".tf", ".yml", ".yaml", ".htaccess",
    "dockerfile", "makefile")

GROUPS = ("app", "tests", "docs")
PROSE_SUFFIXES = (".md", ".markdown", ".rst", ".txt", ".adoc")
DOC_FOLDERS = {"docs", "documentation"}
TEST_FOLDERS = {"tests", "test", "__tests__", "spec"}
TEST_NAME = re.compile(r"(?i:^test_.+\.\w+$|.[._-](test|spec)\.\w+$|^conftest\.py$)"
                       r"|[a-z0-9]Tests?\.(php|java|cs|kt|swift)$")
# These set up a server or a build, so they are "app" wherever they are.
CONFIG_NAMES = {
    "web.config", ".htaccess", ".user.ini", "php.ini", "dockerfile", "makefile",
    "cmakelists.txt", "robots.txt", "runtime.txt", "package.json", "composer.json",
    "appsettings.json", "pom.xml", "build.gradle", "go.mod", "gemfile",
    "procfile", "jenkinsfile", "vagrantfile", ".gitlab-ci.yml"}
CONFIG_NAME = re.compile(r"(requirements|constraints|appsettings|docker-compose)"
                         r"[^/]*\.(txt|json|ya?ml)$|.*\.(conf|dockerfile)$")

PRIORITY_WORDS = (
    (2, {"auth", "authn", "authz", "authentication", "authorization", "login",
         "logout", "signin", "session", "sessions", "password", "passwords",
         "permission", "permissions", "role", "roles", "acl", "oauth", "saml",
         "sso", "csrf", "token", "tokens", "guard", "guards", "middleware",
         "security", "admin"}),
    (3, {"api", "apis", "endpoint", "endpoints", "controller", "controllers",
         "handler", "handlers", "graphql", "webhook", "webhooks", "ajax",
         "upload", "uploads", "download", "downloads"}),
    (4, {"db", "database", "sql", "query", "queries", "model", "models", "dao",
         "repository", "repositories", "migration", "migrations", "schema"}),
)
ENTRY_STEMS = {"index", "app", "main", "server", "router", "routes", "web",
               "program", "startup", "bootstrap", "wsgi", "asgi", "global"}


class Bad(Exception):
    """A failure with a message that is safe to print."""


# listing "git" or "walk", note or None, sizes {file: bytes}, groups {file: group},
# skipped {name: reason}, counts {skipped folder: files},
# unverified {name that may be, or hold, a tracked file: why it is a gap},
# packaged {file that git tracks in a package folder: that folder}
Listing = collections.namedtuple(
    "Listing", "listing note sizes groups skipped counts unverified packaged")


def reaches(root, path):
    """True if path or a folder above it is the root itself, however spelled."""
    path = os.path.realpath(path)
    while True:
        try:
            if os.path.samefile(path, root):
                return True
        except OSError:
            pass
        parent = os.path.dirname(path)
        if parent == path:
            return False
        path = parent


def same_file(a, b):
    try:
        return os.path.samefile(a, b)
    except OSError:
        return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


def output_path(given, root, option):
    """The real path to write, refusing one that could damage what is audited."""
    out = os.path.realpath(given)
    if is_inside(root, out) or reaches(root, out):
        raise Bad(option + " must be outside the source")
    if os.path.islink(given) or (
            os.path.lexists(out) and not stat.S_ISREG(os.lstat(out).st_mode)):
        raise Bad(option + " exists and is not a regular file")
    return out


def swap_in(temp, path):
    """os.replace, tried again for about two seconds: on Windows a virus scanner can hold a new file."""
    for wait in (0.05, 0.1, 0.2, 0.5, 1):
        try:
            return os.replace(temp, path)
        except PermissionError:
            time.sleep(wait)
    return os.replace(temp, path)


def write_json(path, data):
    # Write beside the target and swap in, so an existing link at the target is
    # replaced rather than written through.
    handle, temp = tempfile.mkstemp(dir=os.path.dirname(path), suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.write("\n")
        swap_in(temp, path)
    finally:
        if os.path.exists(temp):
            os.remove(temp)


def sha256_of(path):
    """The hash of a file, or None if it cannot be read."""
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                digest.update(block)
    except (OSError, ValueError):
        return None
    return digest.hexdigest()


def read_json(path):
    with open(path, "rb") as fh:
        return json.loads(fh.read().decode("utf-8-sig"))


def shown(name):
    """A name that cannot break a line of output or steer the terminal or a build server.

    Build servers take "::" at the start of a line, and "##[" or "##vso[" anywhere, as a
    command.
    """
    if name.isprintable() and not name.lstrip().startswith("::") and "##" not in name:
        return name
    return json.dumps(name).replace("##", "#\\u0023")


# ---------------------------------------------------------------- listing

def is_safe_name(name):
    """True if a name from git stays inside the folder it is relative to."""
    parts = name.split("/")
    if "" in parts or ".." in parts:  # "" also covers a leading "/"
        return False
    if os.name != "nt":
        return True
    # A drive or stream, the other separator, or an ending that Windows drops,
    # so that another file would be opened.
    return ("\\" not in name and ":" not in name
            and all(part == part.rstrip(" .") for part in parts))


def is_vendor(root, rel):
    """True if the folder holds other people's packages."""
    parts = rel.split("/")
    name = parts[-1]
    if name in ALWAYS_VENDOR:
        return True
    if name not in MAYBE_VENDOR:
        return False
    if {"assets", "static"} & {p.lower() for p in parts[:-1]}:
        return True
    folder = os.path.join(root, rel)
    if name == "vendor":
        beside = os.path.dirname(folder)
        signs = [os.path.join(beside, n) for n in
                 ("composer.json", "composer.lock", "go.mod")]
        signs += [os.path.join(folder, n) for n in ("autoload.php", "modules.txt")]
    else:
        signs = [os.path.join(folder, "pyvenv.cfg")]
    return any(os.path.isfile(sign) for sign in signs)


def vcs_name(name):
    name = name.lower() if os.name == "nt" else name
    return name if name in VCS else None


def is_vcs(folder, name):
    """True if a .git, .hg or .svn folder really is one, not just named so."""
    def has(entry):
        return os.path.lexists(os.path.join(folder, entry))

    kind = vcs_name(name)
    if kind == ".git":
        return is_git_folder(folder)
    if kind == ".hg":
        return has("requires") or has("store")
    return kind == ".svn" and (has("wc.db") or has("entries"))


def excluded(name, excludes):
    name = key(name)
    return any(name == key(e) or name.startswith(key(e) + "/") for e in excludes)


def inside(names, folder):
    """Those of the sorted names that are below the folder."""
    start = bisect.bisect_left(names, folder + "/")
    return names[start:bisect.bisect_left(names, folder + "0")]  # "0" follows "/"


def walk(root, excludes, skipped, nested, ignored_by_rules, tracked):
    """Every file on disk to consider, recording what is not opened or entered.

    Fills skipped, and nested with the git projects below the source. tracked is a
    set of key()s. One level of folders at a time, so that git is asked once a level.
    """
    ordered = sorted(tracked)
    level = [""]
    while level:
        found = []
        for folder in level:
            try:
                with os.scandir(os.path.join(root, folder)) as entries:
                    entries = list(entries)
            except OSError:
                if not folder:
                    raise Bad("--source could not be listed") from None
                skipped[folder + "/"] = "unreadable"
                continue
            for entry in entries:
                name = folder + "/" + entry.name if folder else entry.name
                if excluded(name, excludes):
                    continue
                # Judged before any call that would open a different file instead.
                if not is_safe_name(name):
                    slash = "/" if entry.is_dir(follow_symlinks=False) else ""
                    skipped[name + slash] = "unsafe-name"
                    continue
                try:
                    found.append((name, entry, os.lstat(entry.path)))
                except OSError:
                    skipped[name] = "unreadable"
        ignored = ignored_by_rules([f[0] for f in found]) if ignored_by_rules else ()
        level = []
        for name, entry, info in found:
            link = is_link(info)
            if stat.S_ISDIR(info.st_mode) and not link:
                if vcs_name(entry.name) and is_vcs(entry.path, entry.name):
                    skipped[name + "/"] = "vcs"
                elif (name in ignored and key(name) not in tracked
                      and not inside(ordered, key(name))):
                    skipped[name + "/"] = "vendor" if is_vendor(root, name) else "ignored"
                elif is_vendor(root, name):
                    skipped[name + "/"] = "vendor"
                else:
                    level.append(name)
                    if git_kind(entry.path):
                        nested.append(name)
                continue
            # Windows says what a link points at without following it there.
            to_folder = link and (getattr(info, "st_file_attributes", 0) & 16
                                  if os.name == "nt" else os.path.isdir(entry.path))
            full = name + "/" if to_folder else name
            if name in ignored and key(name) not in tracked:
                secret = not to_folder and is_secret_name(name)
                skipped[full] = "secret-name" if secret else "ignored"
            elif to_folder:
                skipped[full] = "link"
            elif vcs_name(entry.name) == ".git" and is_pointer(entry.path):
                skipped[full] = "vcs"
            else:
                yield name


def count_files(root, rel, cap=COUNT_CAP):
    """How many files a folder holds, without following links; "<cap>+" if more."""
    total, pending = 0, [os.path.join(root, rel)]
    while pending:
        try:
            with os.scandir(pending.pop()) as found:
                for entry in found:
                    info = os.lstat(entry.path)
                    if stat.S_ISDIR(info.st_mode) and not is_link(info):
                        if entry.name != ".git":
                            pending.append(entry.path)
                    else:
                        total += 1
                        if total > cap:
                            return "%d+" % cap
        except OSError:
            pass
    return total


# ---------------------------------------------------------------- package folders

# files {package folder: the files in it that git tracks and that are there},
# unknown {package folder with code in it: why git cannot say},
# skipped {tracked file that cannot be used: reason}, counts {package folder: other files}
Packaged = collections.namedtuple("Packaged", "files unknown skipped counts")


def tracked_in(folder):
    """The names that the git project around this folder tracks, or a NoGit that says why not."""
    try:
        with open_project(folder) as project:
            return project.tracked() or NoGit("git tracks nothing here")
    except NoGit as exc:
        return exc
    except OSError:
        return NoGit("git could not be used")


def holds_code(root, folder, excludes):
    """Is there a file in this folder that somebody would have to review? It stops at the first."""
    for name in files_below(root, folder, excludes, {}):
        reason, _, script = classify(root, name)
        if reason in (None, "too-large", "minified") and group_of(name, script) != "docs":
            return True
    return False


def files_below(root, folder, excludes, skipped):
    """The files in one folder of the source, as walk() finds them, with their names below the
    source. What walk() skips is added to skipped."""
    found = {}
    inner = [e[len(folder) + 1:] for e in excludes if key(e).startswith(key(folder) + "/")]
    for name in walk(os.path.join(root, folder), inner, found, [], None, ()):
        yield folder + "/" + name
    skipped.update((folder + "/" + name, reason) for name, reason in found.items())


def package_files(root, folders, excludes=(), known=None):
    """What git says of the files in these package folders, each named with "/" at its end.

    A folder belongs to the nearest git project above it, inside the source. known may hold
    what tracked_in() says of the source itself. A repository within a package folder is an
    installed package, and only a submodule, which the project names, is its own.
    """
    projects, files, unknown, skipped, counts = {}, {}, {}, {}, {}
    for folder in sorted(folders):
        base = folder[:-1].rpartition("/")[0]
        while base and not git_kind(os.path.join(root, base)):
            base = base.rpartition("/")[0]
        if base not in projects:
            names = known if known is not None and not base else tracked_in(
                os.path.join(root, base) if base else root)
            if not isinstance(names, NoGit):
                names = [base + "/" + n if base else n for n in names]
                by_key = {key(n): n for n in names}
                names = by_key, sorted(by_key)
            projects[base] = names
        if isinstance(projects[base], NoGit):
            if holds_code(root, folder[:-1], excludes):
                unknown[folder] = str(projects[base])
            continue
        by_key, ordered = projects[base]
        present = []
        for name in (by_key[k] for k in inside(ordered, key(folder[:-1]))):
            path = os.path.join(root, name)
            if excluded(name, excludes):
                continue
            if not is_safe_name(name):
                skipped[name] = "unsafe-name"
            elif not os.path.lexists(path):
                skipped[name] = "missing"
            elif os.path.isdir(path) and not is_link(os.lstat(path)):  # a submodule
                present += files_below(root, name, excludes, skipped)
            else:
                present.append(name)
        if present:
            files[folder] = present
            total = count_files(root, folder, COUNT_CAP + len(present))
            counts[folder] = total if isinstance(total, str) else max(total - len(present), 0)
    return Packaged(files, unknown, skipped, counts)


def not_known(folders):
    """The sentence about package folders whose owner git cannot tell."""
    return ("%d package folder(s) hold code, and git cannot say whose it is (%s): %s%s. Look at "
            "them, or leave them out with --exclude" % (
                len(folders), "; ".join(sorted(set(folders.values()))),
                ", ".join(shown(n) for n in sorted(folders)[:NESTED_CAP]),
                ", ..." if len(folders) > NESTED_CAP else ""))


def per_folder(files):
    """The line about {package folder: its tracked files}."""
    return "%d file(s) that git tracks in package folders: %s" % (
        sum(map(len, files.values())),
        ", ".join("%s %d" % (shown(f), len(files[f])) for f in sorted(files)))


# ---------------------------------------------------------------- planning

def is_secret_name(name):
    lower = re.split(r"[/\\]", name)[-1].lower()
    parts = lower.lstrip(".").split(".")
    if EXAMPLE_WORDS & set(parts[1:]):
        return False
    if parts[0] in SECRET_STEMS:  # secrets.* and credentials.*, whatever follows
        return True
    plain = re.sub(BACKUP_ENDINGS, "", lower)
    if plain == ".env" or plain.startswith(".env.") or plain.endswith(".env"):
        return True
    if plain in SECRET_NAMES or plain.endswith(SECRET_SUFFIXES):
        return True
    if plain.startswith("client_secret") and plain.endswith(".json"):
        return True
    words = plain.lstrip(".").split(".")
    return bool(SECRET_STEMS & set(words[:-1])) and words[-1] in SECRET_DATA


def looks_utf16(data):
    """UTF-16 without a byte-order mark: NULs in every other byte, one side only."""
    half = min(len(data), 4096) // 2
    sides = [data[start:2 * half:2].count(0) for start in (0, 1)]
    return half > 0 and max(sides) > 0.3 * half and min(sides) < 0.05 * half


def classify(root, name):
    """(reason to skip or None, size, has "#!"). A secrets file is never opened."""
    if is_secret_name(name):
        return "secret-name", 0, False
    path = os.path.join(root, name)
    lower = name.rsplit("/", 1)[-1].lower()
    try:
        info = os.lstat(path)
        if is_link(info):
            return "link", 0, False
        if not stat.S_ISREG(info.st_mode):
            return "unreadable", 0, False
        if not is_inside(root, os.path.realpath(path)):
            return "unsafe-name", 0, False
        with open(path, "rb") as fh:
            data = fh.read(MAX_BYTES + 1)
    except OSError:
        return "unreadable", 0, False
    script = data.startswith(b"#!")
    text = (data.startswith((b"\xff\xfe", b"\xfe\xff")) or lower.endswith(CODE_SUFFIXES)
            or (script and "." not in lower.lstrip(".")) or looks_utf16(data))
    if b"\0" in data and not text:
        return "binary", 0, script
    if lower.endswith((".min.js", ".min.css", ".js.map", ".css.map")):
        return "minified", 0, script
    if info.st_size > MAX_BYTES:
        return "too-large", 0, script
    if (lower.endswith((".js", ".css", ".mjs", ".cjs")) and len(data) > MINIFIED_MIN_BYTES
            and len(data) / (data.count(b"\n") + 1) > MINIFIED_LINE):
        return "minified", 0, script
    return None, len(data), script


def group_of(name, script):
    """"app", "tests" or "docs"."""
    parts = name.split("/")
    base = parts[-1]
    lower = base.lower()
    folders = {p.lower() for p in parts[:-1]}
    if lower in CONFIG_NAMES or CONFIG_NAME.match(lower):
        return "app"
    if lower.endswith(PROSE_SUFFIXES):
        return "docs"
    if folders & TEST_FOLDERS or TEST_NAME.search(base):
        return "tests"
    if folders & DOC_FOLDERS and not (script or lower.endswith(CODE_SUFFIXES)):
        return "docs"
    return "app"


def priority(name, group):
    """Judged by path and file name only: 1 is the most urgent."""
    if group == "docs":
        return 5
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", spaced)
    words = set(re.split(r"[^a-z0-9]+", spaced.lower()))
    base = name.rsplit("/", 1)[-1].lower()
    if base.split(".")[0] in ENTRY_STEMS:
        return 1
    for level, wanted in PRIORITY_WORDS:
        if words & wanted:
            return level
    return 4 if base.endswith(".sql") else 5


def survey(root, options, ignored_by_rules=None, tracked=()):
    """Walk the source: ({file: size}, {file: group}, {skipped name: reason},
    [nested git project])."""
    sizes, groups, skipped, nested = {}, {}, {}, []
    sort_in(root, options, walk(root, options["exclude"], skipped, nested, ignored_by_rules,
                                tracked), sizes, groups, skipped)
    return sizes, groups, skipped, nested


def sort_in(root, options, names, sizes, groups, skipped):
    """Put each of the names in sizes and groups, or in skipped."""
    for name in names:
        reason, size, script = classify(root, name)
        group = None if reason else group_of(name, script)
        if group and options.get("skip_" + group):
            reason = group
        if reason:
            skipped[name] = reason
        else:
            sizes[name], groups[name] = size, group


def add_unmet(root, excludes, tracked, skipped):
    """Record the tracked files, {key: name}, that the walk could not have met."""
    ordered, passed = sorted(tracked), set()
    for name in skipped:
        if name.endswith("/"):
            passed.update(inside(ordered, key(name[:-1])))
    for folded, name in tracked.items():
        if not is_safe_name(name):
            skipped[name] = "unsafe-name"
        elif not (folded in passed or excluded(name, excludes)
                  or os.path.lexists(os.path.join(root, name))):
            skipped.setdefault(name, "missing")


def unverified_among(skipped, nested, tracked_known):
    """The ignored names that git may be tracking, for all that is known.

    The project's index does not say what a project nested in it tracks.
    """
    ignored = sorted(name for name, reason in skipped.items() if reason == "ignored")
    if not tracked_known:
        return set(ignored)
    return {name for folder in nested for name in inside(ignored, folder)}


def collect(root, options):
    """List the source, with git's help if it can be had."""
    excludes, listing, notes, tracked = options["exclude"], "git", [], {}
    tracked_known, listed = True, None
    try:
        with open_project(root) as project:
            try:
                tracked = {key(name): name for name in project.tracked()}
                listed = list(tracked.values()) or NoGit("git tracks nothing here")
            except NoGit as exc:
                tracked_known, listed = False, exc
                notes.append("%s, so tracked files are unknown" % exc)
            sizes, groups, skipped, nested = survey(root, options, project.ignored,
                                                    set(tracked))
    except (NoGit, OSError) as exc:
        why = str(exc) if isinstance(exc, NoGit) else "git could not be used"
        listing, listed, tracked = "walk", NoGit(why), {}
        notes.append(why + "; used a folder walk, so git's ignore rules were not applied")
        sizes, groups, skipped, nested = survey(root, options)

    if nested:
        more = ", ..." if len(nested) > NESTED_CAP else ""
        notes.append("%d nested git project(s) included: %s" % (
            len(nested), ", ".join(shown(n) for n in sorted(nested)[:NESTED_CAP]) + more))
    add_unmet(root, excludes, tracked, skipped)
    packages = package_files(root, [n for n, why in skipped.items() if why == "vendor"],
                             excludes, listed)
    skipped.update(packages.skipped)
    packaged = {name: folder for folder, names in packages.files.items() for name in names}
    sort_in(root, options, packaged, sizes, groups, skipped)
    for folder, count in packages.counts.items():
        if not count:
            del skipped[folder]
    for name in excludes:
        path = os.path.join(root, name)
        folder = os.path.isdir(path) and not os.path.islink(path)
        skipped[name + "/" if folder else name] = "excluded"
    counts = {name: packages.counts[name] if name in packages.counts else count_files(root, name)
              for name, reason in skipped.items()
              if name.endswith("/") and reason in ("vendor", "ignored", "excluded")}
    unverified = dict.fromkeys(unverified_among(skipped, nested, tracked_known),
                               "ignored-unverified")
    if unverified:
        notes.append("%d ignored name(s) may be tracked and count as gaps; look at them, "
                     "then use --exclude to clear them" % len(unverified))
    if packages.unknown:
        notes.append(not_known(packages.unknown))
        unverified.update(dict.fromkeys(packages.unknown, "package-unverified"))
    return Listing(listing, "; ".join(notes) or None, sizes, groups, skipped, counts,
                   unverified, packaged)


def skipped_entries(skipped, counts):
    entries = []
    for name in sorted(skipped):
        entry = {"file": name, "reason": skipped[name]}
        if name in counts:
            entry["files"] = counts[name]
        entries.append(entry)
    return entries


def print_skipped(entries):
    """Name everything left out: folders, then files by reason."""
    files = {}
    for entry in entries:
        if entry["file"].endswith("/"):
            count = ", %s file(s)" % entry["files"] if "files" in entry else ""
            print("  %s (%s%s)" % (shown(entry["file"]), entry["reason"], count))
        else:
            files.setdefault(entry["reason"], []).append(entry["file"])
    for reason, names in sorted(files.items()):
        secret = reason == "secret-name"
        print("  secret-name, not opened; a person should look at them:" if secret
              else "  %s:" % reason)
        limit = len(names) if secret else LIST_CAP
        for name in names[:limit]:
            print("    " + shown(name))
        if len(names) > limit:
            print("    and %d more" % (len(names) - limit))


def make_batches(sizes, groups, limit, packaged=()):
    order = sorted(sizes, key=lambda n: (GROUPS.index(groups[n]), n in packaged,
                                         priority(n, groups[n]), n.casefold(), n))
    batches, current, used = [], [], 0
    for name in order:
        if current and (used + sizes[name] > limit or groups[name] != groups[current[0]]
                        or (name in packaged) != (current[0] in packaged)):
            batches.append(current)
            current, used = [], 0
        current.append(name)
        used += sizes[name]
    if current:
        batches.append(current)
    return [{"id": "batch-%03d" % number, "files": files, "group": groups[files[0]],
             "priority": priority(files[0], groups[files[0]])}
            for number, files in enumerate(batches, 1)]


def exclude_names(root, given):
    """--exclude values as names relative to the source, each of which must exist."""
    names = set()
    for raw in given:
        name = raw.replace("\\", "/") if os.name == "nt" else raw
        while name.startswith("./"):
            name = name[2:]
        name = name.rstrip("/")
        path = os.path.join(root, name)
        if not (name and name != "." and is_safe_name(name) and os.path.lexists(path)
                and is_inside(root, os.path.realpath(path))):
            raise Bad("--exclude must name something inside --source: " + shown(raw))
        names.add(name)
    return sorted(names)


def plan(args):
    root = os.path.realpath(args.source)
    if not os.path.isdir(root):
        raise Bad("--source is not a directory")
    if args.batch_kb < 1:
        raise Bad("--batch-kb must be 1 or more")
    out = output_path(args.out, root, "--out")
    # Deleted first, so that an old plan cannot pass for a new one.
    if os.path.lexists(out):
        os.remove(out)
    options = {"exclude": exclude_names(root, args.exclude),
               "skip_docs": args.skip_docs, "skip_tests": args.skip_tests}

    found = collect(root, options)
    sizes, skipped = found.sizes, found.skipped
    if found.note:
        print("coverage: " + found.note, file=sys.stderr)
    if not sizes:
        raise Bad("nothing to review in --source (%d skipped)" % len(skipped))
    if set(sizes) & set(skipped):
        raise Bad("a file was both batched and skipped; no plan was written")
    batches = make_batches(sizes, found.groups, args.batch_kb * 1024, found.packaged)
    data = {"source": root, "listing": found.listing}
    if found.note:
        data["note"] = found.note
    data.update(batch_kb=args.batch_kb, options=options, batches=batches,
                sha256={name: sha256_of(os.path.join(root, name)) for name in sorted(sizes)},
                skipped=skipped_entries(skipped, found.counts))
    write_json(out, data)
    print("%d file(s) in %d batch(es), %d skipped"
          % (len(sizes), len(batches), len(skipped)))
    if found.packaged:
        folders = collections.defaultdict(list)
        for name, folder in found.packaged.items():
            folders[folder].append(name)
        print("in the plan, after the others: " + per_folder(folders))
    print_skipped(data["skipped"])
    return 0


# ---------------------------------------------------------------- checking

def is_text_list(value):
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def load_coverage(path):
    """(source root, options, {file: (batch id, group)}, {file: hash})."""
    try:
        data = read_json(path)
        if isinstance(data, dict) and "batches" in data and "sha256" not in data:
            raise Bad("--coverage is a plan of an older version: make the plan again")
        root, options = data["source"], data["options"]
        owner, ids = {}, set()
        for batch in data["batches"]:
            ident, files, group = batch["id"], batch["files"], batch["group"]
            if not (isinstance(ident, str) and ident not in ids and is_text_list(files)
                    and group in GROUPS):
                raise ValueError
            ids.add(ident)
            for name in files:
                if name in owner:
                    raise ValueError
                owner[name] = (ident, group)
        hashes = data["sha256"]
        if not (isinstance(hashes, dict) and set(owner) <= set(hashes)):
            raise ValueError
        if not (isinstance(root, str) and owner and is_text_list(options["exclude"])
                and all(is_safe_name(n) for n in options["exclude"])
                and type(options["skip_docs"]) is bool
                and type(options["skip_tests"]) is bool):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        raise Bad("--coverage is not a readable plan with files in it") from None
    return root, options, owner, hashes


def load_review(path, name):
    try:
        data = read_json(path)
        turn = data.setdefault("round", 1) if isinstance(data, dict) else None
        # type(), not isinstance(): True is an int and is not a round.
        if not (type(turn) is int and turn >= 1
                and isinstance(data["batch"], str) and is_text_list(data["dimensions"])
                and isinstance(data["files"], list)):
            raise ValueError
        for entry in data["files"]:
            if not (isinstance(entry["file"], str)
                    and entry["status"] in ("reviewed", "not-reviewed")):
                raise ValueError
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        raise Bad("malformed review file: " + shown(name)) from None
    return data


def normalised(name):
    name = name.replace("\\", "/")
    while name.startswith("./"):
        name = name[2:]
    return name.lower() if os.name == "nt" else name


def dimension(name):
    """A dimension's name without its number, spacing or upper case."""
    return " ".join(re.sub(r"^[\s\d.]+", "", name).split()).casefold()


def all_dimensions():
    """The names in references/dimensions.md: the bold text of each numbered item."""
    path = pathlib.Path(__file__).resolve().parents[1] / "references" / "dimensions.md"
    try:
        found = re.findall(r"(?m)^\d+\. \*\*(.+?)\*\*", path.read_text(encoding="utf-8"))
    except OSError:
        found = []
    if not found:
        raise Bad("references/dimensions.md names no dimensions")
    return {dimension(name) for name in found}


def extras(data, name):
    """(not_checked, hits) of a review or findings file."""
    notes, answers = data.get("not_checked", []), data.get("hits", {})
    if not (is_text_list(notes) and isinstance(answers, dict)
            and all(isinstance(v, str) for v in answers.values())):
        raise Bad("malformed not_checked or hits: " + shown(name))
    return [n for n in notes if n.strip()], answers


def answer_problem(answer, findings):
    """What is wrong with the answer to a scanner hit, or None."""
    named = re.match(r"\s*finding\s+([^\s,;]+)", answer, re.I)
    if named:
        known = named.group(1) in findings or named.group(1).rstrip(".:") in findings
        return None if known else "names a finding that does not exist"
    if re.match(r"\s*harmless\s*:\s*\S", answer, re.I):
        return None
    return "neither \"finding <id>\" nor \"harmless: <why>\""


def load_findings(folder):
    """{file name: what it holds} for the findings folder. A bare list is accepted, as in
    check_evidence.py."""
    found = {}
    for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else ():
        if not name.lower().endswith(".json"):
            continue
        try:
            data = read_json(os.path.join(folder, name))
            data = {"findings": data} if isinstance(data, list) else data
            if not isinstance(data["findings"], list):
                raise ValueError
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            raise Bad("malformed findings file: " + shown(name)) from None
        found[name] = data
    return found


def missing_jobs(reviews, findings):
    """What the access-control reviewer owes and did not write."""
    jobs = []
    if not any(re.match(r"app-(?!scan-).+\.json$", n, re.I) for n in findings):
        jobs.append({"job": "access control: findings", "why": "no findings/app-*.json"})
    folder = os.path.join(reviews, "routes")
    tables = os.listdir(folder) if os.path.isdir(folder) else []
    if not any(re.match(r"app-.+\.md$", n, re.I) and os.path.getsize(os.path.join(folder, n))
               for n in tables):
        jobs.append({"job": "access control: route table", "why": "no routes/app-*.md"})
    return jobs


def load_hits(path):
    try:
        data = read_json(path)
        hits = [h for b in data["batches"].values() for h in b] + data["not_in_a_batch"]
        hits += data.get("muted_hits", [])
        silent = [{"job": "scan: " + s["tool"], "why": s["why"]} for s in data["no_result"]]
        if not all(isinstance(h["hit"], str) for h in hits):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise Bad("--hits is not a readable list of hits") from None
    return hits, silent


def changed_since(root, owner, hashes):
    """{file of the plan that is gone or holds something else now: why it is a gap}."""
    changed = {}
    for name in owner:
        path = os.path.join(root, name)
        if not is_safe_name(name) or not os.path.lexists(path):
            changed[name] = "missing-since-plan"
        # A link could lead anywhere, and the plan holds none.
        elif is_link(os.lstat(path)) or hashes[name] is None or sha256_of(path) != hashes[name]:
            changed[name] = "changed-since-plan"
    return changed


def tally(owner, unplanned, unopened, reviews, no_findings=(), wanted=frozenset(), changed=()):
    """Compare what the reviewers claim with what the plan gave out.

    owner is {file: (batch id, group)}; unplanned is {file: group}; unopened is
    {file or folder that nobody could have reviewed: why}. The reviews named in
    no_findings do not count, and a file needs every dimension in wanted. No review counts
    for a file in changed, {file: why}.
    """
    by_key = {}
    for name in owner:
        by_key.setdefault(normalised(name), []).append(name)
    claims, outside, unknown, covered = {}, [], [], {}
    for review_name, review in reviews:
        for entry in review["files"]:
            name = entry["file"]
            if name not in owner:
                # A key shared by two files names neither.
                matches = by_key.get(normalised(name), [])
                if len(matches) != 1:
                    unknown.append({"file": name, "review": review_name})
                    continue
                name = matches[0]
            rounds = claims.setdefault(name, {})
            status = "no-findings-file" if review_name in no_findings else entry["status"]
            rounds.setdefault(review["round"], set()).add(status)
            if status == "reviewed":
                covered.setdefault((name, review["round"]), set()).update(
                    dimension(d) for d in review["dimensions"])
            item = {"file": name, "batch": review["batch"], "review": review_name}
            if review["batch"] != owner[name][0] and item not in outside:
                outside.append(item)
    # Only the latest round counts, so a re-review can clear a gap.
    latest = {name: rounds[max(rounds)] for name, rounds in claims.items()}
    totals = {group: {"total": 0, "reviewed": 0} for group in GROUPS}
    gaps = {}
    for name, (batch, group) in owner.items():
        statuses = latest.get(name)
        totals[group]["total"] += 1
        why = None
        if name in changed:
            why = changed[name]
        elif not statuses:
            why = "not-mentioned"
        elif statuses != {"reviewed"}:
            why = ("not-reviewed" if "not-reviewed" in statuses else "no-findings-file")
        elif wanted - covered[name, max(claims[name])]:
            why = "dimensions-missing"
        if not why:
            totals[group]["reviewed"] += 1
        else:
            gaps.setdefault(batch, []).append({"file": name, "why": why})
    for name in sorted(unplanned):
        totals[unplanned[name]]["total"] += 1
        gaps.setdefault("not-in-plan", []).append({"file": name, "why": "not-in-plan"})
    for name in sorted(unopened):
        totals[group_of(name.rstrip("/"), False)]["total"] += 1
        gaps.setdefault("not-openable", []).append({"file": name,
                                                    "why": unopened[name]})
    total = sum(t["total"] for t in totals.values())
    reviewed = sum(t["reviewed"] for t in totals.values())
    return {"total": total, "reviewed": reviewed, "full": reviewed == total,
            "groups": totals,
            "gaps": [{"batch": b, "files": gaps[b]} for b in sorted(gaps)],
            "conflicts": sorted(n for n, s in latest.items()
                                if {"reviewed", "not-reviewed"} <= s),
            "outside_batch": outside, "unknown": unknown}


def report(result):
    print("reviewed %d/%d files" % (result["reviewed"], result["total"]))
    for group in GROUPS:
        totals = result["groups"][group]
        if result["options"].get("skip_" + group):
            print("  %s: left out (--skip-%s), %d file(s)"
                  % (group, group, result["skipped"].get(group, 0)))
        else:
            print("  %s: %d/%d" % (group, totals["reviewed"], totals["total"]))
    if result["skipped"]:
        print("skipped, not counted: " + ", ".join(
            "%d %s" % (count, reason)
            for reason, count in sorted(result["skipped"].items())))
    print_skipped(result["skipped_entries"])
    if result["gaps"]:
        print("gaps:")
        for gap in result["gaps"]:
            print("  %s:" % shown(gap["batch"]))
            for item in gap["files"]:
                print("    %s (%s)" % (shown(item["file"]), item["why"]))
    for job in result["jobs"]:
        print("missing: %s (%s)" % (job["job"], job["why"]))
    if result["unanswered_hits"]:
        print("scanner hits without a usable answer: %d" % len(result["unanswered_hits"]))
        for hit in result["unanswered_hits"][:LIST_CAP]:
            print("    %s: %s %s:%s (%s)" % (
                shown(hit["hit"]), shown(str(hit.get("rule"))), shown(str(hit.get("file"))),
                hit.get("line"), hit["why"]))
    for note in result["not_checked"]:
        print("a reviewer did not check: %s (%s)" % (shown(note["what"]), shown(note["from"])))
    for name in result["conflicts"]:
        print("conflicting reports: " + shown(name))
    for item in result["outside_batch"]:
        print("claimed outside the reviewer's batch: %s (%s)"
              % (shown(item["file"]), shown(item["review"])))
    for item in result["unknown"]:
        print("not in the plan, not counted: %s (%s)"
              % (shown(item["file"]), shown(item["review"])))


def check(args):
    root, options, owner, hashes = load_coverage(args.coverage)
    root = os.path.realpath(root)
    out = None
    if args.json:
        out = output_path(args.json, root, "--json")
        if same_file(out, args.coverage):
            raise Bad("--json must not be the coverage file")
        if args.hits and same_file(out, args.hits):
            raise Bad("--json must not be the hits file")
        if os.path.isdir(args.reviews) and reaches(os.path.realpath(args.reviews), out):
            raise Bad("--json must be outside --reviews")
        if os.path.lexists(out):
            os.remove(out)
    if not os.path.isdir(args.reviews):
        raise Bad("--reviews is not a directory")

    reviews = []
    for name in sorted(os.listdir(args.reviews)):
        path = os.path.join(args.reviews, name)
        if name.lower().endswith(".json") and not same_file(path, args.coverage):
            reviews.append((name, load_review(path, name)))
    findings = load_findings(os.path.join(args.reviews, "findings"))
    jobs = missing_jobs(args.reviews, findings) if args.complete else []
    hits, silent = load_hits(args.hits) if args.hits else ([], [])
    jobs += silent
    ids = {f.get("id") for data in findings.values() for f in data["findings"]
           if isinstance(f, dict)}
    not_checked, problems = [], {}
    for folder, files in (("", reviews), ("findings/", findings.items())):
        for name, data in files:
            notes, answers = extras(data, name)
            not_checked += [{"from": folder + name, "what": note} for note in notes]
            for hit, answer in answers.items():
                if answer.strip() and problems.get(hit, "") is not None:
                    problems[hit] = answer_problem(answer, ids)
    unanswered = [dict(h, why=problems.get(h["hit"], "no answer")) for h in hits
                  if problems.get(h["hit"], "no answer")]
    # List again: the plan may have been trimmed, or the source may have grown.
    if not os.path.isdir(root):
        raise Bad("the plan's source folder is no longer there")
    found = collect(root, options)
    if found.note:
        print("coverage: " + found.note, file=sys.stderr)
    if not found.sizes:
        raise Bad("nothing to review in the plan's source folder")
    planned = {key(name) for name in owner}
    unplanned = {name: group for name, group in found.groups.items()
                 if key(name) not in planned}
    unopened = {name: reason for name, reason in found.skipped.items()
                if reason in NOT_OPENABLE}
    unopened.update(found.unverified)
    unopened = {n: why for n, why in unopened.items() if key(n) not in planned}
    result = tally(owner, unplanned, unopened, reviews,
                   {n for n, _ in reviews if n not in findings} if args.complete else (),
                   all_dimensions() if args.complete else frozenset(),
                   changed_since(root, owner, hashes))
    result.update(options=options, jobs=jobs, unanswered_hits=unanswered,
                  not_checked=not_checked,
                  full=result["full"] and not jobs and not unanswered,
                  skipped=dict(collections.Counter(found.skipped.values())),
                  skipped_entries=skipped_entries(found.skipped, found.counts))
    if out:
        write_json(out, result)
    report(result)
    return 0 if result["full"] else 1


def parse_arguments(parser, argv):
    """As arg_name in common.sh: argparse alone would repeat an argument that it does not know."""
    args, unknown = parser.parse_known_args(argv)
    if unknown:
        parser.error("unknown argument: " + (re.match("[A-Za-z0-9-]*", unknown[0]).group()
                                             if unknown[0].startswith("-") else "one more address or value"))
    return args


def end_on_term():
    """Let TERM end the program in the ordinary way, so that its temporary folder is removed."""
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))


def run(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    planner = commands.add_parser("plan", help="split the source into batches")
    planner.add_argument("--source", required=True, help="root of the audited source")
    planner.add_argument("--out", required=True, help="where to write the plan")
    planner.add_argument("--batch-kb", type=int, default=60, help="batch size in KB")
    planner.add_argument("--exclude", action="append", default=[], metavar="PATH",
                         help="leave out a file or folder of the source")
    planner.add_argument("--skip-docs", action="store_true", help="leave out prose")
    planner.add_argument("--skip-tests", action="store_true", help="leave out tests")
    planner.set_defaults(run=plan)
    checker = commands.add_parser("check", help="measure what was reviewed")
    checker.add_argument("--coverage", required=True, help="the plan")
    checker.add_argument("--reviews", required=True, help="folder of review files")
    checker.add_argument("--json", help="also write the result here")
    checker.add_argument("--complete", action="store_true",
                         help="also ask for the findings files, the route table and "
                              "every dimension")
    checker.add_argument("--hits", help="the scanner hits that must be answered")
    checker.set_defaults(run=check)
    args = parse_arguments(parser, argv)
    return args.run(args)


def main():
    end_on_term()
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="backslashreplace")
    try:
        return run(sys.argv[1:])
    except Bad as exc:
        print("coverage: %s" % exc, file=sys.stderr)
    except Exception as exc:
        # The type only: a message or traceback can repeat the input.
        print("coverage: failed (%s)" % type(exc).__name__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
