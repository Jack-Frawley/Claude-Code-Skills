#!/usr/bin/env python3
"""Read what the scanners wrote: what they left out, what was muted, and the CI gate.

    scan_results.py skip-names --source <dir>
    scan_results.py names      --source <path>
    scan_results.py language-rules --language <semgrep language>
    scan_results.py scripts    --source <path> --tool PSScriptAnalyzer|shellcheck --form nul|json|count
    scan_results.py script-report --source <given> --scanned-as <path> --reports <file> --read <file>
                               [--out <sh.json>]
    scan_results.py unreadable --source <path>
    scan_results.py check-exclude --source <path>
    scan_results.py stage      --source <path> --tool semgrep|gitleaks --to <new folder> --map <file>
    scan_results.py relabel    --source <given> --scanned-as <path> [--ignore <file>]
                               [--staged-as <path> --map <file>] --out <file> <file>...
    scan_results.py nothing-read --source <given> --file <secrets.json>
    scan_results.py rules      --source <given> --scanned-as <path> --file <file> [--out <rules.json>]
                               [--staged-as <path> --map <file>] [--trust]
    scan_results.py muted      --out-dir <dir> --source <dir>
    scan_results.py notes      --out-dir <dir> --source <dir> [--trust]
    scan_results.py gate       --out-dir <dir> --level error|high|none [--source <dir>]
                               [--baseline <file>] [--update-baseline] [--partial] [--trust]
                               [--some-unread] <needed file>...
    scan_results.py hits       --out-dir <dir> --source <dir> --coverage <plan> --out <hits.json>

No report leaves here as a scanner wrote it. The scanners quote the source, and with it whatever
secret stands in that line. "relabel", "rules" and "script-report" read the scanner's own files,
which the scans keep in a temporary folder, and write a new report with the known fields that quote
nothing: the rule, the place, the severity and what the rule itself says. A field that is not on
the list is left out, so a new version of a scanner cannot bring one in.

"skip-names" prints the folder names that semgrep can leave out: other people's
packages and version control. A folder that only borrows such a name is source, so
its name is then not printed, and neither is one that the source itself lies below.

"names" prints the files that semgrep does not know by their ending, such as .inc with PHP in
it, .mts, or A.PHP: the language, a NUL, the name, a NUL. "language-rules" prints the rules for
one language alone: with others, semgrep would try to parse the files in those languages too.

In a package folder, the files that git tracks are the project's to answer for, and are scanned. The
scanners leave such folders out by name, so "stage" copies these files to a folder of its own, under
names that the scanner reads, and --map says which copy is which. If git cannot say what is tracked and
the folder holds code, the folder is named as not checked. CENSOR_EXCLUDE holds the package folders that
the user leaves out with --exclude, one on each line, and "check-exclude" refuses anything else in it.
Later commands take them from rules.json.

"scripts" is the only place that decides which files are PowerShell or shell scripts. The scans
take their files from it, and the gate compares what they read with it. "script-report" makes
one report of what shellcheck wrote, lists the findings, and names the scripts that are not in
--read (names that end in a NUL). Exit 4 if there is any. "unreadable" names the files that
cannot be opened, for a scanner that failed without naming one.

"relabel" puts the source back as the caller gave it. The scanners run from another
folder, on a full path, and a baseline or a code-scanning page needs the short one. Several
files, or several reports in a row in one file, become one report. --ignore takes a .gitleaksignore, whose
lines name files relative to the source.

"nothing-read" is for a gitleaks run that read no file, which the project's own settings can
bring about. It puts a line with the rule "NotChecked" in the report, so that nobody takes the empty
list for a clean result. That line is no finding.

"rules" does the same for semgrep's JSON, lists the findings, and compares the files
semgrep read with the code on disk. What it left out or read only in part is printed
and stored under "censor". Exit 4 if there is any.
A file with an ending that is not known to be a document, data or a setting is counted if
no rule reads it. If there is code but none of it was scanned, that is exit 4.

"notes" prints what has to stand next to the gate's verdict: a secret scan that read nothing,
that count, scripts that no tool read, files in UTF-16, and the PowerShell and shell findings, which never fail the gate.

"gate" prints "MSG ..." lines and then "GATE <n>": the number of findings that count,
or -1 after writing a baseline. Exit 1 if a needed result cannot be read, and 3 if files
were not scanned, and 5 if the baseline is of an older version. A baseline holds the findings
that were accepted, by their path below the source, and the unscanned files with the reason
and a hash of their content. When either changes, the file is new again. --some-unread says
that a scan reported unread files: if no report names one, that is no verdict either.

"hits" numbers the scanner hits that need an answer and sorts them by review batch. It
holds the rule, the file and the line, and never the matched text. PowerShell and shell
style findings are only counted. "muted_hits" are those that the project's own .censorignore mutes, each
with the line that does it: the project cannot take a hit away. An --out inside the source is refused. A PowerShell rule that Censor does not know is not style. A scan without a result is listed, never "no hits".

A finding of a source scan in a package folder does not count when git shows that the project
does not track the file, or when the folder was left out with --exclude. The number is printed. .censorignore mutes findings
in the gate only with --trust, because whoever changes the project could change it too.
Python 3.9+, standard library only.
"""
import argparse
import collections
import fnmatch
import hashlib
import json
import os
import pathlib
import re
import shutil
import stat
import sys
import tempfile

# Python does not look beside the script when it is run with -I or loaded by a test.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.dont_write_bytecode = True  # leave nothing in the plugin's folder
import coverage  # noqa: E402

# Keep in step with --max-target-bytes in scan_rules.sh.
MAX_RULES_BYTES = 5000000
LIST_CAP = 20
FEW = 5  # names within a sentence
# The code that the rules and the script scans read, by ending. Anything else that is not in
# NOT_CODE is counted as code that nothing reads, so an unknown ending is never silent.
LANGUAGES = {".php": "php", ".phtml": "php", ".py": "python", ".js": "js", ".jsx": "js",
             ".mjs": "js", ".cjs": "js", ".ts": "js", ".tsx": "js", ".java": "java",
             ".cs": "csharp", ".dockerfile": "docker"}
# Servers, Node and Windows run these too, but semgrep does not know them.
FORCED = {"php": (".inc", ".php3", ".php4", ".php5", ".php7", ".php8", ".pht"),
          "typescript": (".mts", ".cts"), "python": (".pyw",)}
# semgrep's own names for our kinds, where they differ
SEMGREP_LANGUAGE = {"js": "javascript", "docker": "dockerfile", "workflow": "yaml"}
LANGUAGES.update({".mts": "js", ".cts": "js", ".pyw": "python"})
SCRIPT_TOOLS = {".ps1": "PSScriptAnalyzer", ".psm1": "PSScriptAnalyzer", ".psd1": "PSScriptAnalyzer",
                ".sh": "shellcheck", ".bash": "shellcheck"}
SCRIPT_KINDS = {"PSScriptAnalyzer": "PowerShell", "shellcheck": "shell"}
RULE_KINDS = set(LANGUAGES.values()) | {"workflow"}
OTHER = "other"
NO_ENDING = "(no ending)"
# These hold code only when one of the marks is in them: a script, PHP, ASP or a template.
MARKUP = (".html", ".htm", ".xhtml", ".svg")
CODE_MARKS = (b"<script", b"<?php", b"<?=", b"<%", b"{%", b"{{")
# What a compiler or a build wrote. Counted apart, because there can be thousands.
COMPILED = "compiled"
COMPILED_ENDINGS = set("""
    .dll .exe .so .dylib .lib .a .o .ko .pdb .ilk .idb .pch .gch .cache .tlog .class .jar .war .ear
    .pyc .pyo .pyd .node .wasm .winmd .resources .nupkg .snupkg .msi .msix .appx .cab .deb .rpm .apk .aab .ipa
    .beam .rlib .rmeta .tsbuildinfo""".split())
# Files without an ending that are not code. Any other one may be: Makefile, Jenkinsfile, a tool.
NOT_CODE_NAMES = set("""
    license licence license-mit license-apache license-bsd copying copyright unlicense notice notices
    cname install security contributing code_of_conduct manifest support governance roadmap faq bugs
    upgrading disclaimer legal readme changelog changes history news authors contributors maintainers owners codeowners credits
    thanks acknowledgements acknowledgments patents todo version""".split())
# Images, fonts, sound, film, archives, keys, databases, office files: nobody expects text in them.
BINARY = set("""
    .png .jpg .jpeg .jfif .gif .webp .avif .ico .icns .cur .bmp .tif .tiff .psd .ai .heic .jxl .tga .raw .cr2
    .nef .dng .emf .wmf .svgz .sketch .fig .xd .indd
    .woff .woff2 .ttf .ttc .otf .eot
    .mp3 .mp4 .m4a .m4v .wav .ogg .oga .ogv .opus .aac .wma .webm .mov .avi .flac .mkv .wmv .flv .mid .midi
    .zip .gz .tgz .tar .bz2 .xz .7z .rar .zst .lz4 .lzma .br
    .cer .der .p12 .pfx .p7b .jks .keystore .gpg .sig
    .db .sqlite .sqlite3 .mdf .ldf .parquet .avro .orc .feather .arrow .npy .npz .h5 .hdf5 .sav .dta
    .pdf .doc .docx .dot .dotx .odt .ott .rtf .ppt .pptx .pps .ppsx .potx .odp .xls .xlsx .xltx .ods .odg
    .epub .mobi .djvu .xps .oxps .vsd .vsdx .one .pages .numbers .msg
    .stl .fbx .glb .dwg .shp .shx .dbf .kmz""".split())
# Documents, data and settings, styles, diagrams, lock files.
NOT_CODE = BINARY | set("""
    .md .markdown .rst .txt .adoc .asciidoc .textile .org .wiki .tex .bib .eps
    .json .json5 .jsonc .jsonl .ndjson .geojson .yml .yaml .toml .ini .cfg .conf .config .xml .xsd .sarif
    .properties .env .csv .tsv .log .plist .resx .resw .po .pot .mo .xlf .xliff .tmx .strings .map .lock
    .sum .mod .webmanifest .editorconfig .sln .csproj .vbproj .fsproj .nuspec .ruleset .iml .code-workspace
    .ics .vcf .eml .mbox .srt .vtt .rss .atom .diff .patch .snap .tfvars .license
    .css .scss .sass .less
    .drawio .dio .puml .plantuml .mmd .gv .bpmn .excalidraw .dxf .obj .mtl .gltf .step .stp .prj .kml .gpx
    .pem .crt .crl .key .pub .csr .asc .md5 .sha1 .sha256 .sha512""".split())
BASELINE_VERSION = 2
SKIP_NAMES = coverage.ALWAYS_VENDOR | coverage.MAYBE_VENDOR | coverage.VCS
PATH_KEYS = {"path", "uri", "File", "SymlinkFile", "Fingerprint", "file"}


def slashed(path):
    return path.replace("\\", "/")


def fold(path):
    return path.casefold() if os.name == "nt" else path


class Source:
    """Turns the paths in a report into the caller's form, or relative to the source."""

    def __init__(self, given, scanned_as=None, staged_as=None, staged=None, labelled=None):
        self.given = slashed(os.path.normpath(given))
        # how the scan was given the source, and so how its reports name it
        self.labelled = labelled
        # the folder with the copies that stage() made, and {number: [copy, real name]}
        self.staged_as = slashed(staged_as).rstrip("/") if staged_as else None
        self.staged = staged or {}
        self.roots = []
        for root in (scanned_as, os.path.abspath(given), os.path.realpath(given)):
            if root and slashed(root).rstrip("/") not in self.roots:
                self.roots.append(slashed(root).rstrip("/"))

    def below(self, path):
        """The part of path below the source, "" for the source, None if outside."""
        path = slashed(path)
        if self.staged_as and fold(path).startswith(fold(self.staged_as) + "/"):
            rest = path[len(self.staged_as) + 1:]
            copy, real = self.staged[rest.split("/")[0]]
            return real + rest[len(copy):]
        for root in self.roots:
            if fold(path) == fold(root):
                return ""
            if fold(path).startswith(fold(root) + "/"):
                return path[len(root) + 1:]
        return None

    def relabel(self, path):
        """In the caller's form. The scanner's own separators are kept."""
        rest = self.below(path)
        if rest is None:
            return path
        if self.given == ".":
            new = rest or "."
        else:
            new = self.given + ("/" + rest if rest else "")
        return new.replace("/", "\\") if "\\" in path else new

    def relative(self, path):
        """The name below the source, for a path in any form that a report may use."""
        path, given = re.sub(r"^(\./+)+", "", slashed(path)), self.labelled or self.given
        rest = self.below(path)
        if rest is None and given != ".":
            if fold(path).startswith(fold(given) + "/"):
                rest = path[len(given) + 1:]
            elif not os.path.isabs(path):
                rest = self.below(os.path.abspath(path))
        if rest == "" or fold(path) == fold(given):  # the source is this one file
            return self.roots[0].rsplit("/", 1)[-1]
        return path if rest is None else rest


def source_of(args):
    """The source, for a command that reads the results of an earlier scan. That scan may have been
    given it in another form, or in another folder: rules.json says how."""
    labelled = None
    if args.source and present(args.out_dir, "rules.json"):
        try:
            labelled = read(os.path.join(args.out_dir, "rules.json"))["censor"]["source"]
        except (OSError, ValueError, KeyError, TypeError):
            pass
    return Source(args.source or ".", labelled=labelled if isinstance(labelled, str) else None)


def relabelled(value, source, name=None):
    if isinstance(value, dict):
        return {k: relabelled(v, source, k) for k, v in value.items()}
    if isinstance(value, list):
        # "scanned" is a list of paths, and an error's "type" holds places with paths
        return [source.relabel(v) if isinstance(v, str) and name == "scanned"
                else relabelled(v, source) for v in value]
    if isinstance(value, str) and name in PATH_KEYS:
        value = source.relabel(value)
        return slashed(value) if name == "uri" else value
    return value


def read(path):
    with open(path, encoding="utf-8-sig") as fh:
        return json.load(fh)


def only(value, *names):
    """The entries of a report's object with these names, if they are there."""
    return {n: value[n] for n in names if value.get(n) is not None}


def numbers(value, *names):
    """The same for numbers alone, so that no text can stand in their place."""
    return {n: v for n, v in only(value or {}, *names).items() if type(v) is int}


def without_quotes(report):
    """The same report with nothing in it that quotes the source: made anew from the fields that
    are known, because any other may hold a line of code."""
    if isinstance(report, list):  # gitleaks
        return [dict(only(r, "RuleID", "Description", "File", "SymlinkFile", "Fingerprint"),
                     **numbers(r, "StartLine", "EndLine", "StartColumn", "EndColumn")) for r in report]
    if "runs" in report:
        return dict(only(report, "$schema", "version"), runs=[clean_run(r) for r in report["runs"]])
    if "comments" in report:  # shellcheck
        return {"comments": [dict(only(c, "file", "level"),
                                  **numbers(c, "line", "endLine", "column", "endColumn", "code"))
                             for c in report["comments"]]}
    return dict(  # semgrep
        only(report, "version"), paths={"scanned": report["paths"]["scanned"]},
        results=[dict(only(r, "check_id", "path"),
                      start=numbers(r.get("start"), "line", "col"), end=numbers(r.get("end"), "line", "col"),
                      extra=only(r.get("extra") or {}, "severity", "metadata")) for r in report["results"]],
        errors=[clean_error(e) for e in report.get("errors") or []])


def clean_error(error):
    """Only the type of a semgrep error, the path and the line. Its message quotes the code."""
    kind, spans = error.get("type"), error.get("spans") or [{}]
    kind = kind[0] if isinstance(kind, list) and kind else kind
    return dict({"type": str(kind)}, **only(error, "path"), **numbers(spans[0].get("start"), "line"))


def clean_run(run):
    """A SARIF run. What a result says is what its rule says: semgrep puts code in the message."""
    driver = run["tool"]["driver"]
    says = {}
    for rule in driver.get("rules") or []:
        about = rule.get("fullDescription") or rule.get("shortDescription") or {}
        says[rule["id"]] = about.get("text") or rule["id"]

    def place(location):
        there = location["physicalLocation"]
        return {"physicalLocation": {
            "artifactLocation": only(there["artifactLocation"], "uri", "uriBaseId"),
            "region": numbers(there.get("region"), "startLine", "endLine", "startColumn", "endColumn")}}

    def note(said):
        kind = str((said.get("descriptor") or {}).get("id"))
        return dict(only(said, "level"), descriptor={"id": kind}, message={"text": kind})

    return {"tool": {"driver": only(driver, "name", "semanticVersion", "informationUri", "rules")},
            "invocations": [dict(only(i, "executionSuccessful"), toolExecutionNotifications=[
                note(n) for n in i.get("toolExecutionNotifications") or []]) for i in run.get("invocations") or []],
            "results": [dict(only(r, "ruleId", "level"), message={"text": says.get(r["ruleId"], r["ruleId"])},
                             locations=[place(p) for p in r["locations"]],
                             **({"suppressions": [only(s, "kind") for s in r["suppressions"]]}
                                if r.get("suppressions") else {})) for r in run["results"]]}


def read_reports(text):
    """One report from the one or more that a scanner wrote, without what they quote."""
    decoder, reports, at = json.JSONDecoder(), [], 0
    text = text.strip()
    while at < len(text):
        report, end = decoder.raw_decode(text, at)
        reports.append(without_quotes(report))
        at = end + len(text[end:]) - len(text[end:].lstrip())
    if not reports:
        raise ValueError("empty")
    first = reports[0]
    for more in reports[1:]:
        if isinstance(first, list):
            first += more
        elif "runs" in first:
            merge_runs(first["runs"][0], more["runs"][0])
        elif "comments" in first:
            first["comments"] += more["comments"]
        else:
            first["results"] += more["results"]
            first["errors"] += more["errors"]
            first["paths"]["scanned"] += more["paths"]["scanned"]
    return first


def merge_runs(first, more):
    first["results"] += more["results"]
    first["invocations"] += more["invocations"]
    rules = first["tool"]["driver"].setdefault("rules", [])
    known = {r["id"] for r in rules}
    rules += [r for r in more["tool"]["driver"].get("rules") or [] if r["id"] not in known]


def write(path, data):
    """Through a temporary file, so that a link or a second name is never written to."""
    handle, temp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(data, fh, indent=1)
            fh.write("\n")
        coverage.swap_in(temp, path)
    finally:
        if os.path.exists(temp):
            os.remove(temp)


# ---------------------------------------------------------------- what was left out

def walked(root):
    """(names of the source files on disk, {skipped name: reason})."""
    skipped, nested = {}, []
    names = list(coverage.walk(root, [], skipped, nested, None, set()))
    return names, skipped


def is_minified(name):
    return name.lower().endswith((".min.js", ".min.css"))


NO_PACKAGES = coverage.Packaged({}, {}, {}, {})


def listing(source):
    """(folder, names in it, {skipped name: reason}, what git says of the package folders). The
    names hold the files that git tracks in those. A single file is a list of one."""
    source = os.path.abspath(source)
    if not os.path.isdir(source):
        return os.path.dirname(source), [os.path.basename(source)], {}, NO_PACKAGES
    names, skipped = walked(source)
    folders = [n for n, why in skipped.items() if why == "vendor"]
    skipped.update((n, "excluded") for n in folders if is_excluded(n))
    folders = [n for n in folders if not is_excluded(n)]
    packages = coverage.package_files(os.path.realpath(source), folders) if folders else NO_PACKAGES
    skipped.update(packages.skipped)
    for folder, count in packages.counts.items():
        if not count:
            del skipped[folder]
    return source, names + sum(packages.files.values(), []), skipped, packages


EXCLUDED = []  # the package folders that the user left out: "vendor/"


def is_excluded(name):
    """Is it one of those folders, or a file in one?"""
    return any(fold(name).startswith(fold(folder)) for folder in EXCLUDED)


def read_excluded(out_dir):
    """What --exclude gave to this run, or to the scan whose results are read."""
    given = [slashed(n).strip().rstrip("/") for n in os.environ.get("CENSOR_EXCLUDE", "").splitlines()]
    given = sorted({re.sub(r"^(\./+)+", "", n) + "/" for n in given if n})
    if not given and out_dir and present(out_dir, "rules.json"):
        try:
            given = read(os.path.join(out_dir, "rules.json"))["censor"]["excluded"]
        except (OSError, ValueError, KeyError, TypeError):
            pass
    EXCLUDED[:] = given if coverage.is_text_list(given) else []


def check_exclude(args):
    folders = []
    if os.path.isdir(args.source):
        folders = [fold(n) for n, why in walked(os.path.abspath(args.source))[1].items() if why == "vendor"]
    wrong = [n for n in EXCLUDED if fold(n) not in folders]
    if wrong:
        print("--exclude takes a package folder of the source, by its name from there, such as vendor or "
              "web/node_modules. This is none: " + ", ".join(coverage.shown(n) for n in wrong), file=sys.stderr)
        return 2
    return 0


def ending_of(name):
    return os.path.splitext(name)[1].lower() or NO_ENDING


def contents(path, size):
    """The start of a file, or None if it cannot be read. Opening a named pipe would wait
    for ever, so only regular files are opened."""
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            return None
        with open(path, "rb") as fh:
            return fh.read(size)
    except (OSError, ValueError):
        return None


def is_regular(path):
    try:
        return stat.S_ISREG(os.stat(path).st_mode)
    except (OSError, ValueError):
        return False


def is_utf16(name, start):
    """Text that a scanner takes for binary data. A few of them say nothing about it."""
    return (ending_of(name) not in BINARY | COMPILED_ENDINGS
            and (start.startswith((b"\xff\xfe", b"\xfe\xff")) or coverage.looks_utf16(start)))


def kind_of(root, name):
    """What reads this file: a language of the rules, a script scan, or OTHER for code that
    nothing reads. COMPILED for what a build made, and None if it is not code."""
    base, ending = name.rsplit("/", 1)[-1].lower(), ending_of(name)

    def content(size=MAX_RULES_BYTES):
        found = contents(os.path.join(root, name), size)
        return found if found is None else found.lower()

    if base in ("dockerfile", "containerfile"):
        return "docker"
    if ending in (".yml", ".yaml") and ".github/workflows/" in "/" + name:
        return "workflow"
    if ending in LANGUAGES:
        return LANGUAGES[ending]
    if ending in SCRIPT_TOOLS:
        return SCRIPT_TOOLS[ending]
    if ending in FORCED["php"]:
        text = content()
        return "php" if text is None or b"<?" in text else OTHER
    if ending in MARKUP:
        text = content()
        return OTHER if text is None or any(m in text for m in CODE_MARKS) else None
    if ending == NO_ENDING:
        text = content(80)
        if text is None:
            return OTHER
        if text.startswith(b"#!"):
            return "shellcheck" if re.match(rb"#!.*[/ ](ba)?sh\b", text) else OTHER
        return None if base.startswith(".") or base in NOT_CODE_NAMES else OTHER
    if ending in COMPILED_ENDINGS:
        return COMPILED
    return None if ending in NOT_CODE or base.startswith(".env.") else OTHER


def skip_names(root):
    names, _ = walked(root)
    used = {part.lower() for name in names for part in name.split("/")[:-1]}
    # A name on the way to the source would leave out the whole source.
    for way in (os.path.abspath(root), os.path.realpath(root)):
        used.update(slashed(way).lower().split("/"))
    return sorted(SKIP_NAMES - used)


def by_name(root, name):
    """The language that semgrep has to be told for this file, or None if it knows the file
    itself. It goes by the ending, and only in lower case."""
    ending, base = os.path.splitext(name)[1], name.rsplit("/", 1)[-1]
    language = next((k for k, endings in FORCED.items() if ending.lower() in endings), None)
    kind = kind_of(root, name) if language or ending != ending.lower() or not ending else None
    if kind not in RULE_KINDS or is_minified(name):
        return None
    if language:
        return language
    if kind == "docker" and (base in ("Dockerfile", "dockerfile") or ending == ".Dockerfile"):
        return None
    return "typescript" if ending.lower() in (".ts", ".tsx") else SEMGREP_LANGUAGE.get(kind, kind)


def names_of(args):
    """The files that semgrep has to be given by name, by language. Those in package folders are
    not among them: stage() gives their copies names that semgrep knows."""
    root, names = listing(args.source)[:2]
    if os.path.isdir(args.source):
        names = walked(root)[0]
    found = []
    for name in names:
        language = by_name(root, name)
        path = os.path.join(root, name)
        if (language and is_regular(path) and os.path.getsize(path) <= MAX_RULES_BYTES
                and not (is_linked(root, name) and os.path.isdir(args.source))):
            found.append((language, name))
    sys.stdout.buffer.write(b"".join(k.encode() + b"\0" + os.fsencode(n) + b"\0"
                                     for k, n in sorted(found)))
    return 0


def script_files(source):
    """{tool: [names of the scripts it has to read]}. A link is judged with the rule scan."""
    found = {tool: [] for tool in SCRIPT_KINDS}
    if source:
        root, names = listing(source)[:2]
        for name in names:
            kind = kind_of(root, name)
            if (kind in found and is_regular(os.path.join(root, name))
                    and not (is_linked(root, name) and os.path.isdir(source))):
                found[kind].append(name)
    return {tool: sorted(names) for tool, names in found.items()}


def scripts(args):
    names = script_files(args.source)[args.tool]
    if args.form == "count":
        print(len(names))
    elif args.form == "json":
        print(json.dumps(names))  # ASCII, so that no console can change it
    else:
        sys.stdout.buffer.write(b"".join(os.fsencode(n) + b"\0" for n in names))
    return 0


def unreadable(args):
    root, names = listing(args.source)[:2]
    names = [n for n in names if is_regular(os.path.join(root, n))
             and contents(os.path.join(root, n), 1) is None]
    if names:
        print_names("these files cannot be opened", sorted(names))
    return 0


def language_rules(args):
    folder, found = pathlib.Path(__file__).resolve().parents[1] / "rules", ["rules:\n"]
    for path in sorted(folder.glob("*.yml")):
        for block in re.split(r"(?m)^(?=\s*- id:)", path.read_text(encoding="utf-8"))[1:]:
            languages = re.search(r"languages:\s*\[(.*?)\]", block)
            if languages and args.language in languages.group(1).split(", "):
                found.append(block.replace(languages.group(0), "languages: [%s]" % args.language)
                             .rstrip() + "\n")
    sys.stdout.buffer.write("".join(found).encode("utf-8"))
    return 0


def staged_name(root, name, tool):
    """The name for a copy of this file that the scanner will read, or None if it need not."""
    base, ending = name.rsplit("/", 1)[-1], ending_of(name)
    if tool == "gitleaks":  # keys in this form are found by their name
        return base if ending in (".p12", ".pfx") or ending not in BINARY | COMPILED_ENDINGS else None
    kind, path = kind_of(root, name), os.path.join(root, name)
    if kind not in RULE_KINDS or is_minified(name) or os.path.getsize(path) > MAX_RULES_BYTES:
        return None
    if kind == "docker":
        return "Dockerfile"
    for language, known in (("php", ".php"), ("typescript", ".ts"), ("python", ".py")):
        if ending in FORCED[language]:
            ending = known
    return (".github/workflows/" if kind == "workflow" else "") + "f" + ending


def stage(args):
    """Copy the files that git tracks in package folders to where no name keeps a scanner away."""
    root, _, _, packages = listing(args.source)
    copies, failed = {}, []
    os.makedirs(args.to, exist_ok=True)
    for name in sum(packages.files.values(), []):
        path = os.path.join(root, name)
        if is_linked(root, name) or not is_regular(path):  # judged with the rule scan
            continue
        try:
            new = staged_name(root, name, args.tool)
            if new:
                copy = "%d/%s" % (len(copies) + 1, new)
                target = os.path.join(args.to, *copy.split("/"))
                os.makedirs(os.path.dirname(target))
                shutil.copyfile(path, target)
                copies[str(len(copies) + 1)] = [copy, name]
        except OSError:
            failed.append(name)
    write(args.map, copies)
    if packages.files:
        print("Scanned too: " + coverage.per_folder(packages.files))
    if args.tool == "semgrep":  # "rules" names what was not scanned
        return 0
    if failed:
        print_names("NOT CHECKED, because they cannot be read", sorted(failed))
    if packages.unknown:
        print("NOT CHECKED: " + coverage.not_known(packages.unknown))
    return 4 if failed or packages.unknown else 0


class Packages:
    """The folders of other people's packages, and which of their files git tracks."""

    def __init__(self, root):
        self.root = os.path.realpath(root) if root and os.path.isdir(root) else None
        self.folders = []
        if self.root:
            self.folders = [n for n, why in walked(self.root)[1].items() if why == "vendor"]
        self.asked, self.names, self.repositories = False, None, {}

    def tracked(self):
        """The key()s of the tracked names, or None if they cannot be known."""
        if not self.asked:
            self.asked = True
            try:
                with coverage.open_project(self.root) as project:
                    self.names = {coverage.key(n) for n in project.tracked()} or None
            except (coverage.NoGit, OSError):
                pass
        return self.names

    def is_repository(self, folder):
        if folder not in self.repositories:
            self.repositories[folder] = os.path.lexists(os.path.join(self.root, folder, ".git"))
        return self.repositories[folder]

    def may_be_tracked(self, name):
        """Git names a submodule as one entry, and does not name the files of a repository
        inside the project at all. Those may be the project's own."""
        names, parts = self.tracked(), name.split("/")
        above = ["/".join(parts[:n]) for n in range(1, len(parts))]
        return (names is None or any(coverage.key(n) in names for n in above + [name])
                or any(map(self.is_repository, above)))

    def folder(self, name):
        """The package folder that makes a finding in this file not count, or None."""
        for folder in self.folders:
            if name and fold(name).startswith(fold(folder)):
                if is_excluded(folder):
                    return folder
                return None if self.may_be_tracked(name) else folder
        return None


def is_linked(root, name):
    try:
        return coverage.is_link(os.lstat(os.path.join(root, name)))
    except OSError:
        return False


def link_problem(root, name, scanned, names):
    """Why a linked file or folder counts as not scanned, or None."""
    target, real_root = os.path.realpath(os.path.join(root, name)), os.path.realpath(root)
    if not os.path.exists(target):
        return "a link to nothing"
    if not coverage.is_inside(real_root, target):
        return "a link that leaves the source"
    if os.path.isdir(target):
        return None
    if not is_regular(target):
        return "a link to something that is not a file"
    below = slashed(os.path.relpath(target, real_root))
    kind, real = kind_of(root, name), kind_of(real_root, below)
    if (kind in RULE_KINDS or real in RULE_KINDS) and fold(below) not in scanned:
        return "a link to a file that was not scanned"
    if (kind in SCRIPT_KINDS or real in SCRIPT_KINDS) and fold(below) not in names:
        return "a link to a file that was not scanned"
    # Whoever opens the link gets code of the kind that its own name says.
    if kind not in (None, OTHER, COMPILED, "workflow") and kind != real:
        return "a link to a file that was not scanned as this kind of code"
    return None


class LeftOut:
    """What semgrep's report does not cover."""

    def __init__(self, given, data, source, trust, packages):
        self.problems = {}         # not read, or read only in part: why
        self.own, self.theirs = [], []  # left out on purpose, and by the project's ignore files
        self.compiled = []         # counted, by no more than their number
        self.utf16 = []            # gitleaks finds nothing in these
        self.without_rules = collections.defaultdict(list)
        self.read_errors(data, source, packages)
        root, names, skipped, packages = listing(given)
        self.package_files = sum(map(len, packages.files.values()))
        for folder, why in packages.unknown.items():
            self.problems[folder] = "a package folder with code, and git cannot say whose it is " \
                                    "(%s). Look at it, or leave it out with --exclude" % why
        self.own = [n for n, why in skipped.items() if why in ("vendor", "vcs")]
        scanned = {fold(source.relative(p)) for p in data["paths"]["scanned"]}
        kinds = {n: kind_of(root, n) for n in names}
        self.code_scanned = sum(fold(n) in scanned and k not in (None, COMPILED, "workflow")
                                for n, k in kinds.items())
        self.scripts = collections.Counter(kinds.values())
        links = [n for n, why in skipped.items() if why == "link"]
        if os.path.isdir(given):
            links += [n for n in names if is_linked(root, n)]
        known = {fold(n) for n in names}
        for name in links:
            why = link_problem(root, name.rstrip("/"), scanned, known)
            if why:
                self.problems[name] = why
            elif not name.endswith("/"):
                self.count(name, kind_of(root, name))
        for name in set(names).difference(links):
            kind, path = kinds[name], os.path.join(root, name)
            why = self.unreadable(name, kind, path)
            if why:
                self.problems[name] = why
            if is_minified(name) and fold(name) not in scanned:
                self.own.append(name)
            elif kind in (OTHER, COMPILED) and fold(name) not in scanned:
                self.count(name, kind)
            elif not why and kind in RULE_KINDS and fold(name) not in scanned:
                if trust:
                    self.theirs.append(name)
                else:
                    self.problems[name] = self.why_not(path)
        for name, why in skipped.items():
            if why in coverage.NOT_OPENABLE:
                self.problems[name] = why
        # With scripts in the source, their own scan decides: see run_deterministic.sh.
        if not self.code_scanned and not any(self.scripts[t] for t in SCRIPT_KINDS):
            for name in sum(self.without_rules.values(), []):
                self.problems.setdefault(name, "no rules for this language")
            for name in self.compiled:
                self.problems.setdefault(name, "compiled, and no code was scanned")
            for name in self.theirs:
                self.problems[name] = ("left out by the project's ignore files or too large, "
                                       "and no other code was scanned")
            for name in self.own:
                if kinds.get(name) in RULE_KINDS:
                    self.problems[name] = "minified, and no other code was scanned"

    def count(self, name, kind):
        if kind == OTHER:
            self.without_rules[ending_of(name)].append(name)
        elif kind == COMPILED:
            self.compiled.append(name)

    def unreadable(self, name, kind, path):
        """Why no scanner can read the file, or None."""
        if not is_regular(path):
            return "not a regular file" if kind in RULE_KINDS or kind in SCRIPT_KINDS else None
        start = contents(path, 4096)
        if start is None:
            return "unreadable"
        if is_utf16(name, start):
            self.utf16.append(name)
            # semgrep names it as scanned, but finds nothing in it
            if kind in RULE_KINDS or kind == "shellcheck":
                return "in UTF-16, which the scanner cannot read"
        return None

    def read_errors(self, data, source, packages):
        found = collections.defaultdict(set)
        for error in data.get("errors") or []:
            kind, path = error["type"], error.get("path")
            if path and packages.folder(source.relative(path)):
                continue
            found[source.relative(path) if path else "(semgrep)"].add(kind)
        for name, kinds in found.items():
            self.problems[name] = "%s (%s)" % (
                "reported" if name == "(semgrep)" else "read only in part", ", ".join(sorted(kinds)))

    @staticmethod
    def why_not(path):
        try:
            return "larger than 5 MB" if os.path.getsize(path) > MAX_RULES_BYTES else "not scanned"
        except OSError:
            return "not scanned"


def counted(without_rules):
    """The line about code that no rule reads, from {ending: number}."""
    return "%d file(s) that may be code, but that no rule reads: %s" % (
        sum(without_rules.values()),
        ", ".join("%d %s" % (without_rules[e], coverage.shown(e)) for e in sorted(without_rules)))


def counted_compiled(number):
    return "%d compiled or build file(s), not read" % number


def print_names(title, names, why=None):
    print("%s: %d" % (title, len(names)))
    for name in names[:LIST_CAP]:
        print("    " + coverage.shown(name) + (": " + coverage.shown(why[name]) if why else ""))
    if len(names) > LIST_CAP:
        print("    and %d more" % (len(names) - LIST_CAP))


def rules(args):
    if args.file == "-":
        data = read_reports(sys.stdin.buffer.read().decode("utf-8"))
    else:
        data = read_reports(pathlib.Path(args.file).read_text(encoding="utf-8-sig"))
    source = Source(args.source, args.scanned_as, args.staged_as, read(args.map) if args.map else None)
    data = relabelled(data, source)
    root = os.path.abspath(args.source)
    left = LeftOut(root, data, source, args.trust, Packages(root))
    problems, own, theirs = left.problems, sorted(left.own), sorted(left.theirs)
    without_rules = {e: len(left.without_rules[e]) for e in sorted(left.without_rules)}
    data["censor"] = {"source": source.given, "not_checked": problems, "left_out_on_purpose": own,
                      "without_rules": without_rules, "code_scanned": left.code_scanned,
                      "compiled_files": len(left.compiled),
                      "utf16_files": len(left.utf16),
                      "powershell_files": left.scripts["PSScriptAnalyzer"],
                      "shell_files": left.scripts["shellcheck"],
                      "package_files": left.package_files, "excluded": EXCLUDED,
                      "trusted_source_ignores": args.trust, "left_out_by_the_project": theirs}
    if args.out:
        write(args.out, data)
    for result in data["results"]:
        print("  [%s] %s:%s  %s" % (
            (result.get("extra") or {}).get("severity", "?"),
            coverage.shown(slashed(result["path"])), (result.get("start") or {}).get("line"),
            result["check_id"].split(".")[-1]))
    print("semgrep: %d finding(s) in %d file(s)"
          % (len(data["results"]), len(data["paths"]["scanned"])))
    if without_rules:
        print(counted(without_rules))
    if left.compiled:
        print(counted_compiled(len(left.compiled)))
    if own:
        print_names("left out on purpose (packages, version control, minified)",
                    own)
    if EXCLUDED:
        print("left out with --exclude: " + ", ".join(map(coverage.shown, EXCLUDED)))
    if theirs:
        print_names("left out by the project's own ignore files, or too large", theirs)
    if left.utf16:
        print_names("in UTF-16, in which gitleaks finds nothing", sorted(left.utf16))
    if problems:
        print_names("NOT CHECKED, or only in part", sorted(problems), problems)
        return 4
    return 0


def script_gaps(name, data, source, names):
    """{script that its tool did not read, or only in part: why}, from its report."""
    tool = SCANS[name]
    if not coverage.is_text_list(data["scanned"]):
        raise ValueError(name)
    gaps = {n: "not scanned by " + tool for n in set(names) - set(data["scanned"])}
    for hit in hits_in(name, data, source):
        if hit.severity == UNREAD and hit.rule != "NotChecked":
            gaps[hit.name] = "could not be parsed"
        elif hit.severity == UNREAD:
            gaps.setdefault(hit.name, "not scanned by " + tool)
    return gaps


def script_report(args):
    source = Source(args.source, args.scanned_as)
    text = pathlib.Path(args.reports).read_text(encoding="utf-8-sig")
    data = relabelled(read_reports(text) if text.strip() else {"comments": []}, source)
    data["scanned"] = [os.fsdecode(n) for n in pathlib.Path(args.read).read_bytes().split(b"\0") if n]
    gaps = script_gaps("sh.json", data, source, script_files(args.source)["shellcheck"])
    if args.out:
        write(args.out, data)
    for r in data["comments"]:
        if r.get("level") in ("error", "warning"):
            print("  [%s] %s:%s  SC%s" % (r["level"], coverage.shown(slashed(r["file"])), r.get("line"),
                                          r.get("code")))
    print("  %d shellcheck finding(s), info and style included." % len(data["comments"]))
    if data["comments"]:  # its messages can hold text of the script
        print("  What a number means: https://www.shellcheck.net/wiki/SC<number>")
    if gaps:
        print_names("NOT CHECKED, or only in part", sorted(gaps), gaps)
        return 4
    return 0


def leak_name(result, source):
    """The line that would name this leak in a .gitleaksignore."""
    if "ruleId" in result:
        place = result["locations"][0]["physicalLocation"]
        rule, path, line = (result["ruleId"], place["artifactLocation"]["uri"],
                            place["region"]["startLine"])
    else:
        rule, path, line = result["RuleID"], result["File"], result["StartLine"]
    return "%s:%s:%s" % (source.relative(path), rule, line)


def without_doubles(found):
    """gitleaks reads some files of package folders in the source too, and then again as a copy."""
    seen = {}
    for r in found:
        place = r["locations"][0]["physicalLocation"] if "ruleId" in r else r
        where = ((r["ruleId"], place["artifactLocation"]["uri"], sorted(place["region"].items())) if "ruleId" in r
                 else (r["RuleID"], r["File"], r.get("StartLine"), r.get("StartColumn")))
        seen.setdefault(slashed(str(where)), r)
    return list(seen.values())


def relabel(args):
    source, ignored = Source(args.source, args.scanned_as, args.staged_as,
                             read(args.map) if args.map else None), set()
    if args.ignore:
        with open(args.ignore, encoding="utf-8-sig", errors="replace") as fh:
            ignored = {slashed(line.partition("#")[0].strip()) for line in fh}
    data = relabelled(read_reports("\n".join(
        pathlib.Path(path).read_text(encoding="utf-8-sig") for path in args.files)), source)
    found = data["runs"][0]["results"] if isinstance(data, dict) else data
    found[:] = [r for r in without_doubles(found) if leak_name(r, source) not in ignored]
    write(args.out, data)
    return 0


def is_note(result):
    """A line of secrets.json that says what gitleaks did not read. A leak always has a file."""
    return result.get("RuleID") == "NotChecked" and not result.get("File")


def secret_notes(out_dir):
    if not present(out_dir, "secrets.json"):
        return []
    try:
        return [r["Description"] for r in read(os.path.join(out_dir, "secrets.json")) if is_note(r)]
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise ValueError("secrets.json") from None


def nothing_read(args):
    root, names = listing(args.source)[:2]

    def has_content(name):
        try:
            return os.path.getsize(os.path.join(root, name)) > 0
        except OSError:
            return True

    names = sorted(filter(has_content, names))
    some = ", ".join(coverage.shown(n) for n in names[:FEW]) + (" and more" if len(names) > FEW else "")
    why = ("gitleaks read no file, so nothing was searched for secrets%s. The project's own .gitleaks.toml "
           "was used, and may leave every file out" % (": %d file(s), for instance %s" % (len(names), some) if names else ""))
    write(args.file, read(args.file) + [
        {"RuleID": "NotChecked", "Description": why, "File": "", "StartLine": 0}])
    print("NOT CHECKED: " + why)
    return 0


# ---------------------------------------------------------------- .censorignore

class Mutes:
    """The rules of .censorignore, and how often each was used."""

    def __init__(self, folder):
        self.rules, self.used = [], collections.Counter()
        path = os.path.join(folder, ".censorignore") if folder and os.path.isdir(folder) else None
        if not path or not os.path.lexists(path):
            return
        if os.path.islink(path) or not is_regular(path):
            print("MSG .censorignore is not a regular file and was not used")
            return
        with open(path, encoding="utf-8-sig", errors="replace") as fh:
            for line in fh:
                line = re.sub(r"(^|\s)#.*", "", line).strip()
                if line:
                    kind, _, pattern = line.partition(":")
                    self.rules.append((line, kind.strip(), slashed(pattern.strip())))

    def mutes(self, rule, name):
        """The line that mutes this finding, or None."""
        for line, kind, pattern in self.rules:
            hit = (kind == "path" or kind == rule) and (
                (not pattern and kind != "path")
                or (pattern and name is not None and fnmatch.fnmatchcase(name, pattern)))
            if hit:
                self.used[line] += 1
                return line
        return None

    def report(self):
        if not self.rules:
            return "muted by .censorignore: 0"
        return "muted by .censorignore: %d%s" % (sum(self.used.values()), "".join(
            "; %s: %d" % (coverage.shown(line), count)
            for line, count in sorted(self.used.items())))


# ---------------------------------------------------------------- all results as one list

Hit = collections.namedtuple("Hit", "tool rule name line severity fingerprint")
# What severity says of a hit that is only counted, and of one that was not a finding but
# a script that could not be read.
STYLE, UNREAD = "STYLE", "UNREAD"
# With one of these, shellcheck stopped reading the script: it does not know the shell, or
# cannot parse what is there.
SHELL_UNREAD = {1070, 1071, 1072, 1073, 1088, 1089}
# The scans of the source. The probe and the web root have no source files.
SCANS = {"rules.json": "semgrep", "secrets.json": "gitleaks", "ps.json": "PSScriptAnalyzer",
         "sh.json": "shellcheck"}
FILES = ("rules.json", "secrets.json", "ps.json", "sh.json", "webroot.json", "probe.json")


def hits_in(name, data, source):
    """The findings of one result file. Baselines hold the fingerprints: when their form
    changes, so must BASELINE_VERSION."""
    if name == "rules.json":
        for r in data["results"]:
            rule = r.get("check_id", "").split(".")[-1]
            line = (r.get("start") or {}).get("line")
            severity = ((r.get("extra") or {}).get("severity") or r.get("severity") or "").upper()
            path = source.relative(r.get("path") or "")
            yield Hit("semgrep", rule, path, line, severity,
                      "semgrep:%s:%s:%s" % (rule, path, line))
    elif name == "secrets.json":
        for r in data:
            if is_note(r):
                continue
            path = source.relative(r.get("File") or "")
            yield Hit("gitleaks", r.get("RuleID"), path, r.get("StartLine"), "SECRET",
                      "secret:%s:%s:%s" % (r.get("RuleID"), path, r.get("StartLine")))
    elif name == "ps.json":
        for r in data["results"]:
            path = r.get("ScriptPath") or r.get("ScriptName")
            unread = (r.get("Severity") in (3, "ParseError")
                      or r.get("RuleName") == "NotChecked")
            yield Hit("PSScriptAnalyzer", r.get("RuleName"),
                      source.relative(path) if path else "(PSScriptAnalyzer)", r.get("Line"),
                      UNREAD if unread else STYLE if r.get("kind") == "style" else "", None)
    elif name == "sh.json":
        for r in data["comments"]:
            yield Hit("shellcheck", "SC%s" % r.get("code"), source.relative(r.get("file") or ""),
                      r.get("line"),
                      UNREAD if r.get("code") in SHELL_UNREAD
                      else STYLE if r.get("level") in ("info", "style") else "", None)
    else:
        for f in data["findings"]:
            path = f.get("path")
            if path and path == data.get("root"):  # the same on every machine
                path = "."
            yield Hit(name.split(".")[0], f.get("check"),
                      source.relative(path) if path else None, None,
                      (f.get("severity") or "").upper(),
                      "%s:%s:%s" % (name, f.get("check"), path or "")
                      # "name": the path in full, if it could not be written as it is
                      + (":" + list_id(f["files"]) if "files" in f
                         else ":" + list_id([f["name"]]) if "name" in f else ""))


def list_id(files):
    """The identity of a finding that stands for several files: the whole list, in any order."""
    if not coverage.is_text_list(files):
        raise ValueError("files")
    return "sha256:" + hashlib.sha256(json.dumps(sorted(files)).encode()).hexdigest()


def load(out_dir, name, source):
    """The hits of one result file. Any problem with it is a ValueError."""
    try:
        data = read(os.path.join(out_dir, name))
        return list(hits_in(name, data, source))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise ValueError(name) from None


def present(out_dir, name):
    path = os.path.join(out_dir, name)
    return os.path.isfile(path) and os.path.getsize(path) > 0


class Sieve:
    """Takes out what does not count, and remembers how much that was."""

    def __init__(self, packages, mutes=None):
        self.packages, self.mutes = packages, mutes
        self.folders, self.muted = collections.Counter(), []

    def passes(self, name, hit):
        # A file in the web root or on the site is exposed, whoever wrote it.
        folder = self.packages.folder(hit.name) if name in SCANS else None
        if folder:
            self.folders[folder] += 1
            return False
        line = self.mutes.mutes(hit.rule, hit.name) if self.mutes else None
        if line:
            self.muted.append((hit, line))
        return not line

    def report(self):
        lines = ["%d finding(s) in %s, %s: not counted" % (
                     count, coverage.shown(folder), "left out with --exclude" if is_excluded(folder)
                     else "a package folder, in files that git does not track")
                 for folder, count in sorted(self.folders.items())]
        return lines + ([self.mutes.report()] if self.mutes else [])


def muted(args):
    source, sieve = source_of(args), Sieve(Packages(args.source), Mutes(args.source))
    for name in FILES:
        if present(args.out_dir, name):
            for hit in load(args.out_dir, name, source):
                sieve.passes(name, hit)
    for line in sieve.report():
        print("  " + line)
    return 0


def notes(args):
    """What has to stand next to the verdict."""
    source = source_of(args)
    sieve = Sieve(Packages(args.source), Mutes(args.source) if args.trust else None)
    try:
        for why in secret_notes(args.out_dir):
            print(why)
    except ValueError:
        print("secrets.json cannot be read, so nobody knows what gitleaks read")
    if present(args.out_dir, "rules.json"):
        try:
            censor = read(os.path.join(args.out_dir, "rules.json"))["censor"]
            found, utf16 = censor["without_rules"], censor.get("utf16_files")
            compiled = censor.get("compiled_files")
        except (OSError, ValueError, KeyError, TypeError):
            found, utf16, compiled = {}, 0, 0
        if found:
            print(counted(found))
        if compiled:
            print(counted_compiled(compiled))
        if utf16:
            print("%d file(s) are in UTF-16, in which gitleaks finds nothing" % utf16)
    names = script_files(args.source)
    for name, tool in SCANS.items():
        if names.get(tool) and not present(args.out_dir, name):
            print("%d %s script(s) were not read: no result from %s"
                  % (len(names[tool]), SCRIPT_KINDS[tool], tool))
    number, places = 0, []
    for name in ("ps.json", "sh.json"):
        if not present(args.out_dir, name):
            continue
        try:
            here = sum(hit.severity == "" and sieve.passes(name, hit)
                       for hit in load(args.out_dir, name, source))
        except ValueError:
            print("%s cannot be read, so its findings are not counted" % name)
            continue
        if here:
            number += here
            places.append(name)
    if number:
        print("%d PowerShell/shell finding(s) that need an answer do NOT fail this gate; see %s"
              % (number, ", ".join(places)))
    return 0


def not_scanned(args, source, packages):
    """{file that a scanner left out or could not read, as the reports name it: why}."""
    names, scripts_of = {}, script_files(args.source)
    for name, tool in SCANS.items():
        if tool in SCRIPT_KINDS and present(args.out_dir, name):
            load(args.out_dir, name, source)
            try:
                gaps = script_gaps(name, read(os.path.join(args.out_dir, name)), source, scripts_of[tool])
            except (KeyError, TypeError):  # it does not say what was read
                raise ValueError(name) from None
            names.update((n, why) for n, why in gaps.items() if not packages.folder(n))
    if "rules.json" in args.needed and present(args.out_dir, "rules.json"):
        load(args.out_dir, "rules.json", source)
        names.update((read(os.path.join(args.out_dir, "rules.json")).get("censor") or {})
                     .get("not_checked") or {})
    return names


def identity(given, name, why):
    """What a baseline keeps of a file that was not scanned. None if its content cannot be
    read, or if the name in brackets says that no file explains the failure: nobody can
    accept what nobody can compare later."""
    if name.startswith("("):
        return None
    if given and not os.path.isdir(given):
        given = os.path.dirname(os.path.abspath(given))
    path, entry = os.path.join(given or ".", name), {"reason": why}
    try:
        if coverage.is_link(os.lstat(path)):
            entry["link"] = slashed(os.readlink(path))
        if not os.path.isfile(path):
            return None
        digest = hashlib.sha256()
        with open(path, "rb") as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                digest.update(block)
    except (OSError, ValueError):
        return None
    return dict(entry, sha256=digest.hexdigest())


def read_baseline(path):
    """(fingerprints, {unscanned file: identity}) that were accepted, or None if it is no good."""
    try:
        data = read(path)
        known, files = data["fingerprints"], data["not_scanned"]
        if (data["version"] == BASELINE_VERSION and coverage.is_text_list(known)
                and isinstance(files, dict) and all(isinstance(e, dict) for e in files.values())):
            return set(known), files
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        pass
    return None


def is_serious(name, severity, level):
    if name == "rules.json":
        return severity == "ERROR" or (level == "high" and severity == "WARNING")
    if name == "webroot.json":
        return severity == "CRITICAL" or (level == "high" and severity == "HIGH")
    return severity in ("SECRET", "HIGH")


def gate(args):
    source, packages = source_of(args), Packages(args.source)
    sieve = Sieve(packages, Mutes(args.source) if args.trust else None)
    current, serious, accepted, accepted_files = set(), set(), set(), {}
    if args.baseline and not args.update_baseline and os.path.exists(args.baseline):
        known = read_baseline(args.baseline)
        if known is None:
            print("MSG the baseline %s is of an older version or cannot be read. Write it "
                  "again with --update-baseline, and review what it accepts" % args.baseline)
            return 5
        accepted, accepted_files = known
    for name in args.needed:
        try:
            found = load(args.out_dir, name, source)
        except ValueError:
            print("MSG %s is missing or cannot be read: that scan did not work" % name)
            if args.partial:
                continue
            return 1
        for hit in found:
            if not sieve.passes(name, hit):
                continue
            current.add(hit.fingerprint)
            if is_serious(name, hit.severity, args.level):
                serious.add(hit.fingerprint)
    for line in sieve.report():
        print("MSG " + line)
    try:
        unread = not_scanned(args, source, packages)
    except ValueError as exc:
        print("MSG %s cannot be read: that scan did not work" % exc)
        if not args.partial:
            return 1
        unread = {}
    if args.some_unread and not unread and not args.partial:
        print("MSG a scan left files out, but its report named no file")
        return 3
    files = {n: identity(args.source, n, why) for n, why in unread.items()}
    if args.update_baseline:
        new = {n for n in files if not files[n]}
    else:
        new = {n for n in files if not files[n] or accepted_files.get(n) != files[n]}
        if len(new) < len(files):
            print("MSG %d file(s) that were not scanned are accepted by the baseline"
                  % (len(files) - len(new)))
    if new:
        print("MSG %d file(s) were not scanned, or only in part:" % len(new))
        for name in sorted(new)[:LIST_CAP]:
            print("MSG     %s: %s%s" % (
                coverage.shown(name), coverage.shown(str(unread[name])),
                "" if name.endswith("/") else ", and it cannot be read, so no baseline can accept it"
                if not files[name] and not name.startswith("(")
                else ", and it changed since it was accepted" if name in accepted_files else ""))
        if len(new) > LIST_CAP:
            print("MSG     and %d more" % (len(new) - LIST_CAP))
        if not args.partial:
            return 3
    if args.baseline and args.update_baseline:
        files = {n: files[n] for n in sorted(files) if files[n]}
        write(args.baseline, {"version": BASELINE_VERSION, "fingerprints": sorted(current),
                              "not_scanned": files})
        print("MSG baseline written: %d finding(s) and %d unscanned file(s) accepted -> %s"
              % (len(current), len(files), args.baseline))
        print("GATE -1")
        return 0
    if args.baseline and os.path.exists(args.baseline):
        print("MSG %d serious finding(s): %d baselined, %d new"
              % (len(serious), len(serious & accepted), len(serious - accepted)))
        serious -= accepted
    print("GATE %d" % len(serious))
    return 0


# ---------------------------------------------------------------- hits for the reviewers

def owed(source, tool):
    """Should this source have a result from the tool? Only scripts have a script scan."""
    return tool not in SCRIPT_KINDS or bool(script_files(source)[tool])


def hits(args):
    root = os.path.realpath(args.source)
    out = coverage.output_path(args.out, root if os.path.isdir(root) else os.path.dirname(root), "--out")
    if coverage.same_file(out, args.coverage) or any(
            coverage.same_file(out, os.path.join(args.out_dir, name)) for name in FILES):
        raise coverage.Bad("--out must not be a file that is read here")
    source, sieve = source_of(args), Sieve(Packages(args.source), Mutes(args.source))
    plan = read(args.coverage)
    # Deleted first, so that old hits cannot pass for new ones.
    if os.path.lexists(out):
        os.remove(out)
    batch_of = {fold(f): b["id"] for b in plan["batches"] for f in b["files"]}
    skipped = {fold(s["file"]): s["reason"] for s in plan["skipped"]}
    batches, others, number = {b["id"]: [] for b in plan["batches"]}, [], 0
    style, no_result = collections.Counter(), []
    for name, tool in SCANS.items():
        if not present(args.out_dir, name):
            if owed(args.source, tool):
                no_result.append({"tool": tool, "why": "no result from %s: it failed, was not "
                                  "asked for or is not installed" % tool})
            continue
        if name == "secrets.json":
            no_result += [{"tool": tool, "why": why} for why in secret_notes(args.out_dir)]
        for hit in load(args.out_dir, name, source):
            if not sieve.passes(name, hit):
                continue
            if hit.severity == STYLE:
                style[tool] += 1
                continue
            batch = batch_of.get(fold(hit.name))
            why = next((reason for folder, reason in skipped.items()
                        if fold(hit.name) == folder
                        or folder.endswith("/") and fold(hit.name).startswith(folder)),
                       "not in the plan")
            number += 1
            entry = {"hit": "hit-%d" % number, "tool": hit.tool, "rule": hit.rule,
                     "file": hit.name, "line": hit.line}
            if batch:
                batches[batch].append(entry)
                continue
            others.append(dict(entry, reason=why))
    muted_hits = [{"hit": "hit-%d" % n, "tool": hit.tool, "rule": hit.rule, "file": hit.name, "line": hit.line,
                   "muted_by": line} for n, (hit, line) in enumerate(
                       ((h, by) for h, by in sieve.muted if h.severity != STYLE), number + 1)]
    write(out, {"batches": batches, "not_in_a_batch": others, "muted_hits": muted_hits, "no_result": no_result,
                     "style": dict(style), "not_counted": sieve.report()[:-1],
                     "muted": sieve.mutes.report()})
    print("%d hit(s): %d for the batch reviewers, %d in files outside every batch"
          % (number, number - len(others), len(others)))
    if muted_hits:
        print("%d hit(s) that .censorignore mutes: each needs an answer too" % len(muted_hits))
    for tool, what in SCRIPT_KINDS.items():
        if style[tool]:
            print("%d %s style finding(s), which need no answer" % (style[tool], what))
    for entry in no_result:
        print(entry["why"])
    for line in sieve.report():
        print(line)
    return 0


def run(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name, function, *options):
        sub = commands.add_parser(name)
        for option in options:
            sub.add_argument(option, required=True)
        sub.set_defaults(run=function)
        return sub

    command("skip-names", lambda a: print("\n".join(skip_names(os.path.abspath(a.source)))) or 0,
            "--source")
    command("names", names_of, "--source")
    command("unreadable", unreadable, "--source")
    command("check-exclude", check_exclude, "--source")
    copier = command("stage", stage, "--source", "--to", "--map")
    copier.add_argument("--tool", choices=("semgrep", "gitleaks"), required=True)
    command("language-rules", language_rules, "--language")
    finder = command("scripts", scripts, "--source")
    finder.add_argument("--tool", choices=sorted(SCRIPT_KINDS), required=True)
    finder.add_argument("--form", choices=("nul", "json", "count"), required=True)
    command("script-report", script_report, "--source", "--scanned-as", "--reports",
            "--read").add_argument("--out")
    labels = command("relabel", relabel, "--source", "--scanned-as", "--out")
    labels.add_argument("--ignore")
    labels.add_argument("--staged-as")
    labels.add_argument("--map")
    labels.add_argument("files", nargs="+")
    command("nothing-read", nothing_read, "--source", "--file")
    checked = command("rules", rules, "--source", "--scanned-as", "--file")
    checked.add_argument("--out")
    checked.add_argument("--staged-as")
    checked.add_argument("--map")
    checked.add_argument("--trust", action="store_true")
    command("muted", muted, "--out-dir", "--source")
    command("notes", notes, "--out-dir", "--source").add_argument("--trust", action="store_true")
    gated = command("gate", gate, "--out-dir")
    gated.add_argument("--level", choices=("error", "high", "none"), required=True)
    gated.add_argument("--source")
    gated.add_argument("--baseline")
    gated.add_argument("--update-baseline", action="store_true")
    gated.add_argument("--partial", action="store_true")
    gated.add_argument("--trust", action="store_true")
    gated.add_argument("--some-unread", action="store_true")
    gated.add_argument("needed", nargs="*")
    command("hits", hits, "--out-dir", "--source", "--coverage", "--out")
    args = coverage.parse_arguments(parser, argv)
    read_excluded(getattr(args, "out_dir", None))
    return args.run(args)


def main():
    coverage.end_on_term()
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="backslashreplace")
    try:
        return run(sys.argv[1:])
    except ValueError as exc:
        if str(exc) in FILES:
            print("scan_results: %s cannot be read" % exc, file=sys.stderr)
        else:
            print("scan_results: a file could not be read as JSON", file=sys.stderr)
    except coverage.Bad as exc:
        print("scan_results: %s" % exc, file=sys.stderr)
    except Exception as exc:
        # The type only: a message or traceback can repeat the input.
        print("scan_results: failed (%s)" % type(exc).__name__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
