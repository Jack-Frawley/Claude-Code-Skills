#!/usr/bin/env python3
"""Check that the evidence quoted by each finding exists where it is cited.

    python check_evidence.py --source <root> --findings <in.json> --out <out.json>

The input is a list of findings, or an object with a "findings" list. The output
has the same shape, with the quoted "evidence" removed from every finding and
"evidence_status" added:

    ok, moved (line and end_line corrected: the quote stands once in the file, and is
    long enough to prove something), ambiguous, no-match, missing-file,
    outside-root, absence, secret, live, invalid (see "evidence_note")

A finding may carry "certainty": "uncertain", and only that value. "if_proven", one
of the five severities, is then required, and refused without it.

An older --out file is deleted once the arguments are accepted and the findings
file has been read, so a run that fails after that leaves no results behind.

Exit status: 0 nothing needs attention, 1 at least one finding is ambiguous,
no-match, missing-file, outside-root or invalid, 2 the run itself failed.

Quoted evidence and source text are never printed: either can hold a password.
Python 3.9+, standard library only.
"""
import argparse
import json
import os
import re
import stat
import sys
import tempfile
import time

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
KINDS = ("code", "absence", "secret", "live")
TEXT_FIELDS = ("title", "baseline", "exploit", "fix", "reviewer")
ATTENTION = ("ambiguous", "no-match", "missing-file", "outside-root", "invalid")
# Fewer letters and digits than this and a quote ("}", "();") proves nothing.
MIN_QUOTE_CHARS = 2
# Part of a line says less than a whole one, so it has to be longer.
MIN_FRAGMENT_CHARS = 8
# A quote found on another line than the cited one has nothing but its own text to prove it.
MIN_MOVED_CHARS = 12
# Real findings are a few levels deep. Far deeper ones exhaust the recursion limit.
MAX_DEPTH = 100


class Verdict(Exception):
    """Ends the check of one finding. The note must never quote anything."""

    def __init__(self, status, note=None):
        super().__init__(status)
        self.status = status
        self.note = note


def normalised_lines(text):
    """Lines split on \\r\\n, \\n and \\r only, with whitespace runs collapsed."""
    return [" ".join(line.split()) for line in re.split(r"\r\n|\r|\n", text)]


def path_parts(path):
    """The parts of a root-relative path, refusing one that is not."""
    if "\x00" in path:
        raise Verdict("invalid", "file holds a NUL character")
    parts = path.replace("\\", "/").split("/")
    # Windows ignores trailing spaces and dots, so ".. " can still climb.
    climbs = any(p.rstrip(" .") == "" and p.count(".") >= 2 for p in parts)
    if parts[0] == "" or re.match(r"[A-Za-z]:", path) or climbs:
        raise Verdict("outside-root", "file must be a path inside the source")
    return parts


def resolve(root, path):
    """The real path of a root-relative path, refusing anything that leaves."""
    real = os.path.realpath(os.path.join(root, *path_parts(path)))
    if not is_inside(root, real):
        raise Verdict("outside-root", "file resolves outside the source")
    return real


def is_inside(root, real):
    root, real = os.path.normcase(root), os.path.normcase(real)
    try:
        return os.path.commonpath([root, real]) == root
    except ValueError:  # different drives
        return False


def reaches(root, path):
    """True if path or a folder above it is the root itself, however spelled.

    \\\\?\\C:\\x, \\\\localhost\\C$\\x and C:\\x are one folder and three strings.
    Parts of path that do not exist yet are passed over.
    """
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


def alnum_count(text):
    return sum(c.isalnum() for c in text)


def read_source(real):
    if not os.path.isfile(real):
        raise Verdict("missing-file")
    try:
        with open(real, "rb") as fh:
            data = fh.read()
    except OSError:
        raise Verdict("missing-file", "file could not be read") from None
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


def require_text(finding, field, may_be_empty=True):
    value = finding.get(field)
    if not isinstance(value, str) or not (may_be_empty or value.strip()):
        raise Verdict("invalid", "%s is missing or is not text" % field)
    return value


def require_lines(finding):
    line, end = finding.get("line"), finding.get("end_line")
    # type(), not isinstance(): True is an int and is not a line number.
    if type(line) is not int or line < 1:
        raise Verdict("invalid", "line must be a whole number, 1 or more")
    if type(end) is not int or end < line:
        raise Verdict("invalid", "end_line must be a whole number, line or more")
    return line


def in_history(finding):
    """True if the finding names a commit; an absent or blank one is none."""
    commit = finding.get("commit")
    if commit is None or (isinstance(commit, str) and not commit.strip()):
        return False
    if not (isinstance(commit, str)
            and re.fullmatch(r"[0-9a-fA-F]{7,64}", commit.strip())):
        raise Verdict("invalid", "commit must be a hash of 7 to 64 hex characters")
    return True


def check_common(finding, duplicates):
    ident = finding.get("id")
    if type(ident) not in (str, int) or not str(ident).strip():
        raise Verdict("invalid", "id is missing or is not text or a number")
    if str(ident) in duplicates:
        raise Verdict("invalid", "id is used by more than one finding")
    for field in TEXT_FIELDS:
        require_text(finding, field)
    if finding.get("severity") not in SEVERITIES:
        raise Verdict("invalid", "severity must be one of " + ", ".join(SEVERITIES))
    if finding.get("kind") not in KINDS:
        raise Verdict("invalid", "kind must be one of " + ", ".join(KINDS))
    check_certainty(finding)


def check_certainty(finding):
    """A key that is there with a null value is wrong too, not absent."""
    if "certainty" not in finding:
        if "if_proven" in finding:
            raise Verdict("invalid", "if_proven is only for an uncertain finding")
        return
    if finding["certainty"] != "uncertain":
        raise Verdict("invalid", "certainty may only be uncertain, or left out")
    if finding.get("if_proven") not in SEVERITIES:
        raise Verdict("invalid", "an uncertain finding needs if_proven, one of "
                                 + ", ".join(SEVERITIES))


def match_quote(finding, root):
    """Judge a "code" finding, correcting its line numbers if the quote moved."""
    real = resolve(root, require_text(finding, "file", may_be_empty=False))
    line = require_lines(finding)

    quote = normalised_lines(require_text(finding, "evidence", may_be_empty=False))
    lead = 0
    while quote and not quote[0]:
        quote.pop(0)
        lead += 1
    while quote and not quote[-1]:
        quote.pop()
    if alnum_count("".join(quote)) < MIN_QUOTE_CHARS:
        raise Verdict("invalid", "evidence is too short to prove anything")

    source = normalised_lines(read_source(real))
    size = len(quote)
    starts = [i for i in range(len(source) - size + 1)
              if source[i:i + size] == quote]
    # "line" may point at the quote's first line, or at a blank line it began with.
    for start in (line - 1, line - 1 + lead):
        if start in starts:
            finding["end_line"] = start + size
            raise Verdict("ok")
    if size == 1 and line <= len(source) and is_part_of(quote[0], source[line - 1]):
        if alnum_count(quote[0]) >= MIN_FRAGMENT_CHARS:
            finding["end_line"] = line
            raise Verdict("ok")
        if not starts:
            raise Verdict("invalid", "evidence is a short part of a line; "
                                     "quote the whole line")
    if len(starts) == 1:
        if alnum_count("".join(quote)) < MIN_MOVED_CHARS:
            raise Verdict("invalid", "evidence is not at the cited line, and too short to be "
                                     "looked for elsewhere")
        if size == 1 and sum(is_part_of(quote[0], text) for text in source) > 1:
            raise Verdict("ambiguous")
        finding["line"] = starts[0] + 1
        finding["end_line"] = starts[0] + size
        raise Verdict("moved")
    raise Verdict("ambiguous" if starts else "no-match")


def is_part_of(fragment, line):
    """True if fragment is in line without cutting a word in half."""
    pattern = re.escape(fragment)
    if re.match(r"\w", fragment[0]):
        pattern = r"(?<!\w)" + pattern
    if re.match(r"\w", fragment[-1]):
        pattern += r"(?!\w)"
    return re.search(pattern, line) is not None


def judge(finding, root, duplicates, quoted):
    check_common(finding, duplicates)
    kind = finding["kind"]
    if kind == "code":
        match_quote(finding, root)
    if kind == "absence":
        searched = finding.get("searched")
        if not (isinstance(searched, list) and searched
                and all(isinstance(s, str) and s.strip() for s in searched)):
            raise Verdict("invalid", "searched must list what was searched")
        # Nothing is read, but a later step must not be sent outside the source.
        if finding.get("file") not in (None, ""):
            resolve(root, require_text(finding, "file"))
    if kind == "secret":
        if quoted:
            raise Verdict("invalid", "a secret finding must not quote evidence")
        real = resolve(root, require_text(finding, "file", may_be_empty=False))
        history = in_history(finding)
        require_lines(finding)
        # A secret found in git history need not be in the tree any more. The
        # hash is only checked for shape: git is never run on audited source.
        if not history and not os.path.isfile(real):
            raise Verdict("missing-file")
    if kind == "live":
        url = require_text(finding, "file", may_be_empty=False)
        if not re.match(r"https?://[^/\s]", url, re.IGNORECASE):
            raise Verdict("invalid", "a live finding needs a URL in file")
    raise Verdict(kind)


def without_evidence(value):
    """A copy with every "evidence" key removed, however deeply it is nested."""
    if isinstance(value, dict):
        return {k: without_evidence(v) for k, v in value.items()
                if k.lower() != "evidence"}
    if isinstance(value, list):
        return [without_evidence(v) for v in value]
    return value


def too_deep(value):
    """True if value nests past MAX_DEPTH. A loop, so it cannot itself overflow."""
    pending = [(value, 1)]
    while pending:
        item, depth = pending.pop()
        if isinstance(item, (dict, list)):
            if depth > MAX_DEPTH:
                return True
            children = item.values() if isinstance(item, dict) else item
            pending.extend((child, depth + 1) for child in children)
    return False


def check_finding(finding, root, duplicates):
    """Return the finding as it is to be written out."""
    if not isinstance(finding, dict):
        # It could be a bare quote, so none of it is carried over.
        return {"evidence_status": "invalid",
                "evidence_note": "finding is not an object"}
    if too_deep(finding):
        stub = {"evidence_status": "invalid",
                "evidence_note": "finding is nested too deeply"}
        if type(finding.get("id")) in (str, int):
            stub["id"] = finding["id"]
        return stub
    work = {k: v for k, v in without_evidence(finding).items()
            if k.lower() not in ("evidence_status", "evidence_note")}
    if finding.get("kind") == "code":
        work["evidence"] = finding.get("evidence")
    quoted = any(k.lower() == "evidence" and v not in (None, "")
                 for k, v in finding.items())
    try:
        judge(work, root, duplicates, quoted)
    except Verdict as verdict:
        status, note = verdict.status, verdict.note
    except Exception as exc:  # one bad finding must not stop the others
        status, note = "invalid", "could not be checked (%s)" % type(exc).__name__
    work.pop("evidence", None)
    work["evidence_status"] = status
    if note:
        work["evidence_note"] = note
    return work


def duplicate_ids(findings):
    seen, duplicates = set(), set()
    for finding in findings:
        if isinstance(finding, dict) and type(finding.get("id")) in (str, int):
            ident = str(finding["id"])
            (duplicates if ident in seen else seen).add(ident)
    return duplicates


def same_file(a, b):
    try:
        return os.path.samefile(a, b)
    except OSError:
        return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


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


def fail(message):
    print("check_evidence: " + message, file=sys.stderr)
    return 2


def parse_arguments(parser, argv):
    """As arg_name in common.sh: argparse alone would repeat an argument that it does not know."""
    args, unknown = parser.parse_known_args(argv)
    if unknown:
        parser.error("unknown argument: " + (re.match("[A-Za-z0-9-]*", unknown[0]).group()
                                             if unknown[0].startswith("-") else "one more address or value"))
    return args


def run(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", required=True, help="root of the audited source")
    parser.add_argument("--findings", required=True, help="findings JSON to check")
    parser.add_argument("--out", required=True, help="where to write the result")
    args = parse_arguments(parser, argv)

    root = os.path.realpath(args.source)
    if not os.path.isdir(root):
        return fail("--source is not a directory")
    # Resolved once: what is checked here is what is deleted and written.
    out = os.path.realpath(args.out)
    if same_file(out, args.findings):
        return fail("--out must not be the findings file")
    if is_inside(root, out) or reaches(root, out):
        return fail("--out must be outside --source")
    if os.path.islink(args.out) or (
            os.path.lexists(out) and not stat.S_ISREG(os.lstat(out).st_mode)):
        return fail("--out exists and is not a regular file")

    # Read first: with the arguments swapped, --out is the only copy of the findings.
    with open(args.findings, "rb") as fh:
        raw = fh.read()
    # Then delete, so that old results cannot pass for new ones.
    if os.path.lexists(out):
        os.remove(out)

    too_nested = "findings file is nested too deeply to read"
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except RecursionError:
        return fail(too_nested)
    findings = data.get("findings") if isinstance(data, dict) else data
    if not isinstance(findings, list):
        return fail("expected a list of findings, or an object with a findings list")

    duplicates = duplicate_ids(findings)
    checked = [check_finding(f, root, duplicates) for f in findings]
    if isinstance(data, dict):
        if too_deep({k: v for k, v in data.items() if k != "findings"}):
            return fail(too_nested)
        data = without_evidence({k: v for k, v in data.items() if k != "findings"})
        data["findings"] = checked
    else:
        data = checked
    write_json(out, data)

    # Findings are named by position: an id is free text and could hold anything.
    attention = 0
    for number, finding in enumerate(checked, 1):
        if finding["evidence_status"] in ATTENTION:
            attention += 1
            print("finding %d: %s" % (number, finding["evidence_status"]))
    print("%d finding(s) checked, %d need attention" % (len(checked), attention))
    return 1 if attention else 0


def main():
    try:
        return run(sys.argv[1:])
    except Exception as exc:
        # The type only: a message or traceback can repeat the input.
        return fail("failed (%s)" % type(exc).__name__)


if __name__ == "__main__":
    sys.exit(main())
