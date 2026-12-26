"""Do the semgrep rules find what their fixtures say, and nothing else?

Usage: check_fixtures.py <rules folder>
In <rules folder>/tests a comment "ruleid: <id>" says that the rule must hit the next line, and
"ok: <id>" that it must not. Several such comments may stand above one line. A failure is:
  - a line marked "ruleid" without its hit, and a line marked "ok" with one;
  - a hit on a line without a mark, whichever rule file it comes from;
  - a rule without a "ruleid" or without an "ok" line, and a mark for a rule that does not exist;
  - a fixture without marks, one that semgrep did not scan, and any error of semgrep.
"semgrep --test" is not used: it pairs a rule file with fixtures of the same file name, and when
no name fits it tests nothing and still exits 0.
Exit: 0 everything fits, 1 it does not, 2 semgrep could not be run.
"""
import json
import pathlib
import re
import subprocess
import sys

MARK = re.compile(r"^\s*(?://|#)\s*(ruleid|ok):\s*(.*)$")
RULE = re.compile(r"""^[ \t]*(?:-[ \t]+)?id:[ \t]*["']?([\w-]+)["']?[ \t]*(?:#.*)?$""", re.M)
# The folder is called "tests", which semgrep leaves out unless its ignore files are off.
OPTIONS = ("--quiet", "--json", "--metrics=off", "--disable-version-check", "--no-git-ignore",
           "--disable-nosem", "--x-ignore-semgrepignore-files")


def marks_in(text):
    """{(line number, rule): "ruleid" or "ok"}. A mark holds for the next line without one."""
    found, waiting = {}, []
    for number, line in enumerate(text.splitlines(), 1):
        mark = MARK.match(line)
        if mark:
            # after the ids there may be a remark: "ok: some-rule (why)"
            ids = re.match(r"[\w-]+(?:\s*,\s*[\w-]+)*", mark[2])
            waiting += [(i, mark[1]) for i in re.split(r"\s*,\s*", ids[0])] if ids else [("", mark[1])]
            continue
        for rule, kind in waiting:
            found[number, rule] = kind
        waiting = []
    for rule, kind in waiting:  # at the end of the file, with no line below
        found[0, rule] = kind
    return found


def problems(rules, fixtures, report):
    """What does not fit. rules: {rule file: [ids]}, fixtures: {name: text}, and report:
    semgrep's JSON, with the paths as in fixtures."""
    known = {rule: name for name, ids in rules.items() for rule in ids}
    said = ["semgrep reports an error: %s" % str(e.get("message") or e)[:300]
            for e in report.get("errors") or []]
    said += ["%s holds no rules" % name for name, ids in rules.items() if not ids]
    scanned = set((report.get("paths") or {}).get("scanned") or [])
    hits = {}
    for r in report.get("results") or []:
        hits.setdefault(r["path"], set()).add((r["start"]["line"], r["check_id"].split(".")[-1]))
    seen = {"ruleid": set(), "ok": set()}
    for name, text in sorted(fixtures.items()):
        marks, found = marks_in(text), hits.pop(name, set())
        if name not in scanned:
            said.append("%s was not scanned" % name)
        if not marks:
            said.append("%s has no marks" % name)
        for (line, rule), kind in sorted(marks.items()):
            where = "%s:%d %s" % (name, line, rule)
            if rule not in known:
                said.append("%s: there is no such rule" % where)
                continue
            seen[kind].add(rule)
            if kind == "ruleid" and (line, rule) not in found:
                said.append("%s: marked ruleid, but not hit" % where)
            if kind == "ok" and (line, rule) in found:
                said.append("%s: marked ok, but hit" % where)
        said += ["%s:%d %s: hit, but not marked" % (name, line, rule)
                 for line, rule in sorted(found - set(marks))]
    said += ["%s: hit, but it is no fixture" % name for name in sorted(hits)]
    for kind, ids in seen.items():
        said += ["%s (%s) has no line marked %s" % (rule, known[rule], kind)
                 for rule in sorted(set(known) - ids)]
    return said


def main(folder):
    folder = pathlib.Path(folder).resolve()
    files = sorted(folder.glob("*.yml"))
    paths = sorted(p for p in (folder / "tests").rglob("*") if p.is_file())
    if not files or not paths:
        print("no rule files or no fixtures in %s" % folder)
        return 1
    fixtures = {p.as_posix(): p.read_text(encoding="utf-8") for p in paths}
    rules = {f.name: RULE.findall(f.read_text(encoding="utf-8")) for f in files}
    command = ["semgrep", *OPTIONS]
    for f in files:
        command += ["--config", str(f)]
    try:
        done = subprocess.run(command + [str(folder / "tests")], cwd=folder, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, encoding="utf-8", errors="replace")
        report = json.loads(done.stdout)
    except (OSError, ValueError) as exc:
        print("semgrep gave no result: %s" % exc)
        return 2
    if done.returncode:
        said = [str(e.get("message") or e)[:300] for e in report.get("errors") or []]
        print("semgrep ended with exit %d: %s" % (done.returncode, "\n".join([done.stderr[-500:], *said])))
        return 2

    def posix(path):
        return pathlib.Path(folder, path).as_posix()

    for r in report["results"]:
        r["path"] = posix(r["path"])
    report["paths"]["scanned"] = [posix(p) for p in report["paths"]["scanned"]]
    said = problems(rules, fixtures, report)
    for line in said:
        print(line.replace(folder.as_posix() + "/", ""))
    kinds = [kind for text in fixtures.values() for kind in marks_in(text).values()]
    print("%d rules, %d fixtures, %d lines marked ruleid and %d marked ok: %d problem(s)" % (
        sum(map(len, rules.values())), len(fixtures), kinds.count("ruleid"), kinds.count("ok"), len(said)))
    return 1 if said else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: check_fixtures.py <rules folder>")
    sys.exit(main(sys.argv[1]))
