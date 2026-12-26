"""Tests for plugins/censor/scripts/scan_results.py.

The scanners' reports are written by hand here, so no scanner is needed. All source
files, names and values are invented.
"""
import hashlib
import importlib.util
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[1]
GIT = shutil.which("git")
SCRIPT = str(REPO / "plugins/censor/scripts/scan_results.py")


class Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = os.path.realpath(folder.name)
        self.out = os.path.join(self.tmp, "out")
        os.makedirs(self.out)
        os.makedirs(os.path.join(self.tmp, "site"))

    def write(self, name, text="x = 1\n"):
        path = os.path.join(self.tmp, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text if isinstance(text, str) else json.dumps(text))
        return path

    def read(self, name):
        with open(os.path.join(self.tmp, *name.split("/")), encoding="utf-8") as fh:
            return json.load(fh)

    def run_script(self, code, *args, stdin=None, exclude=""):
        done = subprocess.run([sys.executable, "-I", SCRIPT, *args], cwd=self.tmp,
                              capture_output=True, text=True, encoding="utf-8", input=stdin,
                              env=dict(os.environ, CENSOR_EXCLUDE=exclude))
        self.assertEqual(done.returncode, code, done.stdout + done.stderr)
        return done.stdout

    def semgrep(self, scanned, results=(), errors=()):
        """A report as semgrep writes it for a full source path."""
        full = [os.path.join(self.tmp, "site", *n.split("/")) for n in scanned]
        return {"paths": {"scanned": full}, "errors": list(errors), "results": [
            {"check_id": "rules." + rule, "path": os.path.join(self.tmp, "site", *n.split("/")),
             "start": {"line": line}, "extra": {"severity": severity}}
            for rule, n, line, severity in results]}

    def script_reports(self, ps=(), sh=(), scanned=None):
        """ps.json and sh.json, by default as if every script had been read."""
        for tool, name, key, found in (("PSScriptAnalyzer", "ps.json", "results", ps),
                                       ("shellcheck", "sh.json", "comments", sh)):
            if found is not None:
                read = self.scripts(tool) if scanned is None else scanned
                self.write("out/" + name, {key: list(found), "scanned": read})

    def scripts(self, tool, source="site"):
        return json.loads(self.run_script(0, "scripts", "--tool", tool, "--source", source,
                                          "--form", "json"))

    def track(self, *names):
        """Make the source a git project that tracks these files."""
        if not GIT:
            self.skipTest("git is not installed")
        site = os.path.join(self.tmp, "site")
        for args in (["init", "-q"], ["add", "-f", *names])[:2 if names else 1]:
            subprocess.run([GIT, "-c", "core.autocrlf=false", *args], cwd=site, check=True,
                           capture_output=True)

    def rules(self, code, report, *extra, source="site", exclude=""):
        self.write("raw.json", report)
        return self.run_script(code, "rules", "--source", source, "--scanned-as",
                               os.path.join(self.tmp, *source.split("/")),
                               "--file", "raw.json", "--out", "out/rules.json", *extra, exclude=exclude)

    def not_checked(self):
        return self.read("out/rules.json")["censor"]["not_checked"]

    def link(self, target, name):
        path = os.path.join(self.tmp, "site", name)
        try:
            os.symlink(target, path)
        except OSError:
            self.skipTest("links cannot be made here")


def load_script():
    spec = importlib.util.spec_from_file_location("censor_scan_results", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class InProcess(Base):
    """What cannot be made on every system: pipes, unreadable files and odd names."""

    def test_only_regular_files_are_opened(self):
        module, path = load_script(), self.write("site/x.inc", "<?php")
        self.assertEqual(module.contents(path, 5), b"<?php")
        pipe = os.stat_result((stat.S_IFIFO | 0o644,) + (0,) * 9)
        with mock.patch.object(module.os, "stat", return_value=pipe), \
                mock.patch("builtins.open", side_effect=AssertionError("opened")):
            self.assertIsNone(module.contents(path, 5))

    def test_a_file_that_cannot_be_opened_is_named(self):
        module = load_script()
        for name in ("a.py", "notes.txt", "Rakefile", "LICENSE"):
            self.write("site/" + name)
        site = os.path.join(self.tmp, "site")
        data = {"results": [], "paths": {"scanned": [os.path.join(site, "a.py")]}}
        with mock.patch("builtins.open", side_effect=PermissionError):
            left = module.LeftOut(site, data, module.Source(site), False, module.Packages(site))
        self.assertEqual(left.problems, dict.fromkeys(("a.py", "notes.txt", "Rakefile", "LICENSE"), "unreadable"))
        self.assertEqual({e: sorted(n) for e, n in left.without_rules.items()}, {"(no ending)": ["LICENSE", "Rakefile"]})

    def test_printed_names(self):
        module = load_script()
        shown = module.coverage.shown
        self.assertEqual(shown("a b/\u00e9::x#.py"), "a b/\u00e9::x#.py")
        for name in ("a\n::error::x", "::error::x", " ::error::x", "x##[error]y", "\x1b[2J", "\udc80"):
            said = shown(name)
            self.assertTrue(said.isprintable(), said)
            self.assertNotRegex(said, r"^\s*::|##")
            self.assertEqual(json.loads(said), name)


class LeftOut(Base):
    def test_all_scanned(self):
        self.write("site/a.py")
        self.write("site/notes.md")  # no rule reads it, so nothing is missing
        self.rules(0, self.semgrep(["a.py"], [("r", "a.py", 1, "ERROR")]))
        data = self.read("out/rules.json")
        self.assertEqual(data["censor"]["not_checked"], {})
        self.assertEqual(data["results"][0]["path"].replace("\\", "/"), "site/a.py")

    def test_unscanned_code_is_named(self):
        for name in ("a.py", "tests/b.js", "Dockerfile", "old.inc", ".github/workflows/ci.yml"):
            self.write("site/" + name, "<?php\n")
        self.write("site/text.inc", "plain")
        self.write("site/data.yml")
        said = self.rules(4, self.semgrep(["a.py"]))
        self.assertEqual(set(self.read("out/rules.json")["censor"]["not_checked"]),
                         {"tests/b.js", "Dockerfile", "old.inc", ".github/workflows/ci.yml"})
        self.assertIn("tests/b.js: not scanned", said)

    def test_nothing_scanned(self):
        self.write("site/a.py")
        self.rules(4, self.semgrep([]))

    def test_languages_without_rules_are_counted(self):
        for name in ("a.py", "x.go", "y.GO", "p.aspx", "ops.ps1", "go.sh"):
            self.write("site/" + name)
        said = self.rules(0, self.semgrep(["a.py"]))
        self.assertIn("3 file(s) that may be code, but that no rule reads: 1 .aspx, 2 .go", said)

    def test_an_unknown_ending_is_never_silent(self):
        for name, text in (("a.py", ""), ("main.dart", ""), ("x.madeup", ""), ("page.html", "<SCRIPT>f()"),
                           ("tool", "#!/usr/bin/env perl\n"), (".hook", "#!/bin/sh\n"),
                           ("text.inc", "plain"), ("Makefile", "all:\n"), ("logo.svg", "<svg><script>f()")):
            self.write("site/" + name, text)
        for name in ("LICENSE", "README", "Changelog", "notes.md", "data.json", ".env.local", "plain.html", "logo.PNG",
                     "app.css", "poetry.lock", ".gitignore"):
            self.write("site/" + name, "text")
        self.rules(0, self.semgrep(["a.py"]))
        self.assertEqual(self.read("out/rules.json")["censor"]["without_rules"], {
            ".dart": 1, ".madeup": 1, ".html": 1, ".inc": 1, ".svg": 1, "(no ending)": 2})

    def test_only_build_files_without_an_ending(self):
        self.write("site/Jenkinsfile", "pipeline {}\n")
        self.write("site/Makefile", "all:\n")
        self.write("site/README", "text")
        said = self.rules(4, self.semgrep([]))
        self.assertIn("2 (no ending)", said)
        self.assertEqual(set(self.not_checked()), {"Jenkinsfile", "Makefile"})

    def test_document_names_without_an_ending(self):
        for name in ("CNAME", "INSTALL", "SECURITY", "CONTRIBUTING", "CODE_OF_CONDUCT", "MANIFEST"):
            self.write("site/" + name, "text")
        self.rules(0, self.semgrep([]))
        self.assertEqual(self.read("out/rules.json")["censor"]["without_rules"], {})

    def test_markup_with_code_in_it(self):
        self.write("site/a.py")
        self.write("site/plain.html", "<p>{ 100% }</p>")
        for n, code in enumerate(("<script>", "<?PHP echo", "<?= $x", "<% x", "{% if x %}", "{{ x }}")):
            self.write("site/%d.html" % n, "<p>%s</p>" % code)
        self.rules(0, self.semgrep(["a.py"]))
        self.assertEqual(self.read("out/rules.json")["censor"]["without_rules"], {".html": 6})

    def test_compiled_files_are_counted_apart(self):
        for name in ("bin/a.dll", "bin/B.DLL", "obj/a.pdb", "x.cache", "tool.exe", "x.go", "login.exp"):
            self.write("site/" + name)
        self.write("site/a.py")
        said = self.rules(0, self.semgrep(["a.py"]))
        # .exp: Expect scripts are written by hand
        self.assertIn("2 file(s) that may be code, but that no rule reads: 1 .exp, 1 .go", said)
        self.assertIn("5 compiled or build file(s), not read", said)
        said = self.run_script(0, "notes", "--out-dir", "out", "--source", "site")
        self.assertIn("5 compiled or build file(s), not read", said)

    def test_only_compiled_files(self):
        self.write("site/a.dll")
        self.write("site/readme.md")
        self.rules(4, self.semgrep([]))
        self.assertEqual(set(self.not_checked()), {"a.dll"})
        self.link("readme.md", "b.dll")
        self.rules(4, self.semgrep([]))
        self.assertEqual(set(self.not_checked()), {"a.dll", "b.dll"})

    def test_the_reports_of_a_scan_are_not_code(self):
        self.write("site/a.py")
        self.write("site/censor-out/semgrep.sarif")
        self.rules(0, self.semgrep(["a.py"]))
        self.assertEqual(self.read("out/rules.json")["censor"]["without_rules"], {})

    def test_common_document_and_data_endings(self):
        for ending in (".drawio", ".vsdx", ".parquet", ".odp", ".gpg", ".zst", ".mkv", ".diff", ".icns"):
            self.write("site/x" + ending, "text")
        self.rules(0, self.semgrep([]))
        self.assertEqual(self.read("out/rules.json")["censor"]["without_rules"], {})

    def test_utf_16_is_not_read(self):
        """semgrep names such a file as scanned, and finds nothing in it."""
        for name, encoding in (("a.php", "utf-16"), ("b.php", "utf-16-le"), ("run.sh", "utf-16"),
                               ("ops.ps1", "utf-16"), ("notes.txt", "utf-16"), ("c.php", "utf-8-sig")):
            path = self.write("site/" + name)
            with open(path, "wb") as fh:
                fh.write("<?php echo $_GET['q'];\n".encode(encoding))
        said = self.rules(4, self.semgrep(["a.php", "b.php", "c.php"]))
        self.assertEqual(set(self.not_checked()), {"a.php", "b.php", "run.sh"})
        self.assertIn("a.php: in UTF-16", said)
        self.assertIn("in UTF-16, in which gitleaks finds nothing: 5", said)
        self.assertIn("5 file(s) are in UTF-16", self.run_script(0, "notes", "--out-dir", "out", "--source", "site"))

    @unittest.skipIf(os.name == "nt" or getattr(os, "geteuid", lambda: 1)() == 0, "needs file modes")
    def test_unreadable_files_are_named(self):
        for name in ("a.py", "notes.txt", "tool", "LICENSE"):
            os.chmod(self.write("site/" + name), 0)
        self.rules(4, self.semgrep([]))
        self.assertEqual(set(self.not_checked()), {"a.py", "notes.txt", "tool", "LICENSE"})

    @unittest.skipUnless(os.name == "posix", "needs named pipes")
    def test_a_named_pipe_is_not_opened(self):
        self.write("site/a.py")
        for name in ("tool", "x.inc", "page.html", "run.sh", "b.pyw", ".censorignore"):
            os.mkfifo(os.path.join(self.tmp, "site", name))
        self.link("tool", "l.py")
        self.rules(4, self.semgrep(["a.py"]))
        self.assertEqual(set(self.not_checked()), {"x.inc", "run.sh", "b.pyw", "l.py"})
        self.assertEqual(self.scripts("shellcheck"), [])
        self.assertEqual(self.run_script(0, "names", "--source", "site"), "")
        self.run_script(0, "muted", "--out-dir", "out", "--source", "site")

    def test_only_languages_without_rules(self):
        self.write("site/x.go")
        said = self.rules(4, self.semgrep([]))
        self.assertIn("x.go: no rules for this language", said)
        # data that semgrep read is not code that was scanned
        self.write("site/config.yml")
        self.write("site/package.json")
        self.write("site/.github/workflows/ci.yml")
        self.rules(4, self.semgrep(["config.yml", "package.json", ".github/workflows/ci.yml"]))
        self.assertEqual(set(self.not_checked()), {"x.go"})

    def test_only_minified_code(self):
        self.write("site/lib.min.js")
        self.rules(4, self.semgrep([]))
        self.assertEqual(set(self.not_checked()), {"lib.min.js"})

    def test_documents_and_settings_only(self):
        for name in ("readme.md", "guide.pdf", "logo.svg", "settings.yml", "LICENSE"):
            self.write("site/" + name)
        self.rules(0, self.semgrep(["settings.yml"]))

    def test_a_single_file(self):
        self.write("site/main.go")
        self.rules(4, self.semgrep([]), source="site/main.go")
        self.assertEqual(set(self.not_checked()), {"main.go"})
        self.write("site/x.inc", "<?php echo 1;")
        self.rules(4, self.semgrep([]), source="site/x.inc")
        self.assertEqual(self.not_checked(), {"x.inc": "not scanned"})
        self.rules(0, self.semgrep(["x.inc"]), source="site/x.inc")
        self.write("site/notes.md")
        self.rules(0, self.semgrep([]), source="site/notes.md")

    def test_scripts_have_their_own_scan(self):
        self.write("site/ops.ps1")
        self.write("site/run.sh")
        self.write("site/deploy", "#!/usr/bin/env bash\n")
        self.write("site/x.go")
        self.rules(0, self.semgrep([]))
        found = self.read("out/rules.json")["censor"]
        self.assertEqual((found["code_scanned"], found["powershell_files"], found["shell_files"]),
                         (0, 1, 2))

    def test_links(self):
        self.write("site/a.py")
        self.write("other.py")
        self.link("a.py", "inside.py")
        self.rules(0, self.semgrep(["a.py"]))
        self.link(os.path.join(self.tmp, "other.py"), "outside.py")
        self.link("nowhere.py", "broken.py")
        self.write("site/huge.py")
        self.link("huge.py", "unscanned.py")
        self.rules(4, self.semgrep(["a.py"]))
        self.assertEqual(set(self.read("out/rules.json")["censor"]["not_checked"]),
                         {"outside.py", "broken.py", "huge.py", "unscanned.py"})

    def test_a_link_is_judged_by_both_names(self):
        self.write("site/a.py")
        self.write("site/notes.txt")
        self.write("site/config.php.dist", "<?php echo $_GET['q'];")
        self.write("site/b.js")
        self.link("a.py", "readable.txt")
        self.link("notes.txt", "other.txt")
        self.rules(0, self.semgrep(["a.py", "b.js"]))
        self.link("config.php.dist", "config.php")
        self.link("b.js", "b.py")          # scanned, but not as Python
        self.link("notes.txt", "run.sh")
        self.rules(4, self.semgrep(["a.py", "b.js"]))
        self.assertEqual(set(self.not_checked()), {"config.php", "b.py", "run.sh"})

    def test_a_link_named_as_code_without_rules_is_counted(self):
        self.write("site/data.txt", "text")
        self.link("data.txt", "app.rb")
        self.assertIn("app.rb: no rules", self.rules(4, self.semgrep([])))
        self.write("site/a.py")
        self.assertIn("1 .rb", self.rules(0, self.semgrep(["a.py"])))
        self.write("site/composer.json", "{}")
        self.write("site/vendor/autoload.php", "")
        self.write("site/vendor/x.sh", "")
        self.track("composer.json")
        self.link("vendor/x.sh", "x.sh")
        self.rules(4, self.semgrep(["a.py"]))
        self.assertEqual(set(self.not_checked()), {"x.sh"})

    def test_names_cannot_write_a_line_of_their_own(self):
        """In a CI log, "::error::" at the start of a line is a command, and "##[" anywhere."""
        if os.name == "nt":
            self.skipTest("such names cannot be made here")
        self.write("site/.semgrepignore", "*")
        for name in ("a.py", "x.a\n::error::one", "::error::two.py", "##[error]three.py", "b\n::error::four.js"):
            self.write("site/" + name)
        for said in (self.rules(4, self.semgrep(["a.py"])), self.rules(0, self.semgrep(["a.py"]), "--trust"),
                     self.run_script(0, "notes", "--out-dir", "out", "--source", "site")):
            self.assertNotRegex(said, r"(?m)^\s*::|##\[")

    def test_endings_in_a_report_are_escaped(self):
        self.write("out/rules.json", {"results": [], "censor": {"without_rules": {".x\n::error::y": 2}}})
        said = self.run_script(0, "notes", "--out-dir", "out", "--source", "site")
        self.assertEqual(len(said.splitlines()), 1)
        self.assertIn('2 ".x\\n::error::y"', said)

    def test_several_reports_become_one(self):
        self.write("site/a.py")
        self.write("site/b.inc", "<?php")
        one = json.dumps(self.semgrep(["a.py"], [("r", "a.py", 1, "ERROR")]))
        two = json.dumps(self.semgrep(["b.inc"], [("r", "b.inc", 1, "ERROR")]))
        self.rules(0, one + "\n" + two)
        data = self.read("out/rules.json")
        self.assertEqual((len(data["results"]), len(data["paths"]["scanned"])), (2, 2))

    def test_names_that_semgrep_does_not_know(self):
        self.write("site/lib/a.inc", "<?php")
        self.write("site/b.inc", "<html><?= 1 ?>")
        self.write("site/c.inc", "text")
        self.write("site/node_modules/d.inc", "<?php")
        self.write("site/d.mts")
        self.write("site/e.cts")
        self.write("site/f.pyw")

        self.write("site/g/A.PHP", "<?php")
        self.write("site/g/B.JS")
        self.write("site/g/C.TSX")
        self.write("site/g/D.CS")
        self.write("site/g/LIB.MIN.JS")
        self.write("site/g/Containerfile")
        self.write("site/h/Dockerfile")
        self.write("site/h/x.php", "<?php")

        def names(source="site"):
            parts = self.run_script(0, "names", "--source", source).split("\0")[:-1]
            return list(zip(parts[::2], parts[1::2]))
        self.assertEqual(names(), [
            ("csharp", "g/D.CS"), ("dockerfile", "g/Containerfile"), ("javascript", "g/B.JS"),
            ("php", "b.inc"), ("php", "g/A.PHP"), ("php", "lib/a.inc"), ("python", "f.pyw"),
            ("typescript", "d.mts"), ("typescript", "e.cts"), ("typescript", "g/C.TSX")])
        self.assertEqual(names("site/b.inc"), [("php", "b.inc")])

    def test_scripts(self):
        for name in ("a.ps1", "X.PS1", "m/M.Psm1", "d.psd1", "a.sh", "X.SH", "b.bash", "a.py", "node_modules/p/x.sh"):
            self.write("site/" + name)
        self.write("site/deploy", "#!/usr/bin/env bash\n")
        self.write("site/.hook", "#!/bin/sh\n")
        self.assertEqual(self.scripts("PSScriptAnalyzer"), ["X.PS1", "a.ps1", "d.psd1", "m/M.Psm1"])
        self.assertEqual(self.scripts("shellcheck"), [".hook", "X.SH", "a.sh", "b.bash", "deploy"])
        self.assertEqual(self.scripts("shellcheck", "site/X.SH"), ["X.SH"])
        args = ("scripts", "--tool", "shellcheck", "--source", "site", "--form")
        self.assertEqual(self.run_script(0, *args, "count"), "5\n")
        self.assertEqual(self.run_script(0, *args, "nul"), ".hook\0X.SH\0a.sh\0b.bash\0deploy\0")

    def test_rules_of_one_language(self):
        said = self.run_script(0, "language-rules", "--language", "typescript")
        self.assertIn("- id: js-eval-dynamic", said)
        self.assertNotIn("- id: echo-request-unescaped", said)
        # as JavaScript, a file with types in it does not parse
        self.assertNotIn("javascript]", said.replace(" ", ""))
        self.assertNotIn("[javascript", said.replace(" ", ""))

    def test_parse_error(self):
        self.write("site/a.py")
        said = self.rules(4, self.semgrep(["a.py"], errors=[
            {"type": ["PartialParsing", []], "path": os.path.join(self.tmp, "site", "a.py")}]))
        self.assertIn("a.py: read only in part (PartialParsing)", said)

    def test_the_list_is_capped(self):
        for n in range(30):
            self.write("site/f%02d.py" % n)
        said = self.rules(4, self.semgrep([]))
        self.assertIn("and 10 more", said)
        self.assertEqual(len(self.read("out/rules.json")["censor"]["not_checked"]), 30)

    def test_packages_and_minified_files_may_stay_out(self):
        self.write("site/a.py")
        self.write("site/node_modules/p/i.js")
        self.track("a.py")
        self.write("site/lib.min.js")
        said = self.rules(0, self.semgrep(
            ["a.py", "node_modules/p/i.js"], [("r", "node_modules/p/i.js", 1, "ERROR")]))
        self.assertIn("node_modules/", said)
        self.assertIn("lib.min.js", said)

    def test_a_name_on_the_way_to_the_source_is_not_skipped(self):
        self.write("vendor/node_modules/app/a.py")
        names = self.run_script(0, "skip-names", "--source", "vendor/node_modules/app").split()
        self.assertFalse({"vendor", "node_modules"} & set(names))
        self.assertIn(".git", names)

    def test_trust_names_what_the_project_left_out(self):
        self.write("site/a.py")
        self.write("site/b.py")
        self.assertIn("a.py", self.rules(0, self.semgrep(["b.py"]), "--trust"))

    def test_trust_does_not_make_no_code_a_pass(self):
        self.write("site/a.py")
        self.rules(4, self.semgrep([]), "--trust")
        self.assertEqual(set(self.not_checked()), {"a.py"})

    def test_report_without_the_scanned_list_is_refused(self):
        self.write("site/a.py")
        self.rules(2, {"results": []})

    def test_from_standard_input(self):
        self.write("site/a.py")
        said = self.run_script(0, "rules", "--source", "site", "--scanned-as",
                               os.path.join(self.tmp, "site"), "--file", "-",
                               stdin=json.dumps(self.semgrep(["a.py"], [("r", "a.py", 7, "ERROR")])))
        self.assertIn("site/a.py:7  r", said)

    def test_skip_names(self):
        self.write("site/a.py")
        self.assertIn("vendor", self.run_script(0, "skip-names", "--source", "site").split())
        # without a package manager's sign beside it, this is the project's own code
        self.write("site/app/vendor/own.py")
        names = self.run_script(0, "skip-names", "--source", "site").split()
        self.assertNotIn("vendor", names)
        self.assertIn("node_modules", names)


class PackageFolders(Base):
    """What git tracks in a package folder is scanned like the rest, by a copy under another name."""

    def setUp(self):
        super().setUp()
        for name, text in (("a.py", "x"), ("composer.json", "{}"), ("vendor/own/hook.inc", "<?php"), ("vendor/own/run.sh", "x"),
                           ("vendor/own/K.PY", "x"), ("vendor/own/lib.min.js", "x"), ("vendor/own/notes.txt", "x"), ("vendor/own/logo.png", "x"),
                           ("vendor/own/Dockerfile", "x"), ("vendor/own/.github/workflows/ci.yml", "x"),
                           ("vendor/theirs/x.php", "<?php"), ("node_modules/p/i.js", "x"), ("node_modules/p/i.sh", "x")):
            self.write("site/" + name, text)

    OWN = ("hook.inc", "run.sh", "K.PY", "lib.min.js", "notes.txt", "logo.png", "Dockerfile", ".github/workflows/ci.yml")

    def track_own(self):
        self.track("a.py", "composer.json", *("vendor/own/" + n for n in self.OWN))

    def stage(self, tool, **more):
        said = self.run_script(0, "stage", "--source", "site", "--tool", tool, "--to", "stage", "--map", "map.json", **more)
        found = {}
        for number, (staged, real) in self.read("map.json").items():
            self.assertTrue(staged.startswith(number + "/"), staged)
            self.assertTrue(os.path.isfile(os.path.join(self.tmp, "stage", *staged.split("/"))))
            found[real] = staged.split("/", 1)[1]
        return said, found

    def test_copies_for_semgrep(self):
        self.track_own()
        said, found = self.stage("semgrep")
        self.assertEqual(found, {"vendor/own/hook.inc": "f.php", "vendor/own/K.PY": "f.py", "vendor/own/Dockerfile": "Dockerfile",
                                 "vendor/own/.github/workflows/ci.yml": ".github/workflows/f.yml"})
        self.assertIn("8 file(s) that git tracks in package folders: vendor/ 8", said)

    def test_copies_for_gitleaks_keep_their_name(self):
        self.track_own()
        self.assertEqual(self.stage("gitleaks")[1], {
            "vendor/own/" + n: n.rsplit("/", 1)[-1] for n in self.OWN if n != "logo.png"})

    def test_nothing_to_copy(self):
        self.track("a.py")
        said, found = self.stage("gitleaks")
        self.assertEqual((said, found), ("", {}))

    def report(self, *more):
        """The project's own file, and the staged ones with a finding in each."""
        report = self.semgrep(["a.py"])
        for number, (staged, real) in self.read("map.json").items():
            path = os.path.join(self.tmp, "stage", *staged.split("/"))
            report["paths"]["scanned"].append(path)
            report["results"].append({"check_id": "rules.r", "path": path, "start": {"line": 1}, "extra": {"severity": "ERROR"}})
        return report

    STAGED = ("--map", "map.json", "--staged-as")

    def test_findings_in_a_copy_get_the_real_name(self):
        self.track_own()
        self.stage("semgrep")
        said = self.rules(0, self.report(), *self.STAGED, os.path.join(self.tmp, "stage"))
        data = self.read("out/rules.json")
        self.assertIn("site/vendor/own/hook.inc:1  r", said)
        self.assertNotIn("stage", json.dumps(data))
        self.assertEqual(data["censor"]["package_files"], 8)
        self.assertIn("vendor/own/lib.min.js", data["censor"]["left_out_on_purpose"])
        self.assertIn("GATE 4\n", self.run_script(0, "gate", "--out-dir", "out", "--level", "error", "--source", "site", "rules.json"))

    def test_findings_of_gitleaks_in_a_copy(self):
        self.track_own()
        self.stage("gitleaks")
        where = {real: staged for staged, real in self.read("map.json").values()}
        path = os.path.join(self.tmp, "stage", *where["vendor/own/notes.txt"].split("/"))
        twice = os.path.join(self.tmp, "site", "vendor", "own", "notes.txt")
        row = {"RuleID": "key", "StartLine": 1, "StartColumn": 2}
        self.write("one.json", [dict(row, File=twice, Fingerprint=twice + ":key:1")])
        self.write("two.json", [dict(row, File=path, Fingerprint=path + ":key:1")])
        self.run_script(0, "relabel", "--source", "site", "--scanned-as", os.path.join(self.tmp, "site"), *self.STAGED,
                        os.path.join(self.tmp, "stage"), "--out", "out/secrets.json", "one.json", "two.json")
        found, = self.read("out/secrets.json")  # both runs saw it
        self.assertEqual(found["Fingerprint"].replace("\\", "/"), "site/vendor/own/notes.txt:key:1")

    def test_a_tracked_file_that_was_not_scanned_is_named(self):
        self.track_own()
        self.rules(4, self.semgrep(["a.py"]))
        self.assertEqual(set(self.not_checked()), {"vendor/own/" + n for n in ("hook.inc", "K.PY", "Dockerfile", ".github/workflows/ci.yml")})

    def test_tracked_scripts_are_listed(self):
        self.track_own()
        self.assertEqual(self.scripts("shellcheck"), ["vendor/own/run.sh"])

    def test_the_scan_of_the_source_still_leaves_the_folder_out(self):
        self.track_own()
        self.assertIn("vendor", self.run_script(0, "skip-names", "--source", "site").split())
        self.assertNotIn("vendor", self.run_script(0, "names", "--source", "site"))

    def test_a_folder_that_git_cannot_judge(self):
        said = self.rules(4, self.semgrep(["a.py"]))
        self.assertEqual(set(self.not_checked()), {"vendor/", "node_modules/"})
        self.assertIn("--exclude", said)
        # it is no file, so no baseline can accept it
        args = ("gate", "--out-dir", "out", "--level", "error", "--source", "site", "--baseline", "b.json")
        self.assertIn("node_modules/: ", self.run_script(3, *args, "--update-baseline", "rules.json"))
        said = self.rules(0, self.semgrep(["a.py"]), exclude="vendor/\nnode_modules")
        self.assertIn("left out with --exclude: node_modules/, vendor/", said)
        self.assertEqual(self.read("out/rules.json")["censor"]["excluded"], ["node_modules/", "vendor/"])

    def test_findings_in_an_excluded_folder_do_not_count(self):
        """gate and hits take the folders from the report of the scan."""
        self.track_own()
        self.rules(0, self.semgrep(["a.py"], [("r", "vendor/own/K.PY", 1, "ERROR")]), exclude="vendor")
        said = self.run_script(0, "gate", "--out-dir", "out", "--level", "error", "--source", "site", "rules.json")
        self.assertIn("GATE 0\n", said)
        self.assertIn("1 finding(s) in vendor/, left out with --exclude: not counted", said)

    def test_exclude_takes_package_folders_only(self):
        for given, code in (("vendor", 0), ("./vendor/", 0), ("vendor\nnode_modules", 0), ("vendor/own", 2), ("a.py", 2), ("nothing", 2), ("..", 2), ("", 0)):
            with self.subTest(given=given):
                self.run_script(code, "check-exclude", "--source", "site", exclude=given)


class Gate(Base):
    def gate(self, code, *extra, needed=("rules.json",)):
        return self.run_script(code, "gate", "--out-dir", "out", "--level", "error", *extra, *needed)

    def report(self, *results):
        self.write("out/rules.json", {"results": [
            {"check_id": "rules." + rule, "path": path, "start": {"line": line},
             "extra": {"severity": severity}} for rule, path, line, severity in results]})

    def test_counts(self):
        self.report(("r", "site/a.py", 1, "ERROR"), ("w", "site/a.py", 2, "WARNING"))
        self.assertIn("GATE 1\n", self.gate(0))

    def test_missing_or_broken_result(self):
        self.gate(1)
        self.write("out/rules.json", "")
        self.gate(1)
        self.assertIn("GATE 0\n", self.gate(0, "--partial"))

    def test_baseline(self):
        self.report(("r", "a/b/c/d/e.py", 1, "ERROR"))
        self.assertIn("GATE -1\n", self.gate(0, "--baseline", "b.json", "--update-baseline"))
        # the whole path, so that two files of the same name stay apart
        self.assertEqual(self.read("b.json"), {
            "version": 2, "fingerprints": ["semgrep:r:a/b/c/d/e.py:1"], "not_scanned": {}})
        self.report(("r", "a/b/c/d/e.py", 1, "ERROR"), ("r", "z/b/c/d/e.py", 1, "ERROR"))
        self.assertIn("GATE 1\n", self.gate(0, "--baseline", "b.json"))

    def test_fingerprint_is_the_same_however_the_source_is_given(self):
        self.write("site/a.py")
        for given, path in (("site", "site/a.py"), (".", "a.py"),
                            (os.path.join(self.tmp, "site"), os.path.join(self.tmp, "site", "a.py"))):
            self.report(("r", path, 1, "ERROR"))
            self.gate(0, "--source", given, "--baseline", "b.json", "--update-baseline")
            self.assertEqual(self.read("b.json")["fingerprints"], ["semgrep:r:a.py:1"])

    def test_each_exposed_path_is_a_finding_of_its_own(self):
        def probe(*paths):
            self.write("out/probe.json", {"findings": [
                {"check": "exposed_path", "severity": "HIGH", "path": p} for p in paths]})
        probe("/.env")
        self.gate(0, "--baseline", "b.json", "--update-baseline", needed=("probe.json",))
        self.assertEqual(self.read("b.json")["fingerprints"], ["probe.json:exposed_path:/.env"])
        probe("/.env", "/backup.zip")
        self.assertIn("GATE 1\n", self.gate(0, "--baseline", "b.json", needed=("probe.json",)))

    def unread(self, *names, **more):
        self.write("out/rules.json", {"results": [], "censor": {
            "not_checked": {n: "not scanned" for n in names}}, **more})

    def test_files_that_were_not_scanned(self):
        self.write("big.js")
        self.write("new.js")
        self.unread("big.js")
        said = self.gate(3)
        self.assertIn("big.js", said)
        self.assertNotIn("GATE", said)
        self.assertIn("GATE 0\n", self.gate(0, "--partial"))
        self.gate(0, "--baseline", "b.json", "--update-baseline")
        self.assertEqual(self.read("b.json")["not_scanned"], {
            "big.js": {"reason": "not scanned", "sha256": self.digest("big.js")}})
        said = self.gate(0, "--baseline", "b.json")
        self.assertIn("1 file(s) that were not scanned are accepted by the baseline", said)
        self.assertIn("GATE 0\n", said)
        self.unread("big.js", "new.js")
        said = self.gate(3, "--baseline", "b.json")
        self.assertIn("new.js", said)
        self.assertNotIn("big.js", said)

    def digest(self, name):
        with open(os.path.join(self.tmp, *name.split("/")), "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()

    def test_an_accepted_file_that_changed_is_new(self):
        args = ("--source", "site", "--baseline", "b.json")
        self.write("site/big.js", "one")
        self.unread("big.js")
        self.gate(0, *args, "--update-baseline")
        self.gate(0, *args)
        self.write("out/rules.json", {"results": [], "censor": {
            "not_checked": {"big.js": "read only in part (Timeout)"}}})
        self.assertIn("big.js", self.gate(3, *args))
        self.unread("big.js")
        self.write("site/big.js", "two")
        self.assertIn("big.js: not scanned, and it changed since it was accepted", self.gate(3, *args))

    def test_an_accepted_link_that_changed_is_new(self):
        args = ("--source", "site", "--baseline", "b.json")
        self.write("one.js", "one")
        self.write("two.js", "one")
        path = os.path.join(self.tmp, "site", "l.js")
        try:
            os.symlink(os.path.join("..", "one.js"), path)
        except OSError:
            self.skipTest("links cannot be made here")
        self.unread("l.js")
        self.gate(0, *args, "--update-baseline")
        self.assertEqual(self.read("b.json")["not_scanned"]["l.js"], {
            "reason": "not scanned", "link": "../one.js", "sha256": self.digest("one.js")})
        self.gate(0, *args)
        os.remove(path)
        os.symlink(os.path.join("..", "two.js"), path)  # the same content by another way
        self.gate(3, *args)
        self.write("two.js", "two")
        self.gate(3, *args)

    def test_a_file_that_cannot_be_read_cannot_be_accepted(self):
        self.unread("gone.js")
        said = self.gate(3, "--source", "site", "--baseline", "b.json", "--update-baseline")
        self.assertIn("gone.js", said)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "b.json")))

    def test_scripts_that_cannot_be_parsed(self):
        self.write("site/ops/b.ps1")
        self.unread()
        entry = {"RuleName": "MissingEndCurlyBrace", "Severity": 3, "kind": "unknown", "Line": 1,
                 "ScriptPath": os.path.join(self.tmp, "site", "ops", "b.ps1")}
        self.script_reports(ps=[entry], sh=None)
        self.assertIn("ops/b.ps1", self.gate(3, "--source", "site"))
        self.gate(0, "--source", "site", "--baseline", "b.json", "--update-baseline")
        self.assertEqual(list(self.read("b.json")["not_scanned"]), ["ops/b.ps1"])
        self.gate(0, "--source", "site", "--baseline", "b.json")

    def test_scripts_that_their_tool_did_not_read(self):
        for name in ("a.ps1", "X.PS1", "a.sh", "X.SH"):
            self.write("site/" + name)
        self.unread()
        self.script_reports()
        self.assertIn("GATE 0\n", self.gate(0, "--source", "site"))
        self.script_reports(scanned=["a.ps1", "a.sh"])
        said = self.gate(3, "--source", "site")
        self.assertIn("X.PS1: not scanned by PSScriptAnalyzer", said)
        self.assertIn("X.SH: not scanned by shellcheck", said)
        self.assertNotIn("a.sh", said)
        # a report that does not say what was read is no report
        self.write("out/sh.json", {"comments": []})
        self.gate(1, "--source", "site")

    def test_shell_scripts_that_shellcheck_could_not_parse(self):
        self.write("site/a.sh")
        self.unread()
        for code in (1071, 1072):
            self.script_reports(sh=[{"code": code, "level": "error", "file": "site/a.sh", "line": 1}])
            self.assertIn("a.sh: could not be parsed", self.gate(3, "--source", "site"))

    def test_scripts_without_a_report_are_counted_beside_the_verdict(self):
        for name in ("a.ps1", "a.sh", "X.SH"):
            self.write("site/" + name)
        self.unread()
        args = ("notes", "--out-dir", "out", "--source", "site")
        said = self.run_script(0, *args)
        self.assertIn("1 PowerShell script(s) were not read: no result from PSScriptAnalyzer", said)
        self.assertIn("2 shell script(s) were not read: no result from shellcheck", said)
        self.script_reports()
        self.assertNotIn("not read", self.run_script(0, *args))

    def test_a_scan_that_left_files_out_must_name_them(self):
        self.unread()
        self.assertIn("named no file", self.gate(3, "--some-unread"))
        self.write("site/big.js")
        self.unread("big.js")
        self.gate(0, "--source", "site", "--some-unread", "--baseline", "b.json", "--update-baseline")
        self.gate(0, "--source", "site", "--some-unread", "--baseline", "b.json")

    def test_the_reason_cannot_write_a_line_of_its_own(self):
        self.write("a.js")
        self.write("out/rules.json", {"results": [], "censor": {"not_checked": {"a.js": "x\nGATE 0"}}})
        self.assertNotIn("\nGATE", self.gate(3))

    def test_a_failure_without_a_file_cannot_be_accepted(self):
        self.unread("(semgrep)")
        self.gate(3, "--baseline", "b.json", "--update-baseline")
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "b.json")))

    def test_package_folders(self):
        self.write("site/composer.json", "{}")
        for name in ("a.py", "vendor/own.py", "vendor/p/x.py", "node_modules/p/i.js"):
            self.write("site/" + name)
        hits = [("r", "site/" + n, 1, "ERROR") for n in
                ("a.py", "vendor/own.py", "vendor/p/x.py", "node_modules/p/i.js")]
        self.report(*hits)
        # without git nobody knows whose files these are, so all count
        self.assertIn("GATE 4\n", self.gate(0, "--source", "site"))
        self.track()  # an index that is not there says nothing either
        self.assertIn("GATE 4\n", self.gate(0, "--source", "site"))
        self.track("a.py", "vendor/own.py")
        said = self.gate(0, "--source", "site")
        self.assertIn("GATE 2\n", said)
        self.assertIn("1 finding(s) in node_modules/", said)
        self.assertIn("1 finding(s) in vendor/", said)

    def test_a_submodule_or_repository_in_a_package_folder(self):
        for name in ("node_modules/sub/x.js", "node_modules/own/lib/y.js", "node_modules/p/z.js"):
            self.write("site/" + name)
        self.track("node_modules/sub/x.js")
        site = os.path.join(self.tmp, "site")

        def git(*args, cwd=site):
            subprocess.run([GIT, "-c", "core.autocrlf=false", *args], cwd=cwd, check=True, capture_output=True)
        # the index holds a submodule as one entry, and none of its files
        git("rm", "-q", "--cached", "node_modules/sub/x.js")
        git("update-index", "--add", "--cacheinfo", "160000," + "1" * 40 + ",node_modules/sub")
        self.report(("r", "site/node_modules/sub/x.js", 1, "ERROR"), ("r", "site/node_modules/p/z.js", 1, "ERROR"))
        self.assertIn("GATE 1\n", self.gate(0, "--source", "site"))
        # a repository of its own, whose files the outer one does not list
        self.report(("r", "site/node_modules/own/lib/y.js", 1, "ERROR"), ("r", "site/node_modules/p/z.js", 1, "ERROR"))
        self.assertIn("GATE 0\n", self.gate(0, "--source", "site"))
        git("init", "-q", cwd=os.path.join(site, "node_modules", "own"))
        self.assertIn("GATE 1\n", self.gate(0, "--source", "site"))

    def test_a_finding_for_a_list_of_files(self):
        """Its identity is the whole list, in any order."""
        def web(files):
            self.write("out/webroot.json", {"root": "site", "findings": [
                {"check": "credential-file", "severity": "CRITICAL", "path": "./vendor", "files": files}]})
        names = ["vendor/key-s4izlfl1.pem", "vendor/b.pem"]
        web(names)
        self.gate(0, "--baseline", "b.json", "--update-baseline", needed=("webroot.json",))
        self.assertIn("sha256", self.read("b.json")["fingerprints"][0])
        for files, new in ((names, 0), (names[::-1], 0), (["vendor/key-oemmcfzv.pem", "vendor/b.pem"], 1),
                           (names + ["vendor/c.pem"], 1), (names[:1], 1), ([], 1),
                           (["vendor/key-s4izlfl1.pem\nvendor/b.pem"], 1),
                           (["vendor/key-s4izlfl1.pem', 'vendor/b.pem"], 1)):
            web(files)
            with self.subTest(files=files):
                self.assertIn("GATE %d\n" % new, self.gate(0, "--baseline", "b.json", needed=("webroot.json",)))
        for broken in ("vendor/b.pem", [1], None):
            web(broken)
            with self.subTest(files=broken):
                self.gate(1, needed=("webroot.json",))

    def test_a_name_that_lost_a_character(self):
        """"name" tells it apart from the name without the character. Other names keep their identity."""
        def web(new, path, **name):
            self.write("out/webroot.json", {"root": "site", "findings": [
                {"check": "archive", "severity": "CRITICAL", "path": path, **name}]})
            args = ("--update-baseline",) if new is None else ()
            said = self.gate(0, "--baseline", "b.json", *args, needed=("webroot.json",))
            if new is not None:
                self.assertIn("GATE %d\n" % new, said)
        web(None, "./ab.zip")
        self.assertEqual(self.read("b.json")["fingerprints"], ["webroot.json:archive:./ab.zip"])
        web(0, "./ab.zip")
        web(1, "./ab.zip", name="./a%0Ab.zip")
        web(None, "./ab.zip", name="./a%0Ab.zip")
        web(0, "./ab.zip", name="./a%0Ab.zip")
        web(1, "./ab.zip", name="./a%0Db.zip")
        web(1, "./ab.zip")

    def test_web_root_and_probe_findings_always_count(self):
        self.write("site/a.py")
        self.write("site/node_modules/p/i.js")
        self.track("a.py")
        self.report(("r", "site/node_modules/p/i.js", 1, "ERROR"))
        self.write("out/webroot.json", {"root": "site", "findings": [
            {"check": "sensitive_file", "severity": "CRITICAL", "path": "site/node_modules/.env"}]})
        self.write("out/probe.json", {"findings": [
            {"check": "exposed_path", "severity": "HIGH", "path": "node_modules/.env"}]})
        said = self.gate(0, "--source", "site", needed=("rules.json", "webroot.json", "probe.json"))
        self.assertIn("GATE 2\n", said)
        self.assertIn("1 finding(s) in node_modules/", said)

    def test_notes_for_the_verdict(self):
        self.write("out/rules.json", {"results": [], "censor": {"without_rules": {".go": 2, ".dart": 1}}})
        script = {"ScriptPath": os.path.join(self.tmp, "site", "a.ps1"), "Line": 1, "Severity": 1}
        self.script_reports(sh=None, ps=[
            dict(script, RuleName="PSx", kind="security"), dict(script, RuleName="PSnew", kind="unknown"),
            dict(script, RuleName="PSy", kind="style"), dict(script, RuleName="Broken", Severity=3, kind="unknown")])
        said = self.run_script(0, "notes", "--out-dir", "out", "--source", "site")
        self.assertIn("3 file(s) that may be code, but that no rule reads: 1 .dart, 2 .go", said)
        self.assertIn("2 PowerShell/shell finding(s) that need an answer do NOT fail this gate; see ps.json\n", said)
        self.script_reports(ps=None, sh=[
            {"code": 2086, "level": "warning", "file": "site/new.sh", "line": 1},
            {"code": 2001, "level": "style", "file": "site/new.sh", "line": 4}])
        said = self.run_script(0, "notes", "--out-dir", "out", "--source", "site")
        self.assertIn("3 PowerShell/shell finding(s) that need an answer do NOT fail this gate; see ps.json, sh.json", said)

    def test_a_secret_scan_that_read_nothing(self):
        """The note stands in the report, beside the verdict and in the reviewers' list. It is no finding."""
        for name, text in (("a.py", "x"), ("empty.py", ""), ("lib/b.php", "x"), ("node_modules/p/i.js", "x")):
            self.write("site/" + name, text)
        self.write("out/secrets.json", [])
        args = ("--source", "site", "--file", "out/secrets.json")
        said = self.run_script(0, "nothing-read", *args)
        for text in ("2 file(s)", "a.py", "lib/b.php", ".gitleaks.toml"):
            self.assertIn(text, said)
        row, = self.read("out/secrets.json")
        self.assertEqual((row["RuleID"], row["File"]), ("NotChecked", ""))
        self.assertIn(row["Description"], said)
        self.assertIn(row["Description"], self.run_script(0, "notes", "--out-dir", "out", "--source", "site"))
        self.assertIn("GATE 0\n", self.gate(0, "--source", "site", needed=("secrets.json",)))
        self.gate(0, "--source", "site", "--baseline", "b.json", "--update-baseline", needed=("secrets.json",))
        self.assertEqual(self.read("b.json")["fingerprints"], [])
        self.write("plan.json", {"batches": [], "skipped": []})
        self.run_script(0, "hits", "--out-dir", "out", "--source", "site", "--coverage", "plan.json", "--out", "hits.json")
        data = self.read("hits.json")
        self.assertIn({"tool": "gitleaks", "why": row["Description"]}, data["no_result"])
        self.assertEqual(data["not_in_a_batch"], [])
        # a rule of the project with the same name still counts
        self.write("out/secrets.json", [{"RuleID": "NotChecked", "File": "site/a.py", "StartLine": 1}])
        self.assertIn("GATE 1\n", self.gate(0, "--source", "site", needed=("secrets.json",)))

    def test_an_older_or_unreadable_baseline_is_refused(self):
        self.report(("r", "a.py", 1, "ERROR"))
        for text in ("", "{", "[]", {"fingerprints": []}, {"version": 1, "fingerprints": [], "not_scanned": {}},
                     {"version": 2, "fingerprints": []}, {"version": 2, "fingerprints": [], "not_scanned": ["a"]},
                     {"version": 2, "fingerprints": [], "not_scanned": {"a": "x"}}):
            self.write("b.json", text)
            said = self.gate(5, "--baseline", "b.json")
            self.assertIn("--update-baseline", said)
            self.assertNotIn("GATE", said)
        self.gate(0, "--baseline", "b.json", "--update-baseline")
        self.assertIn("GATE 0\n", self.gate(0, "--baseline", "b.json"))

    def test_censorignore(self):
        self.write("site/.censorignore", "# note\nr:legacy/*  # old\npath:gen/**\nw\n")
        self.report(("r", "site/legacy/a.py", 1, "ERROR"), ("r", "site/b.py", 1, "ERROR"),
                    ("x", "site/gen/a.py", 1, "ERROR"), ("w", "site/c.py", 1, "ERROR"))
        # whoever can change the project must not be able to mute the gate
        said = self.gate(0, "--source", "site")
        self.assertIn("GATE 4\n", said)
        said = self.gate(0, "--source", "site", "--trust")
        self.assertIn("GATE 1\n", said)
        self.assertIn("muted by .censorignore: 3; path:gen/**: 1; r:legacy/*: 1; w: 1", said)
        self.assertIn("muted by .censorignore: 3",
                      self.run_script(0, "muted", "--out-dir", "out", "--source", "site"))


class ScriptReport(Base):
    def report(self, code, read, comments=()):
        self.write("raw.json", "".join(json.dumps({"comments": [c]}) + "\n" for c in comments))
        self.write("read.txt", "".join(n + "\0" for n in read))
        return self.run_script(code, "script-report", "--source", "site", "--scanned-as",
                               os.path.join(self.tmp, "site"), "--reports", "raw.json",
                               "--read", "read.txt", "--out", "out/sh.json")

    def test_reports_become_one_and_unread_files_are_named(self):
        for name in ("a.sh", "X.SH"):
            self.write("site/" + name)
        full = os.path.join(self.tmp, "site", "a.sh")
        comments = [{"file": full, "line": 1, "level": "warning", "code": 2086, "message": "a\n::error::b"},
                    {"file": full, "line": 2, "level": "style", "code": 2001, "message": "quiet"}]
        said = self.report(0, ["a.sh", "X.SH"], comments)
        self.assertIn("site/a.sh:1  SC2086", said)
        self.assertNotIn("error::b", said)
        self.assertNotIn("SC2001", said)
        self.assertIn("2 shellcheck finding(s)", said)
        data = self.read("out/sh.json")
        self.assertEqual((len(data["comments"]), data["scanned"]), (2, ["a.sh", "X.SH"]))
        self.assertIn("X.SH: not scanned by shellcheck", self.report(4, ["a.sh"], comments))


MARK = "zzmarker-7d1f"


class NothingQuoted(Base):
    """A report of a scanner quotes the source, and so whatever secret stands in that line. None of
    it may reach the output folder or the console. The marker stands in every field that may hold
    such text, and in fields that no scanner has today."""

    def clean(self, said, name):
        with open(os.path.join(self.out, name), encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn(MARK, text)
        self.assertNotIn(MARK, said)
        return json.loads(text)

    def test_semgrep_json(self):
        self.write("site/a.py")
        site = os.path.join(self.tmp, "site", "a.py")
        spot = {"line": 1, "col": 2, "offset": 3, "text": MARK}
        report = {"version": "1.0.0", "new": MARK, "time": {"targets": [MARK]}, "skipped_rules": [MARK],
                  "paths": {"scanned": [site], "skipped": [{"path": MARK}]},
                  "results": [{"check_id": "rules.r", "path": site, "start": spot, "end": spot, "new": MARK, "extra": {
                      "severity": "ERROR", "metadata": {"baseline": "5"}, "message": MARK, "lines": MARK, "fix": MARK,
                      "fingerprint": MARK, "metavars": {"$X": {"abstract_content": MARK}},
                      "dataflow_trace": {"taint_source": MARK}}}],
                  "errors": [{"type": ["PartialParsing", [{"path": MARK}]], "path": site, "message": MARK, "long_msg": MARK,
                              "spans": [{"file": MARK, "start": {"line": 4}, "source_hash": MARK}]},
                             {"type": "SyntaxError", "message": MARK}]}
        data = self.clean(self.rules(4, report), "rules.json")
        self.assertEqual(data["results"], [{
            "check_id": "rules.r", "path": os.path.join("site", "a.py"), "start": {"line": 1, "col": 2},
            "end": {"line": 1, "col": 2}, "extra": {"severity": "ERROR", "metadata": {"baseline": "5"}}}])
        self.assertEqual(data["errors"], [
            {"type": "PartialParsing", "path": os.path.join("site", "a.py"), "line": 4}, {"type": "SyntaxError"}])

    def relabel(self, *reports, name="secrets.json", code=0):
        raw = [self.write("raw%d" % n, r) for n, r in enumerate(reports)]
        return self.run_script(code, "relabel", "--source", "site", "--scanned-as", os.path.join(self.tmp, "site"),
                               "--out", "out/" + name, *raw)

    def test_gitleaks_json(self):
        self.write("site/k.py")
        path = os.path.join(self.tmp, "site", "k.py")
        row = {"RuleID": "key", "Description": "a key", "File": path, "StartLine": 1, "EndLine": 1, "StartColumn": 2,
               "EndColumn": 9, "Fingerprint": path + ":key:1", "Entropy": 4.5, "SymlinkFile": ""}
        said = self.relabel([dict(row, Match=MARK, Secret=MARK, Line=MARK, Message=MARK, Author=MARK, Email=MARK, Tags=[MARK], New=MARK)])
        found, = self.clean(said, "secrets.json")
        self.assertEqual((found["RuleID"], found["Description"], found["StartLine"], found["EndColumn"]), ("key", "a key", 1, 9))
        self.assertEqual(found["File"].replace("\\", "/"), "site/k.py")
        self.assertEqual(found["Fingerprint"].replace("\\", "/"), "site/k.py:key:1")

    def sarif(self, rule, name, about="what the rule says"):
        path = os.path.join(self.tmp, "site", name)
        region = {"startLine": 3, "endLine": 3, "startColumn": 1, "endColumn": 5, "snippet": {"text": MARK}, "message": {"text": MARK}}
        spot = {"physicalLocation": {"artifactLocation": {"uri": path, "uriBaseId": "%SRCROOT%", "description": {"text": MARK}},
                                     "region": region, "contextRegion": region}, "message": {"text": MARK}}
        return {"$schema": "https://example.com/sarif", "version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": "t", "semanticVersion": "1.2", "rules": [
                {"id": rule, "shortDescription": {"text": about}, "properties": {"tags": ["CWE-79"]}}]}},
            "artifacts": [{"contents": {"text": MARK}}], "originalUriBaseIds": {"x": {"uri": MARK}},
            "invocations": [{"executionSuccessful": True, "commandLine": MARK, "toolExecutionNotifications": [
                {"descriptor": {"id": "Syntax error"}, "level": "warning", "message": {"text": MARK}}]}],
            "results": [{"ruleId": rule, "level": "error", "message": {"text": MARK, "markdown": MARK}, "locations": [spot],
                         "relatedLocations": [spot], "codeFlows": [{"threadFlows": [{"locations": [spot]}]}],
                         "fingerprints": {"x": MARK}, "partialFingerprints": {"commitMessage": MARK}, "fixes": [MARK],
                         "suppressions": [{"kind": "inSource", "justification": MARK}], "properties": {"x": MARK}}]}]}

    def test_sarif(self):
        for name in ("a.py", "b.inc"):
            self.write("site/" + name)
        said = self.relabel(self.sarif("r1", "a.py"), self.sarif("r2", "b.inc", "the other rule"), name="semgrep.sarif")
        run, = self.clean(said, "semgrep.sarif")["runs"]
        self.assertEqual([r["id"] for r in run["tool"]["driver"]["rules"]], ["r1", "r2"])
        first, second = run["results"]
        self.assertEqual(first["message"]["text"], "what the rule says")
        self.assertEqual(second["message"]["text"], "the other rule")
        self.assertEqual((first["ruleId"], first["level"], first["suppressions"]), ("r1", "error", [{"kind": "inSource"}]))
        place = first["locations"][0]["physicalLocation"]
        self.assertEqual(place["artifactLocation"]["uri"].replace("\\", "/"), "site/a.py")
        self.assertEqual(place["region"], {"startLine": 3, "endLine": 3, "startColumn": 1, "endColumn": 5})
        self.assertEqual(run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"], "Syntax error")

    def test_shellcheck(self):
        self.write("site/a.sh")
        self.write("read.txt", "a.sh\0")
        self.write("raw.json", {"comments": [{
            "file": os.path.join(self.tmp, "site", "a.sh"), "line": 1, "endLine": 1, "column": 1, "endColumn": 2, "level": "error",
            "code": 2154, "message": MARK, "fix": {"replacements": [{"replacement": MARK}]}, "new": MARK}], "new": MARK})
        said = self.run_script(0, "script-report", "--source", "site", "--scanned-as", os.path.join(self.tmp, "site"),
                               "--reports", "raw.json", "--read", "read.txt", "--out", "out/sh.json")
        row, = self.clean(said, "sh.json")["comments"]
        self.assertEqual((row["code"], row["level"], row["line"], row["endColumn"]), (2154, "error", 1, 2))
        self.assertIn("SC2154", said)

    def test_a_report_of_another_shape_is_refused(self):
        """What cannot be cleaned is not passed on, and the message does not quote it."""
        for report in ({"new": MARK}, [MARK], MARK, {"runs": [MARK]}, '{"results": [' + MARK):
            with self.subTest(report=report):
                self.relabel(report, code=2)
                self.assertEqual(os.listdir(self.out), [])


class Hits(Base):
    def test_every_hit_has_a_place(self):
        self.write("out/rules.json", {"results": [
            {"check_id": "rules.r", "path": "site/a.py", "start": {"line": 3},
             "extra": {"severity": "ERROR", "lines": "zzmarker"}},
            {"check_id": "rules.quiet", "path": "site/a.py", "start": {"line": 4}}]})
        self.write("out/secrets.json", [
            {"RuleID": "key", "File": "site/credentials.ini", "StartLine": 2, "Match": "zzmarker"}])
        script = {"ScriptName": "t.ps1", "Line": 1, "Severity": 1,
                  "ScriptPath": os.path.join(self.tmp, "site", "ops", "t.ps1")}
        self.script_reports(sh=None, ps=[
            dict(script, RuleName="PSx", kind="security"), dict(script, RuleName="Style", kind="style"),
            dict(script, RuleName="Style", kind="style"),
            dict(script, RuleName="PSnew", kind="unknown", Line=9),  # a rule of a later version
            dict(script, RuleName="Broken", kind="unknown", Severity=3)])
        self.script_reports(ps=None, sh=[
            {"code": 2086, "level": "warning", "file": "site/node_modules/p/x.sh", "line": 1},
            {"code": 2001, "level": "style", "file": "site/new.sh", "line": 4},
            {"code": 2086, "level": "warning", "file": "site/new.sh", "line": 5}])
        for name in ("a.py", "new.sh", "ops/t.ps1", "node_modules/p/x.sh"):
            self.write("site/" + name)
        self.track("a.py")
        self.write("site/.censorignore", "quiet\n")
        self.write("plan.json", {
            "batches": [{"id": "batch-001", "files": ["a.py"]}, {"id": "batch-002", "files": ["ops/t.ps1"]}],
            "skipped": [{"file": "credentials.ini", "reason": "secret-name"},
                        {"file": "node_modules/", "reason": "vendor"}]})
        said = self.run_script(0, "hits", "--out-dir", "out", "--source", "site",
                               "--coverage", "plan.json", "--out", "hits.json")
        data = self.read("hits.json")
        self.assertEqual(data["batches"], {
            "batch-001": [{"hit": "hit-1", "tool": "semgrep", "rule": "r", "file": "a.py", "line": 3}],
            "batch-002": [{"hit": "hit-3", "tool": "PSScriptAnalyzer", "rule": "PSx",
                           "file": "ops/t.ps1", "line": 1},
                          {"hit": "hit-4", "tool": "PSScriptAnalyzer", "rule": "PSnew",
                           "file": "ops/t.ps1", "line": 9},
                          {"hit": "hit-5", "tool": "PSScriptAnalyzer", "rule": "Broken",
                           "file": "ops/t.ps1", "line": 1}]})
        self.assertEqual(data["no_result"], [])
        self.assertEqual([(h["file"], h["reason"]) for h in data["not_in_a_batch"]],
                         [("credentials.ini", "secret-name"), ("new.sh", "not in the plan")])
        self.assertIn("1 finding(s) in node_modules/", said)
        self.assertIn("2 PowerShell style finding(s)", said)
        self.assertIn("1 shell style finding(s)", said)
        self.assertNotIn("zzmarker", json.dumps(data) + said)

    def hits(self, code, source="site", *, out="hits.json", cwd=None):
        plan = os.path.join(self.tmp, "plan.json")
        if not os.path.exists(plan):
            self.write("plan.json", {"batches": [{"id": "batch-001", "files": ["a.py"]}], "skipped": []})
        done = subprocess.run(
            [sys.executable, "-I", SCRIPT, "hits", "--out-dir", os.path.join(self.tmp, "out"), "--source", source,
             "--coverage", plan, "--out", out], cwd=cwd or self.tmp, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(done.returncode, code, done.stdout + done.stderr)
        return done.stdout + done.stderr

    def test_the_source_may_be_given_in_another_form(self):
        """However the scan and the later command name the source, a hit finds its batch."""
        site, elsewhere = os.path.join(self.tmp, "site"), os.path.join(self.tmp, "x")
        os.makedirs(os.path.join(site, "site"))
        os.makedirs(elsewhere)
        self.write("site/a.py")
        self.write("site/site/a.py")
        for given, run_in in (("site", self.tmp), ("./site/", self.tmp), (site, self.tmp), (".", site), ("../site", elsewhere)):
            for name, known in (("a.py", 1), ("site/a.py", 0)):
                said = name if given == "." else given.rstrip("/") + "/" + name
                self.write("raw.json", self.semgrep(["a.py", "site/a.py"], [("r", name, 3, "ERROR")]))
                self.write("out/secrets.json", [{"RuleID": "key", "File": said, "StartLine": 1}])
                done = subprocess.run(
                    [sys.executable, "-I", SCRIPT, "rules", "--source", given, "--scanned-as", site,
                     "--file", os.path.join(self.tmp, "raw.json"), "--out", os.path.join(self.out, "rules.json")],
                    cwd=run_in, capture_output=True)
                self.assertEqual(done.returncode, 0, done.stderr)
                for later, cwd in ((site, None), ("site", None), (".", site), (site, elsewhere)):
                    with self.subTest(given=given, name=name, later=later, cwd=cwd):
                        self.hits(0, later, out=os.path.join(self.tmp, "hits.json"), cwd=cwd)
                        data = self.read("hits.json")
                        found = data["batches"]["batch-001"] if known else data["not_in_a_batch"]
                        self.assertEqual([(h["file"], h["line"]) for h in found], [(name, 3), (name, 1)])

    def test_muted_hits_are_listed(self):
        """The audited project wrote the file that mutes them, so it cannot hide one."""
        self.write("site/a.py")
        self.write("site/.censorignore", "path:*\n")
        self.write("out/rules.json", self.semgrep(["a.py"], [("r", "a.py", 3, "ERROR")]))
        self.write("out/secrets.json", [{"RuleID": "key", "File": "site/credentials.ini", "StartLine": 2}])
        said = self.hits(0)
        data = self.read("hits.json")
        self.assertEqual(data["muted_hits"], [
            {"hit": "hit-1", "tool": "semgrep", "rule": "r", "file": "a.py", "line": 3, "muted_by": "path:*"},
            {"hit": "hit-2", "tool": "gitleaks", "rule": "key", "file": "credentials.ini", "line": 2,
             "muted_by": "path:*"}])
        self.assertEqual((data["batches"], data["not_in_a_batch"]), ({"batch-001": []}, []))
        self.assertIn("2 hit(s) that .censorignore mutes: each needs an answer too", said)

    def test_out_cannot_damage_anything(self):
        self.write("site/a.py", "keep = 1\n")
        for name in ("site/a.py", "site/hits.json", "plan.json", "out"):
            with self.subTest(name=name):
                self.hits(2, out=name)
        with open(os.path.join(self.tmp, "site", "a.py"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "keep = 1\n")
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "site", "hits.json")))
        self.assertIn("batches", self.read("plan.json"))
        self.link(os.path.join(self.tmp, "plan.json"), "../link.json")
        self.hits(2, out="link.json")

    def test_old_hits_cannot_pass_for_new_ones(self):
        self.write("site/a.py")
        self.write("out/secrets.json", "{")
        self.write("hits.json", {"batches": {}})
        self.hits(2)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "hits.json")))

    def test_a_stage_without_a_result_is_never_zero_hits(self):
        self.write("site/a.py")
        self.write("plan.json", {"batches": [{"id": "batch-001", "files": ["a.py"]}], "skipped": []})
        args = ("hits", "--out-dir", "out", "--source", "site", "--coverage", "plan.json", "--out", "hits.json")
        self.write("out/rules.json", "")  # emptied after a failure
        said = self.run_script(0, *args)
        self.assertIn("no result from semgrep", said)
        self.assertEqual([n["tool"] for n in self.read("hits.json")["no_result"]], ["semgrep", "gitleaks"])
        # the script scans are owed only when there are scripts
        self.write("site/a.ps1")
        self.write("site/a.sh")
        self.run_script(0, *args)
        self.assertEqual([n["tool"] for n in self.read("hits.json")["no_result"]],
                         ["semgrep", "gitleaks", "PSScriptAnalyzer", "shellcheck"])

    def test_unreadable_report_is_an_error(self):
        self.write("out/secrets.json", "{")
        self.write("plan.json", {"batches": [], "skipped": []})
        self.run_script(2, "hits", "--out-dir", "out", "--source", "site",
                        "--coverage", "plan.json", "--out", "hits.json")


if __name__ == "__main__":
    unittest.main()
