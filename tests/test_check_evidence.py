"""Tests for plugins/censor/scripts/check_evidence.py.

Every test drives the script through its command line, the way SKILL.md will.
All source files, names and values here are invented.
"""
import contextlib
import io
import json
import os
import pathlib
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = str(REPO / "plugins/censor/scripts/check_evidence.py")

# Every source line that a test might leak carries this marker.
MARK = "zzmarker"

LINES = ["<?php"] + ["// filler %d" % n for n in range(2, 31)]
LINES[4] = "$order = load_order_zzmarker($_GET['id']);"           # line 5
LINES[9] = "    if ($role === 'admin_zzmarker') {"               # line 10
LINES[10] = "        delete_order_zzmarker($order);"             # line 11
LINES[11] = "    }"                                              # line 12
LINES[19] = "echo $greeting_zzmarker;"                           # line 20
LINES[24] = "echo $greeting_zzmarker;"                           # line 25

QUOTE = LINES[4]


def make_link_dir(target, link):
    """Symlink, else a Windows directory junction. Returns a reason on failure."""
    try:
        os.symlink(target, link, target_is_directory=True)
        return None
    except (OSError, NotImplementedError) as exc:
        reason = "symlink failed (%s)" % type(exc).__name__
    if os.name == "nt":
        done = subprocess.run(["cmd", "/c", "mklink", "/J", link, target],
                              capture_output=True)
        if done.returncode == 0:
            return None
        reason += "; directory junction failed too"
    return reason


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = os.path.join(self.tmp, "site")
        os.makedirs(os.path.join(self.root, "lib"))
        self.write_source("lib/orders.php", "\n".join(LINES) + "\n")
        self.inp = os.path.join(self.tmp, "in.json")
        self.out = os.path.join(self.tmp, "out.json")

    def write_source(self, rel, text, encoding="utf-8"):
        with open(os.path.join(self.root, rel), "wb") as fh:
            fh.write(text.encode(encoding))

    def finding(self, **over):
        f = {"id": "F1", "title": "Order is not owner-checked", "severity": "High",
             "kind": "code", "file": "lib/orders.php", "line": 5, "end_line": 5,
             "evidence": QUOTE, "baseline": "access control",
             "exploit": "change the id", "fix": "check the owner",
             "reviewer": "r1"}
        f.update(over)
        return {k: v for k, v in f.items() if v is not DROP}

    def run_script(self, data, raw=None, source=None, inp=None, out=None):
        with open(self.inp, "w", encoding="utf-8") as fh:
            fh.write(raw if raw is not None else json.dumps(data))
        done = subprocess.run(
            [sys.executable, SCRIPT, "--source", source or self.root,
             "--findings", inp or self.inp, "--out", out or self.out],
            capture_output=True, text=True, encoding="utf-8", errors="replace")
        printed = done.stdout + done.stderr
        self.assertNotIn(MARK, printed)
        self.assertNotIn("Traceback", printed)
        return done

    def check(self, **over):
        """Run one finding; return (result, exit code)."""
        done = self.run_script([self.finding(**over)])
        with open(self.out, encoding="utf-8") as fh:
            text = fh.read()
        result = json.loads(text)[0]
        self.assertNotIn("evidence", result)
        return result, done.returncode

    def assert_status(self, status, code, **over):
        result, rc = self.check(**over)
        self.assertEqual((result["evidence_status"], rc), (status, code),
                         result.get("evidence_note"))
        return result


DROP = object()


class Matching(Base):
    def test_exact(self):
        r = self.assert_status("ok", 0)
        self.assertEqual((r["line"], r["end_line"]), (5, 5))

    def test_other_fields_kept(self):
        r = self.assert_status("ok", 0, extra={"note": 1})
        self.assertEqual(r["extra"], {"note": 1})
        self.assertEqual(r["fix"], "check the owner")

    def test_crlf_source_lf_quote(self):
        self.write_source("lib/orders.php", "\r\n".join(LINES) + "\r\n")
        self.assert_status("ok", 0, line=10, end_line=12,
                           evidence="\n".join(LINES[9:12]))

    def test_lone_cr_source(self):
        self.write_source("lib/orders.php", "\r".join(LINES))
        self.assert_status("ok", 0)

    def test_changed_whitespace(self):
        self.assert_status("ok", 0, line=10, end_line=11, evidence=(
            "if ($role   ===\t'admin_zzmarker') {  \n"
            "delete_order_zzmarker($order);"))

    def test_blank_lines_at_quote_edges(self):
        self.assert_status("ok", 0, evidence="\n\n" + QUOTE + "\n  \n")

    def test_part_of_cited_line(self):
        self.assert_status("ok", 0, evidence="load_order_zzmarker($_GET['id'])")

    def test_part_of_a_word_is_not_a_quote(self):
        self.assert_status("no-match", 1, evidence="der_zzmar")

    def test_part_of_another_line_is_not_moved(self):
        self.assert_status("no-match", 1, line=7, end_line=7,
                           evidence="load_order_zzmarker(")

    def test_end_line_comes_from_the_matched_block(self):
        r = self.assert_status("ok", 0, end_line=999)
        self.assertEqual((r["line"], r["end_line"]), (5, 5))
        r = self.assert_status("ok", 0, line=10, end_line=10,
                               evidence="\n".join(LINES[9:12]))
        self.assertEqual((r["line"], r["end_line"]), (10, 12))

    def test_part_of_line_sets_end_line_to_line(self):
        r = self.assert_status("ok", 0, end_line=999,
                               evidence="load_order_zzmarker(")
        self.assertEqual((r["line"], r["end_line"]), (5, 5))

    def test_short_fragment_needs_the_whole_line(self):
        for quote in ("$order", "_GET['id']"):
            with self.subTest(quote=quote):
                r = self.assert_status("invalid", 1, evidence=quote)
                self.assertIn("whole line", r["evidence_note"])

    def test_eight_character_fragment_is_enough(self):
        self.write_source("lib/a.php", "go(abcdefgh, hijklmn);\n")
        self.assert_status("ok", 0, file="lib/a.php", line=1, end_line=1,
                           evidence="abcdefgh")
        self.assert_status("invalid", 1, file="lib/a.php", line=1, end_line=1,
                           evidence="hijklmn")

    def test_short_whole_line_that_moved(self):
        self.write_source("lib/a.php", "<?php\nfoo(); $x = 1;\n$x = 1;\n")
        r = self.assert_status("invalid", 1, file="lib/a.php", line=2,
                               end_line=2, evidence="$x = 1;")
        self.assertIn("too short", r["evidence_note"])

    def test_a_quote_elsewhere_must_prove_something(self):
        self.write_source("lib/a.php", "<?php\nok\n$total = 12345;\n$amounts = 1234;\nif (a($longer_one)) {\n"
                                       "$longer_one\n")
        for line, quote, status, code in (
                (2, "ok", "ok", 0), (1, "ok", "invalid", 1), (99, "ok", "invalid", 1),
                (1, "$total = 12345;", "invalid", 1),        # 10 letters and digits
                (1, "$amounts = 1234;", "invalid", 1),       # 11
                (1, "$longer_one", "invalid", 1)):
            with self.subTest(line=line, quote=quote):
                self.assert_status(status, code, file="lib/a.php", line=line, end_line=line, evidence=quote)

    def test_a_quote_that_is_also_part_of_another_line_is_ambiguous(self):
        self.write_source("lib/a.php", "<?php\n$order = load_all();\nif ($x) { $order = load_all(); }\n")
        self.assert_status("ambiguous", 1, file="lib/a.php", line=1, end_line=1, evidence="$order = load_all();")

    def test_short_fragment_with_two_whole_lines_elsewhere(self):
        self.write_source("lib/a.php", "foo(); $x = 1;\n$x = 1;\n$x = 1;\n")
        self.assert_status("ambiguous", 1, file="lib/a.php", line=1,
                           end_line=1, evidence="$x = 1;")

    def test_short_whole_line_still_counts(self):
        self.write_source("lib/a.php", "die;\n")
        self.assert_status("ok", 0, file="lib/a.php", line=1, end_line=1,
                           evidence="die;")

    def test_off_by_ten_is_moved(self):
        r = self.assert_status("moved", 0, line=15, end_line=15)
        self.assertEqual((r["line"], r["end_line"]), (5, 5))

    def test_moved_block_gets_end_line(self):
        r = self.assert_status("moved", 0, line=1, end_line=1,
                               evidence="\n".join(LINES[9:12]))
        self.assertEqual((r["line"], r["end_line"]), (10, 12))

    def test_line_past_end_of_file(self):
        r = self.assert_status("moved", 0, line=900, end_line=900)
        self.assertEqual(r["line"], 5)

    def test_twice_wrong_line_is_ambiguous(self):
        r = self.assert_status("ambiguous", 1, line=3, end_line=3,
                               evidence=LINES[19])
        self.assertEqual(r["line"], 3)

    def test_twice_right_line_is_ok(self):
        self.assert_status("ok", 0, line=25, end_line=25, evidence=LINES[19])

    def test_invented_text(self):
        self.assert_status("no-match", 1,
                           evidence="run_zzmarker($_POST['cmd']);")

    def test_first_line_right_rest_invented(self):
        self.assert_status("no-match", 1, line=10, end_line=11,
                           evidence=LINES[9] + "\nexit_zzmarker();")

    def test_near_empty_quote(self):
        for quote in ("}", "    }\n", "{", "();", "?>", "x"):
            with self.subTest(quote=quote):
                self.assert_status("invalid", 1, line=12, end_line=12,
                                   evidence=quote)

    def test_empty_or_missing_quote(self):
        for quote in ("", "  \n \n", DROP, None, ["a"], 7):
            with self.subTest(quote=quote):
                self.assert_status("invalid", 1, evidence=quote)

    def test_utf8_bom(self):
        self.write_source("lib/bom.php", "first_call();\nsecond_call();\n",
                          "utf-8-sig")
        self.assert_status("ok", 0, file="lib/bom.php", line=1, end_line=1,
                           evidence="first_call();")

    def test_cp1252_fallback(self):
        self.write_source("lib/old.php", "// caf\u00e9\nsecond_call();\n",
                          "cp1252")
        self.assert_status("ok", 0, file="lib/old.php", line=1, end_line=1,
                           evidence="// caf\u00e9")

    def test_only_newlines_count_as_line_breaks(self):
        self.write_source("lib/sep.php",
                          "a();\x0cb();\x0bc();\u2028d();\x85\ntarget_call();\n")
        r = self.assert_status("ok", 0, file="lib/sep.php", line=2, end_line=2,
                               evidence="target_call();")
        self.assertEqual(r["line"], 2)


class Paths(Base):
    def setUp(self):
        super().setUp()
        with open(os.path.join(self.tmp, "x"), "w", encoding="utf-8") as fh:
            fh.write(QUOTE + "\n")

    def test_backslash_separator(self):
        self.assert_status("ok", 0, file="lib\\orders.php")

    def test_rejected_paths(self):
        inside = os.path.join(self.root, "lib", "orders.php")
        for path in ("../x", "lib/../../x", "..\\x", "lib/../lib/orders.php",
                     inside, "/etc/hosts", "\\lib\\orders.php",
                     "C:\\site\\a.php", "c:a.php", "\\\\host\\share\\a.php",
                     "//host/share/a.php", ".. /x"):
            with self.subTest(path=path):
                self.assert_status("outside-root", 1, file=path, line=1,
                                   end_line=1)

    def test_link_leaving_root(self):
        outside = os.path.join(self.tmp, "elsewhere")
        os.makedirs(outside)
        with open(os.path.join(outside, "a.php"), "w", encoding="utf-8") as fh:
            fh.write(QUOTE + "\n")
        link = os.path.join(self.root, "shared")
        reason = make_link_dir(outside, link)
        if reason:
            self.skipTest(reason)
        self.addCleanup(lambda: os.path.islink(link) or os.rmdir(link))
        self.assert_status("outside-root", 1, file="shared/a.php", line=1,
                           end_line=1)

    def test_link_staying_inside_root(self):
        link = os.path.join(self.root, "alias")
        reason = make_link_dir(os.path.join(self.root, "lib"), link)
        if reason:
            self.skipTest(reason)
        self.addCleanup(lambda: os.path.islink(link) or os.rmdir(link))
        self.assert_status("ok", 0, file="alias/orders.php")

    def test_history_secret_through_a_link_leaving_root(self):
        outside = os.path.join(self.tmp, "elsewhere")
        os.makedirs(outside)
        link = os.path.join(self.root, "shared")
        reason = make_link_dir(outside, link)
        if reason:
            self.skipTest(reason)
        self.addCleanup(lambda: os.path.islink(link) or os.rmdir(link))
        self.assert_status("outside-root", 1, kind="secret", evidence=DROP,
                           file="shared/gone.env", commit="0a1b2c3")

    def test_missing_file_and_directory(self):
        for path in ("lib/nope.php", "lib", "."):
            with self.subTest(path=path):
                self.assert_status("missing-file", 1, file=path)

    def test_nul_in_path(self):
        self.assert_status("invalid", 1, file="lib/a\x00b")


class Kinds(Base):
    def test_absence(self):
        r = self.assert_status("absence", 0, kind="absence", evidence=DROP,
                               searched=["csrf", "token"], line=DROP,
                               end_line=DROP, file=DROP)
        self.assertEqual(r["searched"], ["csrf", "token"])

    def test_absence_needs_searched(self):
        for searched in ([], DROP, "csrf", [""], [3]):
            with self.subTest(searched=searched):
                self.assert_status("invalid", 1, kind="absence",
                                   evidence=DROP, searched=searched)

    def test_absence_file_outside_root(self):
        self.assert_status("outside-root", 1, kind="absence", evidence=DROP,
                           searched=["csrf"], file="../x")

    def test_secret(self):
        self.assert_status("secret", 0, kind="secret", evidence=DROP)

    def test_secret_with_evidence(self):
        self.assert_status("invalid", 1, kind="secret",
                           evidence="db_pass = 'zzmarker-not-real'")
        with open(self.out, encoding="utf-8") as fh:
            self.assertNotIn(MARK, fh.read())

    def test_secret_file_must_be_there(self):
        self.assert_status("missing-file", 1, kind="secret", evidence=DROP,
                           file="lib/nope.php")
        self.assert_status("outside-root", 1, kind="secret", evidence=DROP,
                           file="../x")

    def test_secret_from_history(self):
        for path in ("lib/deleted.php", "gone/dir/old.env"):
            with self.subTest(path=path):
                self.assert_status("secret", 0, kind="secret", evidence=DROP,
                                   file=path, commit="0a1b2c3")

    def test_secret_from_history_path_still_refused(self):
        for path in ("../x", "/etc/hosts", "C:\\a.env", "\\\\host\\s\\a"):
            with self.subTest(path=path):
                self.assert_status("outside-root", 1, kind="secret",
                                   evidence=DROP, file=path, commit="0a1b2c3")

    def test_secret_from_history_other_rules_hold(self):
        base = dict(kind="secret", evidence=DROP, commit="0a1b2c3")
        self.assert_status("invalid", 1, **dict(base, evidence="zzmarker-x"))
        self.assert_status("invalid", 1, **dict(base, file=DROP))
        self.assert_status("invalid", 1, **dict(base, line=0))
        for commit in (7, ["a"]):
            self.assert_status("invalid", 1, **dict(base, commit=commit))

    def test_empty_commit_is_no_commit(self):
        for commit in ("", "  ", None):
            with self.subTest(commit=commit):
                self.assert_status("missing-file", 1, kind="secret",
                                   evidence=DROP, file="lib/nope.php",
                                   commit=commit)

    def test_commit_must_look_like_a_hash(self):
        for commit in ("x", "HEAD", "0a1b2c", "0a1b2c3g", "a" * 65,
                       "0a1b2c3 0a1b2c3", "0a1b2c3\nx"):
            with self.subTest(commit=commit):
                r = self.assert_status("invalid", 1, kind="secret",
                                       evidence=DROP, file="lib/nope.php",
                                       commit=commit)
                self.assertIn("commit", r["evidence_note"])

    def test_commit_hash_forms(self):
        for commit in ("0a1b2c3", "ABCDEF0123", "f" * 40, "f" * 64,
                       "  0a1b2c3\n"):
            with self.subTest(commit=commit):
                self.assert_status("secret", 0, kind="secret", evidence=DROP,
                                   file="lib/nope.php", commit=commit)

    def test_live(self):
        self.assert_status("live", 0, kind="live",
                           file="https://app.example/health", line=DROP,
                           end_line=DROP, evidence="Server: zzmarker")

    def test_live_needs_url(self):
        self.assert_status("invalid", 1, kind="live", file="lib/orders.php")

    def test_bad_fields(self):
        cases = [("kind", "guess"), ("kind", DROP), ("severity", "Urgent"),
                 ("severity", "high"), ("severity", DROP), ("id", DROP),
                 ("id", ""), ("id", ["a"]), ("title", DROP), ("title", 4),
                 ("baseline", DROP), ("exploit", None), ("fix", DROP),
                 ("reviewer", DROP), ("file", DROP), ("file", ""),
                 ("file", 3), ("line", 0), ("line", -1), ("line", "5"),
                 ("line", True), ("line", 5.0), ("line", DROP),
                 ("end_line", 4), ("end_line", DROP)]
        for field, value in cases:
            with self.subTest(field=field, value=value):
                r = self.assert_status("invalid", 1, **{field: value})
                self.assertTrue(r["evidence_note"])
                self.assertNotIn(MARK, r["evidence_note"])

    def test_every_severity(self):
        for severity in ("Critical", "High", "Medium", "Low", "Info"):
            with self.subTest(severity=severity):
                self.assert_status("ok", 0, severity=severity)


class Certainty(Base):
    LEVELS = ("Critical", "High", "Medium", "Low", "Info")

    def assert_refused(self, **over):
        r = self.assert_status("invalid", 1, **over)
        self.assertTrue(r["evidence_note"])
        self.assertNotIn(MARK, r["evidence_note"])

    def test_uncertain_with_each_level(self):
        for level in self.LEVELS:
            with self.subTest(level=level):
                r = self.assert_status("ok", 0, certainty="uncertain", if_proven=level)
                self.assertEqual((r["certainty"], r["if_proven"]), ("uncertain", level))

    def test_other_certainty_is_refused(self):
        for value in ("confirmed", "rejected", "Uncertain", "", None, True, 1,
                      ["uncertain"], "zzmarker"):
            with self.subTest(value=value):
                self.assert_refused(certainty=value, if_proven="High")
                self.assert_refused(certainty=value)

    def test_uncertain_needs_if_proven(self):
        self.assert_refused(certainty="uncertain")

    def test_if_proven_must_be_a_severity(self):
        for value in ("critical", "Urgent", "", None, 3, ["High"], "zzmarker"):
            with self.subTest(value=value):
                self.assert_refused(certainty="uncertain", if_proven=value)

    def test_if_proven_without_uncertain_is_refused(self):
        for value in ("High", "", None):
            with self.subTest(value=value):
                self.assert_refused(if_proven=value)

    def test_rule_holds_for_every_kind(self):
        kinds = (dict(kind="absence", searched=["csrf in lib/"]),
                 dict(kind="secret", evidence=DROP),
                 dict(kind="live", file="https://app.example.com/debug", evidence=DROP))
        for over in kinds:
            with self.subTest(kind=over["kind"]):
                self.assert_refused(certainty="uncertain", **over)
                self.assert_status(over["kind"], 0, certainty="uncertain",
                                   if_proven="High", **over)


class Files(Base):
    def read_out(self):
        with open(self.out, encoding="utf-8") as fh:
            return json.load(fh)

    def test_empty_list(self):
        self.assertEqual(self.run_script([]).returncode, 0)
        self.assertEqual(self.read_out(), [])

    def test_object_shape_is_kept(self):
        done = self.run_script({"run": "a", "findings": [self.finding()]})
        self.assertEqual(done.returncode, 0)
        out = self.read_out()
        self.assertEqual(out["run"], "a")
        self.assertEqual(out["findings"][0]["evidence_status"], "ok")
        self.assertNotIn("evidence", out["findings"][0])

    def test_one_bad_finding_does_not_stop_the_rest(self):
        done = self.run_script([
            "a bare zzmarker string", self.finding(id="A", file="a\x00"),
            self.finding(id="B")])
        self.assertEqual(done.returncode, 1)
        out = self.read_out()
        self.assertEqual([f["evidence_status"] for f in out],
                         ["invalid", "invalid", "ok"])
        self.assertNotIn(MARK, json.dumps(out))

    def test_evidence_dropped_at_any_depth(self):
        self.run_script({"meta": [{"evidence": "zzmarker"}], "findings": [
            self.finding(notes={"Evidence": "zzmarker", "keep": 1},
                         steps=[[{"evidence": "zzmarker", "keep": 2}]])]})
        out = self.read_out()
        self.assertNotIn(MARK, json.dumps(out))
        self.assertEqual(out["findings"][0]["notes"], {"keep": 1})
        self.assertEqual(out["findings"][0]["steps"], [[{"keep": 2}]])
        self.assertEqual(out["meta"], [{}])

    def test_duplicate_ids(self):
        done = self.run_script([self.finding(id=1), self.finding(id="1"),
                                self.finding(id="B")])
        self.assertEqual(done.returncode, 1)
        self.assertEqual([f["evidence_status"] for f in self.read_out()],
                         ["invalid", "invalid", "ok"])

    def nested(self, depth):
        return "[" * depth + "]" * depth

    def test_deeply_nested_finding(self):
        good = json.dumps(self.finding(id="B"))
        for depth in (200, 1500):
            with self.subTest(depth=depth):
                try:
                    json.loads(self.nested(depth + 1))
                except RecursionError:  # older Pythons: see the test below
                    self.skipTest("this Python cannot parse %d levels" % depth)
                deep = json.dumps(self.finding(id="A"))[:-1]
                deep += ', "notes": %s}' % self.nested(depth)
                done = self.run_script(None, raw="[%s, %s]" % (deep, good))
                self.assertEqual(done.returncode, 1, done.stderr)
                out = self.read_out()
                self.assertEqual([f["evidence_status"] for f in out],
                                 ["invalid", "ok"])
                self.assertEqual(out[0]["id"], "A")
                self.assertIn("nested", out[0]["evidence_note"])
                self.assertNotIn(MARK, json.dumps(out))

    def test_too_deep_to_read(self):
        for raw in ("[" * 200000 + "]" * 200000,
                    '{"findings": [], "meta": %s}' % self.nested(5000)):
            with self.subTest(raw=raw[:12]):
                done = self.run_script(None, raw=raw)
                self.assertEqual(done.returncode, 2)
                self.assertIn("nested too deeply", done.stderr)

    def test_unreadable_input(self):
        for raw in ('[{"evidence": "zzmarker"', "7", '{"a": "zzmarker"}',
                    '{"findings": "zzmarker"}', "[" * 100000):
            with self.subTest(raw=raw[:20]):
                self.assertEqual(self.run_script(None, raw=raw).returncode, 2)
                self.assertFalse(os.path.exists(self.out))

    def test_missing_input_and_source(self):
        nope = os.path.join(self.tmp, "nope")
        self.assertEqual(self.run_script([], inp=nope).returncode, 2)
        self.assertEqual(self.run_script([], source=nope).returncode, 2)

    def test_out_must_not_overwrite_input(self):
        for out in (self.inp, os.path.join(self.tmp, ".", "in.json")):
            done = self.run_script([self.finding()], out=out)
            self.assertEqual(done.returncode, 2)
            with open(self.inp, encoding="utf-8") as fh:
                self.assertIn("evidence", fh.read())

    def test_out_must_not_land_in_source(self):
        for rel in ("report.json", "lib/orders.php"):
            out = os.path.join(self.root, rel)
            done = self.run_script([self.finding()], out=out)
            self.assertEqual(done.returncode, 2)
        self.assertFalse(os.path.exists(os.path.join(self.root, "report.json")))
        with open(os.path.join(self.root, "lib/orders.php"),
                  encoding="utf-8") as fh:
            self.assertIn("filler", fh.read())


class OutFile(Base):
    def stale(self):
        with open(self.out, "w", encoding="utf-8") as fh:
            fh.write("old results")

    def test_failed_run_leaves_no_old_results(self):
        nope = os.path.join(self.tmp, "nope")
        for kwargs in ({"raw": "{"}, {"raw": "7"}, {"raw": "[" * 200000}):
            with self.subTest(raw=kwargs["raw"][:5]):
                self.stale()
                self.assertEqual(self.run_script([], **kwargs).returncode, 2)
                self.assertFalse(os.path.exists(self.out))

    def test_old_results_are_replaced(self):
        self.stale()
        self.assertEqual(self.run_script([]).returncode, 0)
        with open(self.out, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), [])
        self.assertEqual(sorted(os.listdir(self.tmp)),
                         ["in.json", "out.json", "site"])

    def test_refused_run_deletes_nothing(self):
        self.stale()
        nope = os.path.join(self.tmp, "nope")
        self.assertEqual(self.run_script([], source=nope).returncode, 2)
        self.assertTrue(os.path.exists(self.out))

    def test_unreadable_findings_deletes_nothing(self):
        # Swapping the two arguments must not cost the findings file.
        for inp in (os.path.join(self.tmp, "nope"), self.root):
            with self.subTest(inp=inp):
                self.stale()
                self.assertEqual(self.run_script([], inp=inp).returncode, 2)
                with open(self.out, encoding="utf-8") as fh:
                    self.assertEqual(fh.read(), "old results")

    def assert_one_resolved_path(self, out):
        """Delete, temporary file and rename all use the path that was checked."""
        real = os.path.realpath(out)
        with open(self.inp, "w", encoding="utf-8") as fh:
            fh.write("[]")
        with open(real, "w", encoding="utf-8") as fh:
            fh.write("old results")
        run = runpy.run_path(SCRIPT)["run"]
        args = ["--source", self.root, "--findings", self.inp, "--out", out]
        with mock.patch("tempfile.mkstemp", wraps=tempfile.mkstemp) as temp, \
                mock.patch("os.remove", wraps=os.remove) as remove, \
                mock.patch("os.replace", wraps=os.replace) as replace, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run(args), 0)
        self.assertEqual(temp.call_args.kwargs["dir"], os.path.dirname(real))
        self.assertEqual(remove.call_args_list[0].args[0], real)
        self.assertEqual(replace.call_args.args[1], real)

    def linked_folder(self, link):
        target = os.path.join(self.tmp, "other", "sub")
        os.makedirs(target)
        reason = make_link_dir(target, link)
        if reason:
            self.skipTest(reason)
        self.addCleanup(lambda: os.path.islink(link) or os.rmdir(link))

    def test_out_through_a_link_is_written_where_checked(self):
        link = os.path.join(self.tmp, "alias")
        self.linked_folder(link)
        self.assert_one_resolved_path(os.path.join(link, "out.json"))

    @unittest.skipIf(os.name == "nt", "Windows collapses .. before links")
    def test_dot_dot_after_a_link_inside_source(self):
        link = os.path.join(self.root, "link-out")
        self.linked_folder(link)
        self.assert_one_resolved_path(os.path.join(link, "..", "x.json"))

    def test_out_directory_is_left_alone(self):
        os.makedirs(self.out)
        self.assertEqual(self.run_script([]).returncode, 2)
        self.assertTrue(os.path.isdir(self.out))

    def test_out_link_is_left_alone(self):
        target = os.path.join(self.tmp, "kept.txt")
        with open(target, "w", encoding="utf-8") as fh:
            fh.write("kept")
        try:
            os.symlink(target, self.out)
        except (OSError, NotImplementedError) as exc:
            self.skipTest("file symlink failed (%s)" % type(exc).__name__)
        self.assertEqual(self.run_script([]).returncode, 2)
        self.assertTrue(os.path.islink(self.out))
        with open(target, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "kept")


@unittest.skipUnless(os.name == "nt", "Windows path forms")
class OtherSpellings(Base):
    """The same folder written another way must not get past the guards."""

    def long_form(self, path):
        return "\\\\?\\" + path

    def share_form(self, path):
        drive, rest = os.path.splitdrive(path)
        share = "\\\\localhost\\%s$" % drive[0]
        if not os.path.isdir(share + "\\"):
            self.skipTest("the administrative share is not reachable")
        return share + rest

    def assert_refused(self, form):
        victim = os.path.join(self.root, "lib", "orders.php")
        new = os.path.join(self.root, "new", "report.json")
        for out, source in ((form(victim), self.root), (victim, form(self.root)),
                            (form(victim), form(self.root)),
                            (form(new), self.root), (new, form(self.root))):
            with self.subTest(out=out, source=source):
                done = self.run_script([self.finding()], source=source, out=out)
                self.assertEqual(done.returncode, 2)
                with open(victim, encoding="utf-8") as fh:
                    self.assertIn("filler", fh.read())
        done = self.run_script([self.finding()], out=form(self.inp))
        self.assertEqual(done.returncode, 2)
        with open(self.inp, encoding="utf-8") as fh:
            self.assertIn("evidence", fh.read())

    def assert_works_outside(self, form):
        done = self.run_script([self.finding()], source=form(self.root),
                               out=form(self.out))
        self.assertEqual(done.returncode, 0)
        with open(self.out, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)[0]["evidence_status"], "ok")

    def test_long_path_prefix(self):
        self.assert_refused(self.long_form)
        self.assert_works_outside(self.long_form)

    def test_loopback_share(self):
        self.assert_refused(self.share_form)
        self.assert_works_outside(self.share_form)


if __name__ == "__main__":
    unittest.main()
