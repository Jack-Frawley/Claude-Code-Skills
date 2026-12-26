"""Tests for plugins/censor/scripts/coverage.py.

Every test drives the script through its command line, the way SKILL.md will.
All source files, names and values here are invented.
"""
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = str(REPO / "plugins/censor/scripts/coverage.py")
GIT = shutil.which("git")

# Content that must never reach any output.
MARK = "zzmarker"


def make_link(target, link, is_dir):
    """Symlink, else (folders, Windows) a junction. False if neither works."""
    try:
        os.symlink(target, link, target_is_directory=is_dir)
        return True
    except (OSError, NotImplementedError):
        pass
    if os.name == "nt" and is_dir:
        done = subprocess.run(["cmd", "/c", "mklink", "/J", link, target],
                              capture_output=True)
        return done.returncode == 0
    return False


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(self.remove_tmp)
        self.root = os.path.join(self.tmp, "site")
        self.reviews = os.path.join(self.tmp, "reviews")
        self.out = os.path.join(self.tmp, "coverage.json")
        self.result = os.path.join(self.tmp, "result.json")
        os.makedirs(self.root)
        os.makedirs(self.reviews)
        # A private HOME, so the machine's own git settings stay out of the tests.
        self.env = dict(os.environ, HOME=self.tmp, USERPROFILE=self.tmp,
                        XDG_CONFIG_HOME=self.tmp)

    def remove_tmp(self):
        def writable(func, path, _):  # git marks its objects read-only
            os.chmod(path, 0o700)
            func(path)
        shutil.rmtree(self.tmp, onerror=writable)

    def write(self, rel, content="<?php echo 1;\n"):
        path = os.path.join(self.root, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if isinstance(content, str):
            content = content.encode("utf-8")
        with open(path, "wb") as fh:
            fh.write(content)
        return path

    def git(self, *args, cwd=None):
        subprocess.run([GIT, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                        "-c", "core.autocrlf=false"] + list(args),
                       cwd=cwd or self.root, env=self.env, check=True,
                       capture_output=True)

    def run_script(self, *args, env=None, cwd=None):
        done = subprocess.run([sys.executable, SCRIPT] + list(args),
                              capture_output=True, text=True, encoding="utf-8",
                              errors="replace", env=env or self.env,
                              cwd=cwd or self.tmp)
        printed = done.stdout + done.stderr
        self.assertNotIn(MARK, printed)
        self.assertNotIn("Traceback", printed)
        return done

    def plan(self, *extra, source=None, out=None, **kw):
        return self.run_script("plan", "--source", source or self.root,
                               "--out", out or self.out, *extra, **kw)

    def planned(self, *extra, **kw):
        done = self.plan(*extra, **kw)
        self.assertEqual(done.returncode, 0, done.stderr)
        with open(self.out, encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn(MARK, text)
        return json.loads(text)

    def batched(self, data):
        return [f for b in data["batches"] for f in b["files"]]

    def skipped(self, data):
        return {s["file"]: s["reason"] for s in data["skipped"]}


class Planning(Base):
    def test_every_file_is_batched_or_skipped(self):
        expect_batched = {
            "index.php", "lib/orders.php", "templates/a.twig", "db/schema.sql",
            "conf/web.config", "run.sh", "tool.ps1", "ci.yml", "notes.weird",
            "packages/own.php", "lib/secrets_loader.php",
            "app/credentials_controller.php", ".env.example",
            "config/secrets.example.php", "empty.php",
        }
        for rel in expect_batched - {"empty.php"}:
            self.write(rel)
        self.write("empty.php", "")
        expect_skipped = {
            "vendor/": "vendor", "web/node_modules/": "vendor",
            "logo.png": "binary", "a.min.js": "minified", "b.min.css": "minified",
            "c.js.map": "minified", "packed.js": "minified", "big.sql": "too-large",
            ".env": "secret-name", ".env.local": "secret-name",
            "config/secrets.php": "secret-name", "credentials.json": "secret-name",
            "tls/server.pem": "secret-name", "tls/server.key": "secret-name",
            "a.pfx": "secret-name", "b.p12": "secret-name", "id_rsa": "secret-name",
        }
        self.write("vendor/dep/a.php")
        self.write("vendor/dep/b.php")
        self.write("vendor/autoload.php")
        self.write("web/node_modules/x/i.js")
        self.write("logo.png", b"\x89PNG\0\0\1")
        self.write("a.min.js")
        self.write("b.min.css")
        self.write("c.js.map")
        self.write("packed.js", "var a=1;" * 2000)
        self.write("big.sql", "-- x\n" * 250000)
        for rel, reason in expect_skipped.items():
            if reason == "secret-name":
                self.write(rel, MARK)
        data = self.planned()
        self.assertEqual(data["listing"], "walk")
        self.assertTrue(data["note"])
        files = self.batched(data)
        self.assertEqual(sorted(files), sorted(expect_batched))
        self.assertEqual(len(files), len(set(files)))
        self.assertEqual(self.skipped(data), expect_skipped)
        for batch in data["batches"]:
            self.assertEqual(set(batch), {"id", "files", "priority", "group"})
        ids = [b["id"] for b in data["batches"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_code_with_nul_or_utf16_is_still_reviewed(self):
        self.write("nul.php", b"<?php // \0\n")
        self.write("wide.ps1", "Get-Item x\n".encode("utf-16"))
        self.write("wide.unknown", "hello\n".encode("utf-16"))
        self.assertEqual(sorted(self.batched(self.planned())),
                         ["nul.php", "wide.ps1", "wide.unknown"])

    def test_large_file_gets_its_own_batch(self):
        self.write("a.php", "x\n" * 200)
        self.write("big.php", "x\n" * 2000)
        self.write("c.php", "x\n" * 200)
        data = self.planned("--batch-kb", "1")
        self.assertIn(["big.php"], [b["files"] for b in data["batches"]])
        self.assertEqual(len(self.batched(data)), 3)

    def test_batches_respect_size(self):
        for n in range(10):
            self.write("f%d.php" % n, "x\n" * 200)
        data = self.planned("--batch-kb", "1")
        self.assertEqual([len(b["files"]) for b in data["batches"]], [2] * 5)

    def test_priority_first_and_deterministic(self):
        for rel in ("aaa/helpers.php", "zz/db/query.php", "zz/api/orders.php",
                    "zz/AuthService.php", "zz/index.php", "aaa/author.php"):
            self.write(rel)
        data = self.planned()
        order = self.batched(data)
        self.assertEqual(order, ["zz/index.php", "zz/AuthService.php",
                                 "zz/api/orders.php", "zz/db/query.php",
                                 "aaa/author.php", "aaa/helpers.php"])
        self.assertEqual(data["batches"][0]["priority"], 1)
        self.assertEqual(self.planned(), data)

    def test_names_with_spaces(self):
        self.write("my pages/order form.php")
        self.assertEqual(self.batched(self.planned()), ["my pages/order form.php"])

    def test_isolated_mode_finds_the_other_script_and_leaves_no_cache(self):
        self.write("a.php")
        env = {k: v for k, v in self.env.items() if k != "PYTHONDONTWRITEBYTECODE"}
        done = subprocess.run([sys.executable, "-I", SCRIPT, "plan", "--source",
                               self.root, "--out", self.out], env=env,
                              capture_output=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse(list(pathlib.Path(SCRIPT).parent.glob(
            "__pycache__/coverage_git*")))

    def test_empty_source_is_exit_2(self):
        with open(self.out, "w") as fh:
            fh.write("{}")
        done = self.plan()
        self.assertEqual(done.returncode, 2)
        self.assertFalse(os.path.exists(self.out))

    def test_only_skipped_files_is_exit_2(self):
        self.write(".env", MARK)
        self.assertEqual(self.plan().returncode, 2)

    def test_bad_arguments(self):
        self.write("a.php")
        self.assertEqual(self.plan(source=self.out + "-none").returncode, 2)
        self.assertEqual(self.plan("--batch-kb", "0").returncode, 2)
        self.assertEqual(self.run_script("plan").returncode, 2)

    def test_out_never_inside_source(self):
        target = self.write("keep.php")
        inside = [target, os.path.join(self.root, "c.json"),
                  os.path.join(self.tmp, "site", "..", "site", "c.json")]
        if os.name == "nt":
            inside.append("\\\\?\\" + target)
        for out in inside:
            self.assertEqual(self.plan(out=out).returncode, 2, out)
        self.assertEqual(os.listdir(self.root), ["keep.php"])
        self.assertGreater(os.path.getsize(target), 0)

    def test_a_name_in_both_places_stops_the_plan(self):
        module = load_module()
        self.write("a.php")
        both = module.Listing("git", None, {"a.php": 1}, {"a.php": "app"},
                              {"a.php": "vcs"}, {}, {}, {})
        with mock.patch.object(module, "collect", lambda *a: both), \
                self.assertRaises(module.Bad):  # main() turns this into exit 2
            module.run(["plan", "--source", self.root, "--out", self.out])
        self.assertFalse(os.path.exists(self.out))

    def test_links_are_not_followed(self):
        outside = os.path.join(self.tmp, "outside")
        os.makedirs(outside)
        with open(os.path.join(outside, "o.php"), "w") as fh:
            fh.write(MARK)
        self.write("a.php")
        if not make_link(outside, os.path.join(self.root, "linked"), True):
            self.skipTest("cannot make a link here")
        data = self.planned()
        self.assertEqual(self.batched(data), ["a.php"])
        self.assertEqual(self.skipped(data), {"linked/": "link"})

    @unittest.skipIf(os.name == "nt", "Windows names cannot hold a newline")
    def test_newline_in_a_name(self):
        self.write("a\nreviewed 9.php")
        data = self.planned()
        self.assertEqual(self.batched(data), ["a\nreviewed 9.php"])
        done = self.run_script("check", "--coverage", self.out,
                               "--reviews", self.reviews)
        self.assertNotIn("\nreviewed 9", done.stdout)


@unittest.skipUnless(GIT, "git is not installed")
class CheckBase(Base):
    def setUp(self):
        super().setUp()
        for rel in ("a.php", "b c.php", "lib/d.php"):
            self.write(rel, "x\n" * 600)
        data = self.planned("--batch-kb", "1")
        self.ids = {b["files"][0]: b["id"] for b in data["batches"]}

    def review(self, name, batch_of, *files, round=None):
        entries = [{"file": f, "status": s, "note": MARK} for f, s in files]
        with open(os.path.join(self.reviews, name), "w", encoding="utf-8") as fh:
            data = {"batch": self.ids[batch_of], "dimensions": ["access"],
                    "files": entries}
            if round is not None:
                data["round"] = round
            json.dump(data, fh)

    def review_all(self):
        for n, rel in enumerate(self.ids):
            self.review("r%d.json" % n, rel, (rel, "reviewed"))

    def check(self, code, *extra):
        done = self.run_script("check", "--coverage", self.out,
                               "--reviews", self.reviews, "--json", self.result,
                               *extra)
        self.assertEqual(done.returncode, code, done.stdout + done.stderr)
        if code == 2:
            return done, None
        with open(self.result, encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn(MARK, text)
        return done, json.loads(text)

    def gaps(self, result):
        return {f["file"]: f["why"] for g in result["gaps"] for f in g["files"]}


class Complete(CheckBase):
    """--complete and --hits: lost work must not count as covered."""

    def setUp(self):
        super().setUp()
        self.review_all()
        text = (REPO / "plugins/censor/references/dimensions.md").read_text(encoding="utf-8")
        self.names = [line.split("**")[1] for line in text.splitlines()
                      if line[:1].isdigit() and "**" in line]
        self.assertEqual(len(self.names), 12)
        for name in os.listdir(self.reviews):
            self.change(name, dimensions=list(self.names))
        os.makedirs(os.path.join(self.reviews, "findings"))
        os.makedirs(os.path.join(self.reviews, "routes"))
        for name in ("r0.json", "r1.json", "r2.json", "app-routes-r1.json"):
            self.put("findings/" + name, {"findings": []})
        self.put("routes/app-routes-r1.md", "| /x | GET |")

    def put(self, name, data):
        with open(os.path.join(self.reviews, *name.split("/")), "w", encoding="utf-8") as fh:
            fh.write(data if isinstance(data, str) else json.dumps(data))

    def change(self, name, **values):
        with open(os.path.join(self.reviews, *name.split("/")), encoding="utf-8") as fh:
            data = json.load(fh)
        self.put(name, dict(data, **values))

    def drop(self, name):
        os.remove(os.path.join(self.reviews, *name.split("/")))

    def test_everything_there(self):
        _, result = self.check(0, "--complete")
        self.assertTrue(result["full"])
        self.assertEqual((result["jobs"], result["not_checked"]), ([], []))

    def test_review_without_findings_file_does_not_count(self):
        self.drop("findings/r1.json")
        done, result = self.check(1, "--complete")
        self.assertEqual(list(self.gaps(result).values()), ["no-findings-file"])
        self.assertEqual(result["reviewed"], 2)
        self.assertFalse(result["full"])
        self.assertIn("no-findings-file", done.stdout)
        self.check(0)

    def test_second_round_without_findings_does_not_clear_a_gap(self):
        self.review("r0.json", "a.php", ("a.php", "not-reviewed"))
        self.review("again.json", "a.php", ("a.php", "reviewed"), round=2)
        self.change("again.json", dimensions=self.names)
        _, result = self.check(1, "--complete")
        self.assertEqual(self.gaps(result), {"a.php": "no-findings-file"})
        self.put("findings/again.json", [])
        self.check(0, "--complete")

    def test_missing_dimension_is_a_gap(self):
        self.change("r0.json", dimensions=self.names[1:])
        done, result = self.check(1, "--complete")
        self.assertEqual(list(self.gaps(result).values()), ["dimensions-missing"])
        self.assertIn("dimensions-missing", done.stdout)
        # numbers, spacing and upper case do not matter
        self.change("r0.json", dimensions=["%d.  %s" % (n, d.upper())
                                           for n, d in enumerate(self.names, 1)])
        self.check(0, "--complete")

    def test_two_reviews_may_share_the_dimensions(self):
        self.change("r0.json", dimensions=self.names[:6])
        with open(os.path.join(self.reviews, "r0.json"), encoding="utf-8") as fh:
            self.put("other.json", dict(json.load(fh), dimensions=self.names[6:]))
        self.put("findings/other.json", {"findings": []})
        self.check(0, "--complete")

    def test_access_control_work_must_be_there(self):
        self.drop("findings/app-routes-r1.json")
        self.put("findings/app-scan-r1.json", {"findings": []})  # not the reviewer's
        done, result = self.check(1, "--complete")
        self.assertEqual([j["job"] for j in result["jobs"]], ["access control: findings"])
        self.put("routes/app-routes-r1.md", "")
        done, result = self.check(1, "--complete")
        self.assertEqual(len(result["jobs"]), 2)
        self.assertIn("missing: access control: route table", done.stdout)
        self.assertEqual(result["reviewed"], 3)
        self.assertFalse(result["full"])

    def test_malformed_findings_file(self):
        for bad in ("{", '{"findings": 1}', "3"):
            self.put("findings/r0.json", bad)
            self.check(2, "--complete")

    def test_not_checked_is_passed_on(self):
        self.change("r0.json", not_checked=["the mail server", " "])
        self.change("findings/app-routes-r1.json", not_checked=["can_export"])
        done, result = self.check(0, "--complete")
        self.assertEqual(result["not_checked"], [
            {"from": "r0.json", "what": "the mail server"},
            {"from": "findings/app-routes-r1.json", "what": "can_export"}])
        self.assertIn("a reviewer did not check: can_export", done.stdout)
        self.change("r0.json", not_checked="text")
        self.check(2)

    def test_every_hit_needs_an_answer(self):
        hits = os.path.join(self.tmp, "hits.json")
        def hit(n):
            return {"hit": "hit-%d" % n, "rule": "r", "file": "a.php", "line": n}
        with open(hits, "w", encoding="utf-8") as fh:
            json.dump({"batches": {"batch-001": [hit(1), hit(2)]},
                       "not_in_a_batch": [hit(3)], "no_result": []}, fh)
        self.put("findings/r1.json", {"findings": [{"id": "scan-1"}, {"id": "scan-2"}]})
        self.change("r0.json", hits={"hit-1": "harmless: fixed text", "hit-2": " "})
        done, result = self.check(1, "--hits", hits)
        self.assertEqual([h["hit"] for h in result["unanswered_hits"]], ["hit-2", "hit-3"])
        self.assertIn("hit-3: r a.php:3", done.stdout)
        self.assertFalse(result["full"])
        self.put("findings/app-scan-r1.json",
                 {"findings": [], "hits": {"hit-2": "finding scan-1", "hit-3": "Finding scan-2, the same cause"}})
        self.check(0, "--hits", hits)
        for answer in ("finding scan-9", "finding", "harmless:", "ok"):
            self.put("findings/app-scan-r1.json",
                     {"findings": [], "hits": {"hit-2": "finding scan-1", "hit-3": answer}})
            done, result = self.check(1, "--hits", hits)
            self.assertEqual([h["hit"] for h in result["unanswered_hits"]], ["hit-3"], answer)
        self.put("findings/app-scan-r1.json",
                 {"findings": [], "hits": {"hit-2": "finding scan-1", "hit-3": "finding scan-9"}})
        self.assertIn("names a finding that does not exist", self.check(1, "--hits", hits)[0].stdout)
        with open(hits, encoding="utf-8") as fh:
            data = json.load(fh)
        with open(hits, "w", encoding="utf-8") as fh:  # what .censorignore mutes is owed an answer too
            json.dump(dict(data, muted_hits=[dict(hit(4), muted_by="path:*")]), fh)
        self.put("findings/app-scan-r1.json",
                 {"findings": [], "hits": {"hit-2": "finding scan-1", "hit-3": "finding scan-1"}})
        done, result = self.check(1, "--hits", hits)
        self.assertEqual([h["hit"] for h in result["unanswered_hits"]], ["hit-4"])
        self.put("findings/app-scan-r1.json", {"findings": [], "hits": ["hit-2"]})
        self.check(2, "--hits", hits)
        self.check(2, "--hits", self.out)

    def test_scan_without_a_result_is_a_missing_job(self):
        hits = os.path.join(self.tmp, "hits.json")
        with open(hits, "w", encoding="utf-8") as fh:
            json.dump({"batches": {}, "not_in_a_batch": [],
                       "no_result": [{"tool": "gitleaks", "why": "no result from gitleaks"}]}, fh)
        done, result = self.check(1, "--complete", "--hits", hits)
        self.assertEqual(result["jobs"], [{"job": "scan: gitleaks", "why": "no result from gitleaks"}])
        self.assertIn("missing: scan: gitleaks", done.stdout)
        self.assertFalse(result["full"])


class Checking(CheckBase):
    def test_full(self):
        self.review_all()
        done, result = self.check(0)
        self.assertIn("reviewed 3/3", done.stdout)
        self.assertEqual((result["reviewed"], result["total"], result["full"]),
                         (3, 3, True))
        self.assertEqual(result["gaps"], [])

    def test_without_json(self):
        self.review_all()
        done = self.run_script("check", "--coverage", self.out,
                               "--reviews", self.reviews)
        self.assertEqual(done.returncode, 0)

    def test_no_reviews_is_every_file_a_gap(self):
        done, result = self.check(1)
        self.assertEqual(len(self.gaps(result)), 3)
        for rel, batch in self.ids.items():
            self.assertIn(batch, done.stdout)
            self.assertIn(rel, done.stdout)

    def test_unmentioned_and_not_reviewed_are_gaps(self):
        self.review("r1.json", "a.php", ("a.php", "reviewed"))
        self.review("r2.json", "b c.php", ("b c.php", "not-reviewed"))
        _, result = self.check(1)
        self.assertEqual(self.gaps(result), {"b c.php": "not-reviewed",
                                             "lib/d.php": "not-mentioned"})
        self.assertEqual([g["batch"] for g in result["gaps"]],
                         sorted([self.ids["b c.php"], self.ids["lib/d.php"]]))

    def test_unknown_file_does_not_raise_the_count(self):
        self.review("r1.json", "a.php", ("a.php", "reviewed"),
                    ("made-up.php", "reviewed"))
        done, result = self.check(1)
        self.assertEqual(result["reviewed"], 1)
        self.assertEqual(result["unknown"],
                         [{"file": "made-up.php", "review": "r1.json"}])
        self.assertIn("made-up.php", done.stdout)

    def test_a_disagreement_stays_a_gap(self):
        self.review("r1.json", "a.php", ("a.php", "reviewed"), ("a.php", "reviewed"))
        self.review("r2.json", "a.php", ("./a.php", "not-reviewed"))
        _, result = self.check(1)
        self.assertEqual(result["reviewed"], 0)
        self.assertEqual(self.gaps(result)["a.php"], "not-reviewed")
        self.assertEqual(result["conflicts"], ["a.php"])

    def test_outside_own_batch_counts_but_is_reported(self):
        self.review("r1.json", "a.php", ("a.php", "reviewed"),
                    ("lib\\d.php", "reviewed"))
        done, result = self.check(1)
        self.assertEqual(result["reviewed"], 2)
        self.assertEqual(result["outside_batch"], [
            {"file": "lib/d.php", "batch": self.ids["a.php"], "review": "r1.json"}])
        self.assertIn("outside", done.stdout)

    def test_case_follows_the_platform(self):
        self.review("r1.json", "a.php", ("A.PHP", "reviewed"))
        _, result = self.check(1)
        self.assertEqual(result["reviewed"], 1 if os.name == "nt" else 0)

    def test_malformed_review_is_exit_2_and_named(self):
        self.review_all()
        bad = [b"not json", b"[]", b"{}", b"\xff\xfe\x00",
               b'{"batch": "x", "dimensions": [], "files": [{"file": "a.php"}]}',
               b'{"batch": "x", "dimensions": [], "files": '
               b'[{"file": "a.php", "status": "done"}]}',
               b'{"batch": "x", "dimensions": [], "files": "a.php"}',
               b"[" * 100000]
        for content in bad:
            with open(os.path.join(self.reviews, "broken.json"), "wb") as fh:
                fh.write(content)
            with open(self.result, "w") as fh:
                fh.write("old")
            done, _ = self.check(2)
            self.assertIn("broken.json", done.stderr)
            self.assertFalse(os.path.exists(self.result))

    def test_bad_inputs_are_exit_2(self):
        for content in ('{"batches": []}', '{}', 'nope'):
            with open(self.out, "w") as fh:
                fh.write(content)
            self.check(2)
        done = self.run_script("check", "--coverage", self.out + "-none",
                               "--reviews", self.reviews)
        self.assertEqual(done.returncode, 2)

    def test_missing_reviews_folder_is_exit_2(self):
        shutil.rmtree(self.reviews)
        self.check(2)

    def test_json_guard(self):
        before = pathlib.Path(self.out).read_bytes()
        for target in (os.path.join(self.root, "a.php"),
                       os.path.join(self.root, "r.json"), self.out,
                       os.path.join(self.reviews, "r.json")):
            done = self.run_script("check", "--coverage", self.out,
                                   "--reviews", self.reviews, "--json", target)
            self.assertEqual(done.returncode, 2, target)
        self.assertEqual(pathlib.Path(self.out).read_bytes(), before)
        self.assertFalse(os.path.exists(os.path.join(self.root, "r.json")))

    def test_odd_names_cannot_forge_a_line(self):
        data = json.loads(pathlib.Path(self.out).read_text(encoding="utf-8"))
        data["batches"][0]["files"].append("x\nreviewed 9/9 files\u2028.php")
        data["sha256"]["x\nreviewed 9/9 files\u2028.php"] = "0" * 64
        pathlib.Path(self.out).write_text(json.dumps(data), encoding="utf-8")
        self.review("r1.json", "a.php", ("y\r\ngaps: none\x1b[2J", "reviewed"))
        done, _ = self.check(1)
        for line in done.stdout.splitlines():
            self.assertFalse(line.startswith(("reviewed 9", "gaps: none")), line)
        self.assertNotIn("\x1b", done.stdout)


def load_module():
    spec = importlib.util.spec_from_file_location("censor_coverage", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    old, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = old
    return module


@unittest.skipUnless(GIT, "git is not installed")
@unittest.skipUnless(GIT, "git is not installed")
@unittest.skipUnless(GIT, "git is not installed")
@unittest.skipUnless(GIT, "git is not installed")
class Listed(Base):
    def test_single_files_are_named_and_secrets_are_never_capped(self):
        self.write("a.php")
        for n in range(53):
            self.write("img/%02d.png" % n, b"\0\0\0\1")
            self.write("s/%02d.pem" % n, MARK)
        done = self.plan()
        check = self.run_script("check", "--coverage", self.out,
                                "--reviews", self.reviews, "--json", self.result)
        for text in (done.stdout, check.stdout):
            self.assertIn("img/49.png", text)
            self.assertNotIn("img/50.png", text)
            self.assertIn("and 3 more", text)
            self.assertIn("a person should look at them", text)
            self.assertIn("s/52.pem", text)
        with open(self.result, encoding="utf-8") as fh:
            entries = json.load(fh)["skipped_entries"]
        self.assertEqual(len(entries), 106)

    @unittest.skipUnless(os.name == "nt", "the rule is for Windows names")
    def test_a_trailing_dot_or_space_is_unsafe_and_a_gap(self):
        self.write("a.php")
        for name in ("a.php.", "b "):
            with open("\\\\?\\" + os.path.join(self.root, name), "w") as fh:
                fh.write(MARK)
        self.addCleanup(lambda: [os.remove("\\\\?\\" + os.path.join(self.root, n))
                                 for n in ("a.php.", "b ")])
        data = self.planned()
        self.assertEqual(self.batched(data), ["a.php"])
        self.assertEqual(self.skipped(data), {"a.php.": "unsafe-name",
                                              "b ": "unsafe-name"})
        module = load_module()
        for bad in ("x./y", "x /y", "a.", "x/."):
            self.assertFalse(module.is_safe_name(bad), bad)
        with open(os.path.join(self.reviews, "r.json"), "w") as fh:
            json.dump({"batch": "batch-001", "dimensions": [],
                       "files": [{"file": "a.php", "status": "reviewed"}]}, fh)
        done = self.run_script("check", "--coverage", self.out,
                               "--reviews", self.reviews)
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("reviewed 1/3", done.stdout)
        self.assertIn("a.php. (unsafe-name)", done.stdout)


class VersionControlFolders(Base):
    def test_only_real_ones_are_skipped_and_they_are_recorded(self):
        self.write("a.php")
        self.write(".git/HEAD", "ref: refs/heads/main\n")
        self.write(".git/objects/x", "x")
        self.write(".git/refs/x", "x")
        self.write(".hg/requires", "x\n")
        self.write(".svn/wc.db", "x")
        self.write("sub/.git/hidden.php")
        self.write("sub/.svn/hidden.php")
        for env in (self.env, dict(self.env, PATH=self.reviews)):  # git, walk
            data = self.planned(env=env)
            self.assertEqual(sorted(self.batched(data)),
                             ["a.php", "sub/.git/hidden.php", "sub/.svn/hidden.php"])
            self.assertEqual(self.skipped(data),
                             {".git/": "vcs", ".hg/": "vcs", ".svn/": "vcs"})


class Names(Base):
    def test_name_rules(self):
        module = load_module()
        for bad in ("/x", "a//b", "../x", "a/../b", ""):
            self.assertFalse(module.is_safe_name(bad), bad)
        for bad in ("c:/x", "a\\b", "..\\x", "a:b"):
            self.assertEqual(module.is_safe_name(bad), os.name != "nt", bad)
        self.assertTrue(module.is_safe_name("a b/c.php"))
        self.assertTrue(module.is_secret_name("..\\x\\secrets.php"))

    def test_secret_names(self):
        module = load_module()
        for name in ("secrets.js", "secrets.ts", "secrets.ps1", "secrets.local",
                     "secrets.php.backup", "secrets.php.disabled",
                     "secrets.php.swp", ".secrets.php.swp", ".secrets",
                     "prod.secrets.yml", "db.credentials.json",
                     "client_secret.json", "client_secret_123.apps.json",
                     "auth.json", ".npmrc", "Secrets.PHP"):
            self.assertTrue(module.is_secret_name(name), name)
        for name in ("secrets_loader.php", "credentials_controller.php",
                     "secrets.example.php", "auth.example.json", "auth.php",
                     "app.secrets.md", ".env.sample", "client_secret.py"):
            self.assertFalse(module.is_secret_name(name), name)

    def test_nul_bytes_do_not_hide_source(self):
        names = ["a.php5", "b.kt", "c.asmx", "d.asax", "e.razor", "f.svelte",
                 "g.json", "h.xml", ".htaccess"]
        for name in names:
            self.write(name, b"x\0y\n")
        self.write("runme", b"#!/bin/sh\necho \0\n")
        self.write("le.unknown", "plain text\n".encode("utf-16-le"))
        self.write("be.unknown", "plain text\n".encode("utf-16-be"))
        self.write("blob.bin", b"\0\0\0\1\2\0\0\0")
        data = self.planned()
        self.assertEqual(sorted(self.batched(data)),
                         sorted(names + ["runme", "le.unknown", "be.unknown"]))
        self.assertEqual(self.skipped(data), {"blob.bin": "binary"})

    def test_vendor_needs_a_sign(self):
        keep = ["vendor/supplier.php", "app/venv/room.py"]
        for rel in keep + ["p/composer.lock", "p/vendor/x.php",
                           "q/vendor/autoload.php", "static/js/vendor/x.js",
                           "assets/vendor/x.js", "env/venv/pyvenv.cfg",
                           "env/venv/x.py", "node_modules/x.js",
                           "__pycache__/x.py"]:
            self.write(rel)
        data = self.planned()
        self.assertEqual(sorted(self.batched(data)),
                         sorted(keep + ["p/composer.lock"]))
        self.assertEqual(sorted(self.skipped(data)), [
            "__pycache__/", "assets/vendor/", "env/venv/", "node_modules/",
            "p/vendor/", "q/vendor/", "static/js/vendor/"])


class Groups(Base):
    DOCS = ["README.md", "docs/login.md", "docs/api/notes", "notes/auth.txt",
            "documentation/index.rst", "x.adoc"]
    TESTS = ["tests/helpers.php", "src/test_login.py", "src/OrderTest.php",
             "web/a.spec.ts", "src/b_test.go", "__tests__/c.js"]
    APP = ["index.php", "docs/tool.py", "docs/.htaccess", "tests/Dockerfile",
           "requirements.txt", "docs/web.config", "latest.php",
           "docs/run", "src/contest.php"]

    def setUp(self):
        super().setUp()
        for rel in self.DOCS + self.TESTS + self.APP:
            self.write(rel, "#!/bin/sh\n" if rel == "docs/run" else "x\n")

    def by_group(self, data):
        found = {}
        for batch in data["batches"]:
            found.setdefault(batch["group"], []).extend(batch["files"])
        return {k: sorted(v) for k, v in found.items()}

    def test_groups_are_never_mixed_and_app_is_first(self):
        data = self.planned()
        self.assertEqual(self.by_group(data), {
            "app": sorted(self.APP), "tests": sorted(self.TESTS),
            "docs": sorted(self.DOCS)})
        order = [b["group"] for b in data["batches"]]
        self.assertEqual(order, sorted(order, key=["app", "tests", "docs"].index))
        self.assertEqual({b["priority"] for b in data["batches"]
                          if b["group"] == "docs"}, {5})

    def test_skip_and_exclude(self):
        data = self.planned("--skip-docs", "--skip-tests", "--exclude", "src",
                            "--exclude", "latest.php")
        self.assertEqual(set(self.by_group(data)), {"app"})
        skipped = self.skipped(data)
        self.assertEqual(skipped["src/"], "excluded")
        self.assertEqual(skipped["latest.php"], "excluded")
        self.assertEqual(skipped["README.md"], "docs")
        self.assertEqual(skipped["tests/helpers.php"], "tests")
        self.assertEqual(data["options"], {"exclude": ["latest.php", "src"],
                                           "skip_docs": True, "skip_tests": True})
        self.assertNotIn("src/contest.php", self.batched(data))

    def test_exclude_must_exist_inside_the_source(self):
        for bad in ("nope", "..", "../site", self.root, ""):
            self.assertEqual(self.plan("--exclude", bad).returncode, 2, bad)

    def test_check_reports_each_group_and_what_was_left_out(self):
        data = self.planned("--skip-docs", "--exclude", "src")
        for number, batch in enumerate(data["batches"]):
            if batch["group"] != "app":
                continue
            with open(os.path.join(self.reviews, "r%d.json" % number), "w") as fh:
                json.dump({"batch": batch["id"], "dimensions": [],
                           "files": [{"file": f, "status": "reviewed"}
                                     for f in batch["files"]]}, fh)
        done = self.run_script("check", "--coverage", self.out,
                               "--reviews", self.reviews, "--json", self.result)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("app: 8/8", done.stdout)
        self.assertIn("tests: 0/3", done.stdout)
        self.assertIn("docs: left out", done.stdout)
        self.assertIn("src/ (excluded, 4 file(s))", done.stdout)
        with open(self.result, encoding="utf-8") as fh:
            result = json.load(fh)
        self.assertEqual(result["groups"]["app"], {"total": 8, "reviewed": 8})
        self.assertTrue(result["options"]["skip_docs"])


class Stopped(Base):
    def test_term_leaves_no_temporary_folder(self):
        source, temp = os.path.join(self.tmp, "src"), os.path.join(self.tmp, "temp")
        copies = os.path.join(self.tmp, "copies")
        for name in ("objects", "refs"):
            os.makedirs(os.path.join(source, ".git", name))
        pathlib.Path(source, ".git", "HEAD").write_text("ref: refs/heads/main\n")
        pathlib.Path(source, "a.py").write_text("x = 1\n")
        os.mkdir(os.path.join(source, "node_modules"))
        pathlib.Path(source, "node_modules", "b.js").write_text("x = 1\n")
        os.mkdir(copies)
        # The signal arrives while the temporary folder is there.
        for script, args in (("coverage", ["plan", "--source", source, "--out", os.path.join(self.tmp, "p.json")]),
                             ("scan_results", ["stage", "--source", source, "--tool", "semgrep",
                                               "--to", copies, "--map", os.path.join(self.tmp, "map")])):
            code = ("import os, signal, sys, tempfile\n"
                    "sys.path.insert(0, %r)\n"
                    "import coverage_git, %s as script\n"
                    "tempfile.tempdir = %r\n"
                    "def stop(root, top, temp):\n"
                    "    print('folders:', len(os.listdir(tempfile.tempdir)), flush=True)\n"
                    "    signal.raise_signal(signal.SIGTERM)\n"
                    "coverage_git.Project = stop\n"
                    "sys.argv[1:] = %r\n"
                    "sys.exit(script.main())\n") % (os.path.dirname(SCRIPT), script, temp, args)
            with self.subTest(script):
                shutil.rmtree(temp, ignore_errors=True)
                os.mkdir(temp)
                done = subprocess.run([sys.executable, "-I", "-B", "-c", code], capture_output=True,
                                      text=True, timeout=60)
                self.assertIn("folders: 1", done.stdout)
                self.assertEqual((done.returncode, os.listdir(temp)), (143, []))


class SkippedFolders(Base):
    def test_names_and_counts_are_printed_by_both_commands(self):
        self.write("a.php")
        for n in range(3):
            self.write("node_modules/p/%d.js" % n)
        done = self.plan()
        self.assertIn("node_modules/ (vendor, 3 file(s))", done.stdout)
        done = self.run_script("check", "--coverage", self.out,
                               "--reviews", self.reviews)
        self.assertIn("node_modules/ (vendor, 3 file(s))", done.stdout)

    def test_count_is_capped(self):
        module = load_module()
        for n in range(5):
            self.write("c/%d.js" % n)
        self.assertEqual(module.count_files(self.root, "c", cap=3), "3+")
        self.assertEqual(module.count_files(self.root, "c"), 5)


class Rechecking(CheckBase):
    """check does not take the plan's word for what there is to review."""

    def test_a_later_round_clears_a_gap(self):
        self.review_all()
        self.review("z1.json", "a.php", ("a.php", "not-reviewed"))
        self.check(1)
        self.review("z2.json", "a.php", ("a.php", "reviewed"), round=2)
        _, result = self.check(0)
        self.assertEqual(result["conflicts"], [])
        self.review("z3.json", "a.php", ("a.php", "not-reviewed"), round=3)
        self.check(1)

    def test_bad_round_is_malformed(self):
        for value in (0, "2", True, 1.5):
            self.review("r.json", "a.php", ("a.php", "reviewed"), round=value)
            self.check(2)

    def test_trimmed_plan_is_not_full(self):
        self.review_all()
        data = json.loads(pathlib.Path(self.out).read_text(encoding="utf-8"))
        data["batches"] = [b for b in data["batches"] if "a.php" not in b["files"]]
        pathlib.Path(self.out).write_text(json.dumps(data), encoding="utf-8")
        done, result = self.check(1)
        self.assertEqual(self.gaps(result), {"a.php": "not-in-plan"})
        self.assertEqual((result["reviewed"], result["total"]), (2, 3))

    def test_files_that_changed_or_went_since_the_plan(self):
        self.review_all()
        self.write("a.php", "y\n" * 600)
        os.rename(os.path.join(self.root, "lib", "d.php"), os.path.join(self.tmp, "d.php"))
        done, result = self.check(1)
        self.assertEqual(self.gaps(result), {"a.php": "changed-since-plan", "lib/d.php": "missing-since-plan"})
        self.assertEqual((result["reviewed"], result["total"]), (1, 3))
        self.assertIn("a.php (changed-since-plan)", done.stdout)

    def test_a_plan_without_hashes_is_refused(self):
        self.review_all()
        data = json.loads(pathlib.Path(self.out).read_text(encoding="utf-8"))
        for wrong in ({}, {"a.php": "0" * 64}, []):
            pathlib.Path(self.out).write_text(json.dumps(dict(data, sha256=wrong)), encoding="utf-8")
            self.check(2)
        del data["sha256"]
        pathlib.Path(self.out).write_text(json.dumps(data), encoding="utf-8")
        self.assertIn("make the plan again", self.check(2)[0].stderr)

    def test_file_added_since_the_plan(self):
        self.review_all()
        self.write("new.php")
        _, result = self.check(1)
        self.assertEqual(self.gaps(result), {"new.php": "not-in-plan"})

    def test_source_gone_is_exit_2(self):
        self.review_all()
        os.rename(self.root, self.root + "-moved")
        self.check(2)


if __name__ == "__main__":
    unittest.main()
