"""Tests for plugins/censor/scripts/coverage_git.py.

Almost all of them drive coverage.py, whose plan shows what git was asked and what
was made of the answer. All source files, names and values here are invented.
"""
import contextlib
import hashlib
import io
import json
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import tracemalloc
import unittest
from unittest import mock

from test_coverage import GIT, MARK, SCRIPT, Base, CheckBase, load_module, make_link

load_module()  # it puts the scripts folder on the path
import coverage_git  # noqa: E402


class GitListing(Base):
    def setUp(self):
        super().setUp()
        self.git("init", "-q")
        self.write(".gitignore", "secrets.php\ncache/\n*.log\n")
        self.write("src/app one.php")
        self.write("config/settings.php")
        self.write("config/secrets.php", MARK)
        self.write("cache/a.php", MARK)
        self.write("cache/b.php", MARK)
        self.write("src/debug.log", MARK)
        self.git("add", ".")
        self.write("untracked.php")

    def test_git_list_and_ignored(self):
        data = self.planned()
        self.assertEqual(data["listing"], "git")
        self.assertNotIn("note", data)
        self.assertEqual(sorted(self.batched(data)),
                         [".gitignore", "config/settings.php", "src/app one.php",
                          "untracked.php"])
        self.assertEqual(self.skipped(data), {".git/": "vcs",
                                              "config/secrets.php": "secret-name",
                                              "cache/": "ignored",
                                              "src/debug.log": "ignored"})

    def test_subfolder_of_a_repo(self):
        data = self.planned(source=os.path.join(self.root, "src"))
        self.assertEqual(data["listing"], "git")
        self.assertEqual(self.batched(data), ["app one.php"])
        self.assertEqual(self.skipped(data), {"debug.log": "ignored"})

    def test_source_that_the_outer_repo_ignores_is_walked(self):
        data = self.planned(source=os.path.join(self.root, "cache"))
        self.assertEqual(data["listing"], "walk")
        self.assertEqual(sorted(self.batched(data)), ["a.php", "b.php"])

    def test_vendor_and_links_in_a_repo(self):
        self.write("vendor/dep/a.php")
        self.write("composer.json", "{}\n")
        self.git("add", "-f", "vendor")
        outside = os.path.join(self.tmp, "outside")
        os.makedirs(outside)
        with open(os.path.join(outside, "o.php"), "w") as fh:
            fh.write(MARK)
        if not make_link(outside, os.path.join(self.root, "linked"), True):
            self.skipTest("cannot make a link here")
        data = self.planned()
        skipped = self.skipped(data)
        # all of vendor/ is tracked, so it is the project's own to answer for
        self.assertNotIn("vendor/", skipped)
        self.assertIn("vendor/dep/a.php", self.batched(data))
        # Windows git walks into a junction; elsewhere git lists the link itself.
        self.assertEqual(skipped.get("linked/", skipped.get("linked")), "link")
        self.assertFalse([f for f in self.batched(data)
                          if f.startswith("linked")])

    def test_forged_index_cannot_lead_outside(self):
        with open(os.path.join(self.tmp, "up.php"), "w") as fh:
            fh.write("<?php\n")
        self.write("zz/up.php")
        self.git("add", "zz/up.php")
        index = pathlib.Path(self.root, ".git", "index")
        body = index.read_bytes()[:-20].replace(b"zz/up.php", b"../up.php")
        index.write_bytes(body + hashlib.sha1(body).digest())
        data = self.planned()
        self.assertNotIn("../up.php", self.batched(data))

    def test_deleted_tracked_file_is_recorded(self):
        os.remove(os.path.join(self.root, "src", "app one.php"))
        self.assertEqual(self.skipped(self.planned())["src/app one.php"],
                         "missing")

    def test_a_forged_submodule_entry_hides_nothing(self):
        self.write("mods/sub/code.php")
        self.git("update-index", "--add", "--cacheinfo",
                 "160000,%s,mods/sub" % ("1" * 40))
        self.assertIn("mods/sub/code.php", self.batched(self.planned()))

    def test_the_repositorys_work_tree_setting_is_never_read(self):
        other = os.path.join(self.tmp, "elsewhere")
        os.makedirs(other)
        self.git("config", "core.worktree", other)
        data = self.planned()
        self.assertEqual(data["listing"], "git")
        self.assertIn("untracked.php", self.batched(data))

    def test_git_environment_is_ignored(self):
        env = dict(self.env, GIT_DIR=os.path.join(self.tmp, "nowhere"),
                   GIT_INDEX_FILE=os.path.join(self.tmp, "noindex"))
        data = self.planned(env=env)
        self.assertEqual(data["listing"], "git")
        self.assertIn("src/app one.php", self.batched(data))

    def test_git_inside_the_source_is_not_run(self):
        name = "git.exe" if os.name == "nt" else "git"
        os.chmod(self.write(name, "#!/bin/sh\nexit 1\n"), 0o755)
        env = dict(self.env, PATH=self.root + os.pathsep + self.env["PATH"])
        self.assertEqual(self.planned(env=env, cwd=self.root)["listing"], "git")

    def test_no_git_falls_back_and_says_so(self):
        env = dict(self.env, PATH=self.reviews)
        done = self.plan(env=env)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("folder walk", done.stderr)
        with open(self.out, encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(data["listing"], "walk")
        self.assertTrue(data["note"])

    def test_an_unreadable_index_is_said(self):
        with open(os.path.join(self.root, ".git", "index"), "wb") as fh:
            fh.write(b"nonsense")
        data = self.planned()
        self.assertEqual(data["listing"], "git")
        self.assertIn("tracked files are unknown", data["note"])


class PackageFolders(CheckBase):
    """What git tracks in a package folder is the project's to answer for. Installed packages are not."""

    def setUp(self):
        super().setUp()  # a.php, "b c.php" and lib/d.php, with a plan
        self.git("init", "-q")
        self.write("composer.json", "{}\n")
        for name in ("vendor/own/hook.php", "vendor/dep/x.php", "node_modules/p/i.js", "node_modules/p/data.txt"):
            self.write(name)
        self.git("add", "a.php", "b c.php", "lib", "composer.json", "vendor/own/hook.php")

    def test_tracked_files_are_planned_after_the_projects_own(self):
        done = self.plan()
        self.assertIn("1 file(s) that git tracks in package folders: vendor/ 1", done.stdout)
        with open(self.out, encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(self.batched(data)[-1], "vendor/own/hook.php")
        self.assertEqual(data["batches"][-1]["files"], ["vendor/own/hook.php"])  # a batch of its own
        left = {s["file"]: (s["reason"], s.get("files")) for s in data["skipped"]}
        self.assertEqual((left["vendor/"], left["node_modules/"]), (("vendor", 1), ("vendor", 2)))
        # what is installed only is no gap
        self.assertEqual(set(self.gaps(self.check(1)[1]).values()), {"not-mentioned"})

    def test_a_folder_that_is_tracked_whole(self):
        self.git("add", "vendor")
        data = self.planned()
        self.assertNotIn("vendor/", self.skipped(data))
        self.assertIn("vendor/dep/x.php", self.batched(data))
        os.remove(os.path.join(self.root, "vendor", "dep", "x.php"))
        self.assertEqual(self.skipped(self.planned()).get("vendor/dep/x.php"), "missing")

    def test_exclude_reaches_into_a_package_folder(self):
        self.git("add", "vendor")
        self.assertNotIn("vendor/dep/x.php", self.batched(self.planned("--exclude", "vendor/dep")))
        self.assertFalse([f for f in self.batched(self.planned("--exclude", "vendor")) if "vendor" in f])

    def unknown(self, *folders):
        done = self.plan()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("--exclude", done.stderr)
        result = self.check(1)[1]
        self.assertEqual({f for f, why in self.gaps(result).items() if why == "package-unverified"}, set(folders))
        extra = [a for f in folders for a in ("--exclude", f)]
        self.planned(*extra)
        self.assertNotIn("package-unverified", self.gaps(self.check(1)[1]).values())

    def test_without_git_such_a_folder_is_a_gap(self):
        self.env["PATH"] = self.reviews
        self.unknown("vendor/", "node_modules/")

    def test_an_empty_index_says_nothing(self):
        os.remove(os.path.join(self.root, ".git", "index"))
        self.unknown("vendor/", "node_modules/")

    def test_a_folder_without_code_is_no_gap(self):
        self.env["PATH"] = self.reviews
        self.write("lib/__pycache__/a.pyc", b"\xa7\r\r\n\0\0")
        self.write("static/vendor/logo.png", b"\x89PNG\0")
        self.write("static/vendor/README.md", "text\n")
        self.unknown("vendor/", "node_modules/")

    def test_a_nested_project_has_an_index_of_its_own(self):
        self.write("sub/composer.json", "{}\n")
        self.write("sub/vendor/mine.php")
        self.write("sub/vendor/theirs.php")
        self.git("init", "-q", cwd=os.path.join(self.root, "sub"))
        self.git("add", "composer.json", "vendor/mine.php", cwd=os.path.join(self.root, "sub"))
        data = self.planned()
        self.assertIn("sub/vendor/mine.php", self.batched(data))
        self.assertNotIn("sub/vendor/theirs.php", self.batched(data))

    def test_a_submodule_in_a_package_folder(self):
        self.write("vendor/mod/lib/a.php")
        self.git("update-index", "--add", "--cacheinfo", "160000,%s,vendor/mod" % ("1" * 40))
        self.assertIn("vendor/mod/lib/a.php", self.batched(self.planned()))


class HostileRepo(Base):
    def setUp(self):
        super().setUp()
        self.git("init", "-q")
        self.write("a.php")

    def forge(self, old, new):
        """Rename an index entry to another of the same length."""
        index = pathlib.Path(self.root, ".git", "index")
        body = index.read_bytes()[:-20]
        self.assertIn(old, body)
        body = body.replace(old, new)
        index.write_bytes(body + hashlib.sha1(body).digest())

    def test_a_promisor_remote_cannot_run_a_command(self):
        marker = os.path.join(self.tmp, "ran").replace("\\", "/")
        self.git("add", "a.php")
        self.write("untracked.php")  # makes git read the ignore rules
        self.git("update-index", "--add", "--cacheinfo",
                 "100644,%s,.gitignore" % ("2" * 40))
        self.git("update-index", "--skip-worktree", ".gitignore")
        for key, value in (("core.repositoryformatversion", "1"),
                           ("extensions.partialclone", "origin"),
                           ("remote.origin.url", "ssh://nobody@example.invalid/x"),
                           ("remote.origin.promisor", "true"),
                           ("core.sshCommand", "echo x > '%s' #" % marker)):
            self.git("config", key, value)
        self.plan()
        self.assertFalse(os.path.exists(marker))

    def test_a_very_long_path_does_not_vanish(self):
        folder = os.path.join(self.root, *["d" * 60] * 5)
        extended = "\\\\?\\" + folder if os.name == "nt" else folder
        os.makedirs(extended)
        with open(os.path.join(extended, "deep.php"), "w") as fh:
            fh.write("<?php\n")
        self.git("add", "a.php")
        data = self.planned()
        rel = "/".join(["d" * 60] * 5 + ["deep.php"])
        recorded = [s["file"] for s in data["skipped"]
                    if rel.startswith(s["file"])]
        self.assertTrue(rel in self.batched(data) or recorded, data)
        shutil.rmtree("\\\\?\\" + self.root if os.name == "nt" else self.root,
                      ignore_errors=True)

    def test_a_warning_from_git_means_a_walk(self):
        module = load_module()
        real = coverage_git.run_git

        def warned(git, cwd, env, args, stdin=None):
            done = real(git, cwd, env, args, stdin)
            if "check-ignore" in args:
                done.stderr = b"warning: could not open directory 'x/'\n"
            return done

        self.git("add", "a.php")
        with mock.patch.object(coverage_git, "run_git", warned), \
                mock.patch.dict(os.environ, self.env), \
                contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(module.run(["plan", "--source", self.root,
                                         "--out", self.out]), 0)
        with open(self.out, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["listing"], "walk")

    def test_unsafe_index_names_are_never_opened(self):
        with open(os.path.join(self.tmp, "up.php"), "w") as fh:
            fh.write(MARK + "\n")
        self.write("zz/up.php")
        self.git("add", "a.php", "zz/up.php")
        names = [b"../up.php"]
        if os.name == "nt":
            names += [b"..\\up.php", b"c:/up.php"]
        saved = pathlib.Path(self.root, ".git", "index").read_bytes()
        for name in names:
            pathlib.Path(self.root, ".git", "index").write_bytes(saved)
            self.forge(b"zz/up.php", name)
            data = self.planned()
            text = name.decode()
            if data["listing"] == "git":
                self.assertEqual(self.skipped(data).get(text), "unsafe-name", text)
            self.assertNotIn(text, self.batched(data))

    def test_symlink_mode_on_a_regular_file_is_reviewed(self):
        self.write("b.php", "<?php eval($x);")
        blob = subprocess.run([GIT, "hash-object", "-w", "b.php"], cwd=self.root,
                              env=self.env, check=True, capture_output=True,
                              text=True).stdout.strip()
        self.git("update-index", "--add", "--cacheinfo", "120000,%s,b.php" % blob)
        self.assertIn("b.php", self.batched(self.planned()))

    def test_a_repo_inside_node_modules_is_still_vendor(self):
        self.write("node_modules/i.js")
        self.git("init", "-q", cwd=os.path.join(self.root, "node_modules"))
        data = self.planned()
        self.assertEqual(self.batched(data), ["a.php"])
        self.assertEqual(self.skipped(data)["node_modules/"], "vendor")

    def test_a_fake_git_folder_is_still_listed(self):
        self.write("sub/.git/hidden.php")
        data = self.planned()
        self.assertIn("sub/.git/hidden.php", self.batched(data))
        self.assertEqual(self.skipped(data)[".git/"], "vcs")


class Reconciling(Base):
    def setUp(self):
        super().setUp()
        self.git("init", "-q")
        self.write("a.php")

    def in_process(self, module, *args):
        out = io.StringIO()
        with mock.patch.dict(os.environ, self.env), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(out):
            code = module.run(list(args) or
                              ["plan", "--source", self.root, "--out", self.out])
        return code, out.getvalue()

    def data(self):
        with open(self.out, encoding="utf-8") as fh:
            return json.load(fh)

    def test_git_folders_in_other_spellings_are_listed(self):
        self.write("x/.GIT/one.php")
        self.write("y/.Git/two.php")
        files = self.batched(self.planned())
        self.assertIn("x/.GIT/one.php", files)
        self.assertIn("y/.Git/two.php", files)

    def test_the_repository_cannot_choose_the_excludes_file(self):
        hide = os.path.join(self.tmp, "hide")
        with open(hide, "w") as fh:
            fh.write("a.php\n")
        self.git("config", "core.excludesFile", hide.replace("\\", "/"))
        data = self.planned()
        self.assertEqual(data["listing"], "git")
        self.assertIn("a.php", self.batched(data))

    def spied(self, fail_on=None):
        """Plan in this process, keeping every call made to git."""
        module = load_module()
        real, calls = coverage_git.run_git, []

        def spy(git, cwd, env, args, stdin=None):
            calls.append((cwd, dict(env), list(args)))
            if fail_on in args:
                raise OSError
            return real(git, cwd, env, args, stdin)

        with mock.patch.object(coverage_git, "run_git", spy):
            code, text = self.in_process(module)
        self.assertEqual(code, 0, text)
        return calls

    def assert_only_a_private_repository(self, calls):
        def flat(value):
            return str(value).replace("\\", "/").lower()

        own = flat(os.path.join(self.root, ".git"))
        for cwd, env, args in calls:
            for value in [cwd] + args + list(env.values()):
                self.assertNotIn("example.invalid", flat(value))
                self.assertNotIn(own, flat(value))
            self.assertEqual(env["GIT_CONFIG_GLOBAL"], os.devnull)
            self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
            self.assertEqual(env["GIT_ALLOW_PROTOCOL"], "none")
            self.assertEqual(env["GIT_NO_LAZY_FETCH"], "1")
            if "init" not in args:
                self.assertFalse(flat(env["GIT_DIR"]).startswith(flat(self.root)))

    def test_hostile_settings_never_reach_git(self):
        share = "//example.invalid/share"
        cases = {
            ".git/commondir": share + "\n",
            ".git/objects/info/alternates": share + "\n",
            ".git/config": "[include]\n\tpath = " + share + "/c\n[core]\n\t"
                           "excludesFile = " + share + "/x\n\tfsmonitor = " + share
                           + "/f\n",
            ".git/config.worktree": '[core]\n\tworktree = "' + share + '"\n',
        }
        for rel, content in cases.items():
            self.write(rel, content)
        self.write("sub/.git", "gitdir: " + share + "\n")
        calls = self.spied()
        self.assertTrue(calls)
        self.assert_only_a_private_repository(calls)
        self.assertEqual(self.data()["listing"], "git")
        self.assertEqual(self.batched(self.data()), ["a.php"])

    def test_a_pointer_file_is_not_followed(self):
        shutil.rmtree(os.path.join(self.root, ".git"), onerror=lambda f, p, _: (
            os.chmod(p, 0o700), f(p)))
        self.write(".git", "gitdir: //example.invalid/share\n")
        self.write(".gitignore", "*.log\n")
        self.write("x.log")
        calls = self.spied()
        self.assert_only_a_private_repository(calls)
        self.assertFalse([c for c in calls if "ls-files" in c[2]])
        self.assertIn("tracked files are unknown", self.data()["note"])
        self.assertEqual(self.skipped(self.data())["x.log"], "ignored")

    def test_a_linked_git_folder_is_not_used(self):
        real = os.path.join(self.tmp, "gitdir")
        os.rename(os.path.join(self.root, ".git"), real)
        if not make_link(real, os.path.join(self.root, ".git"), True):
            self.skipTest("cannot make a link here")
        data = self.planned()
        self.assertIn("tracked files are unknown", data["note"])

    def test_a_linked_gitignore_stops_git(self):
        other = os.path.join(self.tmp, "other")
        os.makedirs(other)
        self.write(".git/info/exclude", "a.php\n")
        for rel in (".gitignore", "sub/.gitignore"):
            with self.subTest(rel):
                link = os.path.join(self.root, rel)
                os.makedirs(os.path.dirname(link), exist_ok=True)
                if not make_link(other, link, True):
                    self.skipTest("cannot make a link here")
                self.write("x.log")
                calls = self.spied()
                if rel == ".gitignore":
                    self.assertEqual(calls, [])
                data = self.data()
                self.assertEqual(data["listing"], "walk")
                self.assertIn(".gitignore is a link", data["note"])
                self.assertIn("x.log", self.batched(data))
                os.rmdir(link) if os.name == "nt" else os.remove(link)

    def test_excluding_a_linked_gitignore_does_not_let_git_read_it(self):
        other = os.path.join(self.root, "other")  # an exclude must be inside
        os.makedirs(other)
        self.write("sub/b.php")
        if not make_link(other, os.path.join(self.root, "sub", ".gitignore"), True):
            self.skipTest("cannot make a link here")
        data = self.planned("--exclude", "sub/.gitignore")
        self.assertEqual(data["listing"], "walk")
        self.assertIn(".gitignore is a link", data["note"])

    def test_tracked_files_are_reviewed_even_when_a_rule_matches(self):
        self.write(".gitignore", "cache/\n*.log\n")
        for rel in ("cache/kept.php", "cache/deep/kept.php", "cache/junk.php",
                    "cache/other/junk.php", "kept.log", "junk.log"):
            self.write(rel)
        self.git("add", "-f", "cache/kept.php", "cache/deep/kept.php", "kept.log")
        data = self.planned()
        self.assertEqual(sorted(self.batched(data)),
                         [".gitignore", "a.php", "cache/deep/kept.php",
                          "cache/kept.php", "kept.log"])
        skipped = self.skipped(data)
        self.assertEqual({k: v for k, v in skipped.items() if k != ".git/"},
                         {"cache/junk.php": "ignored", "cache/other/": "ignored",
                          "junk.log": "ignored"})

    def test_a_split_index_means_tracked_files_are_unknown(self):
        self.git("add", "a.php")
        self.git("update-index", "--split-index")
        data = self.planned()
        self.assertIn("tracked files are unknown", data["note"])
        self.assertEqual(self.batched(data), ["a.php"])

    def test_git_never_sees_an_index_of_another_version(self):
        # Version 4 shortens names, so a small file can unpack to gigabytes.
        self.git("add", "a.php")
        index = pathlib.Path(self.root, ".git", "index")
        body = index.read_bytes()[:-20]
        for version in (0, 1, 4, 5):
            with self.subTest(version):
                changed = body[:4] + struct.pack(">I", version) + body[8:]
                index.write_bytes(changed + hashlib.sha1(changed).digest())
                calls = self.spied()
                self.assertFalse([c for c in calls if "ls-files" in c[2]])
                self.assertIn("tracked files are unknown", self.data()["note"])

    def test_the_temporary_repository_is_removed(self):
        temp = os.path.join(self.tmp, "temp")
        os.makedirs(temp)
        for fail_on in (None, "ls-files", "check-ignore"):
            self.git("add", "a.php")
            with mock.patch.object(tempfile, "tempdir", temp):
                calls = self.spied(fail_on)
            self.assertTrue(calls)
            self.assertEqual(os.listdir(temp), [], fail_on)

    def test_nothing_in_the_project_changes(self):
        def snapshot():
            found = {}
            for folder, _, files in os.walk(self.root):
                for name in files:
                    path = os.path.join(folder, name)
                    with open(path, "rb") as fh:
                        found[path] = (fh.read(), os.stat(path).st_mtime_ns)
                found[folder] = None
            return found

        self.git("add", "a.php")
        self.write(".gitignore", "*.log\n")
        self.write("x.log")
        before = snapshot()
        self.planned()
        self.run_script("check", "--coverage", self.out, "--reviews", self.reviews)
        self.assertEqual(snapshot(), before)

    def test_links_back_to_the_root_do_not_hang(self):
        for name in ("one", "two"):
            if not make_link(self.root, os.path.join(self.root, name), True):
                self.skipTest("cannot make a link here")
        done = subprocess.run(
            [sys.executable, SCRIPT, "plan", "--source", self.root,
             "--out", self.out], env=self.env, capture_output=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        with open(self.out, encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(self.batched(data), ["a.php"])
        self.assertEqual(self.skipped(data)["one/"], "link")


class Verifying(Base):
    """What check says about files that the .gitignore files match."""

    def gaps(self, code):
        """Review the whole plan, check it, and return {gap: why}."""
        self.last = self.planned()
        for batch in self.last["batches"]:
            with open(os.path.join(self.reviews, batch["id"] + ".json"), "w") as fh:
                json.dump({"batch": batch["id"], "dimensions": [], "files": [
                    {"file": f, "status": "reviewed"} for f in batch["files"]]}, fh)
        done = self.run_script("check", "--coverage", self.out,
                               "--reviews", self.reviews, "--json", self.result)
        self.assertEqual(done.returncode, code, done.stdout + done.stderr)
        with open(self.result, encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn(MARK, text)
        return {f["file"]: f["why"] for g in json.loads(text)["gaps"]
                for f in g["files"]}

    def project(self, *init):
        self.git("init", "-q", *init)
        self.write(".gitignore", "*.log\ncache/\n")
        self.write("a.php")
        self.write("kept.log")
        self.git("add", "-f", ".gitignore", "a.php", "kept.log")
        self.write("x.log", MARK)
        self.write("cache/y.php", MARK)

    def index(self):
        return pathlib.Path(self.root, ".git", "index")

    UNKNOWN = {"kept.log": "ignored-unverified", "x.log": "ignored-unverified",
               "cache/": "ignored-unverified"}

    def assert_unknown(self, why):
        self.assertEqual(self.gaps(1), self.UNKNOWN)
        self.assertIn(why + ", so tracked files are unknown", self.last["note"])
        self.assertIn("--exclude", self.last["note"])
        self.assertEqual(self.skipped(self.last)["x.log"], "ignored")

    def test_ignored_is_no_gap_when_tracked_files_are_known(self):
        self.project()
        self.assertEqual(self.gaps(0), {})
        self.assertIn("kept.log", self.batched(self.last))

    def test_ignored_is_a_gap_behind_a_pointer_file(self):
        self.project()
        os.rename(os.path.join(self.root, ".git"), os.path.join(self.tmp, "gitdir"))
        self.write(".git", "gitdir: ../gitdir\n")
        self.assert_unknown("the project's .git is a pointer file")

    def test_ignored_is_a_gap_with_a_split_index(self):
        self.project()
        self.git("update-index", "--split-index")
        self.assert_unknown("the index could not be read")

    def test_ignored_is_a_gap_with_a_compressed_index(self):
        self.project()
        self.git("update-index", "--index-version", "4")
        why = "the index is in a compressed format this script does not read"
        self.assert_unknown(why)
        self.index().write_bytes(self.index().read_bytes()[:-20] + b"\0" * 20)
        self.assert_unknown(why)

    def test_excluding_the_ignored_names_clears_the_gaps(self):
        self.project()
        self.git("update-index", "--index-version", "4")
        data = self.planned("--exclude", "kept.log", "--exclude", "x.log",
                            "--exclude", "cache")
        self.assertNotIn("ignored", self.skipped(data).values())
        self.assertNotIn("--exclude", data["note"])

    def test_an_altered_index_is_not_believed(self):
        self.project()
        data = self.index().read_bytes()
        self.assertIn(b"kept.log", data)
        self.index().write_bytes(data.replace(b"kept.log", b"zept.log"))
        self.assert_unknown("the index is damaged")

    def test_a_shortened_index_is_not_believed(self):
        self.project()
        data = self.index().read_bytes()
        for size in (0, 10, 40, len(data) - 1):
            with self.subTest(size):
                self.index().write_bytes(data[:size])
                self.assert_unknown("the index is damaged")

    def test_an_all_zero_checksum_is_not_believed(self):
        self.project()
        self.index().write_bytes(self.index().read_bytes()[:-20] + b"\0" * 20)
        self.assert_unknown("the index has no checksum")

    def test_a_sha256_repository_is_read(self):
        try:
            self.project("--object-format=sha256")
        except subprocess.CalledProcessError:
            self.skipTest("this git has no SHA-256 repositories")
        self.assertEqual(self.gaps(0), {})
        self.assertIn("kept.log", self.batched(self.last))
        self.index().write_bytes(self.index().read_bytes()[:-32] + b"\0" * 32)
        self.assert_unknown("the index has no checksum")

    def test_no_git_at_all_ignores_nothing(self):
        self.write(".gitignore", "*.log\n")
        self.write("x.log")
        self.assertEqual(self.gaps(0), {})

    def test_nested_projects_are_reviewed(self):
        self.project()
        self.write("inner/deep.php")
        self.git("init", "-q", cwd=os.path.join(self.root, "inner"))
        self.write("mods/sub/code.php")
        self.write("mods/sub/.git", "gitdir: ../../.git/modules/sub\n")
        self.write("fake/.git/hidden.php")
        for env in (self.env, dict(self.env, PATH=self.reviews)):  # git, walk
            data = self.planned(env=env)
            files, skipped = self.batched(data), self.skipped(data)
            self.assertFalse(set(files) & set(skipped))
            for name in ("inner/deep.php", "mods/sub/code.php", "fake/.git/hidden.php"):
                self.assertIn(name, files)
            self.assertEqual(skipped["inner/.git/"], "vcs")
            self.assertEqual(skipped["mods/sub/.git"], "vcs")
            self.assertIn("2 nested git project(s) included: inner, mods/sub",
                          data["note"])
        data = self.planned("--exclude", "inner", "--exclude", "mods/sub")
        self.assertEqual(self.skipped(data)["inner/"], "excluded")
        self.assertNotIn("inner/deep.php", self.batched(data))
        self.assertNotIn("note", data)

    def test_ignored_inside_a_nested_project_is_a_gap(self):
        # The outer index does not say what the nested project tracks.
        self.project()
        self.write("inner/deep.php")
        self.write("inner/kept.log", MARK)
        self.git("init", "-q", cwd=os.path.join(self.root, "inner"))
        self.assertEqual(self.gaps(1), {"inner/kept.log": "ignored-unverified"})

    def test_a_tracked_nested_project_is_not_lost_to_a_rule(self):
        self.project()
        self.write("cache/mod/code.php")
        nested = os.path.join(self.root, "cache", "mod")
        self.git("init", "-q", cwd=nested)
        self.git("add", ".", cwd=nested)
        self.git("commit", "-q", "-m", "one", cwd=nested)
        self.git("add", "-f", "cache/mod")
        self.assertEqual(self.gaps(1),
                         {"cache/mod/code.php": "ignored-unverified"})


class DeepNames(Base):
    def forge(self, names):
        """An index of our own making, with a good checksum."""
        body = b"DIRC" + struct.pack(">II", 2, len(names))
        for name in sorted(names):
            entry = struct.pack(">10I20sH", *[0] * 6, 0o100644, 0, 0, 0, b"\1" * 20,
                                min(len(name), 0xFFF)) + name
            body += entry + b"\0" * (8 - len(entry) % 8)
        self.git("init", "-q")
        self.write("a.php")
        self.write(".git/index", body + hashlib.sha1(body).digest())

    def test_one_very_deep_name_does_not_hang(self):
        self.forge([b"a/" * 200000 + b"x.php"])
        done = subprocess.run(
            [sys.executable, SCRIPT, "plan", "--source", self.root,
             "--out", self.out], env=self.env, capture_output=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(b"tracked files are unknown", done.stderr)

    def test_the_longest_name_allowed(self):
        for size, known in ((4096, True), (4097, False)):
            self.forge([b"n" * size])
            self.assertEqual("note" not in self.planned(), known, size)

    def test_an_index_over_the_limit_is_refused(self):
        self.forge([b"a.php"])
        index = os.path.join(self.root, ".git", "index")
        size = os.path.getsize(index)
        with mock.patch.object(coverage_git, "MAX_INDEX", size):
            self.assertEqual(coverage_git.read_index(index)[1], "sha1")
        with mock.patch.object(coverage_git, "MAX_INDEX", size - 1), \
                self.assertRaisesRegex(coverage_git.NoGit, "too large"):
            coverage_git.read_index(index)

    def test_memory_does_not_grow_with_the_square_of_the_depth(self):
        self.forge([b"%02d/" % n + b"a/" * 2000 + b"x.php" for n in range(40)])
        module = load_module()
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        with mock.patch.dict(os.environ, self.env), \
                contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            module.run(["plan", "--source", self.root, "--out", self.out])
        self.assertLess(tracemalloc.get_traced_memory()[1], 30 * 1024 * 1024)
        with open(self.out, encoding="utf-8") as fh:
            self.assertEqual(len(json.load(fh)["skipped"]), 41)


if __name__ == "__main__":
    unittest.main()
