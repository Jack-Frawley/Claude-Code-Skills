"""What git can safely say about a source folder that is not trusted.

    with open_project(root) as project:
        project.tracked()       names that the project's index holds
        project.ignored(names)  which of these the .gitignore files match

Names are relative to root and use "/". NoGit means that git cannot answer, and
its message says why. A wrong answer would hide a file from review, so anything
doubtful is NoGit. coverage.py uses this.

A repository's own settings can make git run a command, or open a network share
or another folder. These rules keep that from happening:

- git never uses the project's repository. It runs on empty ones, made in a
  temporary folder with no hooks, and without the user's or the machine's settings.
- The project's .git is never followed when it is a link or a pointer file.
- Of a real .git only the index is used: a copy, whose checksum is verified first,
  because git accepts a damaged index and lists only part of it.
- git reads the .gitignore files where they are, so a linked one is refused.
- git comes from PATH, never from the source or the current folder.
- An exit code or a warning that was not expected is a failure. git may have left
  something out.
- The index and each name in it have a size limit, so neither can exhaust the run.
  Version 4 of the index is refused: it shortens names, so a small file can unpack
  to gigabytes.
"""
import contextlib
import hashlib
import os
import stat
import subprocess
import tempfile

GIT_TIMEOUT = 300
# About half a million files.
MAX_INDEX = 64 * 1024 * 1024
# The longest path that Linux opens. Windows allows more, but no real project needs it.
MAX_NAME = 4096


class NoGit(Exception):
    """git cannot help here. The message goes into the plan's note."""


class BadIndex(NoGit):
    """The index is not one to believe, and the message says what is wrong with it."""


def key(name):
    """The form in which names are compared: Windows ignores case."""
    return name.lower() if os.name == "nt" else name


def is_inside(root, real):
    root, real = os.path.normcase(root), os.path.normcase(real)
    try:
        return os.path.commonpath([root, real]) == root
    except ValueError:  # different drives
        return False


def is_link(info):
    """True for a symlink or a Windows junction, but not other reparse points."""
    if stat.S_ISLNK(info.st_mode):
        return True
    tag = getattr(info, "st_reparse_tag", 0)
    return tag in (getattr(stat, "IO_REPARSE_TAG_SYMLINK", -1),
                   getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1))


def is_git_folder(path):
    """True if a folder named .git really is a repository, not just named so."""
    return all(os.path.lexists(os.path.join(path, n)) for n in ("HEAD", "objects", "refs"))


def is_pointer(path):
    """True if a .git file says where the real folder is."""
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return False
        with open(path, "rb") as fh:
            return fh.read(7) == b"gitdir:"
    except OSError:
        return False


def git_kind(folder):
    """What makes this folder a git project: "folder", "link", "pointer file" or None."""
    dot = os.path.join(folder, ".git")
    try:
        info = os.lstat(dot)
    except OSError:
        return None
    if is_link(info):
        return "link"
    if stat.S_ISDIR(info.st_mode):
        return "folder" if is_git_folder(dot) else None
    return "pointer file" if is_pointer(dot) else None


def find_git(root):
    """An absolute git from PATH that neither the source nor the cwd supplied."""
    name = "git.exe" if os.name == "nt" else "git"
    barred = (root, os.path.realpath(os.getcwd()))
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        folder = folder.strip('"')
        if not os.path.isabs(folder):
            continue
        path = os.path.join(folder, name)
        if not (os.path.isfile(path) and os.access(path, os.X_OK)):
            continue
        if not any(is_inside(b, p) for b in barred
                   for p in (os.path.abspath(path), os.path.realpath(path))):
            return path
    raise NoGit("git was not found")


def run_git(git, cwd, env, args, stdin=None):
    command = [git]
    # The repository is our own; these are extra protection.
    for setting in ("core.fsmonitor=false", "core.longpaths=true",
                    "protocol.allow=never", "init.defaultBranch=main",
                    "core.hooksPath=" + os.devnull,
                    "core.excludesFile=" + os.devnull,
                    "core.attributesFile=" + os.devnull):
        command += ["-c", setting]
    return subprocess.run(command + args, cwd=cwd, env=env, input=stdin,
                          stdin=subprocess.DEVNULL if stdin is None else None,
                          capture_output=True, timeout=GIT_TIMEOUT)


def names_from(output):
    return [n.decode("utf-8", "surrogateescape") for n in output.split(b"\0") if n]


def refuse_linked_ignore(folder):
    """git would follow it, perhaps to another computer."""
    try:
        linked = is_link(os.lstat(os.path.join(folder, ".gitignore")))
    except OSError:
        return
    if linked:
        raise NoGit("a .gitignore is a link")


def read_index(path):
    """(the index, its hash's name), or NoGit if it is not whole."""
    if is_link(os.lstat(path)) or not os.path.isfile(path):
        raise NoGit("the index is not a regular file")
    with open(path, "rb") as fh:
        size = os.fstat(fh.fileno()).st_size
        if size > MAX_INDEX:
            raise NoGit("the index is too large")
        data = fh.read(size)
    version = int.from_bytes(data[4:8], "big") if data[:4] == b"DIRC" else None
    if version == 4:
        raise BadIndex("the index is in a compressed format this script does not read")
    if version not in (2, 3):
        raise BadIndex("the index is damaged")
    if data.endswith(b"\0" * 20):  # git can be set to write zeros
        raise BadIndex("the index has no checksum")
    for name in ("sha1", "sha256"):
        digest = hashlib.new(name, usedforsecurity=False)
        end = len(data) - digest.digest_size
        if end < 0:
            break
        digest.update(memoryview(data)[:end])
        if digest.digest() == data[end:]:
            return data, name
    raise BadIndex("the index is damaged")


class Project:
    """The project around a source folder. Made by open_project()."""

    def __init__(self, root, top, temp):
        self.root, self.top, self.temp = root, top, temp
        # The source as the project names it: "" or "some/folder/".
        self.prefix = "" if root == top else (
            os.path.relpath(root, top).replace(os.sep, "/") + "/")
        self.git = find_git(root)
        self.env = {k: v for k, v in os.environ.items()
                    if not k.upper().startswith("GIT_")}
        self.env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                        GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="none",
                        GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0")
        self.template = os.path.join(temp, "template")  # empty, so no hooks
        os.mkdir(self.template)
        self.rules = self.new_repository("rules")

    def run(self, cwd, args, stdin=None, ok=(0,), **env):
        try:
            done = run_git(self.git, cwd, dict(self.env, **env), args, stdin)
        except (OSError, subprocess.SubprocessError):
            raise NoGit("git could not be run") from None
        if done.returncode not in ok or done.stderr.strip():
            raise NoGit("git reported a problem")
        return done.stdout

    def new_repository(self, name, *options):
        """The .git folder of a new, empty repository."""
        folder = os.path.join(self.temp, name)
        self.run(self.temp, ["init", "-q", "--template=" + self.template,
                             *options, folder])
        return os.path.join(folder, ".git")

    def tracked(self):
        """The names in the project's index that are inside the source."""
        kind = git_kind(self.top)
        if kind != "folder":
            raise NoGit("the project's .git is a %s" % kind)
        index = os.path.join(self.top, ".git", "index")
        if not os.path.lexists(index):  # nothing was ever added
            return []
        try:
            names = self.names_in(*read_index(index))
        except BadIndex:
            raise
        except (NoGit, OSError):
            raise NoGit("the index could not be read") from None
        return [n[len(self.prefix):] for n in names
                if key(n).startswith(key(self.prefix))]

    def names_in(self, data, hash_name):
        # Only a SHA-256 index needs the option, which an older git does not have.
        options = ["--object-format=sha256"] if hash_name == "sha256" else []
        repository = self.new_repository("index", *options)
        with open(os.path.join(repository, "index"), "wb") as fh:
            fh.write(data)
        names = names_from(self.run(self.temp, ["ls-files", "--cached", "-z"],
                                    GIT_DIR=repository))
        if any(len(name) > MAX_NAME for name in names):
            raise NoGit("the index holds a name that is too long")
        return names

    def ignored(self, names):
        """Which of these names the .gitignore files match."""
        if not names:
            return set()
        for folder in {name.rpartition("/")[0] for name in names}:
            refuse_linked_ignore(os.path.join(self.root, folder))
        asked = [self.prefix + name for name in names]
        source = self.prefix[:-1]
        if source:
            asked.append(source)
        # "./" stops a leading ":" being read as pathspec magic.
        given = b"".join(b"./" + n.encode("utf-8", "surrogateescape") + b"\0"
                         for n in asked)
        output = self.run(self.top, ["check-ignore", "--stdin", "-z"], given, ok=(0, 1),
                          GIT_DIR=self.rules, GIT_WORK_TREE=self.top)
        found = {n[2:] for n in names_from(output)}
        if source in found:
            raise NoGit("the enclosing repository ignores the source")
        return {n[len(self.prefix):] for n in found}


@contextlib.contextmanager
def open_project(root):
    """The Project that root, a real path, belongs to, found by looking upwards."""
    top, passed = root, [root]
    while not git_kind(top):
        if os.path.dirname(top) == top:
            raise NoGit("there is no git repository here")
        top = os.path.dirname(top)
        passed.append(top)
    # Project.ignored() does the same for the folders inside the source.
    for folder in passed:
        refuse_linked_ignore(folder)
    with tempfile.TemporaryDirectory() as temp:
        if is_inside(root, os.path.realpath(temp)):
            raise NoGit("the temporary folder is inside the source")
        yield Project(root, top, temp)
