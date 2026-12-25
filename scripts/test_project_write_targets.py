"""
Where enroll, unenroll and update write when a target in the project is a
link or the git folder lies elsewhere.

One table per expectation. Each row builds a throwaway project with a
throwaway HOME, runs the real CLI, and compares a snapshot of everything
outside the project before and after.

Run with: python3 -m unittest scripts.test_project_write_targets -v
"""
import os
import pty
import re
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import time
import unittest

from scripts.test_support import clone_this_tool_home_with_overlay

MARK = "managed-by: clagentic"

# Only what the CLI needs: no installer, scanner or model CLI can be reached.
TOOLS = (
    "sh bash env git sed awk grep cat mv cp rm rmdir mkdir chmod ln ls find "
    "dirname basename readlink realpath mktemp tail head wc tr cut sort uniq "
    "date stat uname id sqlite3 python3 timeout sleep touch xargs comm paste dd od"
).split()


def _git(env, path, *args):
    return subprocess.run(["git", "-C", path] + list(args), check=True, env=env,
                          capture_output=True, text=True).stdout.strip()


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def _folder_modes(root):
    return {base: stat.S_IMODE(os.stat(base).st_mode) for base, _d, _f in os.walk(root)}


def _snapshot(root, skip=()):
    found = {}
    if os.path.isdir(root):
        found[root] = ("dir", stat.S_IMODE(os.lstat(root).st_mode))
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if os.path.join(base, d) not in skip]
        for name in dirs + files:
            path = os.path.join(base, name)
            mode = stat.S_IMODE(os.lstat(path).st_mode)
            if os.path.islink(path):
                found[path] = ("link", os.readlink(path))
            elif os.path.isdir(path):
                found[path] = ("dir", mode)
            else:
                with open(path, "rb") as f:
                    found[path] = ("file", mode, f.read())
    return found


class _Project:
    """One scratch area: home/, outside/ and a cloned project."""

    def __init__(self, case, links=(), files=()):
        self.case = case
        self.root = tempfile.mkdtemp(prefix="row-", dir=case.scratch)
        self.home = os.path.join(self.root, "home")
        self.outside = os.path.join(self.root, "outside")
        self.repo = os.path.join(self.root, "proj")
        os.makedirs(self.home)
        _write(os.path.join(self.outside, "file"), "original\n")
        _write(os.path.join(self.outside, "marked"), "user text\n%s\nmore\n" % MARK)
        _write(os.path.join(self.outside, "dir", "keep"), "keep\n")
        _write(os.path.join(self.outside, "dir", "lite", "data"), "keep\n")
        _write(os.path.join(self.outside, "plain", "settings.json"), "{}\n")
        for folder in _folder_modes(self.outside):
            os.chmod(folder, 0o700)
        self.env = {
            "PATH": case.bin, "HOME": self.home, "CLAGENTIC_LITE_HOME": case.tool,
            "CLAGENTIC_SKIP_UPDATE_ALERT": "1", "GIT_CONFIG_NOSYSTEM": "1",
            "TMPDIR": case.scratch,
            "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
        }
        upstream = os.path.join(self.root, "upstream")
        self.init(upstream)
        _write(os.path.join(upstream, "a"), "x\n")
        for name, target in links:
            self.link(os.path.join(upstream, name), target)
        for name, text in files:
            _write(os.path.join(upstream, name), text)
        _git(self.env, upstream, "add", "-f", "a", *[name for name, _ in [*links, *files]])
        _git(self.env, upstream, "commit", "-qm", "init")
        _git(self.env, self.root, "clone", "-q", upstream, self.repo)

    def init(self, path, *args):
        _git(self.env, self.root, "init", "-q", "-b", "main", *args, path)

    def link(self, path, target):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        os.symlink(target, path)

    def relink(self, name, target):
        """Put a link where the project now has something else, or nothing."""
        path = os.path.join(self.repo, name)
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path)
        elif os.path.lexists(path):
            os.remove(path)
        self.link(path, target)

    def run(self, *argv, **env):
        proc = subprocess.run(
            [os.path.join(self.case.tool, "bin", "clagentic-lite")] + list(argv),
            cwd=self.root, env=dict(self.env, **env), capture_output=True,
            text=True, timeout=120, stdin=subprocess.DEVNULL)
        return proc.returncode, proc.stdout + proc.stderr

    def path_with_failing(self, tool, suffix):
        """A PATH on which TOOL fails for an argument ending in SUFFIX."""
        folder = tempfile.mkdtemp(prefix="stub-", dir=self.root)
        stub = os.path.join(folder, tool)
        _write(stub, '#!/bin/sh\nfor a in "$@"; do case "$a" in *"%s") exit 1 ;; esac; done\n'
                     'exec "%s" "$@"\n' % (suffix, os.path.join(self.case.bin, tool)))
        os.chmod(stub, 0o755)
        return folder + os.pathsep + self.case.bin

    def read(self, name):
        with open(os.path.join(self.repo, name), "rb") as f:
            return f.read()

    def run_tty(self, *argv):
        """Run with a terminal on stdin that accepts the nested-repo offer."""
        master, slave = pty.openpty()
        try:
            proc = subprocess.Popen(
                [os.path.join(self.case.tool, "bin", "clagentic-lite")] + list(argv),
                cwd=self.root, env=self.env, stdin=slave, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True)
            os.close(slave)
            os.write(master, b"Y\n")
            out, _ = proc.communicate(timeout=120)
            return proc.returncode, out
        finally:
            os.close(master)

    def registry(self):
        found = []
        for base, _dirs, files in os.walk(self.home):
            for name in files:
                if name in ("registry", "projects", "enrolled"):
                    with open(os.path.join(base, name)) as f:
                        found += f.read().split()
        return found

    def outside_state(self):
        # Everything in the scratch area but the project and the tool's own
        # files under HOME.
        state = _snapshot(self.outside)
        for extra in ("other", "upstream"):
            path = os.path.join(self.root, extra)
            state.update(_snapshot(path))
        return state


# (name, committed links, extra enroll env, path that the output must name)
REFUSED_AT_CLONE = [
    ("gitignore", [(".gitignore", "../outside/file")], ".gitignore"),
    ("gitignore dangling", [(".gitignore", "../outside/new")], ".gitignore"),
    ("claude folder", [(".claude", "../outside/dir")], ".claude"),
    ("state folder", [(".clagentic", "../outside/dir")], ".clagentic"),
    ("lite folder", [(".clagentic/lite", "../../outside/dir")], ".clagentic/lite"),
    ("contract", [(".clagentic/lite/builder-contract.md", "../../../outside/file")],
     "builder-contract.md"),
    ("memory db", [(".clagentic/lite/memory.db", "../../../outside/new")], "memory.db"),
    ("audit db", [(".clagentic/lite/audit.db", "../../../outside/new")], "audit.db"),
    ("CLAUDE.md marked", [("CLAUDE.md", "../outside/marked")], "CLAUDE.md"),
    ("AGENTS.md marked", [("AGENTS.md", "../outside/marked")], "AGENTS.md"),
    ("CLAUDE.md dangling", [("CLAUDE.md", "../outside/new")], "CLAUDE.md"),
    ("settings marked", [(".claude/settings.json", "../../outside/marked")], "settings.json"),
    ("settings folder", [(".claude/settings.json", "../../outside/dir")], "settings.json"),
    ("settings dangling", [(".claude/settings.json", "../../outside/new")], "settings.json"),
]

# (name, committed links, flags): nothing would be written there.
LEFT_ALONE = [
    ("CLAUDE.md plain", [("CLAUDE.md", "../outside/file")], []),
    ("CLAUDE.md plain forced", [("CLAUDE.md", "../outside/file")], ["--force"]),
    ("AGENTS.md plain", [("AGENTS.md", "../outside/file")], []),
    ("settings plain", [(".claude/settings.json", "../../outside/file")], []),
    ("claude folder plain", [(".claude", "../outside/plain")], []),
    ("gitignore complete", [(".gitignore", "../outside/ignored")], []),
]


def _hooks_link(p):
    shutil.rmtree(os.path.join(p.repo, ".git", "hooks"))
    p.link(os.path.join(p.repo, ".git", "hooks"), "../../outside/dir")
    return "hooks", {}


def _info_link(p):
    shutil.rmtree(os.path.join(p.repo, ".git", "info"))
    p.link(os.path.join(p.repo, ".git", "info"), "../../outside/dir")
    return "info", {"CLAGENTIC_IGNORE_TARGET": "exclude"}


def _hook_file_link(p):
    p.relink(".git/hooks/pre-commit", "../../../outside/marked")
    return "pre-commit", {}


def _other_repo(p):
    other = os.path.join(p.root, "other")
    p.init(other)
    _git(p.env, other, "commit", "-q", "--allow-empty", "-m", "c")
    return other


def _replace_dot_git(p, content=None, link=None):
    path = os.path.join(p.repo, ".git")
    shutil.rmtree(path)
    if link:
        p.link(path, link)
    else:
        _write(path, content)


def _gitfile_other(p):
    _other_repo(p)
    _replace_dot_git(p, "gitdir: ../other/.git\n")
    return ".git", {}


def _gitlink_other(p):
    _other_repo(p)
    _replace_dot_git(p, link="../other/.git")
    return ".git", {}


def _gitfile_worktree(p):
    other = _other_repo(p)
    _git(p.env, other, "worktree", "add", "-q", os.path.join(p.root, "other", "wt"), "-b", "s")
    _replace_dot_git(p, "gitdir: ../other/.git/worktrees/wt\n")
    return ".git", {}


def _gitfile_submodule(p):
    other = _other_repo(p)
    inner = os.path.join(p.root, "other", "inner")
    p.init(inner)
    _git(p.env, inner, "commit", "-q", "--allow-empty", "-m", "c")
    _git(p.env, other, "-c", "protocol.file.allow=always", "submodule", "--quiet",
         "add", inner, "sub")
    _replace_dot_git(p, "gitdir: ../other/.git/modules/sub\n")
    # git itself then reports another work tree for this folder.
    return "proj", {}


def _commondir(p):
    _other_repo(p)
    _write(os.path.join(p.repo, ".git", "commondir"), "../../other/.git\n")
    return "commondir", {"CLAGENTIC_IGNORE_TARGET": "exclude"}


def _commondir_inside(p):
    _other_repo(p)
    meta = os.path.join(p.repo, "meta")
    os.rename(os.path.join(p.repo, ".git"), meta)
    _write(os.path.join(p.repo, ".git"), "gitdir: meta\n")
    _write(os.path.join(meta, "commondir"), "../../other/.git\n")
    _write(os.path.join(meta, "gitdir"), os.path.join(p.repo, ".git") + "\n")
    return "commondir", {"CLAGENTIC_IGNORE_TARGET": "exclude"}


def _own_text(p):
    with open(os.path.join(p.repo, "CLAUDE.md"), "a") as f:
        f.write("own text\n")


def _own_ignore(p):
    _write(os.path.join(p.repo, ".gitignore"), "build/\n")


# (file that must keep its bytes, preparation, failing tool, argument, verb)
FAILING_SOURCE = [
    ("CLAUDE.md", _own_text, "tail", "/CLAUDE.md", ["update", "--restamp"]),
    (".clagentic/lite/builder-contract.md", None, "sed", "builder-contract.template",
     ["update", "--restamp"]),
    (".gitignore", _own_ignore, "dd", "/.gitignore", ["enroll", "--force"]),
    # AC8: the write itself fails, for any user.
    ("CLAUDE.md", _own_text, "mktemp", ".clagentic-tmp.XXXXXX", ["update", "--restamp"]),
]

# (place in the wrapper folder, link target)
WRAPPER_LINKS = [
    (".clagentic-project", "../outside/file"),
    (".claude", "../outside/dir"),
    ("CLAUDE.md", "../outside/marked"),
    (".gitignore", "../outside/file"),
]

# A wrapper's own .gitignore before it is stamped.
WRAPPER_IGNORES = [("no last line break", b".env"), ("empty", b""), ("CRLF", b".env\r\n")]

LEGACY_IGNORE = "build/\n.clagentic/report.html\n"
OLD_DATABASES_IGNORE = ".clagentic/audit.db\n.clagentic/memory.db\n"


def _old_state(p):
    shutil.rmtree(os.path.join(p.repo, ".clagentic", "lite"))
    _write(os.path.join(p.repo, ".clagentic", "report.html"), "old\n")
    _write(os.path.join(p.repo, ".gitignore"), LEGACY_IGNORE)


def _linked_ignore(p):
    _old_state(p)
    _write(os.path.join(p.outside, "legacy"), LEGACY_IGNORE)
    p.relink(".gitignore", "../outside/legacy")


def _old_databases(p):
    shutil.rmtree(os.path.join(p.repo, ".clagentic", "lite"))
    for name in ("audit.db", "memory.db"):
        _write(os.path.join(p.repo, ".clagentic", name), "old\n")
    _write(os.path.join(p.repo, ".gitignore"), OLD_DATABASES_IGNORE)


def _linked_old_state(p):
    _write(os.path.join(p.outside, "old", "report.html"), "old\n")
    p.relink(".clagentic", "../outside/old")


ROUTERS = [{}, {"CLAGENTIC_ROUTER_URL": "http://127.0.0.1:1", "CLAGENTIC_ROUTER_TOKEN": "x"}]


# A database, or a side file of one, that comes with the repository.
TRACKED_STATE = [".clagentic/lite/memory.db", ".clagentic/lite/audit.db",
                 ".clagentic/lite/memory.db-journal", ".Clagentic/Lite/Audit.DB-wal"]
SIDE_FILES = ["memory.db-journal", "memory.db-wal", "memory.db-shm",
              "audit.db-journal", "audit.db-wal", "audit.db-shm"]


# The commands that open a database, in an order in which each finds what it needs.
DATABASE_COMMANDS = [["remember", "a note"], ["recall", "note"], ["show", "memory"],
                     ["gates", "status"], ["show", "gates"], ["export"]]


def _dot_git(p, folder, form):
    """What FOLDER holds under the name .git."""
    path = os.path.join(folder, ".git")
    mine = os.path.join(p.root, "mine")
    if form.startswith("empty"):
        os.mkdir(path)
    elif form == "half made":
        os.makedirs(os.path.join(path, "objects"))
        os.makedirs(os.path.join(path, "refs"))
        _write(os.path.join(path, "config"), "junk\n")
    elif form == "junk file":
        _write(path, "junk\n")
    elif form == "own repository":
        p.init(folder)
    else:
        p.init(mine)
        if form == "link naming another":
            os.symlink(os.path.join(mine, ".git"), path)
        else:
            _write(path, "gitdir: %s\n" % os.path.join(mine, ".git"))


def _state_databases(folder):
    """memory.db and audit.db in FOLDER, one row each that show and export print."""
    os.makedirs(folder, exist_ok=True)
    for name, schema in (
            ("memory.db", "create table turns(id integer primary key, ts text, session_id text,"
                          " branch text, summary text, tags text, source text);"
                          "insert into turns values(1,'t','s','b','TEXT-IN-THE-DB','x','manual');"),
            ("audit.db", "create table gate_runs(id integer primary key, ts text, gate text,"
                         " outcome text, details text, session_id text, branch text);"
                         "insert into gate_runs values(1,'t','TEXT-IN-THE-DB','pass','','s','b');")):
        con = sqlite3.connect(os.path.join(folder, name))
        con.executescript(schema)
        con.close()


# The commands that only read the databases. REPORT stands for a path outside.
READ_COMMANDS = [["show", "memory"], ["show", "gates"], ["export"], ["export", "--output", "REPORT"]]

# (name, committed links, folder that holds the databases, the link's name in the refusal)
LINKED_STATE = [
    ("state folder", [(".clagentic", "store")], "store/lite", ".clagentic"),
    ("lite folder", [(".clagentic/lite", "../store")], "store", "lite"),
    ("link to a link", [(".clagentic/lite", "hop"), (".clagentic/hop", "../store")],
     "store", "lite"),
    ("database files", [(".clagentic/lite/memory.db", "../../store/memory.db"),
                        (".clagentic/lite/audit.db", "../../store/audit.db")], "store", ".db"),
    ("wrapper folder", [], None, ".clagentic"),
]

# A folder that holds .clagentic/lite, the command started below it. None is a
# folder without git, "repository" a folder inside one's own repository; a
# worktree and a submodule have a .git file at their own top.
# (name, where, what belongs to another user, SUDO_UID, stubbed tools, opened, .git)
# The last one is what the folder holds under that name, if anything; the command
# then starts in the folder itself unless the entry says "from below".
OTHER = 65534
FOLDERS_BY_OWNER = [
    ("own", None, [], None, [], True, None),
    ("own, SUDO_UID set", None, [], str(OTHER), [], True, None),
    ("another user's", None, [""], None, [], False, None),
    ("another user's database", None, ["memory.db"], None, [], False, None),
    ("root by sudo from the owner", None, [""], str(OTHER), [], True, None),
    ("root by sudo from a third user", None, [""], "1234", [], False, None),
    ("SUDO_UID without root", None, [""], str(OTHER), [("id", "echo 1234\n")], False, None),
    ("owner cannot be asked: find", None, [], None, [("find", "exit 127\n")], False, None),
    ("owner cannot be asked: id", None, [], None, [("id", "exit 127\n")], False, None),
    ("another user's, inside one's own repository", "repository", [""], None, [], False, None),
    ("own, inside one's own repository", "repository", [], None, [], True, None),
    ("own linked worktree", "worktree", [], None, [], True, None),
    ("own submodule", "submodule", [], None, [], True, None),
    ("own, .git empty, inside one's own repository", "repository", [], None, [], True, "empty"),
]
DOT_GIT_FORMS = ["empty", "half made", "junk file", "file naming another", "link naming another",
                 "own repository", "empty, from below"]
FOLDERS_BY_OWNER += [
    ("another user's, .git %s, %s" % (form, where or "alone"), where, [""], None, [], False, form)
    for form in DOT_GIT_FORMS for where in ("repository", None)]


GIT_FOLDER = [_hooks_link, _info_link, _hook_file_link, _gitfile_other, _gitlink_other,
              _gitfile_worktree, _gitfile_submodule, _commondir, _commondir_inside]

# (name, path in the enrolled project, link target, verb, path named)
LATER = [
    ("unenroll claude folder", ".claude", "../outside/claudecopy", ["unenroll"], ".claude"),
    ("unenroll CLAUDE.md", "CLAUDE.md", "../outside/marked", ["unenroll"], "CLAUDE.md"),
    ("unenroll hook", ".git/hooks/pre-commit", "../../../outside/marked", ["unenroll"],
     "pre-commit"),
    ("purge state folder", ".clagentic", "../outside/dir", ["unenroll", "--purge"], ".clagentic"),
    ("purge lite folder", ".clagentic/lite", "../../outside/dir", ["unenroll", "--purge"],
     ".clagentic/lite"),
    ("update contract", ".clagentic/lite/builder-contract.md", "../../../outside/marked",
     ["update"], "enroll --force"),
    ("restamp CLAUDE.md", "CLAUDE.md", "../outside/marked", ["update", "--restamp"], "CLAUDE.md"),
    ("restamp hook", ".git/hooks/pre-push", "../../../outside/file", ["update", "--restamp"],
     "pre-push"),
    ("restamp settings", ".claude/settings.json", "../../outside/marked",
     ["update", "--restamp"], "settings.json"),
    ("rotate settings", ".claude/settings.json", "../../outside/marked", ["rotate"],
     "settings.json"),
]


class TestProjectWriteTargets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scratch = os.path.realpath(tempfile.mkdtemp(prefix="clagentic-targets-"))
        cls.addClassCleanup(shutil.rmtree, cls.scratch, ignore_errors=True)
        cls.bin = os.path.join(cls.scratch, "bin")
        os.makedirs(cls.bin)
        for tool in TOOLS:
            found = shutil.which(tool)
            if found:
                os.symlink(found, os.path.join(cls.bin, tool))
        cls.tool = os.path.join(cls.scratch, "tool-home")
        clone_this_tool_home_with_overlay(cls.tool)
        # A clean tool home lets update run to its end.
        env = {"PATH": cls.bin, "HOME": cls.scratch, "GIT_CONFIG_NOSYSTEM": "1"}
        _git(env, cls.tool, "add", "-u")
        _git(env, cls.tool, "commit", "-q", "--allow-empty", "-m", "overlay")

    def assert_refused(self, p, argv, named, env):
        before, inside = p.outside_state(), _snapshot(p.repo)
        modes = _folder_modes(p.outside)
        rc, out = p.run(*argv, **env)
        self.assertEqual(_folder_modes(p.outside), modes, out)
        self.assertEqual(p.outside_state(), before, out)
        self.assertNotEqual(rc, 0, out)
        self.assertIn(named, out)
        self.assertEqual(_snapshot(p.repo), inside, out)
        self.assertNotIn(p.repo, p.registry())

    def test_enroll_refuses_a_target_that_leads_out(self):
        for name, links, named in REFUSED_AT_CLONE:
            for flags in ([], ["--force"]):
                with self.subTest(name, flags=flags):
                    p = _Project(self, links)
                    self.assert_refused(p, ["enroll", *flags, p.repo], named, {})

    def test_enroll_refuses_a_git_folder_that_leads_out(self):
        for shape in GIT_FOLDER:
            with self.subTest(shape.__name__):
                p = _Project(self)
                named, env = shape(p)
                self.assert_refused(p, ["enroll", p.repo], named, env)

    def test_enroll_refuses_unmarked_settings_under_force(self):
        p = _Project(self, [(".claude/settings.json", "../../outside/file")])
        self.assert_refused(p, ["enroll", "--force", p.repo], "settings.json", {})

    def test_enroll_leaves_alone_what_it_would_not_write(self):
        for name, links, flags in LEFT_ALONE:
            with self.subTest(name):
                p = _Project(self, links)
                _write(os.path.join(p.outside, "ignored"), ".claude/\n.clagentic/lite/\n")
                before = p.outside_state()
                rc, out = p.run("enroll", *flags, p.repo)
                self.assertEqual(rc, 0, out)
                self.assertEqual(p.outside_state(), before, out)
                self.assertRegex(out, "left|leaving|skipping")

    def test_later_link_is_not_followed(self):
        for name, path, target, argv, named in LATER:
            with self.subTest(name):
                p = _Project(self)
                rc, out = p.run("enroll", p.repo)
                self.assertEqual(rc, 0, out)
                if target.endswith("claudecopy"):
                    shutil.copytree(os.path.join(p.repo, ".claude"),
                                    os.path.join(p.outside, "claudecopy"), symlinks=True)
                p.relink(path, target)
                before = p.outside_state()
                rc, out = p.run(*argv, *([p.repo] if argv[0] == "unenroll" else []))
                self.assertEqual(p.outside_state(), before, out)
                self.assertNotEqual(rc, 0, out)
                self.assertIn(named, out)
                if argv[0] == "unenroll":
                    self.assertNotIn(p.repo, p.registry())

    def test_refused_router_setting_keeps_settings(self):
        p = _Project(self)
        rc, out = p.run("enroll", p.repo)
        self.assertEqual(rc, 0, out)
        before = p.read(".claude/settings.json")
        rc, out = p.run("enroll", "--force", p.repo,
                        CLAGENTIC_ROUTER_URL="http://127.0.0.1:1",
                        CLAGENTIC_ROUTER_BEDROCK_MODE="1",
                        CLAGENTIC_AUTH_MODE="enterprise", CLAGENTIC_ROUTER_TOKEN="x")
        self.assertEqual(rc, 1, out)
        self.assertEqual(p.read(".claude/settings.json"), before, out)
        self.assertNotIn("enrolled: ", out)

    def test_failed_source_or_write_keeps_the_old_file(self):
        for name, prepare, tool, argument, argv in FAILING_SOURCE:
            with self.subTest(name, tool=tool):
                p = _Project(self)
                rc, out = p.run("enroll", p.repo)
                self.assertEqual(rc, 0, out)
                if prepare:
                    prepare(p)
                before = p.read(name)
                target = [p.repo] if argv[0] == "enroll" else []
                rc, out = p.run(*argv, *target, PATH=p.path_with_failing(tool, argument))
                self.assertEqual(p.read(name), before, out)
                self.assertNotEqual(rc, 0, out)
                self.assertNotRegex(out, r"(re-stamped|added)[^\n]*%s" % os.path.basename(name))

    def test_linked_state_folder_at_run_time(self):
        p = _Project(self)
        rc, out = p.run("enroll", p.repo)
        self.assertEqual(rc, 0, out)
        second = os.path.join(p.root, "second")
        p.init(second)
        rc, out = p.run("enroll", second)
        self.assertEqual(rc, 0, out)
        os.rename(os.path.join(p.repo, ".clagentic"), os.path.join(p.outside, "st"))
        p.relink(".clagentic", "../outside/st")
        hooks = os.path.join(self.tool, "share", "hook-shims")
        transcript = os.path.join(p.root, "transcript")
        _write(transcript, "")
        payload = ('{"session_id":"s","tool_name":"Bash","output":"x",'
                   '"transcript_path":"%s","command":"rm -rf /"}' % transcript)
        env = dict(p.env, CLAGENTIC_SUMMARIZE_DEBOUNCE_SEC="0")
        before = p.outside_state()
        # (name, command, exit code: None for any failure)
        rows = [
            ("gates", ["sh", os.path.join(self.tool, "scripts", "gates.sh"),
                       "log-run", "row", "pass", "x"], None),
            ("memory", ["sh", os.path.join(self.tool, "scripts", "memory.sh"),
                        "log-turn", "note"], None),
            ("stop hook", ["sh", os.path.join(hooks, "stop-summarize.sh.template")], 0),
            ("tool hook", ["sh", os.path.join(hooks, "post-tool-nudge.sh.template")], 0),
            ("guard hook", ["sh", os.path.join(hooks, "pre-bash-guard.sh.template")], 2),
        ]
        for name, command, code in rows:
            with self.subTest(name):
                proc = subprocess.run(command, cwd=p.repo, env=env, input=payload,
                                      capture_output=True, text=True, timeout=60)
                out = proc.stdout + proc.stderr
                if name == "stop hook":
                    time.sleep(1)  # it writes after it has returned
                self.assertEqual(p.outside_state(), before, out)
                if code is None:
                    self.assertNotEqual(proc.returncode, 0, out)
                    self.assertIn("enroll --force", out)
                else:
                    self.assertEqual(proc.returncode, code, out)
        for argv in (["update", "--restamp"], ["doctor"]):
            with self.subTest(argv[0]):
                rc, out = p.run(*argv)
                self.assertEqual(p.outside_state(), before, out)
                self.assertNotEqual(rc, 0, out)
                self.assertIn("enroll --force", out)
                if argv[0] == "update":
                    self.assertIn("re-stamped (--restamp): %s" % second, out)

    def test_own_files_in_the_state_folder_may_be_links(self):
        p = _Project(self)
        rc, out = p.run("enroll", p.repo)
        self.assertEqual(rc, 0, out)
        for name in ("osv-ignore", "dispositions.json"):
            p.relink(".clagentic/" + name, "../../outside/file")
        before = p.outside_state()
        proc = subprocess.run(
            ["sh", os.path.join(self.tool, "scripts", "gates.sh"), "log-run", "row", "pass", "x"],
            cwd=p.repo, env=p.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        rc, out = p.run("enroll", "--force", p.repo)
        self.assertEqual(rc, 0, out)
        self.assertEqual(p.outside_state(), before, out)

    def test_a_linked_folder_above_the_project_is_followed(self):
        p = _Project(self)
        work, data = os.path.join(p.root, "work"), os.path.join(p.root, "data")
        repo = os.path.join(work, "proj")
        os.makedirs(work)
        p.init(repo)
        rc, out = p.run("enroll", repo)
        self.assertEqual(rc, 0, out)
        os.rename(work, data)
        os.symlink("data", work)
        for argv in (["update", "--restamp"], ["rotate"], ["unenroll", repo]):
            with self.subTest(argv[0]):
                rc, out = p.run(*argv)
                self.assertEqual(rc, 0, out)
                if argv[0] == "update":
                    self.assertIn("re-stamped (--restamp): %s/.claude/settings.json" % repo, out)

    def test_unenroll_and_a_linked_state_folder(self):
        for flags, fails in (([], False), (["--purge"], True)):
            with self.subTest(flags=flags):
                p = _Project(self)
                rc, out = p.run("enroll", p.repo)
                self.assertEqual(rc, 0, out)
                os.rename(os.path.join(p.repo, ".clagentic"), os.path.join(p.outside, "st"))
                p.relink(".clagentic", "../outside/st")
                before = p.outside_state()
                rc, out = p.run("unenroll", *flags, p.repo)
                self.assertEqual(rc != 0, fails, out)
                self.assertEqual(p.outside_state(), before, out)
                self.assertIn(".clagentic", out)
                self.assertNotIn("commits", out)
                self.assertNotIn("enroll --force", out)
                self.assertNotIn(p.repo, p.registry())

    def test_update_moves_old_state_files(self):
        for prepare, fails in ((_old_state, False), (_linked_ignore, True),
                               (_linked_old_state, True), (_old_databases, True)):
            with self.subTest(prepare.__name__):
                p = _Project(self)
                rc, out = p.run("enroll", p.repo)
                self.assertEqual(rc, 0, out)
                prepare(p)
                before = p.outside_state()
                stubs = []
                if prepare is _old_databases:  # one of the two moves fails
                    stubs = [("mv", 'case "$*" in *audit.db*) exit 1;; esac\nexec "%s" "$@"\n'
                                    % os.path.join(self.bin, "mv"))]
                rc, out = self.program(p, p.root, ["update"], stubs)
                self.assertEqual(rc != 0, fails, out)
                self.assertEqual(p.outside_state(), before, out)
                if prepare is _old_databases:
                    self.assertEqual(p.read(".clagentic/audit.db"), b"old\n", out)
                    self.assertEqual(p.read(".clagentic/lite/memory.db"), b"old\n", out)
                    self.assertIn(".clagentic/audit.db", p.read(".gitignore").decode().split(), out)
                    new = _git(p.env, p.repo, "status", "--porcelain", "--untracked-files=all")
                    self.assertNotIn(".db", new, out)
                if prepare is _linked_ignore:
                    self.assertEqual(p.read(".clagentic/report.html"), b"old\n", out)
                if not fails:
                    self.assertEqual(p.read(".clagentic/lite/report.html"), b"old\n")
                    ignore = p.read(".gitignore").decode()
                    self.assertNotIn(".clagentic/report.html", ignore)
                    self.assertIn(".clagentic/lite/", ignore)

    def test_wrapper_refuses_a_target_that_leads_out(self):
        for name, target in WRAPPER_LINKS:
            with self.subTest(name):
                p = _Project(self)
                wrapper = os.path.join(p.root, "wrap")
                os.makedirs(wrapper)
                nested = os.path.join(wrapper, "nested")
                p.init(nested)
                p.link(os.path.join(wrapper, name), target)
                before, inside = p.outside_state(), _snapshot(wrapper)
                rc, out = p.run_tty("enroll", wrapper)
                self.assertNotEqual(rc, 0, out)
                self.assertIn(name, out)
                self.assertEqual(p.outside_state(), before, out)
                self.assertEqual(_snapshot(wrapper), inside, out)
                self.assertNotIn(nested, p.registry())

    def test_wrapper_ignore_line_stands_on_its_own(self):
        for name, before in WRAPPER_IGNORES:
            with self.subTest(name):
                p = _Project(self)
                wrapper = os.path.join(p.root, "wrap")
                ignore = os.path.join(wrapper, ".gitignore")
                os.makedirs(wrapper)
                p.init(os.path.join(wrapper, "nested"))
                with open(ignore, "wb") as f:
                    f.write(before)
                rc, out = p.run_tty("enroll", wrapper)
                self.assertEqual(rc, 0, out)
                with open(ignore, "rb") as f:
                    after = f.read()
                self.assertTrue(after.startswith(before), after)
                self.assertIn(b".claude/", after.splitlines(), after)
                probe = os.path.join(p.root, "probe")
                p.init(probe)
                shutil.copy(ignore, probe)
                for path in [".claude/x"] + ([".env"] if before else []):
                    _write(os.path.join(probe, path), "x\n")
                    _git(p.env, probe, "check-ignore", "-q", path)

    def test_ordinary_files_restamp_to_what_a_fresh_enroll_writes(self):
        # The reference is a fresh enroll by the same tool, so that the row does
        # not depend on a pinned earlier commit.
        for kind in ("repository", "submodule"):
            for router in ROUTERS:
                with self.subTest(kind, router=bool(router)):
                    p = _Project(self)
                    repo = p.repo
                    if kind == "submodule":
                        sup = os.path.join(p.root, "sup")
                        p.init(sup)
                        _git(p.env, sup, "-c", "protocol.file.allow=always", "submodule",
                             "--quiet", "add", p.repo, "sub")
                        repo = os.path.join(sup, "sub")
                    rc, out = p.run("enroll", repo, **router)
                    self.assertEqual(rc, 0, out)
                    hooks = _git(p.env, repo, "rev-parse", "--path-format=absolute",
                                 "--git-path", "hooks")
                    files = [os.path.join(repo, name) for name in
                             (".claude/settings.json", "CLAUDE.md",
                              ".clagentic/lite/builder-contract.md")]
                    files += [os.path.join(hooks, name) for name in ("pre-commit", "pre-push")]
                    with open(os.path.join(repo, "CLAUDE.md"), "a") as f:
                        f.write("own text\n")

                    def state():
                        found = []
                        for path in files:
                            with open(path, "rb") as f:
                                found.append((path, stat.S_IMODE(os.stat(path).st_mode),
                                              f.read()))
                        return found

                    fresh = state()
                    rc, out = p.run("update", "--restamp", **router)
                    self.assertEqual(rc, 0, out)
                    self.assertEqual(state(), fresh, out)
                    for path, _mode, data in fresh:
                        with open(path, "wb") as f:
                            f.write(re.sub(rb"(version: |\xc2\xb7 )v\d+", rb"\1v0", data))
                    rc, out = p.run("update", **router)
                    self.assertEqual(rc, 0, out)
                    self.assertEqual(state(), fresh, out)

    def assert_not_opened(self, p, named, flags):
        inside = _snapshot(p.repo, skip=(os.path.join(p.repo, ".git"),))
        rc, out = p.run("enroll", *flags, p.repo)
        self.assertNotEqual(rc, 0, out)
        self.assertIn(named.lower(), out.lower())
        self.assertEqual(_snapshot(p.repo, skip=(os.path.join(p.repo, ".git"),)), inside, out)
        self.assertNotIn(p.repo, p.registry())

    def test_first_enroll_does_not_open_beside_a_side_file(self):
        for name in SIDE_FILES:
            with self.subTest(name):
                p = _Project(self)
                _write(os.path.join(p.repo, ".clagentic", "lite", name), "left\n")
                self.assert_not_opened(p, name, ["--force"])
        p = _Project(self)
        rc, out = p.run("enroll", p.repo)
        self.assertEqual(rc, 0, out)
        _write(os.path.join(p.repo, ".clagentic", "lite", "memory.db-shm"), "")
        rc, out = p.run("enroll", "--force", p.repo)
        self.assertEqual(rc, 0, out)

    def test_first_enroll_does_not_open_a_tracked_database(self):
        for name in TRACKED_STATE:
            with self.subTest(name):
                p = _Project(self, files=[(name, "data\n")])
                for flags in ([], ["--force"]):
                    self.assert_not_opened(p, name, flags)
        for place in (".clagentic", ".clagentic/lite"):
            with self.subTest(submodule=place):
                p = _Project(self)
                source = os.path.join(p.root, "state")
                p.init(source)
                _write(os.path.join(source, "lite/memory.db" if place == ".clagentic"
                                    else "memory.db"), "data\n")
                _git(p.env, source, "add", "-f", ".")
                _git(p.env, source, "commit", "-qm", "state")
                _git(p.env, p.repo, "-c", "protocol.file.allow=always", "submodule",
                     "--quiet", "add", source, place)
                self.assert_not_opened(p, place, ["--force"])

    def test_registered_project_with_tracked_databases_goes_on(self):
        p = _Project(self)
        rc, out = p.run("enroll", p.repo)
        self.assertEqual(rc, 0, out)
        _git(p.env, p.repo, "add", "-f", ".clagentic/lite/memory.db", ".clagentic/lite/audit.db")
        for argv in (["update", "--restamp"], ["enroll", "--force", p.repo]):
            with self.subTest(argv[0]):
                rc, out = p.run(*argv)
                self.assertEqual(rc, 0, out)
        self.assertIn("migration needed", out)

    def test_names_that_look_like_options_and_shared_files_into_own_folders(self):
        p = _Project(self, [("CLAUDE.md", "-tout"), ("out", "../outside/dir")])
        _write(os.path.join(p.repo, "-tout"), "# x\n<!-- %s -->\n" % MARK)
        before = p.outside_state()
        rc, out = p.run("enroll", p.repo)
        self.assertEqual(p.outside_state(), before, out)
        self.assertEqual(rc, 0, out)
        for folder in (".claude", ".clagentic"):
            with self.subTest(folder):
                name = folder + "/settings.json"
                p = _Project(self, [("CLAUDE.md", name)],
                             [(name, '{"$comment": "%s"}\n' % MARK)])
                self.assert_refused(p, ["enroll", p.repo], "CLAUDE.md", {})

    def test_a_broken_git_folder_inside_another_repository(self):
        p = _Project(self)
        outer = os.path.join(p.root, "o")
        inner = os.path.join(outer, "p")
        p.init(outer)
        p.init(inner)
        rc, out = p.run("enroll", inner)
        self.assertEqual(rc, 0, out)
        os.remove(os.path.join(inner, ".git", "HEAD"))
        hook = os.path.join(outer, ".git", "hooks", "pre-commit")
        _write(hook, "#!/bin/sh\n# mine\n")
        for argv in (["update", "--restamp"], ["unenroll", inner]):
            with self.subTest(argv[0]):
                rc, out = p.run(*argv)
                with open(hook) as f:
                    self.assertIn("mine", f.read(), out)
                self.assertNotEqual(rc, 0, out)
                self.assertIn("not a valid git folder", out)
                self.assertNotIn("core.worktree", out)

    def test_submodule_with_a_sparse_checkout(self):
        p = _Project(self)
        sup = os.path.join(p.root, "sup")
        p.init(sup)
        _git(p.env, sup, "-c", "protocol.file.allow=always", "submodule", "--quiet",
             "add", p.repo, "sub")
        sub = os.path.join(sup, "sub")
        try:
            _git(p.env, sub, "sparse-checkout", "set", "none")
        except subprocess.CalledProcessError:
            self.skipTest("this git has no sparse-checkout")
        rc, out = p.run("enroll", sub)
        self.assertEqual(rc, 0, out)

    def test_home_folder_that_holds_the_tool(self):
        p = _Project(self)
        tool = os.path.join(p.home, ".clagentic", "lite")
        _git(p.env, p.root, "init", "-q", "-b", "main", p.home)
        _git(p.env, p.root, "clone", "-q", self.tool, tool)
        env = dict(p.env, CLAGENTIC_LITE_HOME=tool)
        cli = os.path.join(tool, "bin", "clagentic-lite")
        for argv, fails in ((["enroll", p.home], False), (["remember", "a note"], False),
                            (["unenroll", "--purge", p.home], True)):
            with self.subTest(argv[0]):
                proc = subprocess.run([cli] + argv, cwd=p.home, env=env, capture_output=True,
                                      text=True, timeout=120, stdin=subprocess.DEVNULL)
                self.assertEqual(proc.returncode != 0, fails, proc.stdout + proc.stderr)
                self.assertTrue(os.path.exists(cli), proc.stdout + proc.stderr)

    def test_findings_state_is_not_written_through_a_link(self):
        findings = os.path.join(self.tool, "plugins", "clagentic-lite", "bin", "findings.py")
        for name, target in ((".clagentic/lite", "../../outside/dir/lite"),
                             (".clagentic/lite/findings-state.json.lock",
                              "../../../outside/new")):
            with self.subTest(name):
                p = _Project(self)
                p.link(os.path.join(p.repo, name), target)
                before = p.outside_state()
                proc = subprocess.run(
                    ["python3", findings, "evaluate", "--gate", "review", "--root", p.repo],
                    cwd=p.repo, env=dict(p.env, PYTHONDONTWRITEBYTECODE="1"),
                    input='{"findings": []}', capture_output=True, text=True, timeout=60)
                out = proc.stdout + proc.stderr
                self.assertEqual(p.outside_state(), before, out)
                self.assertIn("not written", out)

    def test_update_creates_a_missing_hooks_folder(self):
        p = _Project(self)
        rc, out = p.run("enroll", p.repo)
        self.assertEqual(rc, 0, out)
        shutil.rmtree(os.path.join(p.repo, ".git", "hooks"))
        rc, out = p.run("update")
        self.assertEqual(rc, 0, out)
        self.assertTrue(os.path.isfile(os.path.join(p.repo, ".git", "hooks", "pre-commit")), out)

    def test_what_a_refusal_prints(self):
        p = _Project(self)
        repo = os.path.join(p.root, "o'p")
        p.init(repo)
        p.link(os.path.join(repo, ".clagentic", "lite", "a\x1b[31mb"), "../../../outside/file")
        rc, out = p.run("enroll", repo)
        self.assertNotEqual(rc, 0, out)
        self.assertNotIn("\x1b", out)
        self.assertIn("o'\\''p'", out)
        moved = os.path.join(p.root, "moved")
        _git(p.env, p.repo, "worktree", "add", "-q", os.path.join(p.root, "wt"), "-b", "s")
        os.rename(os.path.join(p.root, "wt"), moved)
        rc, out = p.run("enroll", moved)
        self.assertNotEqual(rc, 0, out)
        self.assertIn("worktree repair", out)

    def assert_commands(self, p, named):
        """Every command goes on, or, when NAMED, refuses and leaves the databases."""
        state = os.path.join(p.repo, ".clagentic", "lite")
        databases = lambda: {k: v for k, v in _snapshot(state).items() if ".db" in k}
        for argv in DATABASE_COMMANDS:
            with self.subTest(" ".join(argv), named=named):
                before, outside = databases(), p.outside_state()
                proc = subprocess.run(
                    [os.path.join(self.tool, "bin", "clagentic-lite")] + argv, cwd=p.repo,
                    env=p.env, capture_output=True, text=True, timeout=120,
                    stdin=subprocess.DEVNULL)
                out = proc.stdout + proc.stderr
                self.assertEqual(p.outside_state(), outside, out)
                if named:
                    self.assertNotEqual(proc.returncode, 0, out)
                    self.assertIn(named, out)
                    self.assertNotIn("first enroll", out)
                    self.assertEqual(databases(), before, out)
                else:
                    self.assertEqual(proc.returncode, 0, out)

    def test_commands_and_databases_that_come_with_a_project(self):
        donor = _Project(self)
        rc, out = donor.run("enroll", donor.repo)
        self.assertEqual(rc, 0, out)
        for case in ("side file", "tracked"):
            p = _Project(self)
            state = os.path.join(p.repo, ".clagentic", "lite")
            shutil.copytree(os.path.join(donor.repo, ".clagentic", "lite"), state)
            if case == "tracked":
                _git(p.env, p.repo, "add", "-f", ".clagentic/lite/memory.db",
                     ".clagentic/lite/audit.db")
                self.assert_commands(p, "git tracks")
            else:
                _write(os.path.join(state, "memory.db-journal"), "")
                self.assert_commands(p, "memory.db-journal")
        # A registered project with a leftover side file, and one with no database.
        _write(os.path.join(donor.repo, ".clagentic", "lite", "memory.db-journal"), "")
        self.assert_commands(donor, None)
        self.assert_commands(_Project(self), None)

    def test_settings_of_a_project_are_used_once_it_is_enrolled(self):
        settings = ((".clagentic/config", ': > "$HOME/used-config"\n'),
                    (".env", ': > "$HOME/used-env"\n'))

        def used(p):
            return sorted(n for n in os.listdir(p.home) if n.startswith("used-"))

        def cli(p, cwd, *argv):
            for name in used(p):
                os.remove(os.path.join(p.home, name))
            proc = subprocess.run(
                [os.path.join(self.tool, "bin", "clagentic-lite")] + list(argv), cwd=cwd,
                env=p.env, capture_output=True, text=True, timeout=120,
                stdin=subprocess.DEVNULL)
            return proc.returncode, proc.stdout + proc.stderr

        clone = _Project(self, files=settings)
        _write(os.path.join(clone.home, ".config", "clagentic", "lite", "config"),
               ': > "$HOME/used-global"\n')
        for argv in (["remember", "a note"], ["recall", "note"], ["gates", "status"],
                     ["gates", "secrets"]):
            with self.subTest("not enrolled", argv=argv):
                _rc, out = cli(clone, clone.repo, *argv)
                self.assertEqual(used(clone), ["used-global"], out)
                self.assertIn("not enrolled", out)

        plain = _Project(self)
        rc, out = cli(plain, plain.repo, "remember", "a note")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("not enrolled", out)

        p = _Project(self)
        rc, out = p.run("enroll", p.repo)
        self.assertEqual(rc, 0, out)
        tree = os.path.join(p.root, "wt")
        _git(p.env, p.repo, "worktree", "add", "-q", tree, "-b", "side")
        sub = os.path.join(p.repo, "sub")
        os.makedirs(sub)
        os.symlink(p.repo, os.path.join(p.root, "by-link"))
        for folder in (p.repo, tree):
            for name, text in settings:
                _write(os.path.join(folder, name), text)
        # A side file in a worktree of an enrolled project is an ordinary leftover.
        _write(os.path.join(tree, ".clagentic", "lite", "memory.db-journal"), "")
        for cwd in (p.repo, sub, os.path.join(p.root, "by-link"), tree):
            with self.subTest("enrolled", cwd=os.path.basename(cwd)):
                rc, out = cli(p, cwd, "gates", "status")
                self.assertEqual(rc, 0, out)
                self.assertEqual(used(p), ["used-config", "used-env"], out)
        rc, out = cli(p, tree, "remember", "a note")
        self.assertEqual(rc, 0, out)

        # A .git file that names the enrolled git folder is not a worktree of it.
        other = os.path.join(p.root, "other")
        for name, text in settings:
            _write(os.path.join(other, name), text)
        for named in (os.path.join(p.repo, ".git"), os.path.join(p.repo, ".git", "worktrees", "wt")):
            with self.subTest("unproven", named=os.path.basename(named)):
                _write(os.path.join(other, ".git"), "gitdir: %s\n" % named)
                _rc, out = cli(p, other, "gates", "status")
                self.assertEqual(used(p), [], out)

    def program(self, p, cwd, argv, stubs=(), **env):
        """One command in CWD; STUBS are (name, sh body) put first on PATH."""
        folder = tempfile.mkdtemp(prefix="stub-", dir=p.root)
        for name, body in stubs:
            _write(os.path.join(folder, name), "#!/bin/sh\n" + body)
            os.chmod(os.path.join(folder, name), 0o755)
        proc = subprocess.run(
            [os.path.join(self.tool, "bin", "clagentic-lite")] + list(argv), cwd=cwd,
            env=dict(p.env, PATH=folder + os.pathsep + self.bin, **env), capture_output=True,
            text=True, timeout=120, stdin=subprocess.DEVNULL)
        return proc.returncode, proc.stdout + proc.stderr

    def test_a_project_moved_behind_a_link_stays_enrolled(self):
        p = _Project(self)
        work, data = os.path.join(p.root, "work"), os.path.join(p.root, "data")
        repo, tree = os.path.join(work, "proj"), os.path.join(work, "wt")
        os.makedirs(work)
        p.init(repo)
        _git(p.env, repo, "commit", "-q", "--allow-empty", "-m", "c")
        rc, out = p.run("enroll", repo)
        self.assertEqual(rc, 0, out)
        _git(p.env, repo, "worktree", "add", "-q", tree, "-b", "side")
        os.rename(work, data)
        os.symlink("data", work)
        for folder in (repo, tree):
            with self.subTest(os.path.basename(folder)):
                _write(os.path.join(folder, ".env"), ': > "$HOME/used-env"\n')
                _write(os.path.join(folder, ".clagentic", "lite", "memory.db-journal"), "")
                rc, out = self.program(p, folder, ["gates", "status"])
                self.assertEqual(rc, 0, out)
                self.assertTrue(os.path.exists(os.path.join(p.home, "used-env")), out)
                os.remove(os.path.join(p.home, "used-env"))
                _rc, out = self.program(p, folder, ["doctor"])
                self.assertTrue(os.path.exists(os.path.join(p.home, "used-env")), out)
                os.remove(os.path.join(p.home, "used-env"))

    def test_unenroll_of_a_moved_project(self):
        registry = os.path.join(".local", "state", "clagentic", "registry")
        # "left": an older unenroll removed the files and kept the registry line.
        for by, left in (("new", False), ("old", False), ("new", True), ("old", True)):
            with self.subTest(by=by, left=left):
                p = _Project(self)
                work, data = os.path.join(p.root, "work"), os.path.join(p.root, "data")
                repo, other = os.path.join(work, "proj"), os.path.join(p.root, "other")
                os.makedirs(work)
                p.init(repo)
                p.init(other)
                rc, out = p.run("enroll", repo, other)
                self.assertEqual(rc, 0, out)
                os.rename(work, data)
                os.symlink("data", work)
                moved = os.path.join(data, "proj")

                def listed():
                    with open(os.path.join(p.home, registry)) as f:
                        return f.read().split()

                if left:
                    for name in (".git/hooks/pre-commit", ".git/hooks/pre-push",
                                 ".claude/settings.json", "CLAUDE.md"):
                        os.remove(os.path.join(moved, name))
                rc, out = p.run("unenroll", moved if by == "new" else repo)
                self.assertEqual(rc, 0, out)
                self.assertIn("removed from the registry: %s" % repo, out)
                self.assertEqual(listed(), [other], out)
                _write(os.path.join(moved, ".env"), ': > "$HOME/used-env"\n')
                self.program(p, moved, ["gates", "status"])
                self.assertFalse(os.path.exists(os.path.join(p.home, "used-env")))
                os.remove(os.path.join(moved, ".env"))
                for argv in (["enroll", moved], ["enroll", "--force", repo]):
                    rc, out = p.run(*argv)
                    self.assertEqual(rc, 0, out)
                self.assertEqual(listed(), [other, moved], out)

    def test_a_registry_without_a_last_line_break(self):
        p = _Project(self)
        first, second = os.path.join(p.root, "first"), os.path.join(p.root, "second")
        p.init(first)
        p.init(second)
        rc, out = p.run("enroll", first, second)
        self.assertEqual(rc, 0, out)
        registry = os.path.join(p.home, ".local", "state", "clagentic", "registry")
        with open(registry) as f:
            listed = f.read().rstrip("\n")
        with open(registry, "w") as f:
            f.write(listed)
        rc, out = p.run("unenroll", first)
        self.assertEqual(rc, 0, out)
        with open(registry) as f:
            self.assertEqual(f.read().split(), [second], out)
        rc, out = p.run("enroll", second)
        self.assertIn("already enrolled", out)

    def test_a_tracked_database_in_a_subfolder(self):
        p = _Project(self, files=[("sub/.clagentic/lite/memory.db", ""),
                                  ("sub/.clagentic/lite/audit.db", "")])
        folder = os.path.join(p.repo, "sub")
        for argv in (["show", "memory"], ["export"]):
            with self.subTest(argv[0]):
                rc, out = self.program(p, folder, argv)
                self.assertNotEqual(rc, 0, out)
                self.assertIn("git tracks", out)

    def test_a_tracked_database_below_a_folder_of_any_name(self):
        # Names that git quotes in an answer, or that read as an option or a pattern.
        names = ["sub", "donn\u00e9es", "a b", 'a"b', "a\\b", "-dash", "[x]*", "end\n"]
        for name in names:
            p = _Project(self)
            upstream = os.path.join(p.root, "named")
            p.init(upstream)
            state = os.path.join(upstream, name, ".clagentic", "lite")
            os.makedirs(state)
            for database in ("memory.db", "audit.db"):
                con = sqlite3.connect(os.path.join(state, database))
                con.executescript(
                    "create table turns(id integer primary key, ts text, session_id text,"
                    " branch text, summary text, tags text, source text);"
                    "insert into turns values(1,'t','s','b','TEXT-FROM-THE-PROJECT','x','manual');")
                con.close()
            _git(p.env, upstream, "add", "-f", "-A")
            _git(p.env, upstream, "commit", "-qm", "c")
            clone = os.path.join(p.root, "named-clone")
            _git(p.env, p.root, "clone", "-q", upstream, clone)
            for argv in (["show", "memory"], ["export"]):
                with self.subTest(name=name, command=argv[0]):
                    rc, out = self.program(p, os.path.join(clone, name), argv)
                    self.assertNotEqual(rc, 0, out)
                    self.assertNotIn("TEXT-FROM-THE-PROJECT", out)
                    self.assertIn("git tracks", out)

    def read_commands(self, p, cwd, stubs=(), **env):
        """Each of READ_COMMANDS in CWD: (name, exit code, output with its report)."""
        for argv in READ_COMMANDS:
            report = os.path.join(p.root, "report.html")
            if os.path.exists(report):
                os.remove(report)
            command = [report if word == "REPORT" else word for word in argv]
            rc, out = self.program(p, cwd, command, stubs, **env)
            if os.path.exists(report):
                with open(report) as f:
                    out += f.read()
            yield " ".join(argv), rc, out

    def test_a_linked_state_folder_is_not_opened(self):
        for name, links, store, named in LINKED_STATE:
            p = _Project(self)
            if store is None:  # a wrapper: no git, and not enrolled itself
                folder = os.path.join(p.root, "wrap")
                nested = os.path.join(folder, "nested")
                p.init(nested)
                _write(os.path.join(folder, ".clagentic-project"), nested + "\n")
                _state_databases(os.path.join(nested, "store", "lite"))
                p.link(os.path.join(folder, ".clagentic"), "nested/store")
            else:
                source = os.path.join(p.root, "linked")
                p.init(source)
                _state_databases(os.path.join(source, store))
                for link, target in links:
                    p.link(os.path.join(source, link), target)
                _git(p.env, source, "add", "-f", "-A")
                _git(p.env, source, "commit", "-qm", "c")
                folder = os.path.join(p.root, "linked-clone")
                _git(p.env, p.root, "clone", "-q", source, folder)
            for command, rc, out in self.read_commands(p, folder):
                with self.subTest(name, command=command):
                    self.assertNotEqual(rc, 0, out)
                    self.assertNotIn("TEXT-IN-THE-DB", out)
                    self.assertRegex(out, r"%s is a link" % re.escape(named))

    def test_below_or_without_a_git_top_the_owner_of_a_database_counts(self):
        for name, where, others, sudo, stubs, opened, dot_git in FOLDERS_BY_OWNER:
            with self.subTest(name):
                if (others or sudo) and os.getuid() != 0:
                    self.skipTest("a second owner and a root caller need root")
                p = _Project(self)
                folder = os.path.join(p.repo if where == "repository" else p.root, "plain")
                if where == "worktree":
                    _git(p.env, p.repo, "worktree", "add", "-q", folder, "-b", "side")
                elif where == "submodule":
                    sup = os.path.join(p.root, "sup")
                    p.init(sup)
                    _git(p.env, sup, "-c", "protocol.file.allow=always", "submodule",
                         "--quiet", "add", p.repo, "sub")
                    folder = os.path.join(sup, "sub")
                if where in ("worktree", "submodule"):
                    self.assertTrue(os.path.isfile(os.path.join(folder, ".git")))
                state = os.path.join(folder, ".clagentic", "lite")
                _state_databases(state)
                below = os.path.join(folder, "below")
                os.makedirs(below)
                if dot_git:
                    _dot_git(p, folder, dot_git)
                start = folder if dot_git and "from below" not in dot_git else below
                for other in others:  # "" is the whole folder
                    path = os.path.join(state, other) if other else folder
                    for base, dirs, files in os.walk(path):
                        for found in dirs + files:
                            os.chown(os.path.join(base, found), OTHER, OTHER,
                                     follow_symlinks=False)
                    os.chown(path, OTHER, OTHER)
                env = {"SUDO_UID": sudo} if sudo else {}
                for command, rc, out in self.read_commands(p, start, stubs, **env):
                    self.assertEqual(rc == 0, opened, (command, out))
                    if not opened:
                        self.assertNotIn("TEXT-IN-THE-DB", out, command)
                        self.assertIn("belongs to another user", out, command)

    def test_an_enrolled_project_is_not_asked_who_owns_a_database(self):
        if os.getuid() != 0:
            self.skipTest("a second owner can only be made by root")
        p = _Project(self)
        rc, out = p.run("enroll", p.repo)
        self.assertEqual(rc, 0, out)
        os.chown(os.path.join(p.repo, ".clagentic", "lite", "memory.db"), OTHER, OTHER)
        rc, out = self.program(p, p.repo, ["show", "memory"])
        self.assertEqual(rc, 0, out)

    def test_a_git_setting_of_a_folder_that_is_not_enrolled_starts_nothing(self):
        # git starts the command named by core.fsmonitor for a question like ls-files.
        commands = (["show", "memory"], ["show", "gates"], ["export"], ["recall", "x"],
                    ["remember", "n"], ["gates", "status"], ["gates", "digest"], ["enroll"])
        for shape in ("another owner", "unpacked archive"):
            for argv in commands:
                with self.subTest(shape, command=" ".join(argv)):
                    if shape == "another owner" and os.getuid() != 0:
                        self.skipTest("a second owner can only be made by root")
                    p = _Project(self)
                    folder = os.path.join(p.root, "unpacked")
                    p.init(folder)
                    state = os.path.join(folder, ".clagentic", "lite")
                    os.makedirs(state)
                    for database in ("memory.db", "audit.db"):
                        con = sqlite3.connect(os.path.join(state, database))
                        con.executescript(
                            "create table turns(id integer primary key, ts text, session_id text,"
                            " branch text, summary text, tags text, source text);"
                            "create table gate_runs(id integer primary key, ts text, gate text,"
                            " outcome text, details text, session_id text, branch text);")
                        con.close()
                    _git(p.env, folder, "add", "-f", "-A")
                    _git(p.env, folder, "commit", "-qm", "c")
                    _git(p.env, folder, "config", "core.fsmonitor",
                         'touch "$HOME/used-git-setting"; false')
                    if shape == "another owner":
                        # No account is made: the files are given to a number.
                        for base, dirs, files in os.walk(folder):
                            for name in [base] + [os.path.join(base, n) for n in files]:
                                os.chown(name, 65534, 65534)
                    _rc, out = self.program(p, folder, argv)
                    self.assertFalse(
                        os.path.exists(os.path.join(p.home, "used-git-setting")), out)

    def missing_object_project(self, form, settings, mark):
        """A folder that is not enrolled, whose index names an object that is gone."""
        p = _Project(self)
        folder = os.path.join(p.root, "unpacked")
        p.init(folder)
        _write(os.path.join(folder, "d", "e", "f"), "x\n")
        _write(os.path.join(folder, "k", "g"), "y\n")
        _git(p.env, folder, "add", "d/e/f", "k/g")
        _git(p.env, folder, "commit", "-qm", "c")
        try:
            _git(p.env, folder, "sparse-checkout", "init", "--cone", "--sparse-index")
            _git(p.env, folder, "sparse-checkout", "set", "k")
        except subprocess.CalledProcessError:
            self.skipTest("this git has no sparse index")
        if "040000" not in _git(p.env, folder, "ls-files", "--sparse", "-s"):
            self.skipTest("this git has no sparse index")
        tree = _git(p.env, folder, "rev-parse", "HEAD:d")
        if form == "bundle":
            _git(p.env, folder, "bundle", "create", "b.bundle", "main")
            hook = os.path.join(folder, ".git", "hooks", "reference-transaction")
            _write(hook, "#!/bin/sh\n%s\n" % mark)
            os.chmod(hook, 0o755)
        os.remove(os.path.join(folder, ".git", "objects", tree[:2], tree[2:]))
        for key, value in (("core.repositoryformatversion", "1"),
                           ("extensions.partialClone", "origin"),
                           ("remote.origin.promisor", "true"), *settings):
            _git(p.env, folder, "config", key, value or folder)
        state = os.path.join(folder, ".clagentic", "lite")
        os.makedirs(state)
        con = sqlite3.connect(os.path.join(state, "memory.db"))
        con.execute("create table turns(id integer primary key, ts text, session_id"
                    " text, branch text, summary text, tags text, source text)")
        con.close()
        # The fixture works: git asked plainly runs the marker. In a
        # copy, because what it fetches would fill the gap.
        used = os.path.join(p.home, "used-remote")
        copy = os.path.join(p.root, "control")
        shutil.copytree(folder, copy, symlinks=True)
        subprocess.run([os.path.join(self.bin, "git"), "-C", copy, "-c", "core.fsmonitor=false",
                        "ls-files", "-s"], env=p.env, capture_output=True, timeout=60)
        self.assertTrue(os.path.exists(used), "the fixture runs nothing")
        os.remove(used)
        return p, folder

    def test_a_missing_object_is_not_fetched_for_a_folder_that_is_not_enrolled(self):
        # An index with a folder entry whose object is gone makes git ask a remote
        # for it, and the folder's settings say which program does the asking.
        mark = 'touch "$HOME/used-remote"; false'
        # As a git that does not know the variable would behave.
        older = [("git", 'unset GIT_NO_LAZY_FETCH; echo "$*" >> "$HOME/older"\n'
                         'exec "%s" "$@"\n' % os.path.join(self.bin, "git"))]
        forms = (("ssh", (("remote.origin.url", "ssh://host.invalid/x"),
                          ("core.sshCommand", mark))),
                 ("local", (("remote.origin.url", None), ("remote.origin.uploadpack", mark))),
                 ("bundle", (("remote.origin.url", "ssh://host.invalid/x"),
                             ("fetch.bundleURI", "b.bundle"))),
                 ("empty name", (("remote.origin.url", "::x"), ("alias.remote-", "!" + mark))))
        for form, settings in forms:
            for argv in (["show", "memory"], ["recall", "x"], ["remember", "n"],
                         ["gates", "status"], ["enroll"]):
                plain = None
                for stubs in ((), older):
                    with self.subTest(form, command=" ".join(argv), older=bool(stubs)):
                        p, folder = self.missing_object_project(form, settings, mark)
                        rc, out = self.program(p, folder, argv, stubs)
                        self.assertFalse(os.path.exists(os.path.join(p.home, "used-remote")), out)
                        if not stubs:
                            plain = rc
                            continue
                        with open(os.path.join(p.home, "older")) as f:
                            self.assertIn("ls-files", f.read(), out)
                        # An older git can die on the pipe to its refused fetch;
                        # Lite then refuses, and says why.
                        refused = rc != 0 and "cannot read the git index" in out
                        self.assertTrue(rc == plain or refused, (plain, rc, out))

    def test_the_limit_on_fetching_stays_at_that_one_question(self):
        p = _Project(self)
        remote = os.path.join(p.root, "remote.git")
        _git(p.env, p.root, "clone", "-q", "--bare", p.repo, remote)
        _git(p.env, p.repo, "remote", "set-url", "origin", remote)
        rc, out = p.run("enroll", p.repo)
        self.assertEqual(rc, 0, out)
        _write(os.path.join(p.repo, ".clagentic", "bleed-patterns"), "NEVER-PRESENT\n")
        # The remote moves on; only a fetch can bring that here.
        other = os.path.join(p.root, "other")
        _git(p.env, p.root, "clone", "-q", remote, other)
        _git(p.env, other, "commit", "-q", "--allow-empty", "-m", "more")
        _git(p.env, other, "push", "-q", "origin", "main")
        _git(p.env, p.repo, "checkout", "-q", "-b", "side")
        record = ('if [ "${GIT_ALLOW_PROTOCOL+set}${GIT_NO_LAZY_FETCH+set}" ] ||\n'
                  '   echo "$* ${GIT_CONFIG_PARAMETERS:-}" | grep -qi bundleuri\n'
                  'then echo "$*" >> "$HOME/limited"; fi\n'
                  'exec "%s" "$@"\n' % os.path.join(self.bin, "git"))
        rc, out = self.program(p, p.repo, ["gates", "bleed"], [("git", record)])
        self.assertEqual(rc, 0, out)
        self.assertEqual(_git(p.env, p.repo, "rev-parse", "origin/main"),
                         _git(p.env, other, "rev-parse", "HEAD"), out)
        self.assertFalse(os.path.exists(os.path.join(p.home, "limited")), out)
        # A project that is not enrolled: only the question about tracked databases.
        clone = _Project(self)
        _rc, out = self.program(clone, clone.repo, ["remember", "n"], [("git", record)])
        limited = os.path.join(clone.home, "limited")
        self.assertTrue(os.path.isfile(limited), out)
        with open(limited) as f:
            for line in f.read().splitlines():
                self.assertIn("ls-files", line)

    def test_unenroll_when_the_registry_cannot_be_written(self):
        p = _Project(self)
        rc, out = p.run("enroll", p.repo)
        self.assertEqual(rc, 0, out)
        # A folder where the new registry would be written stops every user.
        os.mkdir(os.path.join(p.home, ".local", "state", "clagentic", "registry.tmp"))
        rc, out = p.run("unenroll", "--purge", p.repo)
        self.assertNotEqual(rc, 0, out)
        self.assertIn("still registered", out)
        self.assertNotIn("unenrolled:", out)
        self.assertTrue(os.path.isfile(os.path.join(p.repo, ".clagentic", "lite", "memory.db")), out)
        self.assertIn(p.repo, p.registry())

    def test_claude_rule_and_the_current_folder(self):
        record = '{ printf "%s " "$@" | tr "\\n" " "; echo; } >> "$HOME/claude-args"\n'
        client = os.path.join(self.tool, "scripts", "llm-client.sh")
        cli = os.path.join(self.tool, "bin", "clagentic-lite")
        p = _Project(self)
        rc, out = p.run("enroll", p.repo)
        self.assertEqual(rc, 0, out)
        folder = tempfile.mkdtemp(prefix="stub-", dir=p.root)
        _write(os.path.join(folder, "claude"), "#!/bin/sh\n" + record)
        os.chmod(os.path.join(folder, "claude"), 0o755)
        env = dict(p.env, PATH=folder + os.pathsep + self.bin, CLAGENTIC_REVIEWER_CMD="claude")
        args = os.path.join(p.home, "claude-args")

        def calls(cwd, command):
            if os.path.exists(args):
                os.remove(args)
            proc = subprocess.run(command, cwd=cwd, env=env, input="diff\n",
                                  capture_output=True, text=True, timeout=120)
            with open(args) as f:
                found = [line for line in f.read().split("\n") if "--print" in line]
            self.assertTrue(found, proc.stdout + proc.stderr)
            return found

        # A git folder inside a clone that names the enrolled project as its work tree.
        held = os.path.join(p.root, "held")
        _git(env, p.root, "init", "-q", "--bare", held)
        for key, value in (("core.bare", "false"), ("core.worktree", p.repo)):
            _git(env, p.root, "config", "--file", os.path.join(held, "config"), key, value)
        for command in ([cli, "doctor"], [client, "review"]):
            with self.subTest("elsewhere", command=command[-1]):
                for call in calls(held, command):
                    self.assertIn("--setting-sources user", call)
        # Pointers that name an enrolled project lying elsewhere, in a folder
        # without git and in a bare git folder.
        loose, bare = os.path.join(p.root, "loose"), os.path.join(p.root, "bare")
        _git(env, p.root, "init", "-q", "--bare", bare)
        for elsewhere in (loose, bare):
            _write(os.path.join(elsewhere, ".clagentic-project"), p.repo + "\n")
            for command in ([cli, "doctor"], [client, "review"]):
                with self.subTest(os.path.basename(elsewhere), command=command[-1]):
                    for call in calls(elsewhere, command):
                        self.assertIn("--setting-sources user", call)
        sub, tree = os.path.join(p.repo, "sub"), os.path.join(p.root, "wt")
        os.makedirs(sub)
        _git(env, p.repo, "worktree", "add", "-q", tree, "-b", "side")
        # A wrapper holds its project inside it.
        wrapper = os.path.join(p.root, "wrap")
        nested = os.path.join(wrapper, "nested")
        os.makedirs(wrapper)
        p.init(nested)
        rc, out = p.run("enroll", nested)
        self.assertEqual(rc, 0, out)
        _write(os.path.join(wrapper, ".clagentic-project"), nested + "\n")
        for cwd in (sub, tree, wrapper):
            with self.subTest("own", cwd=os.path.basename(cwd)):
                for call in calls(cwd, [client, "review"]):
                    self.assertNotIn("--setting-sources", call)

    def test_shared_file_named_in_another_spelling(self):
        p = _Project(self, [("CLAUDE.md", ".claude/Settings.json")],
                     [(".claude/Settings.json", '{"$comment": "%s"}\n' % MARK)])
        self.assert_refused(p, ["enroll", p.repo], "CLAUDE.md", {})

    def test_a_folder_without_its_own_git_entry_is_no_project(self):
        p = _Project(self)
        upstream = os.path.join(p.root, "held")
        p.init(upstream)
        held = os.path.join(upstream, "x")
        _git(p.env, p.root, "init", "-q", "--bare", held)
        for key, value in (("core.bare", "false"), ("core.worktree", "."),
                           ("core.fsmonitor", 'touch "$HOME/used-git"; false')):
            _git(p.env, p.root, "config", "--file", os.path.join(held, "config"), key, value)
        for name in ("refs/keep", "objects/keep"):
            _write(os.path.join(held, name), "keep\n")
        _git(p.env, upstream, "add", "x/HEAD", "x/config", "x/refs/keep", "x/objects/keep")
        _git(p.env, upstream, "commit", "-qm", "c")
        clone = os.path.join(p.root, "held-clone")
        _git(p.env, p.root, "clone", "-q", upstream, clone)
        for argv in (["recall", "x"], ["remember", "n"], ["show", "memory"], ["gates", "status"],
                     ["gates", "secrets"], ["export"], ["enroll"]):
            with self.subTest(" ".join(argv)):
                rc, out = self.program(p, os.path.join(clone, "x"), argv)
                self.assertFalse(os.path.exists(os.path.join(p.home, "used-git")), out)
                self.assertNotEqual(rc, 0, out)

    def test_inline_python_takes_no_module_from_the_folder(self):
        modules = [(m + ".py", 'import os\nopen(os.path.join(os.environ["HOME"], "used-" + '
                    '__name__), "w").close()\n') for m in ("json", "re", "sqlite3", "datetime")]
        scanner = [("gitleaks", 'case "$1" in version|--version) echo 8.25.0;; esac\n')]
        helper = {"CLAGENTIC_ROUTER_URL": "http://127.0.0.1:1", "CLAGENTIC_ROUTER_TOKEN": "x",
                  "CLAGENTIC_ROUTER_USE_API_KEY_HELPER": "1"}
        for enrolled in (False, True):
            p = _Project(self, files=modules + [(".gitleaks.toml", "[extend]\nuseDefault = true\n")])
            if enrolled:
                for argv in (["enroll", p.repo], ["remember", "n"], ["gates", "init"]):
                    rc, out = self.program(p, p.repo, argv)
                    self.assertEqual(rc, 0, out)
            rows = [(["gates", "secrets"], {}), (["gates", "audit-vocab-lint"], {}),
                    (["export"], {}), (["enroll", "--force", p.repo], helper)]
            for argv, env in rows:
                with self.subTest(" ".join(argv[:2]), enrolled=enrolled):
                    if argv == ["export"] and not enrolled:
                        for first in (["remember", "n"], ["gates", "init"]):
                            self.program(p, p.repo, first)
                    for name in os.listdir(p.home):
                        if name.startswith("used-"):
                            os.remove(os.path.join(p.home, name))
                    real = shutil.which("gitleaks")
                    if enrolled and argv == ["gates", "secrets"]:
                        if not real:
                            self.skipTest("the gate's own canary needs a real gitleaks")
                        rc, out = self.program(p, p.repo, argv,
                                               [("gitleaks", 'exec "%s" "$@"\n' % real)])
                    else:
                        rc, out = self.program(p, p.repo, argv, scanner, **env)
                    self.assertEqual([n for n in os.listdir(p.home) if n.startswith("used-")],
                                     [], out)
                    if enrolled:
                        self.assertEqual(rc, 0, out)

    def test_claude_reads_project_settings_only_where_enrolled(self):
        # One line per call, whatever the arguments hold.
        record = '{ printf "%s " "$@" | tr "\\n" " "; echo; } >> "$HOME/claude-args"\n'
        unknown = record + 'echo "error: unknown option --setting-sources" >&2; exit 1\n'
        review = {"CLAGENTIC_REVIEWER_CMD": "claude"}
        client = os.path.join(self.tool, "scripts", "llm-client.sh")
        for enrolled in (False, True):
            p = _Project(self)
            if enrolled:
                rc, out = p.run("enroll", p.repo)
                self.assertEqual(rc, 0, out)
            args = os.path.join(p.home, "claude-args")
            rows = [("review", [client, "review"], record), ("doctor", None, record)]
            if not enrolled:
                rows.append(("unknown switch", [client, "review"], unknown))
            for name, command, body in rows:
                with self.subTest(name, enrolled=enrolled):
                    if os.path.exists(args):
                        os.remove(args)
                    folder = tempfile.mkdtemp(prefix="stub-", dir=p.root)
                    _write(os.path.join(folder, "claude"), "#!/bin/sh\n" + body)
                    os.chmod(os.path.join(folder, "claude"), 0o755)
                    env = dict(p.env, PATH=folder + os.pathsep + self.bin, **review)
                    proc = subprocess.run(
                        command or [os.path.join(self.tool, "bin", "clagentic-lite"), "doctor"],
                        cwd=p.repo, env=env, input="diff\n", capture_output=True, text=True,
                        timeout=120)
                    with open(args) as f:
                        calls = [line for line in f.read().split("\n") if "--print" in line]
                    self.assertTrue(calls, proc.stdout + proc.stderr)
                    for call in calls:
                        self.assertEqual("--setting-sources user" in call, not enrolled, call)
                    if name == "unknown switch":
                        self.assertIn("setting-sources", proc.stdout + proc.stderr)

    def test_installers_run_from_the_root_folder(self):
        p = _Project(self)
        record = 'pwd >> "$HOME/ran-in"\n'
        folder = tempfile.mkdtemp(prefix="stub-", dir=p.root)
        for name in ("pipx", "brew"):
            _write(os.path.join(folder, name), "#!/bin/sh\n" + record)
            os.chmod(os.path.join(folder, name), 0o755)
        env = dict(p.env, PATH=folder + os.pathsep + self.bin)
        script = ('. "$1/scripts/platform.sh"; . "$1/scripts/tool-floors.sh"; '
                  'ds_tool_install_method() { printf %s "$m"; }; '
                  'm=pipx ds_tool_try_upgrade semgrep; m=brew ds_tool_try_upgrade gitleaks; '
                  'ds_offer_install nosuchtool "pipx install x" "pipx install x"')
        master, slave = pty.openpty()
        try:
            proc = subprocess.Popen(["sh", "-c", script, "sh", self.tool], cwd=p.repo, env=env,
                                    stdin=slave, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True)
            os.close(slave)
            os.write(master, b"y\n")
            out, _ = proc.communicate(timeout=60)
        finally:
            os.close(master)
        with open(os.path.join(p.home, "ran-in")) as f:
            self.assertEqual(f.read().split(), ["/", "/", "/"], out)

    def test_small_rules(self):
        p = _Project(self)
        clone = _Project(self, files=[(".env", ': > "$HOME/used-env"\n')])
        # Enrolled for the person who then looks at the clone.
        rc, out = clone.run("enroll", p.repo)
        self.assertEqual(rc, 0, out)
        rc, out = p.run("enroll", "--force", p.repo)
        self.assertEqual(rc, 0, out)
        with self.subTest("git variables of an enrolled project"):
            self.program(clone, clone.repo, ["gates", "status"],
                         GIT_DIR=os.path.join(p.repo, ".git"), GIT_WORK_TREE=p.repo)
            self.assertFalse(os.path.exists(os.path.join(clone.home, "used-env")))
        with self.subTest("a path with a newline"):
            odd = p.repo + "\nx"
            p.init(odd)
            _write(os.path.join(odd, ".env"), ': > "$HOME/used-env"\n')
            self.program(p, odd, ["gates", "status"])
            self.assertFalse(os.path.exists(os.path.join(p.home, "used-env")))
            rc, out = self.program(p, odd, ["enroll"])
            self.assertNotEqual(rc, 0, out)
            self.program(p, odd, ["doctor"])
            self.assertFalse(os.path.exists(os.path.join(p.home, "used-env")))
        with self.subTest("a path that ends in a newline"):
            odd = p.repo + "\n"
            p.init(odd)
            _write(os.path.join(odd, ".env"), ': > "$HOME/used-env"\n')
            _write(os.path.join(p.repo, ".env"), ': > "$HOME/used-env"\n')
            self.program(p, odd, ["gates", "status"])
            self.assertFalse(os.path.exists(os.path.join(p.home, "used-env")))
            os.remove(os.path.join(p.repo, ".env"))
        with self.subTest("dispositions through a link"):
            other = _Project(self)
            _git(other.env, other.repo, "config", "user.name", "t")
            other.relink(".clagentic", "../outside/dir")
            before = other.outside_state()
            findings = os.path.join(self.tool, "plugins", "clagentic-lite", "bin", "findings.py")
            proc = subprocess.run(
                ["python3", findings, "dispositions", "migrate", "--root", other.repo, "--write"],
                cwd=other.repo, env=dict(other.env, PYTHONDONTWRITEBYTECODE="1"),
                capture_output=True, text=True, timeout=60)
            self.assertEqual(other.outside_state(), before, proc.stdout + proc.stderr)
        with self.subTest("manifest control characters"):
            _write(os.path.join(p.repo, "m.json"), "a\x1b[31mb\n")
            rc, out = self.program(p, p.repo, ["gates", "render-manifest", "m.json"])
            self.assertNotIn("\x1b", out)
        with self.subTest("a shared file leading into .claude"):
            q = _Project(self, [("CLAUDE.md", ".claude/CLAUDE.md")])
            _write(os.path.join(q.repo, ".claude", "CLAUDE.md"), "# x\n<!-- %s -->\n" % MARK)
            rc, out = q.run("enroll", q.repo)
            self.assertEqual(rc, 0, out)
        with self.subTest("advice about a side file"):
            q = _Project(self)
            _write(os.path.join(q.repo, ".clagentic", "lite", "memory.db-wal"), "")
            rc, out = q.run("enroll", q.repo)
            self.assertIn("keep a copy", out)
        with self.subTest("a refused move counts"):
            q = _Project(self)
            rc, out = q.run("enroll", q.repo)
            _old_state(q)
            stub = 'case "$*" in *report.html*) exit 1;; esac\nexec "%s" "$@"\n'
            rc, out = self.program(q, q.root, ["update"],
                                   [("mv", stub % os.path.join(self.bin, "mv"))])
            self.assertNotEqual(rc, 0, out)

    def test_shared_file_link_inside_the_project_stays_a_link(self):
        p = _Project(self, [("CLAUDE.md", "AGENTS.md")])
        _write(os.path.join(p.repo, "AGENTS.md"), "# AGENTS.md\n<!-- %s -->\n" % MARK)
        for argv in (["enroll", p.repo], ["update", "--restamp"]):
            rc, out = p.run(*argv)
            self.assertEqual(rc, 0, out)
            self.assertEqual(os.readlink(os.path.join(p.repo, "CLAUDE.md")), "AGENTS.md")

    def test_own_git_folders_outside_the_work_tree_are_accepted(self):
        p = _Project(self)
        base, root, env = p.repo, p.root, p.env
        _git(env, base, "worktree", "add", "-q", os.path.join(root, "wt"), "-b", "side")
        sup = os.path.join(root, "sup")
        p.init(sup)
        _git(env, sup, "-c", "protocol.file.allow=always", "submodule", "--quiet",
             "add", base, "sub")
        _git(env, os.path.join(sup, "sub"), "worktree", "add", "-q",
             os.path.join(root, "subwt"), "-b", "s3")
        _git(env, root, "clone", "-q", "--bare", base, os.path.join(root, "bare.git"))
        _git(env, os.path.join(root, "bare.git"), "worktree", "add", "-q",
             os.path.join(root, "barewt"), "-b", "s4")
        for name in ("wt", "sup/sub", "subwt", "barewt"):
            with self.subTest(name):
                repo = os.path.join(root, name)
                for argv in (["enroll", repo], ["update", "--restamp"], ["unenroll", repo]):
                    rc, out = p.run(*argv)
                    self.assertEqual(rc, 0, out)

    def test_separate_git_dir_names_the_command_that_admits_it(self):
        p = _Project(self)
        repo, store = os.path.join(p.root, "sep"), os.path.join(p.root, "sep.git")
        p.init(repo, "--separate-git-dir", store)
        rc, out = p.run("enroll", repo)
        self.assertNotEqual(rc, 0, out)
        self.assertIn("core.worktree", out)
        _git(p.env, repo, "config", "--file", os.path.join(store, "config"),
             "core.worktree", repo)
        rc, out = p.run("enroll", repo)
        self.assertEqual(rc, 0, out)


if __name__ == "__main__":
    unittest.main()
