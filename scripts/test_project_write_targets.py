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
import stat
import subprocess
import tempfile
import unittest

from scripts.test_support import clone_this_tool_home_with_overlay

MARK = "managed-by: clagentic"

# Only what the CLI needs: no installer, scanner or model CLI can be reached.
TOOLS = (
    "sh bash env git sed awk grep cat mv cp rm rmdir mkdir chmod ln ls find "
    "dirname basename readlink realpath mktemp tail head wc tr cut sort uniq "
    "date stat uname id sqlite3 python3 timeout sleep touch xargs comm paste"
).split()


def _git(env, path, *args):
    return subprocess.run(["git", "-C", path] + list(args), check=True, env=env,
                          capture_output=True, text=True).stdout.strip()


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def _snapshot(root, skip=()):
    found = {}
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

    def __init__(self, case, links=()):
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
        _git(self.env, upstream, "add", "-f", "a", *[name for name, _ in links])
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
    (".gitignore", _own_ignore, "cat", "/.gitignore", ["enroll", "--force"]),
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

LEGACY_IGNORE = "build/\n.clagentic/report.html\n"


def _old_state(p):
    shutil.rmtree(os.path.join(p.repo, ".clagentic", "lite"))
    _write(os.path.join(p.repo, ".clagentic", "report.html"), "old\n")
    _write(os.path.join(p.repo, ".gitignore"), LEGACY_IGNORE)


def _linked_ignore(p):
    _old_state(p)
    _write(os.path.join(p.outside, "legacy"), LEGACY_IGNORE)
    p.relink(".gitignore", "../outside/legacy")


def _linked_old_state(p):
    _write(os.path.join(p.outside, "old", "report.html"), "old\n")
    p.relink(".clagentic", "../outside/old")


ROUTERS = [{}, {"CLAGENTIC_ROUTER_URL": "http://127.0.0.1:1", "CLAGENTIC_ROUTER_TOKEN": "x"}]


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
        rc, out = p.run(*argv, **env)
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
        p.relink(".clagentic", "../outside/dir")
        hooks = os.path.join(self.tool, "share", "hook-shims")
        payload = '{"session_id":"s","tool_name":"Bash","output":"x"}'
        before = p.outside_state()
        # (name, command, must fail)
        rows = [
            ("gates", ["sh", os.path.join(self.tool, "scripts", "gates.sh"),
                       "log-run", "row", "pass", "x"], True),
            ("memory", ["sh", os.path.join(self.tool, "scripts", "memory.sh"),
                        "log-turn", "note"], True),
            ("stop hook", ["sh", os.path.join(hooks, "stop-summarize.sh.template")], False),
            ("tool hook", ["sh", os.path.join(hooks, "post-tool-nudge.sh.template")], False),
        ]
        for name, command, fails in rows:
            with self.subTest(name):
                proc = subprocess.run(command, cwd=p.repo, env=p.env, input=payload,
                                      capture_output=True, text=True, timeout=60)
                out = proc.stdout + proc.stderr
                self.assertEqual(p.outside_state(), before, out)
                self.assertEqual(proc.returncode != 0, fails, out)
                if fails:
                    self.assertIn("enroll --force", out)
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
                               (_linked_old_state, True)):
            with self.subTest(prepare.__name__):
                p = _Project(self)
                rc, out = p.run("enroll", p.repo)
                self.assertEqual(rc, 0, out)
                prepare(p)
                before = p.outside_state()
                rc, out = p.run("update")
                self.assertEqual(rc != 0, fails, out)
                self.assertEqual(p.outside_state(), before, out)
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
