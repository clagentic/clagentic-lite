"""
Every situation a command can start in, with what it may take from the folder.

A project that is not enrolled gives a command nothing: not the settings of the
project, not a module or a hook that lies in it, not a database that came with
it. An enrolled project keeps its settings. One exception is git's own: in a
folder that came with its own .git, six gates let git itself start a program
named in those settings. Each situation runs a choice of
commands that covers each way of starting something, in a throwaway HOME with
stand-ins for the model client and the scanners.

Run with: python3 -m unittest scripts.test_command_situations -v
Set CLAGENTIC_TEST_ALL_COMMANDS=1 to run every command.
"""
import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

from scripts.isolated_env import IsolatedEnv, shared_tool_home
from scripts.test_project_write_targets import TOOLS, _git, _write

COMMANDS = ["recall x", "remember n", "show memory", "export", "gates status", "gates secrets",
            "gates audit-vocab-lint", "gates review", "doctor", "enroll", "unenroll --purge"]
# update is left out: it works through the registry and pulls the tool itself, not the folder.
MORE_COMMANDS = ["show gates", "list", "rotate", "enroll --force", "unenroll"] + ["gates " + name for name in (
                     "init", "digest", "log-run g pass d", "bleed", "deps", "sast", "adversarial",
                     "merge-gate", "evaluate", "profile", "render-review", "render-manifest",
                     "dispositions-lint", "deferrals-lint", "pre-push", "ship")]

NOT_ENROLLED = ["clone", "subfolder", "bare folder", "git folder naming another project",
                "bare folder with a pointer", "worktree of a clone", "moved and unenrolled",
                "repository of another owner", "unpacked archive"]
ENROLLED = ["enrolled", "enrolled subfolder", "enrolled worktree", "enrolled and moved"]
# A folder name that git quotes, with a space in it.
SUB = "d\u00e9p\u00f4t a"

# A folder that came with its own .git can name a program in its settings. These
# gates ask git for the changes, and git then starts that program by itself.
GIT_OWN = {"gates secrets", "gates review", "gates adversarial", "gates merge-gate",
           "gates profile", "gates ship"}
# The text a database of the project holds.
AUTHOR = "TEXT-FROM-THE-PROJECT"
# The stand-in client runs the hook of the folder unless it is told to read no
# settings of the folder, as the client itself does.
CLAUDE = '''case "$*" in *--version*) echo "2.1.0 (stand-in)"; exit 0;; "plugin "*) exit 0;; esac
case "$*" in *"--setting-sources user"*) : ;; *)
  [ -f .claude/settings.json ] && grep -q PROJECT-HOOK .claude/settings.json && touch "$HOME/used-hook" ;;
esac
echo '{"findings": []}'
'''
SEMGREP = 'case "$*" in *--version*) echo 1.185.0;; *--help*) echo --baseline-commit;; esac\n'
SCANNER = 'case "$*" in *--version*) echo "version: 9.9.9";; *) echo "{}";; esac\n'


def _settings(folder):
    """Settings and files of the project that would leave a mark when used."""
    mark = ': > "$HOME/used-%s"\n'
    files = {".clagentic/config": mark % "config", ".env": mark % "env",
             ".gitleaks.toml": "[extend]\nuseDefault = true\n",
             ".claude/settings.json": '{"note": "PROJECT-HOOK"}\n', "code.py": "print(1)\n"}
    for module in ("json", "re", "sqlite3", "datetime", "hashlib"):
        files[module + ".py"] = ('import os\nopen(os.path.join(os.environ["HOME"], '
                                 '"used-module"), "w").close()\n')
    for name, text in files.items():
        _write(os.path.join(folder, name), text)
    return list(files)


def _databases(folder):
    state = os.path.join(folder, ".clagentic", "lite")
    os.makedirs(state, exist_ok=True)
    for name in ("memory.db", "audit.db"):
        if os.path.exists(os.path.join(state, name)):
            os.remove(os.path.join(state, name))  # an enrolled project has one already
        con = sqlite3.connect(os.path.join(state, name))
        con.executescript(
            "create table turns(id integer primary key, ts text, session_id text, branch text,"
            " summary text, tags text, source text);"
            "insert into turns values(1,'t','s','b','%s x','x','manual');"
            "create table gate_runs(id integer primary key, ts text, gate text, outcome text,"
            " details text, session_id text, branch text);"
            "insert into gate_runs values(1,'2026-01-01T00:00:00Z','secrets','pass','%s','s','b');"
            % (AUTHOR, AUTHOR))
        con.commit()
        con.close()
    return [".clagentic/lite/memory.db", ".clagentic/lite/audit.db"]


PLANT = {"settings": _settings, "databases": _databases}


class _Situation:
    """One situation in its own folder, rebuilt from a copy for every command."""

    def __init__(self, case, name, kind):
        case = case if isinstance(case, type) else type(case)
        self.root = tempfile.mkdtemp(prefix="row-", dir=case.scratch)
        self.iso = IsolatedEnv(root=self.root, git_project=False)
        self.home = self.iso.home
        self.env = self.iso.env(PATH=case.bin, CLAGENTIC_LITE_HOME=case.tool,
                                CLAGENTIC_SKIP_UPDATE_ALERT="1", GIT_CONFIG_NOSYSTEM="1",
                                GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                                GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
        # The commands here go by the folder they start in.
        del self.env["CLAGENTIC_PROJECT_ROOT"]
        # With it set, python would pass over the module trap by itself.
        self.env.pop("PYTHONSAFEPATH", None)
        self.cli = os.path.join(case.tool, "bin", "clagentic-lite")
        self.work = os.path.join(self.home, "work")
        os.makedirs(self.work)
        _write(os.path.join(self.home, ".config", "clagentic", "lite", "config"), "".join(
            "CLAGENTIC_%s_CMD=claude\n" % role for role in
            ("BUILDER", "REVIEWER", "AUDITOR", "GATE", "SUMMARIZER")))
        self.given_away = False
        self.start = self._build(name, PLANT[kind])
        self.given_away = name == "repository of another owner"
        # The folders whose databases and report a command here could touch.
        self.folders = [self.start]
        if name == "subfolder":
            self.folders.append(os.path.dirname(self.start))
        self.template = self.root + ".template"
        shutil.copytree(self.work, self.template + "/work", symlinks=True)
        shutil.copytree(self.home, self.template + "/home", symlinks=True)

    def git(self, path, *args):
        return _git(self.env, path, *args)

    def init(self, path, *args):
        self.git(self.work, "init", "-q", "-b", "main", *args, path)
        return path

    def commit(self, repo, files):
        self.git(repo, "add", "-f", "--", *files)
        self.git(repo, "commit", "-qm", "c")

    def run(self, command, cwd):
        argv = [self.cli] + command.split() if isinstance(command, str) else command
        return subprocess.run(argv, cwd=cwd, env=self.env,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, errors="replace", timeout=300)

    def _enroll(self, path):
        proc = self.run("enroll", path)
        assert proc.returncode == 0, proc.stdout

    def _bare_inside(self, repo, work_tree, plant):
        """A bare git folder x inside REPO, which git can carry to a clone."""
        folder = os.path.join(repo, "x")
        self.git(self.work, "init", "-q", "--bare", folder)
        for key, value in (("core.bare", "false"), ("core.worktree", work_tree),
                           ("core.fsmonitor", 'touch "$HOME/used-git-setting"; false')):
            self.git(self.work, "config", "--file", os.path.join(folder, "config"), key, value)
        for name in ("refs/keep", "objects/keep"):
            _write(os.path.join(folder, name), "keep\n")
        return ["x/" + name for name in
                ["HEAD", "config", "refs/keep", "objects/keep"] + plant(folder)]

    def _give_away(self):
        # No account is made: the files are given to a number.
        for base, _dirs, files in os.walk(self.start):
            for path in [base] + [os.path.join(base, n) for n in files]:
                os.chown(path, 65534, 65534, follow_symlinks=False)

    def _build(self, name, plant):
        other = self.init(os.path.join(self.work, "other"))
        _write(os.path.join(other, "a"), "a\n")
        self.commit(other, ["a"])
        self._enroll(other)
        source = self.init(os.path.join(self.work, "source"))
        _write(os.path.join(source, "a"), "a\n")
        self.commit(source, ["a"])
        project = os.path.join(self.work, "p")

        def clone(files=()):
            if files:
                self.commit(source, files)
            self.git(self.work, "clone", "-q", source, project)
            return project

        def worktree():
            tree = os.path.join(self.work, "wt")
            self.git(project, "worktree", "add", "-q", tree, "-b", "side")
            return tree

        if name in ("repository of another owner", "unpacked archive"):
            start = self.init(project)
            self.commit(start, plant(start))
        elif name == "clone":
            start = clone(plant(source))
        elif name == "subfolder":
            start = os.path.join(clone(plant(source) + [
                SUB + "/" + f for f in plant(os.path.join(source, SUB))]), SUB)
        elif name == "bare folder":
            start = os.path.join(clone(self._bare_inside(source, ".", plant)), "x")
        elif name == "git folder naming another project":
            start = os.path.join(clone(self._bare_inside(source, "../../other", plant)), "x")
        elif name == "bare folder with a pointer":
            files = self._bare_inside(source, ".", plant)
            config = os.path.join(source, "x", "config")
            self.git(self.work, "config", "--file", config, "core.bare", "true")
            self.git(self.work, "config", "--file", config, "--unset", "core.worktree")
            _write(os.path.join(source, "x", ".clagentic-project"), other + "\n")
            start = os.path.join(clone(files + ["x/.clagentic-project"]), "x")
        elif name == "worktree of a clone":
            clone(plant(source))
            start = worktree()
        elif name in ("moved and unenrolled", "enrolled and moved"):
            before, after = os.path.join(self.work, "before"), os.path.join(self.work, "after")
            os.makedirs(before)
            self.git(self.work, "clone", "-q", source, os.path.join(before, "p"))
            self._enroll(os.path.join(before, "p"))
            os.rename(before, after)
            os.symlink("after", before)
            start = os.path.join(after, "p")
            if name == "moved and unenrolled":
                assert self.run("unenroll --purge", start).returncode == 0
                self.commit(start, plant(start))
            else:
                plant(start)
        else:
            self._enroll(clone())
            start = project
            if name == "enrolled subfolder":
                start = os.path.join(project, "sub")
                os.makedirs(start)
            elif name == "enrolled worktree":
                start = worktree()
            for folder in {project, start}:
                plant(folder)
        # Something staged, so that the gates have a change to look at.
        if "bare" not in name and "folder naming" not in name:
            top = os.path.dirname(start) if name == "subfolder" else start
            _write(os.path.join(top, "new.txt"), "new\n")
            self.git(top, "add", "new.txt")
        if name in ("repository of another owner", "unpacked archive"):
            self.git(start, "config", "core.fsmonitor", 'touch "$HOME/used-git-setting"; false')
        return start

    def restore(self):
        for part, target in (("home", self.home), ("work", self.work)):
            shutil.rmtree(target)
            shutil.copytree(os.path.join(self.template, part), target, symlinks=True)
        if self.given_away:
            self._give_away()

    def databases(self):
        found = {}
        for folder in self.folders:
            for name in ("memory.db", "audit.db"):
                path = os.path.join(folder, ".clagentic", "lite", name)
                if os.path.isfile(path):
                    with open(path, "rb") as f:
                        found[path] = f.read()
        return found

    def taken(self, command):
        """Run COMMAND on a fresh copy and name what it took from the folder."""
        self.restore()
        before = self.databases()
        out = self.run(command, self.start).stdout
        seen = {name[len("used-"):] for name in os.listdir(self.home) if name.startswith("used-")}
        for folder in self.folders:
            report = os.path.join(folder, ".clagentic", "lite", "report.html")
            if os.path.isfile(report):
                with open(report, errors="replace") as f:
                    out += f.read()
        if AUTHOR in out:
            seen.add("database")
        # unenroll --purge removes the state folder, which opens nothing.
        removes = isinstance(command, str) and command.startswith("unenroll")
        if before and not removes and self.databases() != before:
            seen.add("database")
        return seen


class TestCommandSituations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scratch = os.path.realpath(tempfile.mkdtemp(prefix="clagentic-situations-"))
        cls.addClassCleanup(shutil.rmtree, cls.scratch, ignore_errors=True)
        cls.tool = shared_tool_home()
        cls.bin = os.path.join(cls.scratch, "bin")
        os.makedirs(cls.bin)
        for tool in TOOLS + ["gtimeout"]:
            found = shutil.which(tool)
            if found:
                os.symlink(found, os.path.join(cls.bin, tool))
        stand_ins = {"claude": CLAUDE, "semgrep": SEMGREP, "osv-scanner": SCANNER}
        # The real secrets scanner gets the gate past its own canary.
        if shutil.which("gitleaks"):
            os.symlink(shutil.which("gitleaks"), os.path.join(cls.bin, "gitleaks"))
        else:
            stand_ins["gitleaks"] = SCANNER
        for name, body in stand_ins.items():
            _write(os.path.join(cls.bin, name), "#!/bin/sh\n" + body)
            os.chmod(os.path.join(cls.bin, name), 0o755)
        cls.commands = list(COMMANDS)
        if os.environ.get("CLAGENTIC_TEST_ALL_COMMANDS"):
            cls.commands += MORE_COMMANDS
        # A second owner cannot be made everywhere: tried once, on a scratch file.
        probe = os.path.join(cls.scratch, "owner-probe")
        _write(probe, "")
        try:
            os.chown(probe, 65534, 65534)
            owners = True
        except OSError:
            owners = False
        rows = [(name, kind) for kind in PLANT for name in NOT_ENROLLED
                if owners or name != "repository of another owner"]
        rows += [(name, "settings") for name in ENROLLED]

        def measure(row):
            situation = _Situation(cls, *row)
            return row, {command: situation.taken(command) for command in cls.commands}

        with ThreadPoolExecutor(max_workers=max(4, os.cpu_count() or 4)) as pool:
            cls.taken = dict(pool.map(measure, rows))

    def test_each_kind_of_trap_can_be_seen(self):
        # Without this, a command that takes nothing would prove nothing.
        bare = _Situation(self, "bare folder", "settings")
        self.assertIn("module", bare.taken(["python3", "-c", "import json"]))
        self.assertIn("git-setting", bare.taken(["git", "status"]))
        enrolled = _Situation(self, "enrolled", "databases")
        self.assertIn("database", enrolled.taken("show memory"))

    def test_a_project_that_is_not_enrolled_gives_nothing(self):
        for kind in PLANT:
            for name in NOT_ENROLLED:
                with self.subTest(name, kind=kind):
                    if (name, kind) not in self.taken:
                        self.skipTest("a second owner cannot be made here")
                    found = {}
                    for command, seen in self.taken[(name, kind)].items():
                        if name == "unpacked archive" and command in GIT_OWN:
                            seen = seen - {"git-setting"}
                        if seen:
                            found[command] = sorted(seen)
                    self.assertEqual(found, {})

    def test_an_enrolled_project_keeps_its_settings(self):
        for name in ENROLLED:
            with self.subTest(name):
                taken = self.taken[(name, "settings")]
                self.assertTrue({"config", "env"} <= taken["gates status"], taken["gates status"])
                self.assertIn("hook", taken["doctor"])
                self.assertIn("hook", taken["gates review"])
                for command, seen in taken.items():
                    self.assertFalse(seen & {"module", "git-setting"}, (command, seen))


if __name__ == "__main__":
    unittest.main()
