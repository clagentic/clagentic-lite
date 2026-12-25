"""
Regression tests for lr-caebc5: cmd_bleed change-scoping.

cmd_bleed (scripts/gates.sh) used to run `git ls-files` against the whole
repo on EVERY invocation -- every tracked file, every run, with no relation
to what changed. Its sibling gates already scope to the change under
review: cmd_secrets uses `git diff --cached --name-only` (staged) or a
branch-history scan; cmd_sast resolves a merge-base baseline; the merge-gate
uses a staged/branch diff for its own bootstrap-exemption detection. Bleed
was the outlier -- a one-line change anywhere re-scanned the entire
codebase.

The fix scopes cmd_bleed to: staged diff first, then a branch diff against
the default branch, then full tree. Full tree stays reachable (a fresh
repo, no usable baseline, an explicit --full-scan, or a pattern-file
change) but is no longer the default path.

NOT the same fallback cmd_secrets uses (BOBBIE, lr-caebc5 follow-up):
cmd_secrets' feature-branch fallback scans local branch HISTORY within a
merge-base..HEAD commit RANGE, not a diffed file set. UPDATED (lr-51112e):
cmd_secrets now DOES resolve a remote ref -- it calls the same
_gate_resolve_fresh_default_branch_ref helper cmd_bleed uses below, then
takes git merge-base against the verified-fresh tip to scope its
--log-opts range. The distinction from cmd_bleed's own branch-diff step is
the CONSUMER (a commit-range history scan vs. a diffed file set), not
remote-ref usage: this file's branch-diff step resolves
origin/<default-branch> and diffs a FILE SET against it -- the same shape
as cmd_sast's --baseline-commit/merge-base mechanism, including that
mechanism's freshness precondition: a bare `git rev-parse --verify` proves
only that a local tracking ref exists, not that it is current, so the
branch-diff step delegates to the same provably-current fetch+ls-remote
check cmd_sast (and now cmd_secrets) uses
(_gate_resolve_fresh_default_branch_ref, scripts/gates.sh) rather than
trusting presence alone. See TestBleedBranchDiffFreshness below for the
regression coverage on a stale/unverifiable baseline, and
scripts/test_secrets_branch_scope.py for cmd_secrets' own equivalent
coverage.

These tests exercise the file-set resolution directly by pointing a bleed
pattern at a marker string, planting it in both a staged (in-scope) file and
an untouched (out-of-scope) tracked file, and asserting which one the gate
actually catches.

Run with: python3 -m unittest scripts.test_bleed_scope -v
"""
import os
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import textwrap
import unittest

TOOL_HOME = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
REAL_SCRIPTS_DIR = os.path.join(TOOL_HOME, "scripts")

_GIT_ENV = {
    "GIT_AUTHOR_NAME": "test", "GIT_AUTHOR_EMAIL": "test@example.com",
    "GIT_COMMITTER_NAME": "test", "GIT_COMMITTER_EMAIL": "test@example.com",
}

_MARKER = "INTERNAL-BLEED-MARKER-4f1c9e"


def _run_cmd_bleed(project_root, extra_args=None, extra_env=None, bin_dir=None):
    env = os.environ.copy()
    env["CLAGENTIC_PROJECT_ROOT"] = project_root
    if bin_dir:
        env["PATH"] = bin_dir + os.pathsep + env["PATH"]
    if extra_env:
        env.update(extra_env)
    gates_sh = os.path.join(REAL_SCRIPTS_DIR, "gates.sh")
    cmd = ["sh", gates_sh, "bleed"] + (extra_args or [])
    return subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=project_root)


def _write_pattern_file(project_root):
    clagentic_dir = os.path.join(project_root, ".clagentic")
    os.makedirs(clagentic_dir, exist_ok=True)
    with open(os.path.join(clagentic_dir, "bleed-patterns"), "w") as f:
        f.write(_MARKER + "\n")


class TestBleedScopedToChangedFiles(unittest.TestCase):
    """A branch diff (no staged changes) should scan only files the branch
    actually touched -- an untouched tracked file containing the marker must
    NOT block, only the branch-changed file should.
    """

    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix="clagentic-test-bleed-")
        origin = os.path.join(self._tmp, "origin.git")
        subprocess.run(["git", "init", "-q", "--bare", origin], check=True)

        self._work = os.path.join(self._tmp, "work")
        subprocess.run(["git", "clone", "-q", origin, self._work], check=True)
        env = {**os.environ, **_GIT_ENV}

        # Untouched file, present on main, never modified by the feature
        # branch -- carries the marker from before this feature existed.
        # A full-tree scan would have caught this; a scoped scan must not.
        untouched = os.path.join(self._work, "legacy.txt")
        with open(untouched, "w") as f:
            f.write(_MARKER + "\n")
        subprocess.run(["git", "add", "legacy.txt"], check=True, cwd=self._work, env=env)
        subprocess.run(["git", "commit", "-q", "-m", "initial (pre-existing bleed)"],
                        check=True, cwd=self._work, env=env)
        subprocess.run(["git", "push", "-q", "origin", "HEAD:main"], check=True, cwd=self._work, env=env)

        subprocess.run(["git", "checkout", "-q", "-b", "feature"], check=True, cwd=self._work, env=env)
        clean = os.path.join(self._work, "new_feature.txt")
        with open(clean, "w") as f:
            f.write("nothing sensitive here\n")
        subprocess.run(["git", "add", "new_feature.txt"], check=True, cwd=self._work, env=env)
        subprocess.run(["git", "commit", "-q", "-m", "feature commit, no bleed"],
                        check=True, cwd=self._work, env=env)

        _write_pattern_file(self._work)

    def tearDown(self):
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_branch_diff_scope_does_not_flag_pre_existing_untouched_file(self):
        result = _run_cmd_bleed(self._work, extra_env={"CLAGENTIC_DEFAULT_BRANCH": "main"})
        self.assertEqual(result.returncode, 0,
                         f"scoped scan must not block on a pre-existing bleed hit outside the "
                         f"branch diff\nstdout={result.stdout}\nstderr={result.stderr}")
        self.assertIn("branch diff", result.stderr)

    def test_branch_diff_scope_still_catches_a_hit_in_the_actual_diff(self):
        # Add a bleed hit INSIDE the branch's own diff -- this must still
        # block; scoping narrows what's scanned, never what's caught within
        # that scope.
        env = {**os.environ, **_GIT_ENV}
        dirty = os.path.join(self._work, "new_feature.txt")
        with open(dirty, "a") as f:
            f.write(_MARKER + "\n")
        subprocess.run(["git", "add", "new_feature.txt"], check=True, cwd=self._work, env=env)
        subprocess.run(["git", "commit", "-q", "-m", "introduces a real bleed hit"],
                        check=True, cwd=self._work, env=env)

        result = _run_cmd_bleed(self._work, extra_env={"CLAGENTIC_DEFAULT_BRANCH": "main"})
        self.assertEqual(result.returncode, 1,
                         f"a bleed hit inside the branch's own diff must still block\n"
                         f"stdout={result.stdout}\nstderr={result.stderr}")
        self.assertIn("new_feature.txt", result.stderr)

    def test_full_scan_flag_catches_the_pre_existing_hit(self):
        result = _run_cmd_bleed(self._work, extra_args=["--full-scan"],
                                extra_env={"CLAGENTIC_DEFAULT_BRANCH": "main"})
        self.assertEqual(result.returncode, 1,
                         f"--full-scan must still reach the pre-existing untouched hit\n"
                         f"stdout={result.stdout}\nstderr={result.stderr}")
        self.assertIn("legacy.txt", result.stderr)


class TestBleedStagedScope(unittest.TestCase):
    """A staged diff takes priority over a branch diff, matching cmd_secrets."""

    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix="clagentic-test-bleed-staged-")
        origin = os.path.join(self._tmp, "origin.git")
        subprocess.run(["git", "init", "-q", "--bare", origin], check=True)
        self._work = os.path.join(self._tmp, "work")
        subprocess.run(["git", "clone", "-q", origin, self._work], check=True)
        env = {**os.environ, **_GIT_ENV}

        readme = os.path.join(self._work, "README")
        with open(readme, "w") as f:
            f.write("hello\n")
        subprocess.run(["git", "add", "README"], check=True, cwd=self._work, env=env)
        subprocess.run(["git", "commit", "-q", "-m", "initial"], check=True, cwd=self._work, env=env)
        _write_pattern_file(self._work)
        subprocess.run(["git", "add", ".clagentic/bleed-patterns"], check=True, cwd=self._work, env=env)
        subprocess.run(["git", "commit", "-q", "-m", "add bleed patterns"], check=True, cwd=self._work, env=env)
        subprocess.run(["git", "push", "-q", "origin", "HEAD:main"], check=True, cwd=self._work, env=env)
        subprocess.run(["git", "checkout", "-q", "-b", "feature"], check=True, cwd=self._work, env=env)

        # A tracked-but-not-staged file with the marker, committed to the
        # branch (so it IS part of the branch diff -- proving staged-scope
        # priority requires it to be reachable by the branch-diff fallback,
        # so we only test the case where it is genuinely NOT staged right
        # now while a real staged change exists alongside it).
        other = os.path.join(self._work, "other.txt")
        with open(other, "w") as f:
            f.write(_MARKER + "\n")
        subprocess.run(["git", "add", "other.txt"], check=True, cwd=self._work, env=env)
        subprocess.run(["git", "commit", "-q", "-m", "branch commit with marker, not staged now"],
                        check=True, cwd=self._work, env=env)

    def tearDown(self):
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_staged_file_with_marker_blocks_scoped_to_staged_diff_only(self):
        staged = os.path.join(self._work, "staged.txt")
        with open(staged, "w") as f:
            f.write("clean content, no marker\n")
        subprocess.run(["git", "add", "staged.txt"], check=True, cwd=self._work,
                        env={**os.environ, **_GIT_ENV})

        # Nothing staged carries the marker -- other.txt (which does) is
        # committed, not staged. Staged-diff scope must win over the branch
        # diff (which WOULD catch other.txt), matching cmd_secrets'
        # priority order: staged first, branch diff only when staged is
        # empty.
        result = _run_cmd_bleed(self._work, extra_env={"CLAGENTIC_DEFAULT_BRANCH": "main"})
        self.assertEqual(result.returncode, 0,
                         f"staged-diff scope must not reach other.txt (committed, not staged) "
                         f"even though it carries the marker\nstdout={result.stdout}\nstderr={result.stderr}")
        self.assertIn("staged diff", result.stderr)

    def test_no_staged_changes_falls_back_to_branch_diff_and_catches_it(self):
        # Nothing staged now -- falls back to branch diff, which DOES
        # include other.txt (committed on the feature branch).
        result = _run_cmd_bleed(self._work, extra_env={"CLAGENTIC_DEFAULT_BRANCH": "main"})
        self.assertEqual(result.returncode, 1,
                         f"with nothing staged, branch-diff scope must catch a marker committed "
                         f"on the branch\nstdout={result.stdout}\nstderr={result.stderr}")
        self.assertIn("other.txt", result.stderr)
        self.assertIn("branch diff", result.stderr)


class TestBleedPatternFileChangeForcesFullScan(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix="clagentic-test-bleed-patchange-")
        origin = os.path.join(self._tmp, "origin.git")
        subprocess.run(["git", "init", "-q", "--bare", origin], check=True)
        self._work = os.path.join(self._tmp, "work")
        subprocess.run(["git", "clone", "-q", origin, self._work], check=True)
        env = {**os.environ, **_GIT_ENV}

        legacy = os.path.join(self._work, "legacy.txt")
        with open(legacy, "w") as f:
            f.write(_MARKER + "\n")
        subprocess.run(["git", "add", "legacy.txt"], check=True, cwd=self._work, env=env)
        subprocess.run(["git", "commit", "-q", "-m", "initial"], check=True, cwd=self._work, env=env)
        subprocess.run(["git", "push", "-q", "origin", "HEAD:main"], check=True, cwd=self._work, env=env)
        subprocess.run(["git", "checkout", "-q", "-b", "feature"], check=True, cwd=self._work, env=env)

    def tearDown(self):
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_staged_pattern_file_change_forces_full_scan(self):
        _write_pattern_file(self._work)
        env = {**os.environ, **_GIT_ENV}
        subprocess.run(["git", "add", ".clagentic/bleed-patterns"], check=True, cwd=self._work, env=env)

        result = _run_cmd_bleed(self._work, extra_env={"CLAGENTIC_DEFAULT_BRANCH": "main"})
        self.assertEqual(result.returncode, 1,
                         f"a staged pattern-file change must force a full scan and catch the "
                         f"pre-existing hit\nstdout={result.stdout}\nstderr={result.stderr}")
        self.assertIn("legacy.txt", result.stderr)
        self.assertIn("pattern file changed", result.stderr)


class TestBleedBranchDiffFreshness(unittest.TestCase):
    """BOBBIE (lr-caebc5 follow-up to lr-06b87e, bobbie.bleed.3): the
    branch-diff scope's origin/<default-branch> resolution used to be
    gated only on a bare `git rev-parse --verify` -- present-but-stale is a
    successful-looking wrong resolution, not a failure, so it slips past
    every fallback keyed on "did the command error." A stale/unfetched
    origin ref must NOT silently narrow the scan: it must fall back to a
    full-tree scan instead, exactly like cmd_sast's analogous freshness
    precondition (test_sast_baseline_scope.py's
    TestFailClosedFreshness.test_stale_local_ref_falls_back_and_still_blocks,
    which this test mirrors).
    """

    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix="clagentic-test-bleed-fresh-")
        self._bin = os.path.join(self._tmp, "bin")
        origin = os.path.join(self._tmp, "origin.git")
        subprocess.run(["git", "init", "-q", "--bare", origin], check=True)
        self._work = os.path.join(self._tmp, "work")
        subprocess.run(["git", "clone", "-q", origin, self._work], check=True)
        env = {**os.environ, **_GIT_ENV}

        # Pre-existing hit on main, BEFORE the feature branch existed -- a
        # correctly-scoped branch diff must not reach it; a scan that
        # silently narrows past a stale/unverifiable baseline must not
        # reach it either -- it must instead widen to full-tree, which DOES
        # reach it (that's the assertion this test makes).
        legacy = os.path.join(self._work, "legacy.txt")
        with open(legacy, "w") as f:
            f.write(_MARKER + "\n")
        subprocess.run(["git", "add", "legacy.txt"], check=True, cwd=self._work, env=env)
        subprocess.run(["git", "commit", "-q", "-m", "initial (pre-existing bleed)"],
                        check=True, cwd=self._work, env=env)
        subprocess.run(["git", "push", "-q", "origin", "HEAD:main"], check=True, cwd=self._work, env=env)

        subprocess.run(["git", "checkout", "-q", "-b", "feature"], check=True, cwd=self._work, env=env)
        clean = os.path.join(self._work, "new_feature.txt")
        with open(clean, "w") as f:
            f.write("nothing sensitive here\n")
        subprocess.run(["git", "add", "new_feature.txt"], check=True, cwd=self._work, env=env)
        subprocess.run(["git", "commit", "-q", "-m", "feature commit, no bleed"],
                        check=True, cwd=self._work, env=env)

        _write_pattern_file(self._work)

    def tearDown(self):
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _write_git_shim_disagreeing_ls_remote(self, fake_sha):
        """`git` shim on self._bin that forwards every subcommand to the
        real git EXCEPT `ls-remote`, which it answers with a fixed, WRONG
        sha -- standing in for the remote having moved (force-push/rewrite)
        between this run's `git fetch` and its `git ls-remote` freshness
        check, or a mirror/cache serving stale data despite the fetch
        itself exiting 0. Same shim shape as
        test_sast_baseline_scope.py's _write_git_shim_disagreeing_ls_remote
        -- cmd_bleed and cmd_sast share the same freshness-check helper, so
        the same simulation isolates the same branch in both gates.
        """
        real_git = shutil.which("git")
        os.makedirs(self._bin, exist_ok=True)
        path = os.path.join(self._bin, "git")
        with open(path, "w") as f:
            f.write(textwrap.dedent(f"""\
                #!/bin/sh
                # cmd_bleed invokes `git -C <repo> ls-remote ...` -- match
                # ls-remote anywhere in argv, not just as $1, since the -C
                # flag/path pair precede it.
                for _arg in "$@"; do
                  if [ "$_arg" = "ls-remote" ]; then
                    echo "{fake_sha}	refs/heads/main"
                    exit 0
                  fi
                done
                exec {real_git} "$@"
            """))
        os.chmod(path, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)

    def test_stale_unverifiable_baseline_falls_back_to_full_tree_not_narrowed_scan(self):
        # The fetch succeeds and origin/main resolves to SOME commit, but
        # the independent ls-remote freshness check disagrees with it -- the
        # exact "successful-looking wrong resolution" bobbie.bleed.3 flagged.
        # A scoped-but-narrowed scan would silently miss legacy.txt (outside
        # the branch diff); the fix must widen to full-tree instead, which
        # catches it.
        fake_sha = "1234567890abcdef1234567890abcdef12345678"
        self._write_git_shim_disagreeing_ls_remote(fake_sha)

        result = _run_cmd_bleed(
            self._work,
            extra_env={"CLAGENTIC_DEFAULT_BRANCH": "main"},
            bin_dir=self._bin,
        )
        self.assertEqual(result.returncode, 1,
                         f"a stale/unverifiable branch baseline must fall back to full-tree and "
                         f"still catch the pre-existing hit, never silently narrow past it\n"
                         f"stdout={result.stdout}\nstderr={result.stderr}")
        self.assertIn("legacy.txt", result.stderr)
        self.assertIn("full-tree scan", result.stderr)
        self.assertIn("not provably current", result.stderr)
        self.assertNotIn("branch diff", result.stderr)


# Names git would quote, or a shell would take apart, if a listing were not
# read with -z and line by line.
_ODD_NAMES = (
    "it's.txt", 'a"quote.txt', " leading.txt", "trailing.txt ", "a\ttab.txt",
    "a\\backslash.txt", "caf\u00e9.txt", "-hyphen.txt", "star*.txt",
    "what?.txt", "br[1].txt",
)
_ACCENT = "caf\u00e9.txt"
_BOTH = (("bleed", ()), ("ship", ()))
# ship takes no --full-scan.
_ONLY = {"full scan, deleted in the work tree": (("bleed", ("--full-scan",)),)}


def _git(work, *args):
    return subprocess.run(["git", "-C", work] + list(args), check=True, capture_output=True,
                          text=True, env={**os.environ, **_GIT_ENV}).stdout.strip()


def _put(work, name, text="clean\n"):
    with open(os.path.join(work, name), "w") as f:
        f.write(text)


def _stage(work, name, text="clean\n"):
    _put(work, name, text)
    _git(work, "--literal-pathspecs", "add", "--", name)


def _commit(work, *names):
    for name in names:
        _stage(work, name, "clean\n")
    _git(work, "commit", "-q", "-m", "c")


# Each row builds one state; `word` is the text of the plain file a_plain.
def _only_deletion(work, word):
    _put(work, "a_plain", word)
    _git(work, "add", "a_plain")
    _git(work, "commit", "-q", "-m", "plain")
    _git(work, "rm", "-q", "gone")


def _last_is_deletion(work, word):
    _commit(work, "z_gone")
    _stage(work, "a_plain", word)
    _git(work, "rm", "-q", "z_gone")


def _last_is_dangling_link(work, word):
    _stage(work, "a_plain", word)
    os.symlink("nowhere", os.path.join(work, "z_link"))
    _git(work, "add", "z_link")


def _submodule_entry(work, word):
    if _MARKER in word:
        _stage(work, "a_plain", word)
    _git(work, "update-index", "--add", "--cacheinfo",
         "160000,%s,sub" % _git(work, "rev-parse", "HEAD"))


def _line_break_name(work, word):
    _stage(work, "two\nlines.txt", word)


def _accented_name_alone(work, word):
    _stage(work, _ACCENT, word)


def _staged_but_gone(work, word):
    _stage(work, "a_plain", word)
    os.remove(os.path.join(work, "a_plain"))


def _committed_on_the_branch(work, word):
    _git(work, "checkout", "-q", "-b", "feature")
    _stage(work, "a_plain", word)
    _git(work, "commit", "-q", "-m", "branch")


def _no_git(work, word):
    _put(work, "a_plain", word)
    shutil.rmtree(os.path.join(work, ".git"))


def _pattern_file_staged_and_file_gone(work, word):
    _git(work, "add", "--", ".clagentic/bleed-patterns")
    _staged_but_gone(work, word)


def _pattern_file_staged_and_worktree_deletion(work, word):
    _git(work, "add", "--", ".clagentic/bleed-patterns")
    os.remove(os.path.join(work, "gone"))


def _worktree_deletion(work, word):
    os.remove(os.path.join(work, "gone"))


def _inside_another_repository(outer_staged):
    def setup(work, word):
        inner = os.path.join(work, "inner")
        _write_pattern_file(inner)
        _put(inner, "a_plain", word)
        if outer_staged:
            _stage(work, "zz_outer")
        return inner  # the project folder of this row
    return setup


def _listing_fails(pattern):
    def setup(work, word):
        # Only the call shape of the gate fails; the other callers of ls-files go on.
        if "HEAD" in pattern:
            _git(work, "checkout", "-q", "-b", "feature")
            _commit(work, "a_plain")
        elif pattern == '"diff --cached "*':
            _stage(work, "a_plain", word)
        bin_dir = os.path.join(os.path.dirname(work), "bin")
        os.makedirs(bin_dir)
        _put(bin_dir, "git", '#!/bin/sh\ncase "$3 $4 $5" in %s) exit 128 ;; esac\nexec %s "$@"\n' % (pattern, shutil.which("git")))
        os.chmod(os.path.join(bin_dir, "git"), stat.S_IRWXU)
    return setup


# (label, setup, word in a_plain?, exit code, audit outcome, text on stderr)
_STATES = [
    (label + (" with word" if word else ""), setup, word, int(word), "block" if word else "pass",
     "a_plain" if word else "")
    for label, setup in (("last is a deletion", _last_is_deletion),
                         ("last is a dangling link", _last_is_dangling_link),
                         ("submodule entry", _submodule_entry))
    for word in (False, True)
] + [
    ("only a deletion", _only_deletion, False, 0, "pass", "only deletions are staged"),
    ("only a deletion with word", _only_deletion, True, 0, "pass", "only deletions are staged"),
    ("word committed on the branch", _committed_on_the_branch, True, 1, "block", "a_plain"),
    ("folder without git", _no_git, True, 1, "block", "not a git repository"),
    ("cannot tell if anything is staged", _listing_fails('"diff --cached --quiet"'), False, 1, "block",
     "cannot list"),
    ("line break in a name", _line_break_name, False, 1, "block", "line break"),
    ("line break in a name with word", _line_break_name, True, 1, "block", "line break"),
    ("accented name alone", _accented_name_alone, False, 0, "pass", ""),
    ("staged but gone", _staged_but_gone, False, 1, "block", "a_plain"),
    ("pattern file staged, staged file gone", _pattern_file_staged_and_file_gone, True, 1, "block",
     os.sep + "a_plain"),
    ("pattern file staged, deleted in the work tree", _pattern_file_staged_and_worktree_deletion, False,
     1, "block", os.sep + "gone"),
    ("full scan, deleted in the work tree", _worktree_deletion, False, 0, "pass", ""),
    ("folder inside another repository", _inside_another_repository(False), True, 1, "block",
     "not a git repository"),
    ("folder inside another repository with a staged file", _inside_another_repository(True), True, 1,
     "block", "not a git repository"),
    ("staged list fails", _listing_fails('"diff --cached "*'), False, 1, "block", "cannot list"),
    ("branch list fails", _listing_fails('"diff "*...HEAD*'), False, 1, "block", "cannot list"),
    ("full list fails", _listing_fails('"ls-files "*'), False, 1, "block", "cannot list"),
]


class TestBleedReadsEveryListedFile(unittest.TestCase):
    """The gate says clean only when it has read every listed file."""

    def _repo(self, commit=True):
        tmp = tempfile.mkdtemp(prefix="clagentic-test-bleed-names-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        origin, work, home = (os.path.join(tmp, n) for n in ("origin.git", "work", "home"))
        os.makedirs(home)
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", origin], check=True)
        subprocess.run(["git", "clone", "-q", origin, work], check=True, capture_output=True)
        _write_pattern_file(work)
        if commit:
            _git(work, "symbolic-ref", "HEAD", "refs/heads/main")
            _commit(work, "gone")
            _git(work, "push", "-q", "origin", "main")
        return work, home

    def _gate(self, work, home, mode, *args):
        env = {"HOME": home, "CLAGENTIC_DEFAULT_BRANCH": "main", "CLAGENTIC_GATES": "bleed"}
        bin_dir = os.path.join(os.path.dirname(work), "bin")
        if mode == "ship":
            env["PATH"] = os.environ["PATH"]
            if os.path.isdir(bin_dir):
                env["PATH"] = bin_dir + os.pathsep + env["PATH"]
            result = subprocess.run(["sh", os.path.join(REAL_SCRIPTS_DIR, "gates.sh"), "ship"],
                                    capture_output=True, text=True, cwd=work,
                                    env={**os.environ, **env, "CLAGENTIC_PROJECT_ROOT": work})
        else:
            result = _run_cmd_bleed(work, list(args), env,
                                    bin_dir if os.path.isdir(bin_dir) else None)
        db = sqlite3.connect(os.path.join(work, ".clagentic", "lite", "audit.db"))
        try:
            row = db.execute("SELECT outcome, details FROM gate_runs WHERE gate='bleed' "
                             "ORDER BY id DESC LIMIT 1").fetchone()
        except sqlite3.OperationalError:
            row = None
        finally:
            db.close()
        result.row_text = row[1] if row else ""
        return result, row and row[0]

    def test_odd_names(self):
        for word, code, outcome in ((_MARKER + "\n", 1, "block"), ("clean\n", 0, "pass")):
            work, home = self._repo()
            for name in _ODD_NAMES + ("zz_plain",):
                _stage(work, name, "clean\n" if name == "zz_plain" else word)
            for scope, mode, args in (("staged", "bleed", ()), ("ship", "ship", ()),
                                      ("branch", "bleed", ()), ("full", "bleed", ("--full-scan",))):
                if scope == "branch":
                    _git(work, "checkout", "-q", "-b", "feature")
                    _git(work, "commit", "-q", "-m", "names")
                with self.subTest(scope=scope, outcome=outcome):
                    result, row = self._gate(work, home, mode, *args)
                    seen = (result.returncode, row)
                    self.assertEqual(seen, (code, outcome), result.stdout + result.stderr)
                    if code:
                        unnamed = [n for n in _ODD_NAMES
                                   if os.path.join(work, n) + "\n" not in result.stderr]
                        self.assertEqual(unnamed, [], result.stderr)

    def test_states(self):
        for label, setup, word, code, outcome, says in _STATES:
            for mode, args in _ONLY.get(label, _BOTH):
                with self.subTest(label, mode=mode):
                    work, home = self._repo()
                    project = setup(work, _MARKER + "\n" if word else "clean\n") or work
                    result, row = self._gate(project, home, mode, *args)
                    self.assertEqual((result.returncode, row), (code, outcome),
                                     result.stdout + result.stderr)
                    self.assertIn(says, result.stderr + result.row_text)

    def test_ignore_line_is_the_real_name(self):
        work, home = self._repo()
        _stage(work, _ACCENT, _MARKER + "\n")
        _stage(work, "zz_plain")
        for line, code in ((_ACCENT, 0), ('"caf\\303\\251.txt"', 1)):
            with self.subTest(line=line):
                _put(work, ".clagentic-bleed-ignore", line + "\n")
                result, _ = self._gate(work, home, "bleed")
                self.assertEqual(result.returncode, code, result.stdout + result.stderr)

    def test_nothing_to_list_is_not_an_error(self):
        for commit in (False, True):
            with self.subTest(commit=commit):
                work, home = self._repo(commit)
                result, row = self._gate(work, home, "bleed")
                self.assertEqual((result.returncode, row), (0, "pass"), result.stdout + result.stderr)


_GATES = ("bleed", "secrets", "deps", "sast", "review", "adversarial", "merge-gate")
_OLD_LINE = "secrets,deps,sast,review,adversarial,merge-gate"
# bleed runs for real; the gates that need a scanner or a model are stand-ins.
# DURING is what somebody else does while the gates run.
_SHIP = """. "$0"; ds_load_env
cmd_secrets() { :; }; cmd_deps() { :; }; cmd_sast() { :; }
cmd_review() { :; }; cmd_adversarial() { :; }; cmd_merge_gate() { eval "${DURING:-}"; }
cmd_ship
"""
_SHIPPED = object()  # keep the line of the settings file init writes

def _then_stage(*git_args):
    def setup(work):
        if git_args:
            _git(work, *git_args)
        else:
            _stage(work, "zz_clean")
    return setup


def _on_default_branch(work):
    _git(work, "checkout", "-q", "main")
    _stage(work, "zz_clean")


def _staged_question_fails(work):
    _listing_fails('"diff --cached --quiet"')(work, "")


_REFUSED = ("commit it or unstage it",)
_MOVED = ("HEAD or the branch changed",)

# (label, where the list is set, list, blocked word committed?, exit code,
#  gates left out, texts in the output[, what differs around the run])
_LISTS = [
    ("fresh settings, blocked word", "global", _SHIPPED, True, 1, (), ("BLOCKED at internal-bleed",)),
    ("old shipped line", "global", _OLD_LINE, False, 0, (), ("bleed now runs too", "all blocking gates passed")),
    ("old shipped line, blocked word", "global", _OLD_LINE, True, 1, (), ("BLOCKED at internal-bleed",)),
    ("old shipped line in the project", "project", _OLD_LINE, False, 0, (), ("bleed now runs too",)),
    ("spaces only", "global", "secrets deps sast", False, 1, None,
     ("'secrets deps sast'", "'secrets,deps,sast'")),
    ("capital letter", "global", "Secrets", False, 1, None, ("'Secrets'", "'secrets'")),
    ("capital letter in the project", "project", "Secrets", False, 1, None,
     (".clagentic/config: 'Secrets'", "'secrets'")),
    ("project settings not loaded", "latched", "Secrets", False, 1, None, ("lite/config: 'Secrets'",)),
    ("unknown word", "env", "nosuch", False, 1, None, ("'nosuch'",)),
    ("only a comma", "env", ",", False, 1, None, ("','",)),
    ("one good, one unknown", "env", "secrets,nosuch", False, 1, None, ("'nosuch'",)),
    # bytes that are no UTF-8 (surrogate-escaped), under a UTF-8 locale
    ("a byte that is not UTF-8", "env", "secrets,sast\udcff", False, 1, None, ("is not a gate",)),
    ("a Latin-1 no-break space", "env", "secrets,sast\udca0", False, 1, None, ("is not a gate",)),
    ("space after a comma", "env", "secrets, deps, sast", False, 0,
     ("bleed", "review", "adversarial", "merge-gate"), ()),
    ("a chosen list", "global", "secrets,review", False, 0,
     ("bleed", "deps", "sast", "adversarial", "merge-gate"), ()),
    ("a chosen list in the project", "project", "secrets,review", False, 0,
     ("bleed", "deps", "sast", "adversarial", "merge-gate"), ()),
    ("no setting", "env", None, False, 0, (), ("all blocking gates passed",)),
    ("empty setting", "env", "", False, 0, (), ("all blocking gates passed",)),
    ("staged file over a committed word", "env", None, True, 1, (), _REFUSED,
     {"before": _then_stage(), "early": True}),
    ("staged deletion over a committed word", "env", None, True, 1, (), _REFUSED,
     {"before": _then_stage("rm", "-q", "gone"), "early": True}),
    ("staged rename over a committed word", "env", None, True, 1, (), _REFUSED,
     {"before": _then_stage("mv", "gone", "moved"), "early": True}),
    ("git cannot tell what is staged", "env", None, False, 1, (), ("git cannot tell",),
     {"before": _staged_question_fails, "early": True}),
    ("edits not staged, nothing changed meanwhile", "env", None, False, 0, (), ("all blocking gates passed",),
     {"before": lambda work: _put(work, "gone", "edited\n")}),
    ("staged on the default branch", "env", None, False, 0, (), ("not pushing",),
     {"before": _on_default_branch, "pushed": False}),
    ("commit made while a gate runs", "env", None, False, 1, (), _MOVED,
     {"during": "git commit -q --allow-empty -m meanwhile"}),
    ("branch switched while a gate runs", "env", None, False, 1, (), _MOVED,
     {"during": "git checkout -q -b other"}),
    ("same commit on another branch, then a later gate row", "env", None, False, 1, (), _MOVED,
     {"during": "git checkout -q -b other && cmd_log_run merge-gate pass x"}),
    ("default branch at the start, feature branch at the end", "env", None, False, 0, (), ("not pushing",),
     {"before": _on_default_branch, "during": "git checkout -q feature && cmd_log_run merge-gate pass x",
      "pushed": False}),
    ("the branch from the start is pushed and named", "env", None, False, 0, (), (),
     {"during": "cmd_log_run merge-gate pass x", "row": "pushed feature"}),
    ("file staged while a gate runs", "env", None, False, 0, (), ("all blocking gates passed",),
     {"during": "echo late > late && git add late"}),
]


class TestShipGateList(unittest.TestCase):
    """ship runs every gate unless a person chose otherwise, and says so."""

    def test_lists(self):
        with open(os.path.join(TOOL_HOME, "share", "config.example")) as f:
            example = f.read()
        for label, where, value, word, code, left, says, *extra in _LISTS:
            around = extra[0] if extra else {}
            with self.subTest(label):
                work, home = TestBleedReadsEveryListedFile._repo(self)
                if not word and value != "secrets,review":
                    os.remove(os.path.join(work, ".clagentic", "bleed-patterns"))
                _git(work, "checkout", "-q", "-b", "feature")
                _stage(work, "a_plain", _MARKER + "\n" if word else "clean\n")
                _git(work, "commit", "-q", "-m", "feature")
                around.get("before", lambda work: None)(work)
                env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAGENTIC_", "GIT_"))}
                env.update(_GIT_ENV, HOME=home, CLAGENTIC_PROJECT_ROOT=work, CLAGENTIC_REPO_HOST="none",
                           CLAGENTIC_GATES_SOURCE_ONLY="1", CLAGENTIC_GATES_DELIBERATE_SOURCE="1")
                env["DURING"] = around.get("during", "")
                env["PATH"] = os.path.join(os.path.dirname(work), "bin") + os.pathsep + env["PATH"]
                settings = os.path.join(home, ".config", "clagentic", "lite", "config")
                os.makedirs(os.path.dirname(settings))
                text = example
                if value is not _SHIPPED:
                    text = ""
                    if where == "env" and value is not None:
                        env["CLAGENTIC_GATES"] = value
                        if not value.isascii():
                            have = subprocess.run(["locale", "-a"], capture_output=True, text=True).stdout.lower()
                            if "c.utf8" not in have.replace("-", ""):
                                self.skipTest("no C.UTF-8 locale")
                            env["LC_ALL"] = "C.UTF-8"
                    elif value is not None:
                        line = "CLAGENTIC_GATES='%s'\n" % value
                        if where != "project":
                            text = line
                        if where == "latched":  # as the command leaves a project that is not enrolled
                            env["CLAGENTIC_REPO_ENV_LOADED"] = "1"
                            _put(os.path.join(work, ".clagentic"), "config", line)
                        if where == "project":
                            settings = os.path.join(work, ".clagentic", "config")
                            text = line
                with open(settings, "w") as f:
                    f.write(text)
                gates_sh = os.path.join(REAL_SCRIPTS_DIR, "gates.sh")
                r = subprocess.run(["sh", "-c", _SHIP, gates_sh], cwd=work, env=env, capture_output=True,
                                   text=True, errors="surrogateescape", timeout=120, stdin=subprocess.DEVNULL)
                out = r.stdout + r.stderr
                self.assertEqual(r.returncode, code, out)
                for part in says:
                    self.assertIn(part, out)
                with open(settings) as f:
                    self.assertEqual(f.read(), text)
                self.assertEqual(out.count("bleed now runs too"), int(value == _OLD_LINE), out)
                pushed = _git(work, "ls-remote", "origin", "refs/heads/feature", "refs/heads/other")
                self.assertEqual(bool(pushed), around.get("pushed", code == 0), out)
                db = sqlite3.connect(os.path.join(work, ".clagentic", "lite", "audit.db"))
                db.text_factory = lambda b: b.decode("utf-8", "surrogateescape")
                rows = db.execute("SELECT outcome, details FROM gate_runs WHERE gate='ship'").fetchall()
                db.close()
                if around:
                    self.assertEqual(rows[-1][0], "block" if code else "pass", out)
                if "row" in around:
                    self.assertIn(around["row"], rows[-1][1])
                    self.assertTrue(pushed.endswith("\trefs/heads/feature"), pushed)
                if around.get("early"):
                    self.assertNotIn("[gates/bleed]", out)
                skipped = tuple(g for g in _GATES if "skip %s (not in CLAGENTIC_GATES)" % g in out)
                if left is None:
                    self.assertEqual([o for o, _ in rows], ["block"], out)
                    self.assertIn(" ".join(_GATES), out)
                    self.assertNotIn("skip ", out)
                    self.assertNotIn("[gates/bleed]", out)
                    continue
                self.assertEqual(skipped, left, out)
                if left:
                    names = "left out by CLAGENTIC_GATES: " + " ".join(left)
                    self.assertIn(names, out)
                    self.assertNotIn("all blocking gates passed", out)
                    self.assertIn(names, rows[-1][1])


if __name__ == "__main__":
    unittest.main()
