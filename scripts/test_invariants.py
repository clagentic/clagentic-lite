"""
Home for sweeping tests that discover invocation sites by grepping tracked
files (git ls-files-driven, per AGENTS.md's "Sweeping-test discovery
convention"), rather than hardcoding a site list -- the discipline
test_freshness_helper_sweep.py, test_llm_client_consumer_sweep.py, and
test_numeric_guard_sweep.py already established for their own single
invariant. This file is the general home for CLASS-LEVEL invariant sweeps
(see AGENTS.md "Invariants") that are not naturally scoped to one of those
existing single-purpose files.

THIS PASS covers INV-1a and INV-4 (class-4 foundry fix, the last of a
four-PR class-level sequence): every external-process invocation in
scripts/gates.sh that was previously untimed (gitleaks x3, osv-scanner x3,
semgrep x2, git push -- the former gh pr view/gh pr create sites moved to
scripts/host-adapter.sh under lr-2b07a8's host-adapter contract, swept
separately below, still via the same run_bounded wrapper) now runs through
the run_bounded wrapper, and $DS_TIMEOUT_CMD (scripts/platform.sh) can
never resolve to a silent-unbounded no-op.

ALSO COVERS INV-5 (lr-37282a/lr-8a28e0, extended same-PR by a PEACHES
fold-in, PR #144 review comment 5207862165): every reviewer-capable
`invoke_*` carrier in scripts/llm-client.sh either consults ds_llm_role_is_
bash_unrestricted (platform.sh) to decide its own tool-restriction flags,
or is a KNOWN-exempt carrier (invoke_generic: no CLI-specific flag surface
at all; invoke_step: the dispatcher, not a carrier) -- AND walk_chain's own
per-call unrestricted-CLI warning is driven by that SAME predicate, never a
hardcoded per-role literal comparison (the shape that let "auditor" fall
silently out of warning coverage the moment it moved onto the restricted
side, since the restriction propagated via the shared predicate but the
warning's own hardcoded `ROLE_L == "reviewer"` guard did not). Discovery is
by `git ls-files`-driven regex over the tracked llm-client.sh content, not
a hardcoded function-name/role-name list -- a third `invoke_*` carrier, or
a future role moved onto the restricted side, trips this sweep the day it
happens, the same "per-CLI fix without the sweep is the instance-fixing
pattern" property INV-1b/INV-4 already establish for their own classes.

Run with: python3 -m unittest scripts.test_invariants -v
"""
import os
import re
import subprocess
import unittest

TOOL_HOME = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
GATES_SH = os.path.join(TOOL_HOME, "scripts", "gates.sh")
PLATFORM_SH = os.path.join(TOOL_HOME, "scripts", "platform.sh")
LLM_CLIENT_SH = os.path.join(TOOL_HOME, "scripts", "llm-client.sh")
HOST_ADAPTER_SH = os.path.join(TOOL_HOME, "scripts", "host-adapter.sh")

# ---------------------------------------------------------------------- #
# INV-4: every external-process invocation carries an explicit wall-clock
# bound.
# ---------------------------------------------------------------------- #

# Binaries this invariant covers -- the exact class-4 foundry enumeration
# (gitleaks, osv-scanner, semgrep, gh, git push, claude, codex). `git fetch`/
# `git ls-remote` are deliberately NOT in this list: those two are already
# timed directly via $DS_TIMEOUT_CMD inside
# _gate_resolve_fresh_default_branch_ref (predating this task, see that
# function's own docstring) -- a genuinely different, already-covered site,
# not an omission from this sweep's scope. `gh` invocations now live in
# scripts/host-adapter.sh (lr-2b07a8), not gates.sh -- this same regex is
# reused by the host-adapter-scoped sweep below.
#
# INVOCATION SHAPE, not bare substring presence: the binary name must
# appear as the FIRST TOKEN of a statement -- immediately after `if `,
# `&&`, `||`, `;`, a pipe, a `(`, or at the very start of the (stripped)
# line -- optionally preceded by `run_bounded "$VAR" -- ` or
# `$DS_TIMEOUT_CMD "$VAR" `. A bare substring match (the binary name
# appearing inside an echo/cmd_log_run message string, a `.gitleaks.toml`
# path, or prose) is NOT an invocation and must not be flagged -- that
# distinction is exactly what turned the first version of this sweep into
# 29 false positives against gates.sh's own log/audit message text.
_STMT_START = r'(?:^|(?<=if )|(?<=;\s)|(?<=&&\s)|(?<=\|\|\s)|(?<=\(\s))'
_BOUND_PREFIX_OPT = r'(?:(?:run_bounded\s+"?\$\w+"?\s+--\s+)|(?:\$DS_TIMEOUT_CMD\s+"?\$\w+"?\s+))?'
_INVOCATION_RE = re.compile(
    _STMT_START
    + r'\s*'
    + _BOUND_PREFIX_OPT
    + r'(gitleaks|osv-scanner|semgrep|gh|_git\s+push)\b'
)


def _iter_gates_sh_lines():
    with open(GATES_SH, encoding="utf-8") as f:
        return f.readlines()


def _iter_host_adapter_sh_lines():
    with open(HOST_ADAPTER_SH, encoding="utf-8") as f:
        return f.readlines()


# A `case` arm label of the exact shape `gh) ...` (scripts/host-adapter.sh's
# adapter-id dispatch, e.g. `gh) _host_adapter_gh_open_change_request ...`)
# matches _INVOCATION_RE's statement-start + word-boundary shape but is not
# an invocation at all -- `gh` here is a case PATTERN, not a command. This
# shape does not occur in gates.sh (no per-host case dispatch there), which
# is why the original sweep never needed this exclusion.
_CASE_ARM_LABEL_RE = re.compile(r'^\s*(?:gitleaks|osv-scanner|semgrep|gh)\)\s')


def _find_unbound_external_invocations(lines):
    """Sweep primitive: every live (non-comment) line in gates.sh whose
    STATEMENT-START token is one of the INV-4-covered binaries (a real
    invocation, not a substring appearing inside a log message, comment, or
    case-arm label), that is not itself a capability probe, and has no
    run_bounded/$DS_TIMEOUT_CMD prefix captured as part of the same match.
    Returns a list of (line_no, line_text) violations."""
    violations = []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith('#'):
            continue
        if _CASE_ARM_LABEL_RE.match(stripped):
            continue
        m = _INVOCATION_RE.search(stripped)
        if not m:
            continue
        # The captured binary-name group's own start offset tells us
        # whether the optional bound-prefix group actually matched
        # immediately before it -- if the prefix consumed text, the
        # binary's start index is later than the statement-start anchor.
        # Simpler and equally reliable: re-check whether a bound prefix
        # immediately precedes the matched binary within THIS match's span.
        prefix_text = stripped[m.start():m.start(1)]
        if 'run_bounded' in prefix_text or '$DS_TIMEOUT_CMD' in prefix_text:
            continue
        if '--help' in line or '--version' in line:
            continue
        violations.append((i + 1, line.rstrip('\n')))
    return violations


class TestEveryExternalInvocationInGatesShIsBounded(unittest.TestCase):
    """INV-4: no line invoking gitleaks/osv-scanner/semgrep/gh/git-push in
    scripts/gates.sh may lack a run_bounded/$DS_TIMEOUT_CMD prefix. Sweeps
    the real, current gates.sh -- not a snapshot of today's known sites --
    so a future contributor adding an eleventh unbounded invocation trips
    this test immediately. (`gh pr view`/`gh pr create` moved to
    scripts/host-adapter.sh under lr-2b07a8 -- swept separately by
    TestEveryExternalInvocationInHostAdapterShIsBounded below, since that
    file, not gates.sh, is where those two sites now live.)"""

    def setUp(self):
        self.lines = _iter_gates_sh_lines()

    def test_run_bounded_helper_exists(self):
        self.assertTrue(
            any(re.match(r'^run_bounded\s*\(\)\s*\{', ln) for ln in self.lines),
            "run_bounded() not found in gates.sh -- INV-4's single entry "
            "point for external-process bounds is missing",
        )

    def test_sweep_discovers_at_least_the_known_bound_sites(self):
        """Sanity check on discovery itself: if this ever finds zero
        binary invocations, the regex is broken (e.g. gitleaks/osv-scanner/
        semgrep were all renamed or removed) and the violation sweep below
        would vacuously pass with zero coverage."""
        found = 0
        for line in self.lines:
            stripped = line.strip()
            if stripped.startswith('#'):
                continue
            if _INVOCATION_RE.search(stripped) and '--help' not in line and '--version' not in line:
                found += 1
        self.assertGreaterEqual(
            found, 9,
            f"expected at least 9 real invocation sites in gates.sh "
            f"(gitleaks x3, osv-scanner x3, semgrep x2, git push, plus the "
            f"legacy osv-scanner fallback); found {found}",
        )

    def test_no_unbound_external_invocation_in_gates_sh(self):
        violations = _find_unbound_external_invocations(self.lines)
        self.assertEqual(
            violations, [],
            f"found {len(violations)} external-process invocation(s) in "
            f"gates.sh with no run_bounded/$DS_TIMEOUT_CMD prefix -- this "
            f"reintroduces the unbounded-external-call class (INV-4):\n" +
            "\n".join(f"  gates.sh:{ln}: {txt}" for ln, txt in violations),
        )


class TestEveryExternalInvocationInHostAdapterShIsBounded(unittest.TestCase):
    """INV-4, extended to scripts/host-adapter.sh (lr-2b07a8): the `gh pr
    view`/`gh pr create`/`gh pr comment` sites that used to live in
    gates.sh now live here, still behind run_bounded -- this sweep proves
    the move didn't quietly drop the bound."""

    def setUp(self):
        self.lines = _iter_host_adapter_sh_lines()

    def test_sweep_discovers_at_least_the_known_bound_sites(self):
        found = 0
        for line in self.lines:
            stripped = line.strip()
            if stripped.startswith('#'):
                continue
            if _CASE_ARM_LABEL_RE.match(stripped):
                continue
            if _INVOCATION_RE.search(stripped) and '--help' not in line and '--version' not in line:
                found += 1
        self.assertGreaterEqual(
            found, 1,
            f"expected at least 1 real gh invocation site in "
            f"host-adapter.sh (the single repo-root-bound helper every call "
            f"goes through); found {found}",
        )

    def test_no_unbound_external_invocation_in_host_adapter_sh(self):
        violations = _find_unbound_external_invocations(self.lines)
        self.assertEqual(
            violations, [],
            f"found {len(violations)} external-process invocation(s) in "
            f"host-adapter.sh with no run_bounded/$DS_TIMEOUT_CMD prefix -- "
            f"this reintroduces the unbounded-external-call class (INV-4):\n" +
            "\n".join(f"  host-adapter.sh:{ln}: {txt}" for ln, txt in violations),
        )


class TestSweepCatchesAnUnboundSiblingInvocation(unittest.TestCase):
    """Proves the sweep actually catches what it claims to, using a
    synthetic sibling call site written in the exact unbound shape every
    real site had before this task's fix."""

    _UNBOUND_FIXTURE = (
        'cmd_fixture() {\n'
        '  if gitleaks protect --staged --redact --no-banner; then\n'
        '    cmd_log_run secrets pass ""\n'
        '  fi\n'
        '}\n'
    )

    _BOUND_VIA_RUN_BOUNDED_FIXTURE = (
        'cmd_fixture() {\n'
        '  if run_bounded "$_TIMEOUT" -- gitleaks protect --staged --redact --no-banner; then\n'
        '    cmd_log_run secrets pass ""\n'
        '  fi\n'
        '}\n'
    )

    _BOUND_VIA_DS_TIMEOUT_CMD_FIXTURE = (
        'cmd_fixture() {\n'
        '  if $DS_TIMEOUT_CMD "$_TIMEOUT" gh pr view "$BRANCH" >/dev/null 2>&1; then\n'
        '    echo "PR already open"\n'
        '  fi\n'
        '}\n'
    )

    _PROBE_ONLY_FIXTURE = (
        'cmd_fixture() {\n'
        '  if gitleaks git --help >/dev/null 2>&1; then\n'
        '    echo "modern gitleaks"\n'
        '  fi\n'
        '}\n'
    )

    def test_flags_the_unbound_sibling(self):
        lines = self._UNBOUND_FIXTURE.splitlines(keepends=True)
        violations = _find_unbound_external_invocations(lines)
        self.assertTrue(
            any('gitleaks protect' in txt for _, txt in violations),
            f"sweep failed to flag an unbound gitleaks invocation. "
            f"violations={violations!r}",
        )

    def test_does_not_flag_a_run_bounded_call(self):
        lines = self._BOUND_VIA_RUN_BOUNDED_FIXTURE.splitlines(keepends=True)
        violations = _find_unbound_external_invocations(lines)
        self.assertEqual(violations, [], f"violations={violations!r}")

    def test_does_not_flag_a_direct_ds_timeout_cmd_call(self):
        lines = self._BOUND_VIA_DS_TIMEOUT_CMD_FIXTURE.splitlines(keepends=True)
        violations = _find_unbound_external_invocations(lines)
        self.assertEqual(violations, [], f"violations={violations!r}")

    def test_does_not_flag_a_capability_probe(self):
        """Negative control: a --help/--version capability probe (which
        every real gitleaks/osv-scanner/semgrep site in gates.sh also
        performs before the real scan) must not be flagged -- it never
        touches untrusted input or the network for an unbounded duration
        the way the real invocation does."""
        lines = self._PROBE_ONLY_FIXTURE.splitlines(keepends=True)
        violations = _find_unbound_external_invocations(lines)
        self.assertEqual(violations, [], f"violations={violations!r}")


# ---------------------------------------------------------------------- #
# INV-1a: $DS_TIMEOUT_CMD can never resolve to a silent-unbounded no-op.
# ---------------------------------------------------------------------- #

class TestTimeoutBinaryNeverResolvesToASilentNoOp(unittest.TestCase):
    """INV-1a: platform.sh must not define a DS_TIMEOUT_CMD fallback that
    discards its duration argument and runs the wrapped command unbounded.
    Sweeps the real, current platform.sh source."""

    def setUp(self):
        with open(PLATFORM_SH, encoding="utf-8") as f:
            self.lines = f.readlines()

    def test_no_op_stub_pattern_is_absent_from_live_code(self):
        """The exact shape the pre-fix stub took: a one-line function body
        that shifts off the duration argument and execs the rest with no
        timeout binary in between. `shift; "$@"` (or `shift ; "$@"`, any
        whitespace) on a LIVE (non-comment) line is the discriminating
        fossil -- a fail-closed replacement never contains this pattern in
        its own executable code, because it never reaches an unbounded
        exec at all. Comments are excluded deliberately: platform.sh's own
        docstring for ds_timeout_missing quotes this exact old pattern as
        prose, documenting what it replaced -- that quotation is not a
        live occurrence of the defect."""
        no_op_pattern = re.compile(r'shift\s*;\s*"\$@"')
        live_hits = [
            (i + 1, ln.rstrip('\n'))
            for i, ln in enumerate(self.lines)
            if not ln.strip().startswith('#') and no_op_pattern.search(ln)
        ]
        self.assertEqual(
            live_hits, [],
            f"platform.sh contains a live `shift; \"$@\"`-shaped no-op "
            f"timeout stub -- this is the exact silently-unbounded "
            f"fallback INV-1a forbids. DS_TIMEOUT_CMD must fail closed "
            f"instead. hits={live_hits!r}",
        )

    def test_fail_closed_fallback_function_exists(self):
        self.assertIn(
            "ds_timeout_missing", "".join(self.lines),
            "platform.sh's DS_TIMEOUT_CMD fallback (ds_timeout_missing) is "
            "missing -- INV-1a requires a NAMED fail-closed fallback, not "
            "an unbounded stub",
        )

    def test_fallback_returns_nonzero_without_executing_the_wrapped_command(self):
        """Extracts ds_timeout_missing's body via brace counting and
        asserts it does not contain an unguarded `"$@"` exec anywhere --
        the function must refuse to run the command, not merely print a
        warning before running it anyway (which would still be silently
        unbounded, just with extra noise)."""
        lines = self.lines
        start = None
        for i, line in enumerate(lines):
            if re.match(r'^ds_timeout_missing\s*\(\)\s*\{', line):
                start = i
                break
        self.assertIsNotNone(start, "could not locate ds_timeout_missing() in platform.sh")
        depth = 0
        end = None
        for i in range(start, len(lines)):
            depth += lines[i].count('{') - lines[i].count('}')
            if depth == 0 and i > start:
                end = i
                break
        self.assertIsNotNone(end, "could not find closing brace for ds_timeout_missing()")
        body = "".join(lines[start:end + 1])
        self.assertNotIn(
            '"$@"', body,
            "ds_timeout_missing's body invokes \"$@\" -- it must refuse to "
            "run the wrapped command entirely, not execute it after "
            "printing a warning",
        )
        self.assertIn(
            "return 99", body,
            "ds_timeout_missing must return a distinct, greppable exit "
            "status (99) rather than exiting 0 or falling through",
        )

    def test_ds_timeout_cmd_resolves_to_the_fail_closed_fallback_when_no_binary_present(self):
        """End-to-end: source platform.sh in a subshell with PATH stripped
        of any directory containing `timeout`/`gtimeout`, and assert
        DS_TIMEOUT_CMD resolves to ds_timeout_missing (never to a bare
        pass-through) and that invoking it refuses to run a marker command."""
        script = (
            'PATH="/nonexistent-empty-path-for-test"\n'
            f'. "{PLATFORM_SH}"\n'
            'echo "DS_TIMEOUT_CMD=$DS_TIMEOUT_CMD"\n'
            '$DS_TIMEOUT_CMD 5 touch /tmp/clagentic-test-invariants-should-not-exist-$$\n'
            'echo "EXIT=$?"\n'
        )
        result = subprocess.run(
            ["sh", "-c", script],
            capture_output=True, text=True,
        )
        self.assertIn(
            "DS_TIMEOUT_CMD=ds_timeout_missing", result.stdout,
            f"DS_TIMEOUT_CMD did not resolve to ds_timeout_missing with no "
            f"timeout binary on PATH. stdout={result.stdout!r} "
            f"stderr={result.stderr!r}",
        )
        self.assertIn(
            "EXIT=99", result.stdout,
            f"invoking $DS_TIMEOUT_CMD with no real timeout binary present "
            f"did not return the distinct fail-closed exit status (99). "
            f"stdout={result.stdout!r} stderr={result.stderr!r}",
        )


class TestSweepCatchesTheOldNoOpStubShape(unittest.TestCase):
    """Proves the INV-1a source sweep actually catches the old defect
    shape, not merely that today's platform.sh happens to pass."""

    _OLD_STUB_FIXTURE = (
        'if command -v timeout >/dev/null 2>&1; then\n'
        '  DS_TIMEOUT_CMD="timeout"\n'
        'elif command -v gtimeout >/dev/null 2>&1; then\n'
        '  DS_TIMEOUT_CMD="gtimeout"\n'
        'else\n'
        '  ds_no_timeout() { shift; "$@"; }\n'
        '  DS_TIMEOUT_CMD="ds_no_timeout"\n'
        'fi\n'
        'export DS_TIMEOUT_CMD\n'
    )

    def test_old_stub_shape_is_detected_by_the_pattern_the_real_sweep_uses(self):
        no_op_pattern = re.compile(r'shift\s*;\s*"\$@"')
        self.assertIsNotNone(
            no_op_pattern.search(self._OLD_STUB_FIXTURE),
            "the sweep's own no-op detection pattern failed to match the "
            "exact pre-fix stub shape -- not a valid regression guard",
        )


# ---------------------------------------------------------------------- #
# lr-49df97 fold-in (BOBBIE finding 3): a timeout-like variable's numeric
# guard must reject ZERO, not merely non-numeric/empty input.
# ---------------------------------------------------------------------- #
#
# THE HOLE: `case "$VAR" in ''|*[!0-9]*) VAR=<default> ;; esac` -- the idiom
# every timeout variable in gates.sh/llm-client.sh used before this fix --
# rejects empty and non-digit input but ADMITS the literal string "0"
# unchanged (it contains no non-digit character). A timeout variable that
# survives this guard as 0 then reaches `$DS_TIMEOUT_CMD 0 cmd...`, and GNU
# coreutils' documented behavior for `timeout 0 cmd` is to DISABLE the
# timeout and run cmd unbounded -- silently reopening the exact class INV-1a
# exists to close, through a config value that LOOKS validated. Fixed via
# ds_positive_int_or_default (platform.sh), used at every timeout-like call
# site in gates.sh and llm-client.sh's llm_timeout_for.
#
# SCOPE: only variables whose NAME contains "TIMEOUT" -- CLAGENTIC_LLM_
# TIMEOUT_MAX_SEC's own MAX has a DELIBERATE, DOCUMENTED "0 = no cap"
# sentinel (llm_timeout_for's own "Cap at max when max is set and positive"
# comment) and is correctly excluded by name (its shell variable is `MAX`,
# not `*TIMEOUT*`) rather than by an ad hoc allowlist.
_BARE_NUMERIC_GUARD_ON_TIMEOUT_RE = re.compile(
    r"case\s+\"?\$\{?(\w*TIMEOUT\w*)\}?\"?\s+in\s+''\|\*\[!0-9\]\*\)"
)


def _iter_llm_client_sh_lines():
    llm_client_sh = os.path.join(TOOL_HOME, "scripts", "llm-client.sh")
    with open(llm_client_sh, encoding="utf-8") as f:
        return f.readlines()


def _find_bare_zero_admitting_timeout_guards(lines):
    """Sweep primitive: every live (non-comment) line using the bare
    `case "$VAR" in ''|*[!0-9]*)` idiom where VAR's name contains TIMEOUT --
    this idiom admits "0" unchanged, which is the exact hole this sweep
    exists to catch. A hardened site uses ds_positive_int_or_default
    instead and never matches this pattern at all."""
    violations = []
    for i, line in enumerate(lines):
        if line.strip().startswith('#'):
            continue
        m = _BARE_NUMERIC_GUARD_ON_TIMEOUT_RE.search(line)
        if m:
            violations.append((i + 1, m.group(1), line.rstrip('\n')))
    return violations


class TestNoTimeoutVariableUsesTheZeroAdmittingBareGuard(unittest.TestCase):
    """No TIMEOUT-named variable in gates.sh or llm-client.sh may use the
    bare `''|*[!0-9]*` case guard -- every one must route through
    ds_positive_int_or_default (platform.sh), which rejects zero as well as
    non-numeric/empty input. Sweeps the real, current source files, not a
    hardcoded site list."""

    def test_gates_sh_has_no_bare_zero_admitting_timeout_guard(self):
        lines = _iter_gates_sh_lines()
        violations = _find_bare_zero_admitting_timeout_guards(lines)
        self.assertEqual(
            violations, [],
            f"found {len(violations)} TIMEOUT variable(s) in gates.sh still "
            f"using the bare ''|*[!0-9]* guard, which admits \"0\" unchanged "
            f"and silently disables $DS_TIMEOUT_CMD's bound -- route through "
            f"ds_positive_int_or_default (platform.sh) instead:\n" +
            "\n".join(f"  gates.sh:{ln}: var={var!r}: {txt}" for ln, var, txt in violations),
        )

    def test_llm_client_sh_has_no_bare_zero_admitting_timeout_guard(self):
        lines = _iter_llm_client_sh_lines()
        violations = _find_bare_zero_admitting_timeout_guards(lines)
        self.assertEqual(
            violations, [],
            f"found {len(violations)} TIMEOUT variable(s) in llm-client.sh "
            f"still using the bare ''|*[!0-9]* guard:\n" +
            "\n".join(f"  llm-client.sh:{ln}: var={var!r}: {txt}" for ln, var, txt in violations),
        )

    def test_ds_positive_int_or_default_exists_in_platform_sh(self):
        with open(PLATFORM_SH, encoding="utf-8") as f:
            content = f.read()
        self.assertIn(
            "ds_positive_int_or_default", content,
            "platform.sh must define ds_positive_int_or_default -- the "
            "shared zero-rejecting normalizer this sweep requires every "
            "TIMEOUT-named variable to use",
        )

    def test_sweep_discovers_at_least_the_known_timeout_sites(self):
        """Sanity check on discovery: gates.sh has at least 7 distinct
        TIMEOUT-named call sites (run_bounded x2, secrets, deps, bleed-fetch,
        sast-fetch, sast, review-fetch, ship) that were converted by this
        fix -- if the sweep finds none of the OLD guard shape (expected,
        post-fix) it must still be able to discover the NEW call shape so a
        future regression to the old idiom is not silently invisible."""
        lines = _iter_gates_sh_lines()
        ds_positive_calls = sum(
            1 for ln in lines
            if ("ds_positive_int_or_default" in ln or "ds_positive_int_or_warn" in ln)
            and not ln.strip().startswith('#')
        )
        self.assertGreaterEqual(
            ds_positive_calls, 7,
            f"expected at least 7 ds_positive_int_or_default call sites in "
            f"gates.sh (run_bounded x2, secrets, deps, bleed-fetch, "
            f"sast-fetch, sast, review-fetch, ship); found {ds_positive_calls} "
            f"-- did a call site regress to the bare case-guard idiom?",
        )


class TestSweepCatchesTheBareZeroAdmittingGuardShape(unittest.TestCase):
    """Proves the sweep actually catches what it claims to, using a
    synthetic sibling call site written in the exact bare, zero-admitting
    guard shape every real TIMEOUT site had before this fix."""

    _VULNERABLE_FIXTURE = (
        'cmd_fixture() {\n'
        '  _FIXTURE_TIMEOUT="${CLAGENTIC_FIXTURE_TIMEOUT_SEC:-30}"\n'
        '  case "$_FIXTURE_TIMEOUT" in \'\'|*[!0-9]*) _FIXTURE_TIMEOUT=30 ;; esac\n'
        '}\n'
    )

    _HARDENED_FIXTURE = (
        'cmd_fixture() {\n'
        '  _FIXTURE_TIMEOUT="${CLAGENTIC_FIXTURE_TIMEOUT_SEC:-30}"\n'
        '  _FIXTURE_TIMEOUT=$(ds_positive_int_or_default "$_FIXTURE_TIMEOUT" 30)\n'
        '}\n'
    )

    def test_flags_the_vulnerable_sibling(self):
        lines = self._VULNERABLE_FIXTURE.splitlines(keepends=True)
        violations = _find_bare_zero_admitting_timeout_guards(lines)
        self.assertTrue(
            any(var == "_FIXTURE_TIMEOUT" for _, var, _ in violations),
            f"sweep failed to flag a bare zero-admitting TIMEOUT guard. "
            f"violations={violations!r}",
        )

    def test_does_not_flag_the_hardened_call(self):
        lines = self._HARDENED_FIXTURE.splitlines(keepends=True)
        violations = _find_bare_zero_admitting_timeout_guards(lines)
        self.assertEqual(violations, [], f"violations={violations!r}")


class TestDsPositiveIntOrDefaultRejectsZero(unittest.TestCase):
    """End-to-end: source platform.sh in a real subshell and call
    ds_positive_int_or_default directly, proving it falls back to DEFAULT
    on "0" (the exact input the old bare guard let through unchanged), not
    just that the source sweep above finds no bare guards left."""

    def _run(self, value, default):
        script = (
            f'. "{PLATFORM_SH}"\n'
            f'ds_positive_int_or_default "{value}" "{default}"\n'
        )
        result = subprocess.run(
            ["sh", "-c", script],
            capture_output=True, text=True,
        )
        return result.stdout, result.returncode

    def test_zero_falls_back_to_default(self):
        out, rc = self._run("0", "120")
        self.assertEqual(rc, 0)
        self.assertEqual(out, "120", f"stdout={out!r}")

    def test_empty_falls_back_to_default(self):
        out, rc = self._run("", "120")
        self.assertEqual(rc, 0)
        self.assertEqual(out, "120", f"stdout={out!r}")

    def test_non_numeric_falls_back_to_default(self):
        out, rc = self._run("abc", "120")
        self.assertEqual(rc, 0)
        self.assertEqual(out, "120", f"stdout={out!r}")

    def test_valid_positive_integer_passes_through_unchanged(self):
        out, rc = self._run("45", "120")
        self.assertEqual(rc, 0)
        self.assertEqual(out, "45", f"stdout={out!r}")

    def test_negative_number_falls_back_to_default(self):
        """Not reachable via the bare-guard sweep (a leading '-' is itself a
        non-digit character the old guard already rejected), but
        ds_positive_int_or_default's own contract is "positive integer or
        default" -- assert the boundary explicitly rather than leaving it
        implied."""
        out, rc = self._run("-5", "120")
        self.assertEqual(rc, 0)
        self.assertEqual(out, "120", f"stdout={out!r}")


# ---------------------------------------------------------------------- #
# INV-5: every reviewer-capable invoke_* carrier consults the SAME
# Bash-restriction predicate; no carrier silently omits the check.
# ---------------------------------------------------------------------- #

# Discovers `invoke_<name>() {` function definitions at statement start in
# the tracked llm-client.sh source -- not a hardcoded list of "invoke_claude,
# invoke_codex", so a fourth carrier (e.g. invoke_gemini) is picked up the
# day someone adds it, per the class-level bar this task sets.
_INVOKE_FUNC_DEF_RE = re.compile(r'^invoke_(\w+)\(\)\s*\{')

# A carrier is considered to "apply the restriction mechanism" if its own
# function body (from its def line to the matching top-level closing brace)
# calls ds_llm_role_is_bash_unrestricted -- the single source of truth both
# invoke_claude and invoke_codex consult (platform.sh). Two KNOWN
# exemptions, each asserted explicitly below rather than silently excluded
# from the sweep:
#   generic -- invoke_generic (the invoke_<CLI> naming pattern) has no
#     CLI-specific flag surface to restrict at all: a bare `<cli> -p -`
#     pipe for an arbitrary third-party binary. Covered instead by
#     walk_chain's own per-call warning when a reviewer chain step
#     resolves to a CLI outside claude/codex.
#   step -- invoke_step (scripts/llm-client.sh) matches the same
#     `invoke_(\w+)()` discovery regex but is NOT a per-CLI carrier at
#     all -- it is the DISPATCHER that routes to invoke_claude/
#     invoke_codex/invoke_generic by CLI name (see its own case statement).
#     It has no role/tool-restriction decision of its own to make; its
#     callees are what this sweep actually verifies, one function down.
#   router -- invoke_router (lr-02f048) has no local Bash-capable subprocess
#     to restrict at all: it POSTs to clagentic-router's Anthropic Messages
#     API over HTTP and never spawns a CLI with any tool access, so there is
#     no --allowedTools/--disallowedTools-shaped flag surface for
#     ds_llm_role_is_bash_unrestricted to gate. Its own doc comment in
#     scripts/llm-client.sh instead enforces the equivalent property one
#     layer up, structurally: walk_chain only ever reaches invoke_router for
#     reviewer/auditor/gate (_llm_role_routable's fixed enumeration,
#     builder deliberately excluded), and none of those three roles ever
#     attaches a "tools" field to the request body invoke_router builds --
#     there is no Bash-availability toggle here to silently omit.
_KNOWN_UNRESTRICTABLE_CARRIERS = {"generic", "step", "router"}


def _iter_llm_client_sh_lines_raw():
    with open(LLM_CLIENT_SH, encoding="utf-8") as f:
        return f.readlines()


def _discover_invoke_carriers(lines):
    """Returns {carrier_name: function_body_text} for every invoke_* def
    found via git-ls-files-tracked source, brace-counted to its own closing
    line (mirrors test_invariants.py's own ds_timeout_missing brace-count
    technique above, reused rather than reimplemented)."""
    carriers = {}
    i = 0
    while i < len(lines):
        m = _INVOKE_FUNC_DEF_RE.match(lines[i])
        if not m:
            i += 1
            continue
        name = m.group(1)
        start = i
        depth = 0
        end = None
        for j in range(start, len(lines)):
            depth += lines[j].count('{') - lines[j].count('}')
            if depth == 0 and j > start:
                end = j
                break
        if end is None:
            i += 1
            continue
        carriers[name] = "".join(lines[start:end + 1])
        i = end + 1
    return carriers


class TestEveryInvokeCarrierConsultsTheSharedBashRestrictionPredicate(unittest.TestCase):
    """INV-5: every invoke_* carrier in scripts/llm-client.sh must either
    call ds_llm_role_is_bash_unrestricted (the single source of truth,
    platform.sh) to decide its own tool-restriction flags, or be in the
    explicitly-enumerated KNOWN-unrestrictable set (currently just
    invoke_generic) -- a fourth carrier added later that omits BOTH is a
    silent regression to the exact "per-CLI fix without the sweep" pattern
    this task's class-level bar forbids."""

    def setUp(self):
        self.lines = _iter_llm_client_sh_lines_raw()
        self.carriers = _discover_invoke_carriers(self.lines)

    def test_sweep_discovers_at_least_the_known_carriers(self):
        """Sanity check on discovery itself: if this ever finds fewer than
        the three known carriers, the regex is broken (e.g. invoke_claude
        was renamed) and the assertion below would vacuously pass with
        incomplete coverage."""
        self.assertGreaterEqual(
            len(self.carriers), 3,
            f"expected at least invoke_claude, invoke_codex, invoke_generic; "
            f"found carriers={sorted(self.carriers)!r}",
        )
        for expected in ("claude", "codex", "generic"):
            self.assertIn(
                expected, self.carriers,
                f"expected an invoke_{expected} carrier; found "
                f"carriers={sorted(self.carriers)!r}",
            )

    def test_every_carrier_either_restricts_or_is_a_known_exemption(self):
        violations = []
        for name, body in self.carriers.items():
            if name in _KNOWN_UNRESTRICTABLE_CARRIERS:
                continue
            if "ds_llm_role_is_bash_unrestricted" not in body:
                violations.append(name)
        self.assertEqual(
            violations, [],
            f"invoke_{{{','.join(violations)}}} defines a reviewer-capable "
            f"carrier that never consults ds_llm_role_is_bash_unrestricted "
            f"(platform.sh) -- this carrier can silently ship a Bash-"
            f"unrestricted reviewer/auditor call with no restriction "
            f"mechanism and no known-exemption entry. Either wire the "
            f"predicate in (mirroring invoke_claude/invoke_codex) or add "
            f"the carrier name to _KNOWN_UNRESTRICTABLE_CARRIERS above "
            f"with a comment explaining why it is genuinely exempt.",
        )

    def test_known_unrestrictable_carriers_are_actually_unrestrictable(self):
        """The flip side of the assertion above: a carrier listed as a
        KNOWN exemption must not have quietly grown a restriction call
        without this test's own allowlist being updated to match -- proves
        the exemption list is current, not stale."""
        for name in _KNOWN_UNRESTRICTABLE_CARRIERS:
            if name not in self.carriers:
                continue
            self.assertNotIn(
                "ds_llm_role_is_bash_unrestricted", self.carriers[name],
                f"invoke_{name} is listed as a KNOWN-unrestrictable "
                f"exemption but its body now calls "
                f"ds_llm_role_is_bash_unrestricted -- update "
                f"_KNOWN_UNRESTRICTABLE_CARRIERS (remove {name!r}) so this "
                f"sweep's positive-control assertion above actually covers "
                f"it going forward.",
            )


class TestSweepCatchesASiblingCarrierMissingTheRestrictionCall(unittest.TestCase):
    """Proves the sweep actually catches what it claims to, using a
    synthetic sibling invoke_* function written in the exact
    forgot-the-predicate shape a future third-CLI carrier could ship."""

    _MISSING_PREDICATE_FIXTURE = (
        'invoke_gemini() {\n'
        '  MODEL="$1"; PROMPT_FILE="$2"\n'
        '  gemini exec "$MODEL" < "$PROMPT_FILE"\n'
        '}\n'
    )

    _WIRED_PREDICATE_FIXTURE = (
        'invoke_gemini() {\n'
        '  MODEL="$1"; PROMPT_FILE="$2"; TOOL_ROLE="${3:-}"\n'
        '  FLAGS=""\n'
        '  if ! ds_llm_role_is_bash_unrestricted "$TOOL_ROLE"; then\n'
        '    FLAGS="--no-shell"\n'
        '  fi\n'
        '  gemini exec $FLAGS "$MODEL" < "$PROMPT_FILE"\n'
        '}\n'
    )

    def test_flags_a_carrier_missing_the_predicate_call(self):
        lines = self._MISSING_PREDICATE_FIXTURE.splitlines(keepends=True)
        carriers = _discover_invoke_carriers(lines)
        self.assertIn("gemini", carriers, f"carriers={carriers!r}")
        self.assertNotIn("ds_llm_role_is_bash_unrestricted", carriers["gemini"])

    def test_does_not_flag_a_carrier_with_the_predicate_wired_in(self):
        lines = self._WIRED_PREDICATE_FIXTURE.splitlines(keepends=True)
        carriers = _discover_invoke_carriers(lines)
        self.assertIn("gemini", carriers, f"carriers={carriers!r}")
        self.assertIn("ds_llm_role_is_bash_unrestricted", carriers["gemini"])


# ---------------------------------------------------------------------- #
# INV-5 (extended), PEACHES fold-in (PR #144 review, comment 5207862165):
# the unrestricted-Bash WARNING must be driven by the SAME predicate that
# decides the RESTRICTION, so a role moved onto the restricted side is
# covered by construction, not by remembering to also touch the warning's
# own gate condition.
# ---------------------------------------------------------------------- #
#
# THE DEFECT THIS CLOSES: walk_chain's tool-restriction predicate
# (ds_llm_role_is_bash_unrestricted) decided WHICH roles get restricted
# flags, but the loud stderr warning covering the case where a chain step
# resolves to a CLI/version the restriction cannot actually reach (a
# non-claude/non-current-codex CLI) was hardcoded to `ROLE_L == "reviewer"`
# only. When lr-8a28e0 moved "auditor" onto the restricted side, the
# restriction propagated (invoke_claude/invoke_codex both consult the
# predicate) but the WARNING did not -- an auditor chain step resolving to
# an old/unversioned codex ran with genuinely unrestricted Bash and NO
# diagnostic, the exact silent-unrestricted shape lr-8a28e0 exists to
# prevent. This is a control/disclosure PAIR (PEACHES's framing): a fix
# that updates one half without the other reopens the hole for any role
# not present when the pair was first wired.
#
# THE MECHANICAL CHECK: extract walk_chain's warning-condition block from
# the tracked llm-client.sh source (anchored on the distinguishing
# "UNRESTRICTABLE-CLI" marker comment this block carries) and assert its
# GUARDING condition invokes ds_llm_role_is_bash_unrestricted -- not a
# bare `[ "$ROLE_L" = "<literal-role-name>" ]` comparison, which is
# exactly the shape that silently stopped covering auditor. A per-role
# literal comparison anywhere in the guarding condition is the instance-
# fixing pattern this sweep exists to forbid recurring.
_WALK_CHAIN_WARNING_BLOCK_START_RE = re.compile(r'UNRESTRICTABLE-CLI, FAIL-SAFE-NOT-SILENT')
# A bare positional-parameter string-equality test against a role literal,
# e.g. `[ "$ROLE_L" = "reviewer" ]` or `[ "$ROLE_L" = "auditor" ]` -- the
# exact shape of the pre-fix hardcoded gate. Deliberately does NOT flag
# `[ "$CLI" != "claude" ]` (a CLI-name comparison, not a role-name one --
# unrelated to which roles the warning covers) or a `case "$ROLE_L" in
# reviewer|auditor)` construct (walk_chain's SEPARATE role-sanity-check
# block, a few lines below the warning block this sweep targets, which
# has its own distinct purpose -- flagging an unrecognized role literal --
# and is not part of this invariant).
_ROLE_LITERAL_EQUALITY_RE = re.compile(r'\$ROLE_L"?\s*=\s*"(?:reviewer|auditor|gate|builder|summarizer)"')


def _extract_walk_chain_warning_block(lines):
    """Returns the warning-condition block's text (from its distinguishing
    anchor comment through the closing `fi` of the outer `if` it opens),
    or None if the anchor is not found -- callers must treat None as a
    sweep-discovery failure, not a vacuous pass."""
    start = None
    for i, line in enumerate(lines):
        if _WALK_CHAIN_WARNING_BLOCK_START_RE.search(line):
            start = i
            break
    if start is None:
        return None
    # Find the first `if` after the anchor comment (the guarding
    # condition itself), then brace/fi-count to its matching close. This
    # block uses `if`/`fi`, not `{`/`}` -- POSIX sh conditional, not a
    # function body -- so the counting primitive differs from
    # _discover_invoke_carriers' brace count above.
    if_start = None
    for i in range(start, len(lines)):
        if re.match(r'^\s*if\s', lines[i]):
            if_start = i
            break
    if if_start is None:
        return None
    depth = 0
    end = None
    for i in range(if_start, len(lines)):
        # Count opens/closes of if/fi pairs (nested ifs inside this block
        # are expected -- the codex-vs-other-CLI branches are themselves
        # nested `if`s).
        depth += len(re.findall(r'(?:^|\s)if\s', lines[i]))
        depth -= len(re.findall(r'(?:^|\s)fi(?:\s|$)', lines[i]))
        if depth == 0 and i > if_start:
            end = i
            break
    if end is None:
        return None
    return "".join(lines[if_start:end + 1])


class TestUnrestrictedCliWarningIsDrivenByTheSharedPredicate(unittest.TestCase):
    """PEACHES fold-in (PR #144 review): walk_chain's unrestricted-Bash
    warning must consult ds_llm_role_is_bash_unrestricted, the SAME
    predicate that gates the restriction itself -- never a hardcoded
    per-role string literal, which is exactly the shape that silently
    stopped covering auditor when lr-8a28e0 moved it onto the restricted
    side without this file's warning gate being updated to match."""

    def setUp(self):
        self.lines = _iter_llm_client_sh_lines_raw()
        self.block = _extract_walk_chain_warning_block(self.lines)

    def test_sweep_finds_the_warning_block(self):
        """Sanity check on discovery itself: if the anchor comment is
        ever removed or reworded, this test fails loudly instead of the
        assertion below vacuously passing on an empty/None block."""
        self.assertIsNotNone(
            self.block,
            "could not locate walk_chain's unrestricted-CLI warning block "
            "via its UNRESTRICTABLE-CLI anchor comment in llm-client.sh -- "
            "either the anchor was renamed (update "
            "_WALK_CHAIN_WARNING_BLOCK_START_RE to match) or the warning "
            "block itself was removed (which would silently reopen this "
            "invariant)",
        )

    def test_warning_block_consults_the_shared_predicate(self):
        self.assertIn(
            "ds_llm_role_is_bash_unrestricted", self.block or "",
            "walk_chain's unrestricted-CLI warning block does not consult "
            "ds_llm_role_is_bash_unrestricted -- if it instead hardcodes "
            "which role(s) get this warning, a future role moved onto the "
            "restricted side (the way auditor was under lr-8a28e0) will "
            "silently lose warning coverage the same way auditor did "
            "before this fix (PEACHES, PR #144 review, comment 5207862165)",
        )

    def test_warning_block_has_no_hardcoded_role_literal_guard(self):
        hits = _ROLE_LITERAL_EQUALITY_RE.findall(self.block or "")
        self.assertEqual(
            hits, [],
            f"walk_chain's unrestricted-CLI warning block contains a "
            f"hardcoded role-literal equality guard ({hits!r}) -- this is "
            f"the exact shape (`[ \"$ROLE_L\" = \"reviewer\" ]`) that let "
            f"auditor silently fall out of warning coverage when it moved "
            f"onto the restricted side; the guard must be the shared "
            f"predicate, not a per-role literal comparison",
        )


class TestSweepCatchesAHardcodedRoleLiteralWarningGuard(unittest.TestCase):
    """Proves the sweep actually catches what it claims to, using a
    synthetic sibling warning block written in the exact hardcoded-
    single-role shape the real code had before this fold-in."""

    _HARDCODED_FIXTURE = (
        '  while IFS= read -r STEP; do\n'
        '    # UNRESTRICTABLE-CLI, FAIL-SAFE-NOT-SILENT (test fixture)\n'
        '    if [ "$ROLE_L" = "reviewer" ] && [ "$CLI" != "claude" ]; then\n'
        '      printf \'WARN\\n\' 1>&2\n'
        '    fi\n'
        '  done\n'
    )

    _PREDICATE_DRIVEN_FIXTURE = (
        '  while IFS= read -r STEP; do\n'
        '    # UNRESTRICTABLE-CLI, FAIL-SAFE-NOT-SILENT (test fixture)\n'
        '    if ! ds_llm_role_is_bash_unrestricted "$ROLE_L"; then\n'
        '      if [ "$CLI" != "claude" ]; then\n'
        '        printf \'WARN\\n\' 1>&2\n'
        '      fi\n'
        '    fi\n'
        '  done\n'
    )

    def test_flags_the_hardcoded_role_literal_guard(self):
        lines = self._HARDCODED_FIXTURE.splitlines(keepends=True)
        block = _extract_walk_chain_warning_block(lines)
        self.assertIsNotNone(block, "sweep failed to locate the fixture's warning block at all")
        hits = _ROLE_LITERAL_EQUALITY_RE.findall(block)
        self.assertNotEqual(hits, [], f"sweep failed to flag the hardcoded guard; block={block!r}")
        self.assertNotIn("ds_llm_role_is_bash_unrestricted", block)

    def test_does_not_flag_the_predicate_driven_guard(self):
        lines = self._PREDICATE_DRIVEN_FIXTURE.splitlines(keepends=True)
        block = _extract_walk_chain_warning_block(lines)
        self.assertIsNotNone(block, "sweep failed to locate the fixture's warning block at all")
        hits = _ROLE_LITERAL_EQUALITY_RE.findall(block)
        self.assertEqual(hits, [], f"violations={hits!r}")
        self.assertIn("ds_llm_role_is_bash_unrestricted", block)


# ---------------------------------------------------------------------- #
# INV-6 (lr-da1f28 sweep): no `git` invocation that reads REPO-STATE (a
# staged diff, a branch name, a commit SHA, a merge-base, a ls-files/
# ls-remote/fetch result) may resolve as a BARE `git ...` call, or as a
# `git -C "$REPO_ROOT"`/`git -C "$SOME_HOME_VAR"` call NOT gated by a
# toplevel-equality scoping check first -- in scripts/gates.sh specifically.
# ---------------------------------------------------------------------- #
#
# THE DEFECT CLASS: `git -C <dir> <cmd>` only changes cwd BEFORE git's own
# repo discovery runs -- it still walks UP the filesystem from <dir> looking
# for a `.git` directory. When <dir> is not itself a git repo (the
# wrapper/.clagentic-project layout this codebase supports permits exactly
# this) but an ancestor of it is, EVERY repo-state read silently resolves
# against that unrelated ancestor repo instead -- a wrong-repo RESULT, not a
# git error, so nothing about the call itself signals the mistake. lr-4a3f88
# fixed one instance (a --recheck SHA-staleness guard); this sweep is the
# class-level closure: every site in gates.sh that reads repo state for a
# security- or correctness-relevant decision must first prove REPO_ROOT is
# the repo being consulted, via _git_repo_root_is_scoped (or the shared
# _git_repo_scoped_head_sha wrapper for the common HEAD-SHA case).
#
# WHAT THIS SWEEP DOES NOT COVER (deliberately, not an oversight): `git
# init <dir>` (creates a repo AT <dir> directly -- no discovery/walk-up
# involved, so the defect class does not apply); `_git_repo_root_is_scoped`
# and `_git_repo_scoped_head_sha`'s OWN internal `_git rev-parse
# --show-toplevel`/`_git rev-parse HEAD` calls (they ARE the scoping check
# --requiring them to be preceded by themselves is circular); the two
# `$DS_TIMEOUT_CMD`-bound `git -C "$REPO_ROOT" fetch`/`ls-remote` calls
# inside `_gate_resolve_fresh_default_branch_ref`, which cannot route through
# the `_git` shell function at all ($DS_TIMEOUT_CMD execs a literal command,
# not a function) -- that function instead gates its ENTIRE body on
# `_git_repo_root_is_scoped` up front, which this sweep verifies separately.
_GIT_REPO_STATE_SUBCOMMANDS = (
    "rev-parse", "diff", "log", "status", "merge-base",
    "ls-files", "ls-remote", "fetch", "remote", "push",
)
# Bare `git <subcommand>` (no `-C`, not `_git`) at statement start -- the
# original lr-4a3f88 defect shape. Excludes `git init` (see docstring above)
# and excludes any line already using `_git` (a shell function name that
# happens to start with `git` would NOT match this pattern since it requires
# a word-boundary `git` token followed by whitespace, not `_git`).
_BARE_GIT_REPO_STATE_RE = re.compile(
    r'(?:^|[;&|(]|\bif\s|\bthen\s)\s*git\s+(' + "|".join(_GIT_REPO_STATE_SUBCOMMANDS) + r')\b'
)
# `git -C "$SOMEVAR" <subcommand>` -- the -C-scoped-but-still-vulnerable
# shape (lr-4a3f88's OWN original site, and this sweep's highest-stakes
# find, _gate_resolve_fresh_default_branch_ref). Any occurrence outside the
# two documented, already-function-level-guarded fetch/ls-remote sites is a
# violation.
_DASH_C_GIT_REPO_STATE_RE = re.compile(
    r'git\s+-C\s+"\$\w+"\s+(' + "|".join(_GIT_REPO_STATE_SUBCOMMANDS) + r')\b'
)


def _find_gates_sh_scoping_violations(lines):
    """Sweep primitive: every live (non-comment) line in gates.sh containing
    a bare `git <repo-state-subcommand>` invocation (never using `_git` or
    an explicit `-C`), OR a `git -C "$VAR" <repo-state-subcommand>` call
    that is not one of the two documented $DS_TIMEOUT_CMD-bound sites inside
    _gate_resolve_fresh_default_branch_ref (that function gates its entire
    body on _git_repo_root_is_scoped up front -- verified by a separate
    test below, not by this line-level sweep). Returns a list of
    (line_no, line_text) violations."""
    violations = []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith('#'):
            continue
        # `git init <dir>` is exempt -- see module-level docstring.
        if re.search(r'\bgit\s+init\b', stripped):
            continue
        if _BARE_GIT_REPO_STATE_RE.search(stripped):
            violations.append((i + 1, line.rstrip('\n')))
            continue
        m = _DASH_C_GIT_REPO_STATE_RE.search(stripped)
        if m:
            # The two documented exemptions: $DS_TIMEOUT_CMD-bound fetch/
            # ls-remote inside _gate_resolve_fresh_default_branch_ref. Both
            # carry a `$DS_TIMEOUT_CMD "$_gfdbr_timeout"` prefix on the same
            # line -- a real, mechanically-checkable marker, not a
            # line-number allowlist.
            if '$DS_TIMEOUT_CMD' in stripped and '_gfdbr_timeout' in stripped:
                continue
            # cmd_ship's push: run_bounded cannot exec the `_git` shell
            # function, so the call spells out `git -C "$REPO_ROOT"`. It is
            # only reached with a non-empty BRANCH, which cmd_ship resolves
            # solely behind _git_repo_root_is_scoped (an unscoped REPO_ROOT
            # returns before the push).
            # `env GIT_TERMINAL_PROMPT=0` sits between `--` and `git` so a
            # missing credential fails fast instead of prompting.
            if ('run_bounded "$_SHIP_PUSH_TIMEOUT" -- env GIT_TERMINAL_PROMPT=0'
                    ' git -C "$REPO_ROOT" push' in stripped):
                continue
            violations.append((i + 1, line.rstrip('\n')))
    return violations


class TestNoBareOrUnscopedGitRepoStateCallInGatesSh(unittest.TestCase):
    """INV-6: every git invocation in scripts/gates.sh that reads repo state
    must go through `_git` (or the two documented, function-guarded
    $DS_TIMEOUT_CMD exemptions) -- never a bare `git <cmd>` or an
    unguarded `git -C "$VAR" <cmd>`. Sweeps the real, current gates.sh via
    git-ls-files-tracked content, not a hardcoded site list."""

    def setUp(self):
        self.lines = _iter_gates_sh_lines()

    def test_git_repo_root_is_scoped_helper_exists(self):
        self.assertTrue(
            any(re.match(r'^_git_repo_root_is_scoped\s*\(\)\s*\{', ln) for ln in self.lines),
            "_git_repo_root_is_scoped() not found in gates.sh -- INV-6's "
            "scoping predicate is missing",
        )

    def test_sweep_discovers_at_least_the_known_git_call_sites(self):
        """Sanity check on discovery itself: if this ever finds fewer real
        `_git`/`git -C` repo-state calls than expected, the regex is broken
        (e.g. a subcommand list drifted) and the violation sweep below
        would vacuously pass with incomplete coverage."""
        found = 0
        for line in self.lines:
            stripped = line.strip()
            if stripped.startswith('#'):
                continue
            if re.search(r'_git\s+(' + "|".join(_GIT_REPO_STATE_SUBCOMMANDS) + r')\b', stripped):
                found += 1
        self.assertGreaterEqual(
            found, 20,
            f"expected at least 20 `_git <repo-state-subcommand>` call "
            f"sites in gates.sh; found {found} -- did the subcommand list "
            f"or discovery regex regress?",
        )

    def test_no_bare_or_unscoped_git_call_in_gates_sh(self):
        violations = _find_gates_sh_scoping_violations(self.lines)
        self.assertEqual(
            violations, [],
            f"found {len(violations)} bare or unscoped git repo-state "
            f"call(s) in gates.sh -- this reintroduces the ancestor-repo "
            f"walk-up class (INV-6, lr-da1f28 sweep): a bare `git <cmd>` or "
            f"an ungated `git -C \"$VAR\" <cmd>` can silently resolve "
            f"against an unrelated ancestor repo instead of REPO_ROOT. "
            f"Route through `_git` (function-guarded call sites) or gate "
            f"explicitly on _git_repo_root_is_scoped first:\n" +
            "\n".join(f"  gates.sh:{ln}: {txt}" for ln, txt in violations),
        )

    def test_gate_resolve_fresh_default_branch_ref_gates_on_scoping_predicate(self):
        """The two documented $DS_TIMEOUT_CMD-bound exemptions are only
        safe because _gate_resolve_fresh_default_branch_ref gates its ENTIRE
        body on _git_repo_root_is_scoped before either runs -- assert that
        guard is actually present in the function, not just documented in
        a comment a future edit could silently drop."""
        content = "".join(self.lines)
        m = re.search(
            r'_gate_resolve_fresh_default_branch_ref\(\)\s*\{(.*?)\n\}',
            content, re.DOTALL,
        )
        self.assertIsNotNone(
            m, "could not locate _gate_resolve_fresh_default_branch_ref() body in gates.sh",
        )
        self.assertIn(
            "_git_repo_root_is_scoped", m.group(1),
            "_gate_resolve_fresh_default_branch_ref no longer gates on "
            "_git_repo_root_is_scoped -- this is the highest-stakes site "
            "in the lr-da1f28 sweep (feeds cmd_sast's semgrep "
            "--baseline-commit and cmd_bleed's branch-diff scope); losing "
            "this guard silently narrows a blocking security gate's scan "
            "window against a wrong-repo baseline instead of erroring",
        )


class TestSweepCatchesABareGitSiblingCallInGatesSh(unittest.TestCase):
    """Proves the sweep actually catches what it claims to, using
    synthetic sibling fixtures in the exact bare-git and unscoped-`-C`
    shapes the real pre-fix sites had (lr-da1f28 sweep, and the earlier
    lr-4a3f88 site this generalizes)."""

    _BARE_GIT_FIXTURE = (
        'cmd_fixture() {\n'
        '  FIXTURE_SHA=$(git rev-parse HEAD 2>/dev/null || echo "")\n'
        '}\n'
    )

    _UNGATED_DASH_C_FIXTURE = (
        'cmd_fixture() {\n'
        '  FIXTURE_TIP=$(git -C "$REPO_ROOT" ls-remote origin refs/heads/main 2>/dev/null)\n'
        '}\n'
    )

    _PROPERLY_SCOPED_VIA_GIT_FUNC_FIXTURE = (
        'cmd_fixture() {\n'
        '  FIXTURE_SHA=$(_git rev-parse HEAD 2>/dev/null || echo "")\n'
        '}\n'
    )

    _GIT_INIT_FIXTURE = (
        'cmd_fixture() {\n'
        '  git init "$_ep" || return 1\n'
        '}\n'
    )

    def test_flags_a_bare_git_repo_state_call(self):
        lines = self._BARE_GIT_FIXTURE.splitlines(keepends=True)
        violations = _find_gates_sh_scoping_violations(lines)
        self.assertTrue(
            any('git rev-parse HEAD' in txt for _, txt in violations),
            f"sweep failed to flag a bare `git rev-parse` call. "
            f"violations={violations!r}",
        )

    def test_flags_an_ungated_dash_c_call(self):
        lines = self._UNGATED_DASH_C_FIXTURE.splitlines(keepends=True)
        violations = _find_gates_sh_scoping_violations(lines)
        self.assertTrue(
            any('ls-remote' in txt for _, txt in violations),
            f"sweep failed to flag an ungated `git -C` ls-remote call. "
            f"violations={violations!r}",
        )

    def test_does_not_flag_a_call_through_the_git_function(self):
        lines = self._PROPERLY_SCOPED_VIA_GIT_FUNC_FIXTURE.splitlines(keepends=True)
        violations = _find_gates_sh_scoping_violations(lines)
        self.assertEqual(violations, [], f"violations={violations!r}")

    def test_does_not_flag_git_init(self):
        lines = self._GIT_INIT_FIXTURE.splitlines(keepends=True)
        violations = _find_gates_sh_scoping_violations(lines)
        self.assertEqual(violations, [], f"violations={violations!r}")


# ---------------------------------------------------------------------- #
# INV-7: no tracked, live Claude Code hook script under .claude/ (lr-57db23)
# ---------------------------------------------------------------------- #

# The exact six hook script basenames this repo ships. Kept in one place so
# a future addition to CLAGENTIC_HOOK_SCRIPTS (bin/clagentic-lite) needs a
# matching update here -- the mechanical failure mode this sweep exists to
# avoid is a NEW hook script landing back under a tracked .claude/hooks/
# without this check ever running against it.
_TRACKED_HOOK_SCRIPT_BASENAMES = (
    "session-start.sh",
    "prompt-inject.sh",
    "pre-bash-guard.sh",
    "pre-write-guard.sh",
    "post-tool-nudge.sh",
    "stop-summarize.sh",
)


def _git_ls_files_claude_dir():
    """git ls-files under .claude/ -- the tracked-file source of truth this
    sweep discovers violations from, never a hand-maintained path list."""
    proc = subprocess.run(
        ["git", "-C", TOOL_HOME, "ls-files", ".claude/"],
        capture_output=True, text=True, timeout=30, check=True,
    )
    return [ln for ln in proc.stdout.splitlines() if ln.strip()]


class TestNoTrackedLiveHookScriptUnderClaudeDir(unittest.TestCase):
    """INV-7: this repo's own .claude/ must never carry a tracked, live
    (i.e. installer-independent, directly Claude-Code-executed) copy of a
    lifecycle hook script or settings.json again -- their source of truth
    is share/hook-shims/*.sh.template + claude-settings.template,
    installer-materialized into $CLAGENTIC_LITE_HOME/.claude/ at
    init/update time (lr-57db23). Discovery is git-ls-files-driven over
    the ACTUAL tracked tree, not a hardcoded snapshot of today's file
    list -- a hook script re-added under .claude/hooks/ by a future PR
    (even under a new name this list doesn't yet know) trips this sweep
    the same way a bare-git call trips INV-6's sweep.
    """

    def setUp(self):
        self.tracked = _git_ls_files_claude_dir()

    def test_sweep_anchor_still_finds_the_known_tracked_claude_file(self):
        """Fail LOUDLY, not silently-vacuous, if git ls-files' scope
        under .claude/ is ever renamed/moved out from under this sweep
        (e.g. .claude/commands/recall.md relocates or the tracked file
        set under .claude/ becomes empty for an unrelated reason) --
        this is the sweep's own anchor, proving the discovery mechanism
        itself is still live before trusting an empty violation list
        below as meaningful rather than as "found nothing to look at."
        """
        self.assertIn(
            ".claude/commands/recall.md", self.tracked,
            f"expected .claude/commands/recall.md in `git ls-files "
            f".claude/` output -- if this file genuinely moved, update "
            f"this anchor; do not delete the assertion, since an empty "
            f"self.tracked list would otherwise let the violation check "
            f"below pass vacuously with zero files actually swept. "
            f"tracked={self.tracked!r}",
        )

    def test_no_tracked_hook_script_under_claude_hooks(self):
        violations = [
            path for path in self.tracked
            if path.startswith(".claude/hooks/")
            or os.path.basename(path) in _TRACKED_HOOK_SCRIPT_BASENAMES
        ]
        self.assertEqual(
            violations, [],
            f"found tracked Claude Code lifecycle hook script(s) under "
            f".claude/ in this repo: {violations!r} -- this repo's own "
            f".claude/ must not carry a live, tracked hook script again "
            f"(lr-57db23: source of truth moved to "
            f"share/hook-shims/*.sh.template, installer-materialized into "
            f"$CLAGENTIC_LITE_HOME/.claude/hooks/ at init/update time). "
            f"Move any new hook script's source to share/hook-shims/ and "
            f"wire it through _stamp_claude_hooks instead.",
        )

    def test_no_tracked_settings_json_under_claude(self):
        violations = [
            path for path in self.tracked
            if os.path.basename(path) == "settings.json"
        ]
        self.assertEqual(
            violations, [],
            f"found a tracked .claude/settings.json in this repo: "
            f"{violations!r} -- this repo's own .claude/ must not carry a "
            f"live, tracked settings.json again (lr-57db23). Enrolled "
            f"repos still receive one via _stamp_claude_settings "
            f"(share/hook-shims/claude-settings.template); this checkout's "
            f"own copy, if a maintainer opts into self-dogfooding via "
            f"`clagentic-lite init` (AGENTS.md \"Developing clagentic-lite "
            f"itself\"), is materialized under $CLAGENTIC_LITE_HOME/.claude/ "
            f"-- gitignored, never committed.",
        )




# ---------------------------------------------------------------------- #
# lr-507c4a: README's and docs/DESIGN.md's Merge Gate role-table entry
# must agree with ds_llm_role_is_bash_unrestricted (scripts/platform.sh).
# ---------------------------------------------------------------------- #
#
# THE DEFECT THIS CLOSES: README's Merge Gate row previously read "Read"
# only, while ds_llm_role_is_bash_unrestricted has granted gate|builder|
# summarizer full unrestricted Bash since lr-49df97. The two facts drifted
# because they were two independently hand-maintained descriptions of the
# same behavior with nothing keeping them in sync -- correcting the prose
# once (holden, lr-507c4a: the doc was wrong, not the code -- the gate
# needs Bash to inspect the tree, and narrowing it would be a real
# behavioral change to the last check before main, made on a guess rather
# than evidence) fixes this instance; only a mechanical check against the
# actual predicate closes the CLASS, per AGENTS.md rule 8 and the
# Sweeping-test discovery convention above.
#
# WHY A TEST OVER THE TABLE, NOT A GENERATED TABLE: the role tables in
# README.md and docs/DESIGN.md are prose-embedded -- each row also carries
# a free-text Job description and (in DESIGN.md) a paragraph of mechanism
# explanation that doesn't correspond to anything ds_llm_role_is_bash_
# unrestricted could regenerate. Generating the whole table would mean
# generating prose from a boolean, which is a worse fit than asserting the
# one machine-checkable fact (does this row's Tools cell claim Bash is
# unrestricted?) agrees with the function that actually decides it. A
# verification test is the cheaper, more precise choice here.
#
# SWEEP: covers Merge Gate, Builder, and Summarizer -- the acceptance
# criteria named builder and summarizer as needing the same check gate
# got. Builder and Merge Gate both have a real doc row in both tables;
# Summarizer has no Tools-column row in either table (it is called out as
# a "non-role" in prose, docs/DESIGN.md line 40) so there is no cell to
# check it against -- this is not a gap, there is nothing to sweep.
# Reviewer and Auditor are intentionally NOT covered here even though they
# also key off the same predicate: this sweep only asserts the
# UNRESTRICTED side of the predicate against the docs' claim of
# unrestricted Bash, mirroring the specific contradiction that motivated
# lr-507c4a (a doc claiming LESS access than the code grants). Reviewer/
# Auditor's docs already correctly describe restriction in prose
# (test_reviewer_tool_restriction.py covers that side of the predicate
# directly against the real invoke_claude/invoke_codex call).


def _ds_llm_role_is_bash_unrestricted(role):
    """Direct probe of the real predicate (scripts/platform.sh) -- never a
    re-derived Python copy of the gate|builder|summarizer enumeration, so
    this test can't drift from the function it's meant to verify against."""
    script = f'. "{PLATFORM_SH}"\nds_llm_role_is_bash_unrestricted {role}\necho "RC=$?"\n'
    r = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=30)
    return "RC=0" in r.stdout.splitlines()


# Role name -> the exact bold-markdown row label used in both README.md's
# and docs/DESIGN.md's role tables (`| **Merge Gate** | ... |`). Table row
# discovery below is driven by these labels, not a hardcoded expected-text
# snapshot of the Tools cell -- only the PRESENCE of an unrestricted-Bash
# claim in that cell is asserted, so a future rewording of the surrounding
# prose does not spuriously trip this sweep.
_ROLE_TABLE_LABELS = {
    "gate": "Merge Gate",
    "builder": "Builder",
}

README_MD = os.path.join(TOOL_HOME, "README.md")
DESIGN_MD = os.path.join(TOOL_HOME, "docs", "DESIGN.md")

# A doc cell claims "Bash is unrestricted for this role" when it contains
# the word Bash without being immediately qualified by a restriction marker
# on the same row (no-Bash / read-only / allowlisted / security tools).
# allowlisted is treated as a RESTRICTION marker here even though Builder's
# actual code path is unrestricted per the predicate -- see
# _extract_role_row_tools_cell's caller for how Builder's row is actually
# read; this constant only supplies the marker vocabulary.
_RESTRICTION_MARKERS = ("no bash", "read-only", "security tools")


# Both README.md and docs/DESIGN.md also have a GATES table with its own
# unrelated "Merge Gate" row (the gate's blocking/trigger behavior, not its
# tool grants) -- a bare label search across the whole file would match
# that row too. Anchor to the specific ROLE table by its own header row
# text (the one column-header phrase every role table in this repo uses
# for the tools column) and only search rows between that header and the
# next blank-line-preceded non-table content.
_ROLE_TABLE_HEADER_MARKERS = ("Tools allowed", "State-changing tools")


def _extract_role_row(md_lines, label):
    """Find the ROLE table's header row first (never the Gates table, which
    also has Merge Gate/Builder-adjacent rows), then the row `| **<label>**
    | ... |` within that table, and return its LAST pipe-delimited cell
    (the Tools/Tools-allowed/State-changing-tools column) -- discovery is
    by label text within the correct live markdown table, not a fixed line
    number, so a table reflow doesn't break this sweep the way a
    hardcoded line number would."""
    in_role_table = False
    needle = f"**{label}**"
    for line in md_lines:
        stripped = line.strip()
        if not in_role_table:
            if stripped.startswith("|") and any(m in line for m in _ROLE_TABLE_HEADER_MARKERS):
                in_role_table = True
            continue
        if not stripped.startswith("|"):
            # First non-table line after the header ends this table.
            break
        if needle not in line:
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) < 2:
            continue
        return cells[-1]
    return None


def _doc_cell_claims_bash_unrestricted(cell):
    """True iff the Tools cell's own text asserts Bash without a
    restriction qualifier on the same row. Builder's cell reads
    'Bash (allowlisted)' in both tables -- allowlisted describes a
    workflow-level scoping (pre-bash-guard's rule list), not the
    ds_llm_role_is_bash_unrestricted restriction this sweep governs
    (Builder is not routed through invoke_claude/invoke_codex's
    --allowedTools/--disallowedTools path at all, see scripts/llm-client.sh
    cmd_build), so 'allowlisted' is NOT treated as a restriction marker for
    Builder's row -- only Reviewer/Auditor's genuine no-Bash/read-only/
    security-tools phrasing would trip that path, and this sweep does not
    check those roles (see module-level comment above)."""
    if cell is None:
        return None
    lower = cell.lower()
    if "bash" not in lower:
        return False
    for marker in ("no bash",):
        if marker in lower:
            return False
    return True


class TestRoleTableAgreesWithBashUnrestrictedPredicate(unittest.TestCase):
    """lr-507c4a: for every role this repo documents as Bash-unrestricted
    in README.md's and docs/DESIGN.md's role tables, the doc's claim must
    agree with ds_llm_role_is_bash_unrestricted's real return value -- and
    vice versa. Fails if either file's Merge Gate or Builder row disagrees
    with the predicate, the exact shape that let README drift to 'Read'
    only while the code granted full Bash."""

    def setUp(self):
        with open(README_MD, encoding="utf-8") as f:
            self.readme_lines = f.readlines()
        with open(DESIGN_MD, encoding="utf-8") as f:
            self.design_lines = f.readlines()

    def test_sweep_anchor_finds_both_known_rows_in_both_files(self):
        """Fail loudly, not vacuously, if a role table is ever restructured
        so the label-based row lookup below stops finding anything."""
        for md_name, lines in (("README.md", self.readme_lines), ("docs/DESIGN.md", self.design_lines)):
            for role, label in _ROLE_TABLE_LABELS.items():
                cell = _extract_role_row(lines, label)
                self.assertIsNotNone(
                    cell,
                    f"{md_name}: could not find a role-table row for "
                    f"'{label}' -- sweep anchor lost, the agreement check "
                    f"below would pass vacuously with nothing to compare",
                )

    def test_readme_and_design_role_tables_agree_with_predicate(self):
        mismatches = []
        for md_name, lines in (("README.md", self.readme_lines), ("docs/DESIGN.md", self.design_lines)):
            for role, label in _ROLE_TABLE_LABELS.items():
                cell = _extract_role_row(lines, label)
                if cell is None:
                    continue
                doc_says_unrestricted = _doc_cell_claims_bash_unrestricted(cell)
                code_is_unrestricted = _ds_llm_role_is_bash_unrestricted(role)
                if doc_says_unrestricted != code_is_unrestricted:
                    mismatches.append(
                        f"{md_name} role '{label}': doc cell {cell!r} implies "
                        f"unrestricted={doc_says_unrestricted}, but "
                        f"ds_llm_role_is_bash_unrestricted {role} returned "
                        f"unrestricted={code_is_unrestricted}"
                    )
        self.assertEqual(
            mismatches, [],
            "README.md/docs/DESIGN.md role table disagrees with "
            "ds_llm_role_is_bash_unrestricted (scripts/platform.sh) -- the "
            "doc must describe what the code does (lr-507c4a):\n" +
            "\n".join(f"  {m}" for m in mismatches),
        )


class TestRoleTableSweepCatchesADeliberateDisagreement(unittest.TestCase):
    """Proves the sweep above actually trips on disagreement, using a
    synthetic README-shaped fixture where the Merge Gate row is reverted
    to the exact pre-fix text ('Read' only, no Bash) while the real
    predicate still returns unrestricted for gate -- the precise defect
    shape lr-507c4a fixed. Mirrors TestSweepCatchesAnUnboundSiblingInvocation's
    self-test discipline for the INV-4 sweep above."""

    _STALE_DOC_FIXTURE = (
        "| Role | Default CLI | Job | State-changing tools |\n"
        "|---|---|---|---|\n"
        "| **Builder** | claude | Write code on a feature branch. Never merges. | Read, Write, Edit, Bash (allowlisted) |\n"
        "| **Merge Gate** | claude | Final approve/refuse decision over every prior gate's output. Never opens PRs. | Read |\n"
    )

    _FIXED_DOC_FIXTURE = (
        "| Role | Default CLI | Job | State-changing tools |\n"
        "|---|---|---|---|\n"
        "| **Builder** | claude | Write code on a feature branch. Never merges. | Read, Write, Edit, Bash (allowlisted) |\n"
        "| **Merge Gate** | claude | Final approve/refuse decision over every prior gate's output. Never opens PRs. | Read, Bash (unrestricted) |\n"
    )

    def test_stale_gate_row_trips_the_sweep(self):
        lines = self._STALE_DOC_FIXTURE.splitlines(keepends=True)
        cell = _extract_role_row(lines, "Merge Gate")
        self.assertEqual(cell, "Read")
        doc_says_unrestricted = _doc_cell_claims_bash_unrestricted(cell)
        code_is_unrestricted = _ds_llm_role_is_bash_unrestricted("gate")
        self.assertTrue(code_is_unrestricted, "sanity: predicate must be true for gate")
        self.assertNotEqual(
            doc_says_unrestricted, code_is_unrestricted,
            "the stale pre-fix fixture ('Read' only) must disagree with "
            "the real predicate -- if this assertion fails, the sweep's "
            "own comparison logic would not have caught the real defect "
            "this task fixed",
        )

    def test_fixed_gate_row_does_not_trip_the_sweep(self):
        lines = self._FIXED_DOC_FIXTURE.splitlines(keepends=True)
        cell = _extract_role_row(lines, "Merge Gate")
        doc_says_unrestricted = _doc_cell_claims_bash_unrestricted(cell)
        code_is_unrestricted = _ds_llm_role_is_bash_unrestricted("gate")
        self.assertEqual(
            doc_says_unrestricted, code_is_unrestricted,
            "the corrected fixture must agree with the real predicate",
        )


# ------------------------------------------------- INV-10: project write targets

# Names bin/clagentic-lite gives to paths inside an enrolled project. A write,
# delete or mode change on one of them goes through a ds_*_own / ds_write_shared
# primitive (scripts/platform.sh).
_PROJECT_PATH_VARS = (
    "_canon|_rpath|_ra_path|_mpath|_wcd|_wcd_target|_is_dir|_is_file|_iwn_file|_rnb_file|"
    "_rwr_wrapper|_rwr_ptr|_sws_wrapper|_sws_claude_dir|_sws_target|_sws_gi|_rot_path|"
    "_rot_cs|_dot|_old_dot|_new_dot|_claude_dir|_hooks_dir|_hd|_rs_hd|_ss_target|_eip_file|"
    "_eip_repo|_contract_file|_contract_target|_ra_contract|_ra_cs|_cs_file|_cs_target|"
    "_cm_file|_gi|_scs_target|_hf"
)
_PROJECT_VAR = r'"\$\{?(?:%s)\b' % _PROJECT_PATH_VARS
_DIRECT_PROJECT_WRITE = re.compile(
    r'(?:>>?\s*|(?<![\w-])(?:cp|mv|rm|rmdir|mkdir|ln|chmod)\s[^|;&]*)' + _PROJECT_VAR
)


def _find_direct_project_writes(lines):
    return [(n, line.strip()) for n, line in enumerate(lines, 1)
            if not line.lstrip().startswith("#") and _DIRECT_PROJECT_WRITE.search(line)]


# A writer cannot see that the command feeding it failed, so nothing is piped
# into one.
_PIPE_INTO_WRITER = re.compile(
    r'(?<!\|)\|(?!\|)(?:\s|\\\n)*ds_write_(?:own|shared|file)\b'
)


def _find_pipes_into_a_writer(text):
    code = "\n".join(l for l in text.split("\n") if not l.lstrip().startswith("#"))
    return _PIPE_INTO_WRITER.findall(code)


class TestProjectWritesGoThroughThePrimitive(unittest.TestCase):
    def test_no_pipe_into_a_writer(self):
        for rel in ("bin/clagentic-lite", "scripts/platform.sh"):
            with self.subTest(rel), open(os.path.join(TOOL_HOME, rel)) as f:
                self.assertEqual(_find_pipes_into_a_writer(f.read()), [])
        for bad in ('cat x | ds_write_own "$b" "$p"',
                    'render \\\n  | ds_write_shared "$b" "$p"',
                    '{ a; b; } |\n    ds_write_file "$p"'):
            self.assertEqual(len(_find_pipes_into_a_writer(bad)), 1, bad)
        for good in ('ds_write_own "$b" "$p" < "$t"', 'a || ds_write_own "$b" "$p" < "$t"'):
            self.assertEqual(_find_pipes_into_a_writer(good), [], good)

    def test_no_direct_project_write_in_the_cli(self):
        with open(os.path.join(TOOL_HOME, "bin", "clagentic-lite")) as f:
            self.assertEqual(_find_direct_project_writes(f.readlines()), [])

    def test_sweep_flags_each_direct_form(self):
        bad = ['printf x > "$_gi"', 'printf x >> "$_cm_file"', 'cp "$t" "$_is_dir/CLAUDE.md"',
               'mv -f "$t" "$_cs_target"', 'rm -rf -- "$_dot"', 'mkdir -p "$_claude_dir"',
               'ln -sfn "$x" "$_claude_dir/commands"', 'chmod +x "$_ss_target"']
        self.assertEqual(len(_find_direct_project_writes(bad)), len(bad))
        good = ['ds_mkdir_own "$_canon" "$_dot"', 'printf x | ds_write_own "$_canon" "$_gi"']
        self.assertEqual(_find_direct_project_writes(good), [])

    def test_ls_files_starts_and_fetches_nothing(self):
        for rel in ("bin/clagentic-lite", "scripts/platform.sh"):
            with self.subTest(rel), open(os.path.join(TOOL_HOME, rel)) as f:
                for line in f.read().split("\n"):
                    rest = line.replace("ds_git_ls_files", "")
                    if line.lstrip().startswith("#") or not re.search(r"\bls-files\b", rest):
                        continue
                    for part in ("GIT_NO_LAZY_FETCH=1 ", "GIT_ALLOW_PROTOCOL=_ ",
                                 "-c core.fsmonitor=false", "-c fetch.bundleURI= "):
                        self.assertIn(part, line)

    def test_inline_python_is_isolated(self):
        bare = re.compile(r"(?m)^[^#\n]*\bpython3[\"']? +(?:-c|-(?=\s|$))")
        names = ["bin/clagentic-lite"] + ["scripts/" + n for n in
                                          ("gates.sh", "llm-client.sh", "platform.sh")]
        hooks = os.path.join(TOOL_HOME, "share", "hook-shims")
        names += ["share/hook-shims/" + n for n in os.listdir(hooks) if n.endswith(".sh.template")]
        for rel in names:
            with self.subTest(rel), open(os.path.join(TOOL_HOME, rel)) as f:
                self.assertEqual(bare.findall(f.read()), [])
        for bad in ('x=$(python3 -c "import json")', 'python3 - "$f" <<EOF', "a | python3 -c '"):
            self.assertEqual(len(bare.findall(bad)), 1, bad)
        for good in ("python3 -I -c x", 'python3 -I - "$f"', "# python3 -c x", "python3 -m pip"):
            self.assertEqual(bare.findall(good), [], good)

    def test_every_database_opener_asks_first(self):
        opens = re.compile(r"(?m)^[^#\n]*(?:sqlite3 (?:-[a-z]+ (?:'[^']*' )?)*\"\$|ds_sqlite3 |sqlite3\.connect)")
        found = []
        for folder in ("bin", "scripts", os.path.join("share", "hook-shims")):
            for name in os.listdir(os.path.join(TOOL_HOME, folder)):
                # smoke.sh works on this checkout's own databases.
                if name.startswith("test_") or name.endswith(".py") or name == "smoke.sh":
                    continue
                path = os.path.join(TOOL_HOME, folder, name)
                if os.path.isfile(path):
                    with open(path) as f:
                        text = f.read()
                    if opens.search(text):
                        found.append(name)
                        self.assertIn("ds_may_open_databases", text, name)
        self.assertGreaterEqual(len(found), 8, found)

    def test_the_check_stands_before_the_first_write(self):
        # A script checks at its top level, before any write made there; a hook
        # checks before its first write.
        for rel in ("scripts/gates.sh", "scripts/memory.sh", "scripts/llm-client.sh"):
            with self.subTest(rel), open(os.path.join(TOOL_HOME, rel)) as f:
                text = f.read()
                check = re.search(r'(?m)^ds_state_folder_check "\$REPO_ROOT"', text)
                self.assertIsNotNone(check)
                self.assertIsNone(re.search(r'(?m)^(?:mkdir|sqlite3) ', text[:check.start()]))
        for rel in ("share/hook-shims/stop-summarize.sh.template",
                    "share/hook-shims/post-tool-nudge.sh.template"):
            with self.subTest(rel), open(os.path.join(TOOL_HOME, rel)) as f:
                text = f.read()
                first = re.search(
                    r'(?m)^[^#\n]*(?:\bmkdir |>>? *"\$(?:LOCK|AUDIT_DB)"|sqlite3 )', text)
                self.assertLess(text.index('ds_state_folder_check "$REPO_ROOT"'), first.start())
        with open(os.path.join(TOOL_HOME, "scripts", "platform.sh")) as f:
            body = f.read().split("\nds_audit_log() {", 1)[1].split("\n}", 1)[0]
        self.assertLess(body.index("ds_state_folder_link"), body.index("ds_sqlite3 "))

    def test_runtime_writers_check_the_state_folder(self):
        for rel in ("scripts/gates.sh", "scripts/memory.sh", "scripts/llm-client.sh",
                    "share/hook-shims/stop-summarize.sh.template",
                    "share/hook-shims/post-tool-nudge.sh.template"):
            with self.subTest(rel), open(os.path.join(TOOL_HOME, rel)) as f:
                self.assertIn('ds_state_folder_check "$REPO_ROOT"', f.read())


if __name__ == "__main__":
    unittest.main()
