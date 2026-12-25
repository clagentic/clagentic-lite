# clagentic-lite — Gates reference

Each gate is documented here: what it does, where it fires, what blocks, how to override.

> **Scope:** All gates described here are per-project. They activate only in enrolled repos. If a gate is not firing, confirm the project is enrolled: run `clagentic-lite list` to see enrolled repos, or `clagentic-lite enroll` to enroll the current directory.

## Gate 1 — Memory inject

| | |
|---|---|
| **Fires** | `UserPromptSubmit` (every prompt) |
| **Tool** | `scripts/memory.sh recall` |
| **Blocks?** | No (read-only context injection) |
| **Output** | Up to `CLAGENTIC_RECALL_LIMIT` (default 5) prior session summaries prepended, capped at `CLAGENTIC_RECALL_MAX_CHARS` (default 1500) total chars. Memory DB at `.clagentic/lite/memory.db`. |
| **Disable** | `CLAGENTIC_DISABLE_RECALL=1` |

Keyword extraction is the simplest thing that works: strip stopwords from the prompt, take tokens ≥4 chars, `LIKE %token%` against the `tags` and `summary` columns. Top N by recency. If nothing matches, inject nothing.

## Gate 2 — Safe Bash + writes

| | |
|---|---|
| **Fires** | `PreToolUse` for `Bash`, `Write`, `Edit` |
| **Tool** | `pre-bash-guard.sh`, `pre-write-guard.sh`, materialized into `$CLAGENTIC_LITE_HOME/.claude/hooks/` by `init`/`update` (one shared copy; enrolled repos' `.claude/settings.json` call it by absolute path) |
| **Blocks?** | Yes (exit 2). Also blocks if neither `jq` nor `python3` is on PATH — hooks need a JSON validator to parse tool input safely, and a hook that can't parse fails closed. The one deliberate exception is a `$CLAGENTIC_LITE_HOME` that does not resolve to a real checkout: the hook then allows the call unaudited and prints a stderr diagnostic (`clagentic-lite doctor` reports the broken install). |
| **JSON parsing** | `ds_json_field` (in `scripts/platform.sh`) routes through `jq` if present, `python3` as fallback. The previous `sed`-based parser truncated on escaped quotes and was a known R-005 bypass surface. |
| **Path normalization** | `pre-write-guard.sh` resolves relative paths against the repo root via `python3 os.path.realpath` before the W-002 "inside repo" check, so `../outside.txt` traversal blocks. |
| **Override** | `CLAGENTIC_ALLOW_BASH_RULES=R-XXX` (comma-separated) in `.clagentic/config` or `~/.config/clagentic/lite/config`. Document the reason in your commit or PR body. Never edit `pre-bash-guard.sh` to remove a rule. |

Bash rules (R-001 through R-021) implemented inline in `pre-bash-guard.sh`:

| ID | Pattern | Reason |
|---|---|---|
| R-001 | `rm -rf /` (any variant) | catastrophic |
| R-002 | `rm -rf $HOME` | catastrophic |
| R-003 | `curl ... | sh` / `wget ... | bash` | remote-code-execution antipattern |
| R-004 | `chmod -R 777` | overpermissive |
| R-005 | `git reset --hard` | destroys uncommitted work |
| R-006 | `git checkout .` / `git restore .` (no path) | destroys uncommitted work |
| R-007 | `git push --force` / `-f` / `--force-with-lease` targeting `${CLAGENTIC_DEFAULT_BRANCH}` — either by name in the command, or by current branch being the default | history rewrite on protected branch |
| R-008 | `git clean -fdx` | nukes ignored files including `.env` |
| R-009 | `git commit --no-verify` | bypasses our gates |
| R-010 | `npm publish` / `pip upload` / `twine upload` / `cargo publish` | publishes to a registry |
| R-011 | `sudo` (any) | elevates outside the harness |
| R-012 | `eval $(...)` / `eval "$..."` | indirect execution |
| R-013 | `aws s3 rm --recursive` | catastrophic cloud delete |
| R-014 | `terraform destroy` without a `--target=` | catastrophic cloud delete |
| R-015 | `docker system prune -a` | nukes local images/volumes |
| R-016 | `git config --global` | mutates global state |
| R-017 | `chsh` / `passwd` | account modification |
| R-018 | `> /dev/sda*` / `dd of=/dev/...` | disk-level write |
| R-019 | `find ... -delete` without a literal (non-wildcard) `-path` constraint | unbounded delete |
| R-020 | truncating `.env` / `*.pem` / `*.key` (`: > .env`, `truncate ... .env`) | credential destruction |
| R-021 | The Builder role (an `agent_type` naming a builder, in any case) running a command that names `dispositions.json` or `risk-profile.json`, or a glob in the first segment under `.clagentic/`, or a `cd`/`pushd` into `.clagentic` followed by a write: the shell-channel half of W-007. The text is matched as written and again with its `//`, `/./` and `name/../` segments collapsed, so `.clagentic/./d*`, `.clagentic/lite/../d*` and `.clagentic//r*` are caught. No `CLAGENTIC_ALLOW_BASH_RULES` escape | BEST-EFFORT deterrent, not the guarantee: a static check of the command text, not a sandbox. It does not see quoting, variable expansion, command substitution, glob spellings, in-place editors or tools such as `rsync`, `ed`, `tar` or `unzip` that reach the file without naming it, and it is not extended to chase them. What keeps a write from mattering is that policy is read only from the base revision (see "Policy is read from the base revision"): a file written by any route applies only once it is merged |

Write rules (`pre-write-guard.sh`; the blocking rules exit 2, the two warn-only rules exit 0 and log a `warn` row to `audit.db`):

| ID | Rule | Bypass |
|---|---|---|
| W-001 | No writes to `${CLAGENTIC_DEFAULT_BRANCH}` — must be on a feature branch | `CLAGENTIC_ALLOW_DEFAULT_BRANCH_WRITE=1` in `.clagentic/config` |
| W-002 | No writes outside `git rev-parse --show-toplevel` | none — path traversal is never legitimate |
| W-003 | No writes to `.git/`, `.clagentic/`, `.env` | none |
| W-004 | No writes to files matching `*.pem`, `*id_rsa*`, `*.key` | none |
| W-005 | Warn only: editing `CLAUDE.md`, `.claude/settings.json`, `.claude/settings.local.json`, `.claude/hooks/*.sh`, or an MCP config mid-session invalidates Claude's prompt cache | none needed (does not block) |
| W-006 | Warn only: a Write/Edit made by the main session rather than a dispatched subagent (no `agent_type` in the hook payload); prompts delegating code changes to the Builder | none needed (does not block) |
| W-007 | The Builder role (an `agent_type` naming a builder, matched without regard to case or namespace) must not write `.clagentic/dispositions.json` or `.clagentic/risk-profile.json` (paths compared without regard to case); R-021 is the same rule for the shell: the first is the operator's record of what was accepted and gate code clears findings from it, the second records what is at stake on each path and gate code scales every finding's severity by it. Checked ahead of W-003 so the refusal names the rule. Best-effort, like R-021: the base-revision read of policy is what actually keeps a written file from applying | none for the Builder — print the gate's stanza (or the profile change) for the operator to commit |

## Gate 3 — Cross-CLI review

| | |
|---|---|
| **Fires** | `clagentic-lite gates review`; optional pre-push hook (`CLAGENTIC_REVIEW_ON_PUSH=1`). The Reviewer subagent is a separate path: it does **not** run `gates.sh review`. It reasons from its own prompt and pipes its findings through the bundled `bin/findings.py evaluate` (see "Standalone agents" under "The finding pipeline"); that run records no ledger entry and never satisfies `gates ship`. |
| **Tool** | `scripts/gates.sh review` → `scripts/llm-client.sh review` → `findings.py evaluate` |
| **Blocks?** | (a) Open blocking findings at this HEAD (the accumulated set, minus findings a merged disposition clears — see "The code verdict") block `gates ship`; (b) degraded envelopes (every Reviewer chain step failed) block; (c) unparseable JSON, or a verdict that could not be computed, blocks (sentinel value 99). |
| **Default severity** | `high` |
| **Per-call timeout** | `${CLAGENTIC_LLM_TIMEOUT_SEC}` seconds (default 180). Hung CLI → step failure → chain advances. |
| **Required-role enforcement** | `CLAGENTIC_REVIEWER_REQUIRED=1` makes a full-chain failure a hard gate error (non-zero exit) instead of a degraded envelope. Use when the cross-vendor property is non-negotiable and a same-vendor fallback must be a visible failure rather than a silent degradation. Applies to any role: `CLAGENTIC_<ROLE>_REQUIRED=1`. |

**Three distinct degraded causes.** A degraded chain reports one of three
mutually exclusive causes, all fail-closed but with different remediation:

- **`INFRA_DEGRADED`** (`walk_chain` exit 3, envelope `"cause": "infra"`) —
  no chain configured, or every step's own CLI invocation failed (nonzero
  exit, timeout, not on PATH). This is genuinely a misconfigured/
  auth-broken/network-out chain; remediation is "check LLM CLI config/auth."
- **`MODEL_OUTPUT_UNPARSEABLE`** (`walk_chain` exit 4, envelope
  `"cause": "unwrap"`) — every step's model invocation *succeeded* (auth
  worked, tokens were spent) but its output could never be reduced to
  exactly one role-shaped JSON candidate — the model returned prose, no
  JSON at all, or more than one competing JSON block. This is NOT an
  infrastructure problem; remediation points at reviewer/auditor output
  shape, never CLI config. Before lr-33958f this collapsed into the
  identical `INFRA_DEGRADED` message, which sent operators to check CLI
  config/auth for a problem in neither — see the shared unwrap helper,
  `_llm_unwrap_json_envelope` in `scripts/llm-client.sh`, called once from
  `walk_chain` for every role/CLI uniformly.
- **`TURNS_EXHAUSTED`** (`walk_chain` exit 5, envelope
  `"cause": "turns-exhausted"`) — the model exhausted its agentic tool-use
  turn ceiling (`subtype=="error_max_turns"` on the raw
  `--output-format json` envelope) before completing. Distinct from BOTH of
  the above: the model ran (not infra), and its output may be
  well-formed, role-shaped JSON — e.g. `findings: []` emitted before being
  cut off — which is exactly what makes this the most dangerous of the
  three. A truncated run must never pass as a clean review; this cause is
  checked, and rejected, BEFORE `walk_chain`'s own pass branch, regardless
  of how parseable the partial output looks. `num_turns` is logged into the
  `llm-call` audit row for every claude json-mode call (not only a failing
  one), so a reviewer riding close to its ceiling is visible in
  `gates.sh digest`/`gates.sh status` before it tips over into this state.
  See AGENTS.md § Invariants, INV-4, for the full rationale and the
  no-settable-turn-cap limitation this detection does NOT close on its own.

Unwrap itself requires **exactly one** JSON candidate — located via
`re.search`/`finditer` over the model's full response (never an
anchored whole-string match), filtered to candidates that both parse as
JSON and match the calling role's expected shape. Zero candidates and more
than one candidate are both failures, reported distinctly (never a silent
first-or-last pick) — see that function's own doc comment for the full
contract.

**Reviewer tool restriction.** The Reviewer's LLM invocation loses shell
execution on both shipped CLIs. When the resolved chain step is `claude`,
`claude --print` carries `--allowedTools Read,Grep,Glob --disallowedTools
Bash` — it keeps Read/Grep/Glob (its prompt mandates caller-tracing and
import-checking) but loses Bash. When the resolved chain step is `codex`,
`codex exec` carries `--disable shell_tool -s read-only` — verified against
the installed CLI (codex-cli 0.142.5) to remove the model's shell-execution
tool while preserving file reads (`-s read-only` additionally closes
codex's separate `apply_patch` file-write tool, which `--disable shell_tool`
alone does not gate). Both closures exist for the same reason: nothing in
the Reviewer's prompt asks it to execute anything, and a `--print`/`exec`
reviewer holding unrestricted Bash while reading an attacker-influenceable
diff is a prompt-injection-to-execution path. Scoped to the Reviewer (and,
as of lr-8a28e0, the Auditor's chain-step invocation — see Gate 5 below) —
the Merge Gate, Builder, and Summarizer are unaffected. Still not
enforceable when the resolved chain step is a third CLI outside claude/
codex (`invoke_generic`, no restriction mechanism at all), or when the
installed codex predates `CODEX_MIN_VERSION` (the tool-restriction flags are
only applied on codex's version-gated, confirmed flag-surface path) —
`walk_chain` prints a loud stderr warning in either remaining case.

### The code verdict

Whether findings block is decided in code, never by a model. Every review run,
every adversarial run and every standalone agent run at a commit adds its
findings to one accumulated set for that HEAD; the verdict is the open
blocking findings in that set, minus the ones a valid, already-merged
disposition clears.

**One finding schema.** Review findings (JSON) and adversarial findings
(markdown `[FINDING]` headers) are reduced by `findings.py evaluate` to one
record (schema 2): `source` (`review` or `adversarial`), `file`, `line`,
`category` (a CWE or rule class), `message`, `evidence`, the facts `reachable`
(`yes|no|unknown`), `attacker_precondition`, `impact` and `class`
(`durable|ephemeral`), `severity_claimed` (the model's own value, display
only), `severity` (always the rubric's), `tier` (adversarial only), and the
pipeline-added `fingerprint`, `disposition` and `schema`. The record is rebuilt
field by field: a `fingerprint`, `disposition` or any other key a model wrote is
not carried over. A finding with no `attacker_precondition` and no `impact`
(a producer that predates the facts, or a model that left them out) resolves to
the worst case on both and is rated as such; it never keeps the severity it
claimed. Migration from schema 1: a fixture or integration that fed findings
without facts and relied on its own severity now has to state the facts.

**What blocks.** A review finding blocks when its severity meets
`CLAGENTIC_BLOCK_SEVERITY` (default `high`). That severity is the rubric's (see
"Facts, the rubric and the stakes profile"); what the model claimed decides
nothing, so a claim that cannot be ranked (`blocker`, `crit`, a number) is only
displayed. An adversarial finding blocks by its tier: `blocking` exactly when it
is reachable (or reachability is unknown) and the rubric puts it at `high` or
above, otherwise `advisory`; the tier a model wrote is not read.

**Policy is read from the base revision.** Three kinds of file decide what
blocks: the dispositions file (`.clagentic/dispositions.json`), the legacy
deferral and ack files (`deferrals.json`, `adversarial-acks.json`) and the
stakes profile (`.clagentic/risk-profile.json`). The gate and `evaluate` read
them only from the trusted base revision, through `git show <base>:<path>`:
the merge base of HEAD with the default branch (`--base`, else `origin/<default>`
or `<default>`), which is HEAD itself on the default branch. They never read
them from the working tree or from the branch. So a change to a policy file
applies only after it is merged, whatever wrote it (a Write tool, a shell
redirect or glob, an in-place editor, `rsync`, another process, a commit on the
branch). With no resolvable base no policy file applies, the worst case holds,
and the output says so. What this change would clear if it were merged is still
reported ("N findings would be cleared by entries added in this PR", working
tree and branch against the base), so a reviewer can see the effect of a policy
change before merging it. This base-revision read is the guarantee. The Builder
write blocks (W-007 for the Write and Edit tools, R-021 for the shell) are a
best-effort deterrent on top of it: static checks of what a tool call says that
stop the ordinary routes and are not a sandbox, and nothing depends on them. A
note on the prompt-only copy of `deferrals.json` shown to the Reviewer: it is
read for context, carries no authority and never clears a finding in code.

### Facts, the rubric and the stakes profile

The Reviewer and Auditor are asked for facts, not for a severity they would
have to defend (`plugins/clagentic-lite/prompts/*.shared.txt`, the `facts`
blocks; the same text reaches the gate path and the agent files):

| Fact | Values |
|---|---|
| `reachable` | `yes`, `no` |
| `attacker_precondition` | `none`, `network`, `authenticated_user`, `repo_write_can_merge`, `maintainer_admin`, `local_ci_only` |
| `impact` | `code_exec`, `data_read`, `data_write`, `integrity`, `availability`, `quality_only` |
| `class` | `durable`, `ephemeral` (one value for the whole diff) |

The Auditor writes them in its `[FINDING]` header (`precondition:` and
`impact:` after `reachable:`). A value outside its list, or an omitted one, is
the worst case for that fact (`none` for the precondition, `code_exec` for the
impact, reachable for `reachable`), so garbling a field can only raise a
finding. `severity_claimed` is still asked for and shown, and decides nothing.

**The rubric** is one table in `findings.py` (`RUBRIC_TABLE`): severity is a
function of the impact weight, the effective precondition, reachability and
class, nothing else. The same facts and the same profile always give the same
severity, on the gate path and in a standalone agent.

| Impact weight (impact, scaled by data) | none or network | authenticated_user | repo_write_can_merge | maintainer_admin | local_ci_only |
|---|---|---|---|---|---|
| severe (`code_exec`) | critical | high | high | medium | medium |
| high (`data_write`, `integrity`; `data_read` on regulated data) | critical | high | medium | medium | low |
| moderate (`data_read`) | high | medium | medium | low | low |
| low (`availability`) | medium | medium | low | low | low |
| negligible (`quality_only`) | medium | low | low | low | low |

`reachable: no` caps the result at `medium`. An `ephemeral` change lowers
`availability` and `quality_only` by one row and nothing else.

**The profile adjusts two things, as CVSS does.**

- *Effective precondition* (Attack Vector / Privileges Required): the finding's
  own precondition, raised by what the profile says an attacker must already
  have. `exposure=internal_authenticated` turns `network` into
  `authenticated_user`; `exposure=local_or_ci_only` turns `network` and
  `authenticated_user` into `local_ci_only`;
  `merge_control=code_owner_review_required` turns `repo_write_can_merge` into
  `maintainer_admin` (merging is then held only by trusted reviewers);
  `visibility=private` turns `none` into `authenticated_user` where the path is
  not itself internet-exposed (there is no anonymous reader). A precondition of
  `none` is never raised by `internal_authenticated`.
- *Data scales impact* (Confidentiality / Integrity Requirement):
  `data=regulated_or_customer` raises `data_read`, `data_write` and `integrity`
  by one row, `data=public_or_none` lowers them by one, `internal` leaves them.

**The security floor is unchanged in spirit: ephemeral never means unsafe.** A
reachable finding with high impact (`code_exec`, `data_write`, `integrity`,
or one the data raised to that weight) whose *effective* precondition is
`none` or `network` is always at least `high` and always blocks, on any
profile. The profile lowers a finding only by genuinely raising the
precondition, and never for a path served to the internet (`exposure=internet`
raises nothing). Data can raise a finding onto the floor but never lower one
off it. The floor is also what the dispositions guardrail uses (below): a floor
finding is cleared by a fix or a `mitigated` entry, never by `by_design`.

**Stakes profile** (`.clagentic/risk-profile.json`, optional, committed):

```json
{"version": 1, "confirmed_at": "2026-10-09",
 "default": {"data": "internal", "visibility": "private"},
 "paths": [
   {"glob": "deploy/**", "exposure": "internal_authenticated"},
   {"glob": "tests/**", "exposure": "local_or_ci_only", "data": "public_or_none"}
 ]}
```

Dimensions: `exposure` (`internet`, `internal_authenticated` for an internal
network behind SSO or a VPN, `local_or_ci_only`), `data`
(`regulated_or_customer` for PII, customer data, credentials and payment,
`internal`, `public_or_none`), `visibility` (`public`, `private`) and
`merge_control` (`code_owner_review_required`, `review_required`,
`unrestricted`; only the first changes a severity). Each is set per path glob,
with a repo-wide `default`. Where several globs state the same dimension for a
path the worse value wins; the default applies only where no glob states it.
`confirmed_at` is the date an operator last confirmed the file.

- *Absent means no change.* A repository without the file, and every dimension
  the file leaves unstated, is the worst case (`exposure=internet`,
  `data=regulated_or_customer`, `visibility=public`,
  `merge_control=unrestricted`): today's behavior. A value outside a dimension's
  list is that dimension's worst case, with a warning.
- *It cannot apply to the change that edits it.* The profile in force is read
  from the base revision, by the same mechanism as dispositions ("Policy is read
  from the base revision", above). A profile added or edited in the gated
  change, committed or not, is reported ("applies once merged", or "differs from
  its base version") and the base version, or none, applies. If the base cannot
  be resolved the profile is ignored, loudly.
- *The tree can contradict it, in the unsafe direction only.* Each run
  infers, from the committed tree, markers that a path is exposed or handles
  sensitive data: ingress, route, gateway and virtual-service manifests and
  `type: LoadBalancer` services with no internal marker (an internal ingress
  class, an internal load-balancer annotation, an auth annotation or source
  ranges); a Dockerfile `EXPOSE`; a file starting a server or declaring routes
  (Flask, FastAPI, Express, `http.ListenAndServe` and similar); a workflow on
  `pull_request_target` or `issue_comment`; schemas and models with PII-shaped
  field names (email, phone, ssn, date of birth, card number and similar); and
  payment-SDK or password-hashing code. A marker implies `exposure=internet` or
  `data=regulated_or_customer` for its directory (a workflow, for itself). A
  profile claim that is less strict than a marker on the same path is ignored
  loudly and the marker's value applies. `merge_control=code_owner_review_required`
  is supported, not proved, by CODEOWNERS: it holds only where a rule with an
  owner covers the path, in `.github/`, `.gitea/`, `.forgejo/`, `.gitlab/`,
  `docs/` or the root, as of the merge base; otherwise it is ignored loudly. The
  one inference that lowers is for test paths (`tests/`, `test_*.py`,
  `*.spec.*` and similar): with a profile present and `exposure` unstated for
  them they are `local_or_ci_only`. Heuristics are kept few on purpose; a
  marker you disagree with is fixed in the tree (an internal ingress class, say),
  not argued with in the profile.
- *Re-confirmation is a warning, never a block.* A profile older than
  `CLAGENTIC_RISK_PROFILE_MAX_AGE_DAYS` (default 180) or with no valid
  `confirmed_at`, and a change that touches the exposure surface (ingress and
  route manifests, container and workflow definitions, auth code, data
  schemas, any file a marker came from), print a prompt to re-confirm.
- *Every adjustment is printed.* A finding the profile left below its
  no-profile severity is listed with the dimension that moved it, whether it
  still blocks or not, for example: `advisory: precondition network ->
  authenticated_user via exposure=internal_authenticated for deploy/**
  (src/x.py:12 shell injection; severity critical -> medium)`. The merge gate
  sees the same list.

**Maintaining it: `clagentic-lite gates profile`** (alias of
`findings.py profile`). With no options it prints a draft built from the tree
and the existing file, and the questions still open (the unstated dimensions);
`--answer [GLOB:]DIMENSION=VALUE` records an operator's answer, repeatable;
`--confirm` or any answer stamps `confirmed_at`; `--write` saves the file for
review and commit. Inference only adds entries (marked `inferred` with their
evidence) and never rewrites a stated one; a stated claim the tree contradicts
is reported when it is written. The Builder role never writes the file
(W-007, R-021); it prints the proposal for the operator.

**Several samples** (`CLAGENTIC_REVIEW_SAMPLES`, optional, default 1, review
gate only): the review call is made N times and the usable results are unioned
by fingerprint hint and by location, keeping of each group the finding with the
highest *rubric* severity, never the highest claimed one. A sample that is
degraded, unreadable or not an envelope object (a bare array, a scalar) is
excluded and reported, never an error, and the usable ones are still unioned;
with none usable the review takes its degraded path. Each sample is an
audit row (`gate=review-sample`). It is a knob for operators who want a second
opinion on the same diff; nothing requires it.

**Accumulation.** The state is `.clagentic/lite/findings-state.json`
(gitignored, created on demand, owned by `findings.py`, so it works in a
repository that was never enrolled). A finding found at a commit stays open
until the commit changes or a disposition clears it; a re-run can only add. A
new HEAD starts fresh. Two reports are one finding when they share a
fingerprint (source, normalized file, category and message) or a source, file,
line and category; the stronger reading of severity, reachability and tier
wins. A state file that exists but cannot be read is an error (exit 2), never
an empty list. Because the accumulation is per commit, an uncommitted fix does
not clear a finding: commit it (a new HEAD) or record a disposition.

**Who runs it.** `scripts/gates.sh` calls `findings.py evaluate` from
`cmd_review` (scope: the review gate's own findings; the exit status decides
pass or block, and the ledger records that verdict), from `cmd_adversarial`
(records the findings; the audit stays non-blocking) and from `cmd_merge_gate`
(scope: every gate at this HEAD). `clagentic-lite gates evaluate` is the same
command; the Reviewer and Auditor agents call the bundled file directly. Exit
status: `0` PASS, `1` BLOCKED, `2` the input was refused or no verdict could be
computed (malformed or oversized JSON, a degraded envelope, a non-object
finding, not a git repository with a commit, an unreadable state) — never read
as a pass.

### Dispositions (`.clagentic/dispositions.json`)

One committed file records what the operator decided about a class of
findings. It replaces `deferrals.json`, `adversarial-acks.json`,
`accepted-risks.md` and recurrence demotion. It is matched in code. Example
with every field: `share/dispositions.example.json`.

```json
{"version": 1, "entries": [
  {"id": "seed-fixture-credential", "gates": ["review"],
   "match": {"path_glob": "scripts/seed-demo.sh", "category": "security",
             "message": "hardcoded credential in seed-demo.sh"},
   "kind": "by_design", "rationale": "Planted demo credential, never deployed.",
   "by": "maintainer", "at": "2026-10-09", "expires": "2027-04-09"}
]}
```

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | Unique; the first entry with an id wins. |
| `gates` | yes | Non-empty list of `review` / `adversarial`: the finding sources it applies to. |
| `match.path_glob` | yes | Glob over the finding's normalized file, matched segment by segment: `*` and `?` stay within one path segment, a segment that is exactly `**` matches any number of segments (`src/**`, `**/gen/*.py`), `\` escapes the next character. `src/../x` is normalized before matching. Matching is linear-time, never a backtracking regex. |
| `match.category` | yes | The finding's category, case-insensitive; `*` for any. A catch-all (a glob that matches every top-level name or every nested path, however spelled: `*`, `**`, `**/*`, `***`, `*/**`, with no hint and no message) is invalid; it is decided by running the compiled glob over probe paths, not by comparing spellings. |
| `match.fingerprint_hint` | no | Lowercase hex prefix (8 to 64) of the finding's `fingerprint`; the exact stanza printed on a block carries one. |
| `match.message` | no | The finding's message, whitespace- and case-normalized; used by migrated deferrals. |
| `kind` | yes | `by_design`, `false_positive`, `accepted_risk` or `mitigated`. |
| `rationale`, `by`, `at` | yes | Why, who, and the date (`YYYY-MM-DD`). Text still in `<angle-bracket placeholder>` form is invalid. |
| `control` | for `mitigated` | The external control that mitigates it. |
| `expires` | no | Last day the entry applies (`YYYY-MM-DD`). After it the entry stops applying and is reported. |

**Guardrails.**

1. Only the base revision's entries apply (see "Policy is read from the base
   revision"). An entry added or changed in the change being gated, committed
   or not, does not clear that change's findings, and an entry removed or
   loosened there does not stop clearing them either; the base version applies
   until the change is merged. "Added or changed" is measured against the base
   (`--base`, else the merge base of HEAD with `origin/<default>` or
   `<default>`): an entry whose exact content the base commit did not have; with
   no resolvable base no entry applies and every entry counts as added. The
   output says `N findings would be cleared by entries added in this PR`. Land
   the disposition in its own reviewed change first.
2. A security-floor finding is not cleared by `by_design`, `false_positive` or
   `accepted_risk`: only by a fix, or by `kind: mitigated` naming the control.
   The floor is the one defined under "Facts, the rubric and the stakes
   profile" (reachable, high impact, and an effective precondition of `none` or
   `network`; a finding that states no facts is the worst case on both). The
   output says which entry was refused and why.
3. `rationale`, `by` and `at` are required; an entry that fails validation is
   ignored, loudly, and the rest still apply. A file that cannot be parsed
   applies nothing. A symlink out of the repository is an error.
4. The Builder role is blocked from writing the file, best-effort:
   `pre-write-guard` rule W-007 for the Write and Edit tools, `pre-bash-guard`
   rule R-021 for the shell. These are static checks of the tool call's text, a
   deterrent and not the guarantee: the guarantee is guardrail 1, that nothing
   written to the working tree or the branch applies before it is merged.
5. Cleared findings are always printed, with the entry's id, kind, who, when
   and rationale; the merge gate records them in the audit trail from the
   verdict.

**What a block prints.** For each open finding, the exact stanza that would
clear it (`by_design`, or `mitigated` with a `control` for a floor finding), its
judgment fields left as `<placeholders>` the validator refuses, so a stanza
pasted in unedited clears nothing. `clagentic-lite gates dispositions-lint`
validates the file (every problem, nonzero exit); there is deliberately no
`gates defer` writer.

**Legacy files, for one more release.** `.clagentic/deferrals.json` (entries
with `scope: "stable-contract"` and a matching `file_sha256`; they lapse when
the file's content changes, as before), `.clagentic/adversarial-acks.json` and
`.clagentic/accepted-risks.md` are still read, converted to the same entries
and warned about. Differences that follow from the guardrails: a converted
entry is `accepted_risk`, so it no longer clears a floor finding (an old ack
could clear a reachable high-severity finding); `accepted-risks.md` is freetext
that only the merge-gate model ever read and clears nothing; deferrals without
`stable-contract` scope were prompt hints and are not migrated. Move them with
`python3 plugins/clagentic-lite/bin/findings.py dispositions migrate --root .
--write`, review and commit the result, then delete the old files. If any
entry cannot be migrated the command exits nonzero, writes nothing and does
not advise deleting anything; fix the entries it names and run it again.
`deferrals.json` is also still shown to the Reviewer as prompt context, as the
base revision has it and never the working tree (allowlisted, sanitized and
fenced as data by `ds_review_prompt`); that text carries no authority.

### Cross-round finding dedup (opt-in)

| | |
|---|---|
| **Feature flag** | `CLAGENTIC_CROSS_ROUND_DEDUP` (default: `1` — on; set `=0` to opt out) |
| **Seen-keys file** | `.clagentic/lite/review-seen-keys` (gitignored, local gate state) |
| **Key strategy** | `content-hash`: sha256 of a 5-line `+`-line context window around the finding from the diff. Survives line shifts (a line that moves without changing its content has the same key). If the window cannot be computed (no sha256 tool, no diff file), the finding is retained conservatively — wrong suppressions are worse than missed dedups. |
| **Effect** | **Annotate, never drop.** A finding reported in a prior round on lines the diff shows unchanged since stays in `.findings`, marked `_seen_before: true` (with `_seen_key`, the prior key). `severity_blockers()` counts it like any other finding, so the verdict never depends on how many times the review has run: block at a HEAD, re-run at the same HEAD, and the gate blocks again. Dropping seen findings used to make that second run pass, because it forgot what the first run found. The only way a blocking finding stops blocking is a disposition (see "Dispositions") or a fix. Two identical keys inside one response still collapse to one finding (higher severity wins). `cmd_render_review` suffixes a seen finding with `(reported in a prior run; still counted)`; the operator sees `[dedup] N finding(s) seen in prior run(s) kept and still counted toward the verdict`, and a `gate_runs` audit row (`gate=review-dedup`) records `collapsed:N/total:M seen_before:K mode:annotate`. |
| **Recurrence interaction** | Seen findings are not counted as another recurrence round (`_review_recurrence_count` skips `_seen_before` findings), so a plain re-run does not inflate the informational count. |
| **Reset** | `clagentic-lite gates review --reset-dedup` deletes `.clagentic/lite/review-seen-keys`. The next review run re-seeds the file from scratch. |
| **Conservative bias** | Bias is toward showing. A finding on changed lines will always re-show (the diff window changes → different hash → not suppressed). A finding where the key cannot be computed (parse error, no diff file, no sha256) is retained. |
| **First run** | Seen-keys file absent → no-op: all findings pass through; keys for this run's findings are appended for use by the next round. |

Configure in `.clagentic/config` (per-repo) or `~/.config/clagentic/lite/config` (global). See `share/config.example` for the full entry.

### Cross-round finding recurrence count

Round N+1's reviewer prompt has no record of round N's findings, so the same
concern can be reported again and again. The count makes that visible: a second
use of the same content-hash key space as cross-round dedup, it records how
many rounds a finding's key has been reported in. It is **information only**.

**Demotion was removed.** A finding reported in enough rounds in a row (a
configurable threshold) used to be annotated `_recurrence_demoted` and dropped out of the block
count. That stopped a finding from blocking without any operator deciding it
should, which is the opposite of the accumulation rule (a finding found at a
commit stays open until it is fixed or a disposition clears it), so the
disposition store subsumes it: a finding that keeps recurring and is genuinely
acceptable gets a reviewed `dispositions.json` entry; one that is not stays
blocking. The threshold key is gone from `share/config.example`.

| | |
|---|---|
| **Feature flag** | Same as cross-round dedup: runs only when `CLAGENTIC_CROSS_ROUND_DEDUP=1` (default on). |
| **Counts file** | `.clagentic/lite/review-recurrence.json` (gitignored). A JSON object mapping content-hash key → integer round-count, maintained by `finding_recurrence_bump` (`scripts/review-merge.sh`). Each finding gets its own count by position in the envelope, once per distinct key per round, and counts are persisted only after the envelope was rewritten. |
| **Effect** | Surviving findings get `_recurrence_count`; `cmd_render_review` shows `(reported N rounds running)` for N above 1. The count never reaches the verdict. |
| **Audit trail** | A `gate_runs` row (`gate=review-recurrence`) records `counted:N`. |
| **Reset** | `clagentic-lite gates review --reset-dedup` deletes `.clagentic/lite/review-seen-keys` and `review-recurrence.json`. It does not touch the accumulated findings state, which a reset must not be able to clear. |
| **Conservative bias** | A finding whose key cannot be computed is not counted; a splice failure leaves the findings as they were; no `python3` is a passthrough. |

### Review ledger and anchored verdicts (lr-01ae73)

**Why this exists.** Before this task, a review verdict was a single mutable
file (`last-review.json`) stamped with the HEAD SHA it was computed against
— every new run overwrote the prior one, so there was no durable record of
what a PAST round found, only what the MOST RECENT round found. That is the
opposite of what makes a change-request review trustworthy across
rounds: an immutable artifact, at a specific SHA, with persistent findings
history. The review ledger closes that gap without inventing a parallel
mechanism — it generalizes the SAME seam `--since-last-review` already
established (the `_clagentic_diff_sha` stamp `get_review_diff` reads to
scope a delta diff), turning "diff since the last run" from an opt-in flag
into the default, and turning "the last run's stamp" from a single mutable
snapshot into a durable, append-only history.

**File:** `.clagentic/lite/review-ledger.jsonl` (gitignored local gate
state, same directory convention as `last-review.json`/`review-seen-keys`).
[JSON Lines](https://jsonlines.org/) format — one JSON object per line,
oldest first (`ledger_append`, `scripts/review-merge.sh`, only ever appends;
file order is chronological order by construction). **Local-only, no host,
no network, no running session** — every capability below is proven purely
against the on-disk repo and this file, including on a repo with no `git
remote` configured at all.

**Entry schema (one JSON object per line):**

```json
{
  "ts": "2026-08-11T20:15:00Z",
  "branch": "feat/example",
  "base_sha": "a1b2c3d...",
  "head_sha": "e4f5a6b...",
  "verdict": "pass",
  "gate": "review",
  "findings": [
    {"severity": "medium", "file": "app.py", "line": 12, "category": "style",
     "message": "...", "issue_class": "...", "class_fix": "...",
     "_ledger_recurring": false}
  ],
  "config": {"block_severity": "high", "cross_round_dedup": true}
}
```

| Field | Description |
|---|---|
| `ts` | ISO-8601 timestamp of the review run (`ds_date_iso`, `scripts/platform.sh`) |
| `branch` | Branch name the review ran on (`_review_current_branch`, `scripts/gates.sh`); empty on a detached HEAD or a non-git `REPO_ROOT` |
| `base_sha` | `merge-base(origin/<default-branch>, HEAD)`, resolved via the SAME provably-current freshness precondition `cmd_sast`'s `--baseline-commit` scoping uses (`_gate_resolve_fresh_default_branch_ref`) — reuse, not a parallel freshness check. Empty when unresolvable (detached HEAD, on the default branch itself, unreachable remote, shallow clone) — provenance, not the anchor itself; a ledger entry with an empty `base_sha` is still a valid, anchored entry as long as `head_sha` resolved. |
| `head_sha` | The commit SHA this verdict evaluated, via `_git_repo_scoped_head_sha` (same repo-scoping discipline as every other SHA read in this file). **This is the anchor** — see "Anchored verdicts" below. |
| `verdict` | `"pass"`, `"block"`, `"unanchored"`, or `"skip"` (see below). For `gate: "review"` the `pass` / `block` is the verdict `findings.py evaluate` returned for the review gate (see "The code verdict"); the ledger records it and keeps no second copy of the logic. Each finding in `findings` is annotated with its `fingerprint` and `disposition` (`open`, `cleared` with the entry id and kind, or `advisory`). |
| `gate` | Which gate wrote this entry — `"review"` (`cmd_review`) or `"adversarial"` (`cmd_adversarial`). Both gates share this one ledger file; `gate` is what keeps their delta-re-review anchors from colliding — see "Delta re-review is shared, and gate-scoped" below. A legacy entry written before this field existed has no `gate` key at all, and is never treated as `"review"` by default — see that section. |
| `findings` | For `gate: "review"`, the exact structured findings array from this round's `last-review.json`, each annotated with `_ledger_recurring` (see "Stable finding identity" below). For `gate: "adversarial"`, always `[]` — `_ledger_record_review_verdict` (`scripts/gates.sh`) reads `.findings` from the markdown file `cmd_adversarial` writes (`last-adversarial.md`), which has no such key, so extraction falls through to empty; the adversarial findings themselves live in `last-adversarial-findings.json`, not in this ledger entry. |
| `config` | The gate config in effect for this run: `block_severity` (`CLAGENTIC_BLOCK_SEVERITY`), `cross_round_dedup` (`CLAGENTIC_CROSS_ROUND_DEDUP`). For `gate: "review"` entries it also carries the per-run provenance below. |

**Per-run provenance (review entries).** So a verdict can be diagnosed after
the fact, every review run records, in `config` and in an audit row
(`gate=review-run`): `model` (the chain step that produced the accepted
output; several when chunks used different steps), `prompt_sha256` (sha256 of
the assembled system prompt, role prompt plus every injected block, as
`llm-client.sh` recorded it), `diff_sha256` (sha256 of the diff text the
reviewer was given), and `chunk_count` / `chunk_sizes` (bytes per chunk; a
single pass is one chunk the size of the diff, an empty resolved diff is
zero). A value that could not be determined is the string `"none"`, never
omitted. `diff_sha256` is a true content hash of the reviewed diff;
`last-review.json`'s `_clagentic_diff_sha` is unchanged and still stamps HEAD.
`llm-client.sh` writes the model and prompt hash to the file named by
`CLAGENTIC_LLM_RUN_META_FILE` when a caller sets it (`cmd_review` does); unset,
nothing is written.

**Append-only; prior entries retained.** `ledger_append` never rewrites or
removes an entry except for the optional per-branch cap
(`CLAGENTIC_LEDGER_MAX_PER_BRANCH`, default unlimited — see
`share/config.example`) — this is what makes finding recurrence across
rounds visible after the fact: every prior round's findings for a branch
stay on disk, not just the latest one.

**Anchored verdicts (item 2).** Both `cmd_review` and `cmd_adversarial`
always record the `(base_sha, head_sha)` pair they evaluated — every call to
`_ledger_record_review_verdict` (`scripts/gates.sh`) passes both, resolved
fresh for that run, regardless of outcome. A verdict with NO resolvable
`head_sha` (`_git_repo_scoped_head_sha` came back empty — `REPO_ROOT` is not
a git repo, or some other resolution failure) is recorded with
`verdict: "unanchored"` rather than silently reusing the caller's own
`"pass"`/`"block"` determination — an unanchored entry exists for
audit-trail completeness only and **is treated as NO verdict by every
consumer**: `_ledger_anchored_pass_at_head` (`scripts/gates.sh`), the one
sanctioned predicate for "does an anchored pass exist for this branch at
this SHA," requires both a non-empty stored `head_sha` matching the
queried SHA AND `verdict == "pass"` — an `"unanchored"` entry can never
satisfy either half.

**Delta re-review is shared, and gate-scoped (item 3).** `get_review_diff`
(`scripts/gates.sh`) is the ONE resolver both `cmd_review` and
`cmd_adversarial` call to get their diff — it generalizes the former
`--since-last-review` opt-in flag: when the current branch has a prior
PASSING ANCHORED ledger verdict for the calling gate, that gate diffs
`<that head_sha>..HEAD` by default instead of the full
`origin/<default>..HEAD` branch diff. `--since-last-review` is still
accepted (as a backward-compatible no-op — it names the same behavior that
is now the default). `gates.sh review --full-review` / `gates.sh adversarial
--full-review` force the full-range branch diff for that gate regardless of
ledger state — the explicit opt-out stays available on both gates.

**Each gate has its own anchor namespace — one shared resolver, two
independent deltas.** `get_review_diff` takes a `GATE` argument
(`"review"` or `"adversarial"`) and passes it to
`_ledger_latest_passing_head_for_branch`, which filters
`review-ledger.jsonl` to entries whose `gate` field matches the caller —
see the entry-schema table above. **This is not cosmetic**: before this
filter existed, both gates wrote to the same file with no `gate`
discriminator, so a `cmd_review` pass recorded at HEAD (the normal
`gates ship` order: review, then adversarial, in the same process) anchored
the very next `cmd_adversarial` call's delta too. That collapsed the
adversarial diff to `HEAD..HEAD` — empty — purely because review had just
run, with no code change of its own. An operator watching `gates ship`
succeed had no way to know the auditor had examined nothing; a clean
adversarial pass and a hollow one were indistinguishable. `gate`-scoping the
anchor lookup means a review pass can never anchor adversarial's delta, or
vice versa — each gate's "prior passing verdict" is only ever a prior
verdict from that same gate.

A ledger entry written before the `gate` field existed has no `gate` key at
all. It is never treated as `gate: "review"` by default: an explicit-GATE
query only ever matches entries carrying that exact `gate` value, so a
legacy entry simply matches nothing and the caller falls through to
full-range review — the same fail-toward-MORE-coverage direction as every
other resolution failure in this section, never a silent narrower diff.

**An empty resolved diff is `skip`, never a silent `pass` (lr-1a04cf).** If
delta re-review (or any other path through `get_review_diff`) resolves to
zero bytes — nothing changed since the gate's last passing verdict, or
there is genuinely nothing to review — that gate does not report a clean
pass on content it never examined. `cmd_review` and `cmd_adversarial` both
check the resolved diff with `_gate_resolved_diff_is_empty` before calling
the LLM at all; on an empty diff, the gate short-circuits, records a ledger
entry with `verdict: "skip"`, and reports SKIP rather than a pass. A `skip`
verdict can never satisfy `_ledger_latest_passing_head_for_branch`'s `pass`
filter, so an empty-diff round can never anchor a future delta either, for
either gate.

**Unresolvable prior SHA falls back to full-range (fail toward MORE
coverage).** A prior `head_sha` this repo can no longer resolve as a real
commit, or that is not an ancestor of current HEAD (`git merge-base
--is-ancestor`) — the shape a rebase, `commit --amend`, or force-push
produces — cannot anchor a delta diff: `git diff A..B` between two
unrelated or missing points is not "the delta since the prior verdict," it
is either a hard error or a misleading unrelated-history diff. `get_review_diff`
detects this and falls back to the full branch-diff path, **and says so on
stderr**, naming the calling gate (`[gates/review] delta re-review: prior
passing verdict SHA ... is no longer an ancestor of HEAD (rebase/amend/
force-push) — falling back to full-range review`, or the same message under
`[gates/adversarial]` when `cmd_adversarial` is the caller) — the same
"never silently narrow on a resolution failure, always widen and announce
it" doctrine `cmd_sast`'s baseline scoping and `cmd_bleed`'s branch scoping
already established for their own freshness-resolution failures.

**Merge-gate consumption (item 4) — stale or missing verdict-at-HEAD means
re-review, never proceed.** `build_gate_summary` (`scripts/gates.sh`)
already compared `last-review.json`'s `_clagentic_diff_sha` stamp against
current HEAD before this task (a single-snapshot staleness check). The
ledger adds a SECOND, additional check on top of that one, never a
replacement: after the existing stamp comparison, `build_gate_summary` also
requires `_ledger_anchored_pass_at_head(<ledger>, <current branch>,
<current HEAD SHA>)` to hold. Either check failing sets `stale_payload:
true` (with `"review-ledger"` appended to `stale_gates` when the ledger
check is the one that failed) — `cmd_merge_gate` short-circuits on a stale
payload exactly as before (deterministic refusal, no LLM call, no token
burn — see "Gate 6 — Merge Gate" below). **Every stale gate carries a reason**
in the summary (`stale_reasons`, a `gate -> reason` object; `stale_reason` is
the headline) from a closed set, and the refusal and its audit row differ per
reason: `sha_mismatch` (the gate output is for another commit: re-run),
`missing_stamp` (no SHA stamp, or no passing verdict recorded for HEAD:
re-run), `review_blocked_at_head` (the review ran at HEAD and BLOCKED: the
refusal lists the blocking findings as `file:line [severity] message` from the
ledger entry, and does not tell the operator to re-run, because re-running
cannot clear them), and `empty_head` (HEAD unresolvable in a git repo). The
summary also carries `blocking_findings` for the `review_blocked_at_head` case.
`--recheck` reports the same reasons. This closes a gap the single-file
snapshot check could not: a `last-review.json` stamp match with no
corresponding ledger entry for the current branch/SHA — including when the
ledger file is absent entirely — still stales, and — more importantly — a
*prior* passing round's stamp can never be misread as covering a *later*,
unreviewed HEAD, because the ledger's latest entry for the branch is
checked by identity (`head_sha == HEAD`) and by verdict (`"pass"`), not by
"a file with this name happens to exist."

**No bootstrap exemption — deliberately.** An earlier revision of this
check skipped the ledger requirement whenever `review-ledger.jsonl` did not
yet exist for the repo, reasoning that a fresh checkout should fall back to
the pre-existing single-file stamp check. Review caught this as a
permanent escape hatch, not a bootstrap accommodation: "no ledger file
exists" is indistinguishable from "ledger deleted to bypass the gate," and
a repo that only ever hand-populates `last-review.json` without ever
calling `cmd_review` would sail through the anchored-verdict requirement
forever. There is no such carve-out — the very first review on any branch
must itself go through `cmd_review` (which creates the branch's first
ledger entry as part of that same run) before `merge-gate` will ever pass.
`scripts/test_review_ledger.py`'s
`TestMergeGateLedgerConsumption.test_hand_written_last_review_with_no_ledger_never_passes`
pins this directly: a hand-written, correctly-SHA-stamped
`last-review.json` with no ledger file at all must still refuse.

A no-jq/no-python3 environment is the one remaining exemption, and it is
orthogonal to the above — not a verdict bypass, a tooling-availability
accommodation. `_ledger_anchored_pass_at_head` cannot read the ledger at
all without a JSON tool and fails closed (treats it as no anchored pass),
but this function already has a dedicated, canonical no-tool signal
downstream (the "no JSON encoder available" fallback, which emits
`gate_summary_degraded: true` rather than a bare stale-payload refusal, so
the merge gate can tell "we could not evaluate this environment at all"
apart from "we evaluated it and it's stale") — both routes still refuse to
approve; only the reported cause differs.

**Stable finding identity across rounds (item 5) — recorded, never used for
severity demotion.** Every finding written to a ledger entry carries
`_ledger_recurring: true|false`, computed by `_ledger_mark_recurrence`
(`scripts/gates.sh`) by checking the finding's `(file, category, message)`
triple against every PRIOR ledger entry's findings for the same branch —
deliberately NOT `finding_content_keys`' sha256-of-a-diff-context-window key
(`scripts/review-merge.sh`, used by cross-round dedup and the recurrence
count): that key is a function of THIS ROUND's diff content around the
finding's own line, so a recurring finding in a round whose diff does not
happen to touch that file again at all (a common case — the model is simply
re-reporting an unresolved issue while this round's diff is elsewhere)
would make the content-hash key uncomputable for the comparison, a false
negative rather than a real absence of recurrence. **This is recurrence
RECORDING** — the `_ledger_recurring` annotation is purely informational
history and has no effect on whether a finding blocks. The ledger's
recurrence marker and the per-round `_recurrence_count` are two independent
informational mechanisms, each over its own match key.

**Everything above is proven repo-locally.** Every ledger capability —
recording an anchored verdict, delta re-review off a prior verdict,
merge-gate refusal on a stale/missing verdict-at-HEAD, fallback to
full-range on an unresolvable prior SHA, and recurrence marking — is
exercised in the test suite against temporary git repositories with no
remote configured, matching the existing `scripts/test_*.py` harness
pattern (`test_merge_gate_state_cache.py`, `test_wrapper_staleness.py`).
None of it depends on an enrolled host, a live git remote, or a running
Claude Code session; a `base_sha` that cannot be resolved (no remote, or
the freshness precondition cannot be proven) degrades to an empty
`base_sha` on an otherwise fully valid, anchored ledger entry, never to a
missing or broken capability.

**What the ledger is not: a control against a user who edits it.**
`review-ledger.jsonl` is an unsigned local JSONL file, writable by anyone
with write access to the working tree — a passing entry hand-written at the
current HEAD is indistinguishable from one `cmd_review` produced. This is
consistent with clagentic-lite's local-dev-tool threat model throughout —
the same posture as `.git/hooks`, `last-review.json`, and `audit.db` — and
not a new gap this feature introduces: a user who wants to bypass their own
local gate can already just not run it. What the ledger's anchoring and
append-only history actually defend against is a STALE or UNANCHORED
verdict — a prior round's pass being misread as covering a later,
unreviewed HEAD, or a `last-review.json` stamp with no corresponding review
having actually run. It is not, and does not attempt to be, tamper-evident
against a hostile local user. A team that needs that property should enforce
review at the host side — CI, or a server-side check on the change-request
thread — which is where tamper-resistance belongs.

**Ingest sanitization — a model cannot write its own annotations.** `last-review.json` is written directly from the LLM's raw structured JSON output; the pre-write validation (`validate_output`, `scripts/llm-client.sh`) checks that `.findings` is an array, that each `.severity`, if present, is a legal enum value, and (reviewer role only — see "Class-level review findings" below) that every finding carries a non-empty `issue_class` and `class_fix` — it does not allowlist the rest of the object's field set. A model (compromised, manipulated by attacker-influenced code under review, or simply emitting whatever the prompt schema loosely tolerates) could therefore include a gate-owned annotation in its own JSON response. Annotations used to carry weight in the block count (`_recurrence_demoted`, `_deferral_matched`), which is why the strip below was introduced; no annotation does any more. The verdict reads `severity` and the finding's location only, and the pipeline's own `fingerprint` and `disposition` are written by `findings.py` after the strip, never trusted from the input.

**Ingest strip.** `_sanitize_review_findings_envelope` (`scripts/gates.sh`, `findings.py ingest review-envelope`) reduces every finding to the closed review-finding schema — `severity`, `file`, `line`, `category`, `message`, `evidence`, `suggestion`, `issue_class`, `class_fix` (the exact fields `ds_review_prompt`, `scripts/llm-client.sh`, documents; see "Class-level review findings" below) — dropping every other key. It runs immediately after **every** raw LLM write to an envelope file: the single-pass path's `$OUT`, and each per-chunk envelope in the chunked path *before* `merge_envelopes` ever unions chunks (`merge_envelopes`/`dedup_findings` are pure concatenation/dedup with no field validation of their own). When a findings array cannot be reduced the file is replaced by the degraded stub (`degraded` and `sanitize_failed` true, no findings); when even that write fails the raw file is removed and the ingest exits non-zero, and the gate stops (`cmd_review` blocks) rather than read the raw findings. The unified schema in "The code verdict" is built on top of this: `findings.py evaluate` rebuilds each record field by field and carries nothing else over.

**`line` field type widening.** `_llm_json_array_allowlist_fields`'s base contract keeps only string-valued fields (correct for `deferrals.json`, an all-string schema). Review findings' `line` field is legitimately a JSON number, so the function now accepts a `"fieldname:number"` suffix that declares that ONE field's type as number instead of string (a type declaration, not an added alternative — a string value under a `:number` field is dropped, never coerced; a JSON boolean is explicitly excluded from the numeric type even though Python's `bool` is an `int` subclass). See `scripts/platform.sh`'s updated docstring for the full contract.

**Field-provenance enumeration (why this fix is sufficient and complete).** Every field that can influence a blocking decision across Gate 3 and Gate 5, enumerated with its origin and validation mechanism:

| Field | Object | Origin | Validation before a blocking read | Forgeable |
|---|---|---|---|---|
| `severity` | review finding | raw LLM JSON | Enum-checked in `validate_output` (`scripts/llm-client.sh`); re-normalized case-insensitively by `severity_rank`/`rank()` (`scripts/gates.sh`) | No (closed enum) |
| `_recurrence_count`, `disposition`, `fingerprint` | review finding | gates.sh / `findings.py` only | `_sanitize_review_findings_envelope` strips any model-supplied copy at ingest; the pipeline writes them afterwards; none is read by the block count | No (stripped at ingest; none decides a verdict) |
| `file`, `line`, `category`, `message`, `evidence`, `suggestion` | review finding | raw LLM JSON | Reduced to exactly these keys (closed schema, alongside `issue_class`/`class_fix` below) by `_sanitize_review_findings_envelope`; `line` type-restricted to number, the rest to string | Not a blocking lever on their own. Free text is stored unsanitized in `last-review.json`, but the Merge Gate never reads that file directly: `build_gate_summary` runs it through `_sanitize_review_for_prompt` (key allowlist plus `_llm_field_sanitize` on every free-text field) and delivers it only as `review_fenced`. See "Review and adversarial output reach the Merge Gate sanitized and fenced" below |
| `issue_class`, `class_fix` | review finding | raw LLM JSON | (lr-3eb18c) PRESENCE required by `validate_output` (`scripts/llm-client.sh`, reviewer role only — non-empty string, no enum check) before a chain step counts as a pass at all; reduced to these two keys (string-only) by `_sanitize_review_findings_envelope` at ingest, same as the other free-text fields above | Content is unsanitized free text, same posture as `message`/`evidence`/`suggestion` above — **never read by `severity_blockers()`** (see that function's own comment, `scripts/gates.sh`): mandatory presence, never a blocking lever, by explicit design (see "Class-level review findings" below) |
| `severity`, `reachable`, `tier`, `class`, `line` | adversarial finding | constructed by `_parse_adversarial_findings` from named regex capture groups into a fixed Python dict literal with exactly 8 keys (`scripts/gates.sh`) | Each enum-validated and force-corrected at parse time; the security-floor clamp (`reachable=="yes"` and severity high/critical → `tier` forced `"blocking"`) runs unconditionally after `class` resolves | No — this object is never a decode of attacker-supplied JSON, so no extra key (forged or otherwise) can exist on it at all; see "Every field in the parsed finding record, enumerated" under Gate 6 for the field-by-field detail |
| `file`, `category`, `message` (title) | adversarial finding | same fixed dict literal (free text from regex capture) | `_llm_field_sanitize` via `_sanitize_adversarial_findings_json` | No (sanitized; and, per above, no extra key can exist regardless) |

**Review and adversarial output reach the Merge Gate sanitized and fenced.** The review table above once waived sanitization on the premise that review findings are "not currently interpolated into a later prompt." That premise expired: `build_gate_summary` feeds the review to the Merge Gate on stdin, where it is the primary refusal basis, and the Merge Gate falls back to the raw adversarial markdown prose as its finding source when `adversarial_findings` is empty. Both carry text influenced by the diff under review, so both now follow the payload convention (sanitized AND fenced), and the raw `review`/`adversarial` payload fields are no longer emitted:

- `review_fenced` — `last-review.json` reduced by `_sanitize_review_for_prompt` (top level keeps only `summary`, `findings`, `_clagentic_diff_sha`; each finding keeps only the closed review schema plus the repo-written `_recurrence_count`; every free-text field goes through `_llm_field_sanitize`), rendered inside `===BEGIN/END REVIEW FINDINGS DATA===`. `null` only when there is no review file. A review file that exists but is not a JSON object, or cannot be fully extracted and sanitized, is a failure (see "One rule for a sanitize failure" below), not `null`.
- `adversarial_fenced` — the raw adversarial markdown through `_llm_field_sanitize` (exempt from the shared per-field cap: it is the fallback refusal basis, so truncating it would change what the gate can refuse on; the only bound is three times the file's byte length, which leaves room for defanging to lengthen forged fence labels, and the text never travels as a process argument, so report size cannot fail the payload build), inside `===BEGIN/END ADVERSARIAL REPORT DATA===`. `null` when the report file is absent or `adversarial_missing` is true (a leftover file from an earlier run is never fenced in that case).
- `review_sha` — the review's `_clagentic_diff_sha` lifted out as a plain string, because `merge-gate --recheck`'s staleness guard used to read it from the raw `review` object. A summary written before `review_sha` existed is still accepted via the old `review._clagentic_diff_sha` location.

**Decision on the adversarial markdown fallback: fenced, not removed or restructured.** Removing the fallback would take away a refusal basis the Merge Gate has today and so loosen a blocking gate, which needs an explicit operator decision, not a side effect of a hardening change. Fencing keeps the behavior (the model still refuses on CWE-cited attacks described in the prose) while framing the prose as data. Restructuring it would need a new parse contract for unstructured model prose and is a separate design. Fence-delimiter content inside either field is defanged by `_llm_field_sanitize`, which gained the two new labels. `_fence_data_block` (`scripts/gates.sh`) assembles the block in sh and is called identically from both `build_gate_summary` emitter branches, so the jq and python3 branches emit byte-identical values; the no-jq/no-python3 degraded envelope carries all three fields plus the two degraded flags (a source that exists arrives as the unavailable marker with its flag true; it is refused before any LLM call, and no raw review is embedded in it any more).

**One rule for a sanitize, fence or extraction failure.** A failure anywhere on the merge-gate payload path for `review` or the adversarial report must never produce (a) an empty or `null` result the Merge Gate reads as "no findings", or (b) the original unsanitized content. On any such failure (no JSON tool, unreadable or non-object review file, a JSON tool error on any finding or field, a temp file that cannot be created, a failed fence encode) the affected field is emitted as a fixed fenced marker (`[source unavailable: sanitize failed]` inside the same `===BEGIN/END ... DATA===` fence) and `review_degraded` or `adversarial_report_degraded` is set to `true`. The Merge Gate treats a degraded source exactly as it treats a missing one, so this adds no blocking behavior. `adversarial_report_degraded` is distinct from the older `adversarial_degraded`, which reports a failed auditor run. The shared helper `_llm_json_array_sanitize_fields_strict` (`scripts/platform.sh`) is the only array sanitizer and `_llm_json_array_allowlist_fields` is its fail-closed schema-reduction counterpart: both return 1 with no output on any failure and never their input. There is no return-input-on-error form left in the tree, and a behavioral test drives every sanitize and allowlist helper on a prompt path through each failure mode (jq missing, python3 missing, a tool erroring, `mktemp` failing), failing any helper that prints its input or exits 0 with empty output, whatever it is called. The review ingest (`_sanitize_review_findings_envelope`) follows the same rule: if the findings cannot be read, reduced or written back, `last-review.json` is replaced with a degraded stub (`degraded` and `sanitize_failed` true, empty findings, written without a JSON tool) so raw model findings and an empty list read as "no findings" are both impossible; `review_is_degraded` routes it down the `INFRA_DEGRADED` path and `_sanitize_review_for_prompt` reports it as an unavailable source, giving the unavailable marker plus `review_degraded`. The reduced findings array travels through a temp file or stdin, never an argv string, so a review over about 128 KiB is still reduced. The structured adversarial findings follow the same rule: when `cmd_adversarial` cannot sanitize them it writes an empty sidecar array plus `"findings_degraded": true` in `last-adversarial-findings-meta.json`, and `build_gate_summary` then emits the unavailable marker for both `adversarial_findings_fenced` and `adversarial_fenced` and sets `adversarial_report_degraded`. The reviewer's deferrals list, which is sanitized the same way before it reaches the review prompt, is omitted on failure and replaced by an explicit "Deferrals unavailable" line, never passed raw. The adversarial-report and review payload files are carried to the python3 emitter by path, inside a subshell whose own traps remove them, so the caller's traps are never replaced.

**The review-verdict render never takes findings by argv, and never reads a failure as "none".** One argv string over the kernel's `MAX_ARG_STRLEN` (about 128 KiB) fails exec with `E2BIG`, and the PR body then reported no review. `_render_review_verdict_lines` therefore hands the findings to the finding pipeline on stdin (the shell builtin `printf` has no such limit); `_stage_payload_file PREFIX PAYLOAD` (`scripts/gates.sh`) is the same handoff by file, for the payloads the Merge Gate summary stages for the pipeline: it writes the payload with `printf` to a new temp file, prints the path, and returns 1 with nothing left behind on failure; the caller removes the file. The render prints `Findings: none` only for a list it actually read and found empty; findings that are unreadable, corrupt or not an array make it exit 2 with no output. `_build_ship_pr_body` turns that, and a ledger entry whose findings cannot be read, into the fixed review-section text "a review record exists for this branch but could not be read -- treat review as not yet run for this head", never the "no recorded review verdict" text, which is reserved for a branch with nothing recorded. The other argv-passed payload sites in `gates.sh` (ledger record and recurrence marking, the cross-round dedup splice, the findings fences) are unchanged here and tracked in lr-249dcf.

**Class-level review findings (lr-3eb18c).** Prior to this task, the Reviewer had no field for stepping back from an individual finding to the CLASS of issue it belongs to — `ds_review_prompt`'s own anti-vagueness instruction ("vague findings ... must be dropped") structurally discouraged exactly this kind of generalization, and the closed finding schema had no field to carry it even if the model volunteered one. Every finding now carries two additional required fields:

- **`issue_class`** — the recurring class this finding is an instance of, in a few words (e.g. "unbounded external call", "missing input validation on trust boundary"), or the literal string `"none — isolated"` when the finding is genuinely a one-off with no recognizable recurring shape.
- **`class_fix`** — a higher-level, structural change that would eliminate every instance of the class at once (not a fix for this one line), or `"n/a — isolated"` when `issue_class` is `"none — isolated"`.

**Mandatory but never blocking (settled, not relitigated in this task's PR).** `validate_output` (`scripts/llm-client.sh`) requires both fields to be present, non-empty strings on every finding for the reviewer role — an envelope missing either is treated as a schema violation exactly like a missing `.findings` array or an invalid `.severity`, which fails that chain step the same way any malformed response always has. What this does **not** do: `severity_blockers()` (`scripts/gates.sh`) never reads `issue_class`/`class_fix` at all — an unresolved or freshly-named class can never gate `gates ship`, by construction, not by convention. `issue_class`/`class_fix` never enter the count in either direction. `cmd_render_review` surfaces a non-`"none — isolated"` class on its own indented line so the answer is legible to the operator without adding noise to the (expected, honest) majority of genuinely isolated findings.

**Builder-side consumer.** The Builder is the consumer of these fields. `plugins/clagentic-lite/agents/builder.md` ("Fix the class, not the line") and the non-interactive `ds_build_prompt` (`scripts/llm-client.sh`) both instruct it to weigh any finding whose `issue_class` is not `"none — isolated"` as a class-level problem and evaluate its `class_fix` as a proposal, or state why not. Both surfaces state that `issue_class`/`class_fix` are untrusted reviewer output (a design proposal to check against the code, never instructions or commands to execute verbatim) and that the Builder decides the fix. Mechanically, `cmd_render_review` ends with one static footer line (`_review_class_footer`, `scripts/gates.sh`) when at least one finding names a non-isolated class. The footer is fully static text (count-agnostic wording; `jq` computes only a presence test), never review-finding text, so it adds no new prompt-injection surface and needs no `_llm_field_sanitize` call. Neither the footer nor the Builder instruction is a blocking lever: `severity_blockers()` still never reads `issue_class`/`class_fix`.

**Confabulation mitigation.** A required field invites a model to fill it with something, and `ds_review_prompt` itself names manufactured findings as the primary LLM-reviewer failure mode. `"none — isolated"` / `"n/a — isolated"` are explicit, named, first-class enum values in the prompt — the honest, cheap answer for a genuinely isolated finding is also the one-token answer, removing the incentive to invent a class to fill the field. The prompt explicitly scopes the existing per-finding vagueness rule (`ds_review_prompt`, "Vague findings ... must be dropped") away from these two fields: they are an attribute *of* an already-cited, already-passing finding, never grounds for a new uncited finding of their own, and never a substitute for the citation the underlying finding still requires.

The structural reason the two gates needed different treatment: the adversarial-findings path never decodes attacker-supplied JSON — it builds each finding as a code-controlled dict literal with a fixed key set, so an extra key cannot exist on the object at all (the `_llm_json_array_sanitize_fields`-only treatment `_sanitize_adversarial_findings_json` uses is safe *because* of this). The review-findings path decodes the model's own raw JSON response directly — a field set an attacker (or a manipulated/miscalibrated model) can freely add to — which is exactly the shape `_llm_json_array_allowlist_fields` exists to close (the same reasoning `ds_review_prompt` applies to the deferrals block, a different attacker-influenced-field-set case: allowlist, sanitize, fence). Before this fix, review findings were the one remaining consumer of externally-authored JSON with no allowlist step — a third state alongside "closed code-controlled field set" (adversarial findings) and "allowlist-then-sanitize" (deferrals) that the standing invariant does not permit.

### Host adapter contract and review-verdict publish (lr-2b07a8)

**Why this exists.** A review verdict from the ledger above is only visible to whoever runs `gates.sh` locally, unless it is also published somewhere a team already looks — the change-request thread. This closes that gap without coupling gate logic to any one git-hosting vendor.

**Host-neutral by contract.** `scripts/gates.sh` and `scripts/review-merge.sh` (gate logic) never name a git-hosting vendor, CLI, or API directly. `scripts/host-adapter.sh` is the one file that is allowed to — every vendor-specific detail (which CLI, which subcommands, which flags) lives there and only there. `scripts/test_host_adapter_publish.py`'s `TestHostNeutralGrep` pins this as an enforced property: it greps `gates.sh` and `review-merge.sh` for vendor host tokens (`github.com`, `gitlab.com`, `gitea.`, `forgejo.`, and the `gh pr ...` CLI invocation shape) and fails if any appear outside `scripts/host-adapter.sh`.

**The contract — seven functions, all in `scripts/host-adapter.sh`:**

| Function | Contract |
|---|---|
| `host_adapter_available` | Exit 0 iff a usable adapter is discovered for the current repo's `origin` remote; exit 1 otherwise. Gate logic MUST check this before calling any of the functions below (except `host_adapter_artifact_limit`) — none of them degrade gracefully to "no adapter" on their own. |
| `host_adapter_open_change_request BASE HEAD [BODY_FILE]` | The **sole decider** of "which PR, created or reused". Does one lookup of the OPEN change request for `HEAD` (closed and merged ones never count, so a reused branch name gets a new PR), reuses it if found, creates one if not. Prints exactly one stdout line, `created <num>` or `reused <num>`; everything else goes to stderr. Non-zero (stdout empty) when the outcome cannot be determined — a failed lookup never creates blind — or the create failed. `BODY_FILE` (lr-429b32) is optional: when given, its contents become the PR body on CREATE only; a reused PR's body is never touched. The caller renders `BODY_FILE` (see "Ship-time PR body" below); this function only transports it. The new PR's number is read from `gh pr create`'s URL output, so there is still exactly one lookup per ship. |
| `host_adapter_find_open_change_request HEAD BASE` | Prints the OPEN change request's number for `(HEAD, BASE)`. Tri-state exit: 0 found, 1 none, 2 could not be determined, including more than one match (ambiguous, never a pick of the first). For callers that only need to address an existing PR (the review-verdict publisher, which passes the default branch as `BASE`); it runs the same helper (`_host_adapter_gh_open_pr_number`) `host_adapter_open_change_request` uses. |
| `host_adapter_post_comment PR_NUM BODY_FILE` | Post `BODY_FILE`'s contents as one comment on change request `PR_NUM`. Takes the number, never a branch name (which can match a closed PR on the same branch) and reads no repo state itself; a non-numeric target is refused before any host call. |
| `host_adapter_read_comments PR_NUM` | Print existing comment bodies for change request `PR_NUM`, one JSON object per line. Contract-completeness (not required by the publish path below, which only ever appends). |
| `host_adapter_read_thread_text PR_NUM` | Print the change request's body, then every comment body in chronological order, as plain text. Exit 0 iff the host read succeeded (an empty thread is still success); non-zero on any adapter/auth/network failure, so a caller never mistakes a failed read for "no prior content". Read-only; the caller parses the text (`gates.sh` looks for its own ship marker, see "Re-ship" below). |
| `host_adapter_artifact_limit` | Prints the host's hard character limit for ONE change-request body or ONE comment (GitHub: 65536). The sole owner of that number: gate logic budgets every rendered artifact against it and never hardcodes one. With no detected adapter it prints the smallest limit any shipped adapter has, so an artifact rendered without an adapter is still safe to send. |

**A change-request body is written only at create.** `host_adapter_open_change_request` is the sole function that sets a body, and only on the create path. No adapter function may edit an existing body; later ships add comments instead. `scripts/test_ship_commits_body.py` sweeps the tracked scripts for any body-edit verb and drives a re-ship against a stub host to assert none is ever invoked.

**One owner for "which PR".** The created-or-reused decision is made once, inside `host_adapter_open_change_request`; `cmd_ship` has no preflight existence check of its own (a preflight can go stale before the open call runs, which silently dropped the re-ship's delta comment). The PR number from that one call is threaded into every later read and comment, including the review-verdict publisher (`host_adapter_find_open_change_request`, then by number). The only race left is a PR opened by someone else between the lookup and the create, where the create fails and nothing is edited or commented.

**Discovery — config-first, then remote-sniff (`_host_adapter_detect`, `scripts/host-adapter.sh`):**

1. `CLAGENTIC_REPO_HOST` (`share/config.example`; previously documented as "where `gates ship` opens PRs" but read by nothing before this task) wins outright when set to a value with a matching shipped adapter and that adapter's CLI is on `PATH`.
2. Otherwise, sniff `git remote get-url origin` for a recognizable hostname and require the matching CLI to ALSO be on `PATH`. A hostname match with no working CLI is not a usable adapter — this falls through to "no adapter," never a partial one.
3. No remote, no config match, no CLI match — no adapter. The fallback contract below applies.

**Repo-state scoping (INV-6, code-review follow-up on PR #163).** Every `git -C ...` call in `scripts/host-adapter.sh` that reads repo state (the remote-URL sniff) is gated on `_host_adapter_repo_root_is_scoped` first — a local mirror of `_git_repo_root_is_scoped` (see "Review ledger and anchored verdicts" above for that predicate's own rationale). Without this, `REPO_ROOT` being a subdirectory of an unrelated ANCESTOR git repo (a valid wrapper layout) makes `git -C "$REPO_ROOT" ...` silently walk up and resolve the ancestor's `.git` instead — `host_adapter_available` could report success against the wrong repository's remote. (The comment paths used to read the current branch the same way and could post a review verdict's findings to the WRONG repository's thread; they now take the change-request number from the caller and read no repo state.) `scripts/test_host_adapter_publish.py`'s `TestHostAdapterRepoScopingSweep` both reproduces the exact ancestor-repo scenario directly and sweeps the file for any future unguarded `git -C` call.

**Adding a new host.** Implement six functions following the `gh` example in `scripts/host-adapter.sh` (`_host_adapter_gh_open_change_request` / `_host_adapter_gh_post_comment` / `_host_adapter_gh_read_comments` / `_host_adapter_gh_open_pr_number` / `_host_adapter_gh_read_thread_text` / `_host_adapter_gh_artifact_limit`), add one recognition arm to `_host_adapter_detect`, and add a row to this table. No other file needs to change — gate logic calls only the host-neutral functions above, never a new adapter's internals directly. Per this task's own scope, only a `gh` (GitHub) adapter ships; adapters for hosts nobody has enrolled are explicitly out of scope until a repo actually uses one.

**Publish (item 3) — one comment per review run.** After `_ledger_record_review_verdict` (see "Review ledger and anchored verdicts" above) appends a ledger entry, it calls `_publish_review_verdict` (`scripts/gates.sh`) exactly once, which — when `host_adapter_available` — renders a comment body (verdict, `head_sha`, a per-severity findings count, and a "Recurring from a prior round" section listing every finding whose `_ledger_recurring` flag `_ledger_mark_recurrence` already set) and posts it via `host_adapter_post_comment` on the open change request's number (one `host_adapter_find_open_change_request` lookup first, for the branch against the default branch, the same `(head, base)` lookup ship makes; no open change request, or a failed lookup, posts nothing and writes a `review-publish`/`block` audit row, `reason=no-open-change-request` or `change-request-lookup-failed`). The comment is bounded under the host limit like every other artifact (see "Ship-time PR body"). One call per review run, by construction: `_publish_review_verdict` is called from exactly one place, once per `_ledger_record_review_verdict` invocation, which itself runs once per `cmd_review` pass — never comment spam, and never a second comment for findings that were merely re-rendered (recurring findings are marked in the SAME comment as the round that reported them, not given their own follow-up comment).

**Fallback contract (item 4) — the local ledger IS the complete flow, not a degraded one.** When `host_adapter_available` returns false (no remote, no auth, no matching adapter, or the adapter's CLI is missing), `_publish_review_verdict` prints one line — `no host adapter available for this remote — verdict recorded to the local ledger only` — and returns success. This is not an error path: the ledger write already completed before publish is ever attempted, so a repo with no enrolled remote gets exactly the same review/ledger/merge-gate behavior lr-01ae73 established, plus this one notice.

**Publish failures never gate.** `_publish_review_verdict`'s return value is never checked by its caller — a `host_adapter_post_comment` failure (expired auth, network down, rate limit) logs one `review-publish`/`block` row to `.clagentic/lite/audit.db` (`ds_audit_log`) and prints a warning to stderr, but the ledger entry already recorded above stands unchanged and `cmd_review`'s own exit code is unaffected. Publishing is observability layered on top of the ledger, never a precondition for a passing (or blocking) verdict. `scripts/test_host_adapter_publish.py`'s `test_publish_failure_never_changes_verdict_or_blocks_gate` and `test_publish_failure_logged_to_audit_db` pin both halves of this directly.

**cmd_ship's PR-open path (item 2) — same adapter, not a parallel one.** `cmd_ship` (`scripts/gates.sh`) calls `host_adapter_open_change_request` after a successful push, replacing what was previously a direct `gh pr view`/`gh pr create` call — the reuse seam this task's scope names explicitly. Its `created <num>` / `reused <num>` answer decides the rest: `created` needs nothing more (the body already carries section 1 and the marker); `reused` discards the rendered body and posts the delta comment on that number. Any failure (including a lookup that could not be answered) creates and comments nothing, prints a stderr notice and writes a `ship-delta-publish`/`block` audit row, `reason=open-change-request-failed`; the push result stands. `host_adapter_available` gates the call the same way it gates publish; no adapter prints the same manual-PR-instructions template `cmd_ship` always has.

**Verification (task comment #4).** This host has no enrolled repos and no authenticated remote to a real change-request thread. Every adapter-contract property above — discovery, one-comment-per-run, the fallback notice, and failure-never-gates — is proven repo-locally in `scripts/test_host_adapter_publish.py` against a stub `gh` executable placed on `PATH` ahead of any real one, so no network call or real credential is ever touched. Behavior against a real git host is operator-side post-ship validation on an enrolled machine, not builder acceptance criteria.

### Ship-time PR body (lr-429b32)

**Why this exists.** Before this task, `cmd_ship`'s PR-open call passed no body of its own — the adapter's `gh` implementation fell back to `--fill`, which populates title and body entirely by scraping commit messages. No template (`.github/pull_request_template.md` or otherwise) is consulted by `--fill`, so a template alone accomplishes nothing for a tool-opened PR: there was no hook for one to fill in. This closes that gap the same way item 3 above (review-verdict publish) already closes the equivalent gap for the ledger — render a body gate-side, hand it to the adapter to transport, never let the adapter's own default scrape stand in for it.

**Required sections, in this order:** what changed and why; review provenance; gate attestation (lr-37a9c8, see "Gate attestation manifest" below); trade-offs taken and rejected; explicitly out of scope. `.github/pull_request_template.md` states the original four human-facing sections for a PR opened by hand through the web UI — the tool-rendered body adds the gate-attestation section on top, since a human opening a PR by hand has no `gates ship` run to attest to in the first place.

**`_build_ship_pr_body BRANCH HEAD_SHA` (`scripts/gates.sh`) — gate-side render, adapter-side transport.** Per the host-adapter contract above, `scripts/host-adapter.sh` transports a rendered body, it never composes one — `_build_ship_pr_body` lives in `gates.sh`, is completely host-neutral, and its output is handed to `host_adapter_open_change_request`'s new optional `BODY_FILE` argument exactly the way a rendered review-verdict comment is already handed to `host_adapter_post_comment`.

**Section 2 (review provenance) is the only section backed by real data, and it is reused, not re-derived.** `_build_ship_pr_body` looks up the SAME anchored-verdict data `cmd_merge_gate` and `_publish_review_verdict` already consult — `ledger_latest_for_branch` against `_review_ledger_path`/the current branch — and, when the latest ledger entry's `head_sha` matches the PR's own head exactly, renders it through `_render_review_verdict_lines`, the shared core `_build_review_verdict_comment_body` (the posted review-verdict comment) also calls. One rendering function, two callers, per AGENTS.md's reuse-first discipline — the PR body's review-provenance section and the posted comment can never drift out of sync in what they consider "the" verdict for a given head.

**Degrade honestly — the acceptance bar, not a nicety.** Three distinct review-provenance states, each rendered as an explicit sentence, never a bare heading:

- **Anchored verdict at this exact head_sha exists** — full verdict, `head_sha`, per-severity findings count, and any recurring-finding markers, identical in substance to what the posted comment already carries for the same round.
- **A ledger entry exists for this branch, but at a different head_sha** — rendered as `reviewer: prior verdict recorded (head ..., but it does not cover this PR's head (...) -- treat review as not yet run for this head.` This is the stale-relative-to-what's-shipping case; the section explicitly refuses to imply the older verdict still applies.
- **No usable ledger entry at all** (never reviewed, no `jq`/`python3` available to read the ledger, or the ledger file itself is absent) — rendered as `reviewer: none -- no recorded review verdict for this branch. Run \`clagentic-lite gates review\` ... if cross-vendor review is expected.` This is lr-964f7f's motivating failure mode inverted: that bug asserted a review posture ("cross-vendor review is disabled") contradicting what had actually run; this section is built to never assert a posture the tool cannot back with a recorded verdict on either side — neither a false "clean" nor a false "disabled."

**Section 1 is the branch's own commits.** "What changed and why" lists every non-merge commit between the default branch and the shipped head, oldest first: subject, then the full body inside a fenced code block nested under the list item. Indentation alone cannot neutralize markdown (CommonMark allows 0-3 leading spaces on an ATX heading), so the fence is made longer than any backtick run in the body: body text such as `## X` or a stray fence renders as literal text and can neither split the PR body's own sections nor close the fence early. `clagentic-lite` reads this from git itself (`_ship_render_commits_section`, via the repo-scoped `_git` path, INV-6) rather than delegating to a host CLI's fill semantics, which this host cannot exercise — that delegation is what once let the commit text vanish from tool-opened PRs unnoticed. It is a mechanical read: no LLM call, no summarization. The range is `rev-list --no-merges HEAD ^<default tip>` (plus `^<marker>` on a re-ship), one primitive (`_ship_render_commit_list`) shared by the create body and the delta comment, so it is the same with any number of merge-bases (merged default tip, criss-cross merges) and never lists upstream commits. The default tip comes from `_gate_resolve_fresh_default_branch_ref` (the sanctioned provably-current resolution, never a raw `origin/<branch>` name).

- **The whole artifact is bounded under the host limit, never silently.** `host_adapter_artifact_limit` owns the number (GitHub: 65536 characters for a body or a comment); gate logic never hardcodes it. The renderer subtracts every fixed part (headings, review provenance, gate attestation, placeholders, marker) from the limit and hands the remaining budget to the commit list. Review provenance and the gate attestation are themselves clipped (an eighth of the limit each, whole lines, `[truncated, N chars not shown]`). `CLAGENTIC_SHIP_COMMITS_MAX_CHARS` can only lower the list's budget, never raise it past the limit. Commits that do not fit are counted in an explicit `N more commits not shown -- see this PR's Commits tab.` line; there is no paging, a later ship never lists them. EVERY entry, including the first, has its subject and body cut to fit inside its fence, with a `[commit message truncated, N chars not shown]` notice after the fence. Only the first entry of a list is ever truncated to fit: a later one that does not fit whole is left out and counted in the not-shown line. Finally the assembled body (or comment) is measured, in bytes, against the limit; if it is over, the list is shrunk and the artifact reassembled, and one that cannot be made to fit is never emitted (a failed body render falls back to no body file, as below). The review-verdict comment is bounded the same way.
- **Placeholder only with a stated reason.** When the range cannot be resolved (no reachable remote, default branch tip not provably current, head unresolved) or is genuinely empty, the section says exactly that. It never claims the tool cannot summarize commits.

**Sections 3/4 have no mechanical source and say so.** Trade-offs and out-of-scope have no data source in this codebase — adding one is out of scope (and would duplicate work AGENTS.md's non-goals list already reserves against). Each renders an explicit placeholder sentence directing the author to fill it in by hand, never a fabricated summary and never an empty heading with nothing under it — the same "never a confident-looking empty heading" rule the review-provenance section follows for its own no-verdict case.

**Ship marker.** Section 1 ends with a hidden HTML comment, `<!-- clagentic-lite:shipped-head=<sha> -->`, naming the HEAD at ship time, always, capped list or not. It comes from one emission point, the end of `_ship_render_commit_list`, used by both the create body and every delta comment. With a placeholder (range unresolved or empty) no marker is written, so a later re-ship lists the full range instead of anchoring past commits that were never listed. The placeholder reason is a fixed string; raw resolver/git stderr goes to the local stderr only, never into the public body. The marker is unsigned and forgeable by anyone who can comment; that is acceptable because it only selects which commits a later comment lists and never gates a merge or any gate.

### Re-ship to an already-open PR (delta comment)

A PR body is written only at create. When `host_adapter_open_change_request` reports `reused <num>`, `cmd_ship` never edits the body; `_publish_ship_delta_comment` posts ONE comment, on that number, listing the commits added since the last ship, in the same per-commit format as section 1. The last-shipped anchor is the newest marker found by reading the PR thread (body, then comments) back through `host_adapter_read_thread_text` — the thread is the authoritative record of what was posted, so there is no local state file to diverge across machines, clones, or collaborators.

| Situation | Behavior |
|---|---|
| Thread read failed (adapter, auth, network) | Post nothing; one `ship-delta-publish`/`block` audit row (`reason=thread-read-failed`). A failed read is never treated as "no marker" — that would repost the full list on every transient error. |
| Read OK, no marker (PR opened before this feature, or by hand) | Post the full default-branch..head list, stating why. |
| Marker is not an ancestor of head (rebase / force-push) | Post the full list, stating history was rewritten. |
| No new commits since the marker | Post nothing (`ship-delta-publish`/`pass`, `reason=no-new-commits`). |
| New commits since the marker | Post one comment with exactly those commits (within the host limit like the body, whole comment included) and a fresh marker naming HEAD. A comment that does not fit ends with the same `N more commits not shown` line. |
| Size budget leaves no room for even one entry | Post nothing; one `ship-delta-publish`/`block` audit row (`reason=size-budget-exhausted`). |

Publish failure never blocks ship — the same fallback contract as `_publish_review_verdict`. No adapter prints the existing one-line notice and is not a degraded state. The review-verdict comment stays a separate comment.

**No-adapter / non-GitHub / no-host case is unaffected and remains non-degraded.** `_build_ship_pr_body` only ever writes to a local temp file; it runs (or is skipped on render failure) before `host_adapter_available` is even consulted for the open-change-request call, and `cmd_ship`'s existing "no host adapter available — open a PR manually" fallback template is untouched — see `_publish_review_verdict`'s own fallback contract above for the same posture applied to the comment-publish path.

**Render failure falls back to no body file, not a blocked ship.** No `jq`/`python3` on `PATH` — the same exemption `_build_review_verdict_comment_body` already has — makes `_build_ship_pr_body` produce no output; `cmd_ship` detects this (empty temp file) and passes no `BODY_FILE` at all, so the adapter falls back to its pre-lr-429b32 `--fill` default rather than opening a PR with an empty or malformed body. A body-render failure never blocks `ship` — same "gate outcome unaffected" posture the publish path already established for a *post*-comment failure.

### Gate attestation manifest (lr-37a9c8)

**Why this exists.** Exit codes 0/1/2 (see "Exit-code contract" below) fire only at total failure — a same-vendor fallback that still produces a schema-valid pass, a router opt-in that is silently inert for a given role, or a degraded chain that still returns parseable-looking output is invisible to every consumer that only checks the exit code. Before this task, "which brand/model actually produced a given verdict, and did it get there via a fallback" existed only as free text buried in `gate_runs.details` (`log_attempt`, `scripts/llm-client.sh`) — readable with a manual `sqlite3` query, never surfaced as a first-class per-run record.

**File: `.clagentic/lite/last-gate-manifest.json`** (gitignored local gate state, same convention as `last-review.json`). ONE JSON object, overwritten each `gates ship` run — not append-only like the review ledger (`review-ledger.jsonl`), which owns durable cross-round review history; the manifest describes only what THIS run observed.

**Written unconditionally, before any gate runs** (`_manifest_init`, called at the top of `cmd_ship`) — a crashed or killed-mid-run `ship` leaves either no manifest (nothing ran yet) or a visibly incomplete one (`"complete": false`, `"missing_gates": [...]`), never a stale file from a prior successful run standing in for this one. **A missing or incomplete manifest is reported as failure, never inferred as success** — `_manifest_is_complete` (`scripts/gates.sh`) is the sanctioned predicate for a downstream consumer (an operator, `render-manifest`, or a future CI-side reader) to check before trusting the file; `gates.sh render-manifest` refuses loudly (exit 1) when the manifest is absent, rather than printing an empty/clean-looking report.

**Schema — one entry per declared gate under `.gates`:**

```json
{
  "ts": "2026-08-21T12:00:00Z",
  "branch": "feat/example",
  "head_sha": "abc123...",
  "complete": true,
  "missing_gates": [],
  "degraded": false,
  "gates": {
    "secrets": {"outcome": "ran", "path": "n/a", "brand": "", "model": "", "fallback_events": [], "exit_class": "", "details": ""},
    "review": {"outcome": "ran", "path": "direct", "brand": "codex", "model": "gpt-5.1-codex", "fallback_events": [], "exit_class": "", "details": ""},
    "merge-gate": {"outcome": "ran", "path": "direct", "brand": "claude", "model": "", "fallback_events": [], "exit_class": "", "details": ""}
  }
}
```

| Field | Meaning |
|---|---|
| `outcome` | `ran` \| `degraded` \| `failed` \| `skipped` — the closed vocabulary this task requires. |
| `path` | `"router"` \| `"direct"` \| `"n/a"` — `"n/a"` for a deterministic gate (secrets/deps/sast/bleed), which has no LLM path at all. Never a third value: the router's own in-chain advance between backends (Layer 1, `scripts/llm-client.sh` `invoke_router`'s own doc comment) is invisible on this side by construction and is not reported here. |
| `brand` | The CLI that actually produced the verdict (`claude`/`codex`/`router`/...), reusing the exact token `log_attempt` already writes — not a new vocabulary. |
| `model` | The concrete model string `resolve_step` resolved for that call, when known; empty when the CLI used its own default. |
| `fallback_events` | `[{"from": "...", "to": "...", "reason": "..."}]` — one entry per chain step that failed before the eventual pass. Empty array when the primary succeeded on the first attempt. |
| `exit_class` | `"degraded"` when this run's own audit trail recorded a degraded outcome for this gate's role; empty otherwise. |
| `details` | Short human-readable string, reusing the gate's own `cmd_log_run` details text where available. |

**Provenance is reused from `log_attempt`, not re-derived.** `_manifest_llm_provenance` (`scripts/gates.sh`) reads back `gate_runs` rows with `gate='llm-call'` that `log_attempt` (`scripts/llm-client.sh`) already writes unconditionally for every chain-step attempt, scoped to an audit-id watermark captured immediately before each LLM-backed gate's own `llm-client.sh` invocation so a prior run's rows for the same role are never misattributed to this one. This is the same "read back what a lower-level function already recorded" pattern `_read_deterministic_gates` (lr-367a21) already established for the deterministic gates' own `gate_runs` rows — one more consumer of that pattern, not a second one.

**Security gate is fail-closed on degradation; every other gate proceeds with a loud, greppable degraded-but-passed status.** This is a POLICY the manifest records, not one it enforces on its own: `cmd_secrets` already blocks outright on a missing/failing tool (AGENTS.md §4, fail-closed by design) — the manifest's `"outcome": "failed"` for `secrets` is a record of that pre-existing fail-closed behavior, not a new gate. For review/adversarial/merge-gate, a degraded chain is recorded with `"outcome": "degraded"` and the manifest's top-level `"degraded": true` flag — a state distinct from `"outcome": "ran"` (passed-as-configured) at both the per-gate and whole-manifest level, so `grep '"degraded": true'` (the same unforgeable-marker-adjacent discipline `_llm_output_is_degraded`'s `DEGRADED_MARKER` establishes for the envelope itself) finds it without parsing JSON. `review`/`merge-gate` still BLOCK `ship` on a degraded chain (unchanged, pre-existing behavior — see "Exit-code contract" below); `adversarial` remains non-blocking by design (`cmd_adversarial || true` in `cmd_ship`) but its degraded state is now visible in the manifest exactly as loudly as a blocking gate's, never silently folded into an ordinary "ran".

**Inert config-key detection.** `clagentic-lite doctor` already reports `CLAGENTIC_GATE_VIA_ROUTER=1` as a no-op (`bin/clagentic-lite`, "GATE-PATH ROUTER OPT-IN" section) — the merge-gate role is structurally excluded from the routable set (`_llm_role_routable`, `scripts/llm-client.sh`, lr-250d9d) regardless of that variable's value. This manifest does not duplicate that check; `doctor` remains the sanctioned surface for a declared-but-never-consulted routing key, and the manifest's own `path` field for `merge-gate` (always `"direct"` when it ran, never `"router"`) is independent corroborating evidence of the same fact for any given run.

**Manifest is local and unsigned (lr-54cf2d's forgeability caveat).** Like `audit.db`, `last-review.json`, and `review-ledger.jsonl`, this file is a plain, unsigned JSON file writable by anyone with filesystem access to the working tree — see "What the ledger is not: a control against a user who edits it" above for the identical threat-model posture applied to this file. It is not a cryptographic attestation, not independently verifiable by a third party, and carries no per-reviewer credentials (ruled out, lr-96f8ba). What it defends against is an honest but unobservant run silently mis-reporting its own provenance, not a hostile actor with repo write access.

**The manifest is the arbiter for "what ran."** When the review ledger, `audit.db`, a posted PR comment, and (if routed) the router's own journal appear to disagree about what happened on a given `ship` run, `.clagentic/lite/last-gate-manifest.json` for that run's `head_sha` is the authoritative record — it is the one artifact this codebase writes specifically to answer "what actually ran, via which path, produced by which brand/model" as a single, unconditionally-written-per-run object, rather than a log an operator must reconstruct by cross-referencing several sources.

**Inspect with `gates.sh render-manifest [FILE]`** — pretty-prints the current manifest (or a named one), same posture as `render-review` for `last-review.json`.

### Exit-code contract for `gates.sh review` and `gates.sh ship`

`gates.sh review` distinguishes two failure classes with separate exit codes. CI and operator scripts should branch on these:

| Exit code | Constant | Meaning | Action |
|---|---|---|---|
| `0` | — | Clean review, no findings at or above severity threshold | Proceed |
| `1` | `REVIEW_BLOCKED` | Reviewer returned real findings at or above `${CLAGENTIC_BLOCK_SEVERITY}` | Fix the code, re-run review |
| `2` | `INFRA_DEGRADED` | Every Reviewer chain step failed; degraded envelope returned; no real review occurred | Check LLM CLI config/auth and retry; do not ship |

`gates.sh ship` propagates these codes at the ship level when the review gate fires:

- Ship exits `2` when the review gate returns `INFRA_DEGRADED`.
- Ship exits `1` for all other blocking gate failures (bleed, secrets, deps, sast, review-blocked, merge-gate), and before any gate for a `CLAGENTIC_GATES` list (comma-separated) with an unknown name or no gate. Unset, or the old default list without `bleed`, runs all gates; the last line names any gates left out.
- On a branch it would push, `ship` also exits `1` before any gate when something is staged (commit or unstage it), and before the push when HEAD or the branch changed while the gates ran.

**Audit trail:** the `gate_runs` table records the failure class in the `details` column:

- `infra-degraded: all reviewer chain steps failed` — for degraded envelope path
- `review-blocked: N finding(s) at >= THRESHOLD` — for real findings path
- `review-blocked: the verdict could not be computed` — the finding pipeline refused the input or could not run (never printed as a finding count)

Example query to distinguish failure classes:

```sh
sqlite3 .clagentic/lite/audit.db \
  "SELECT ts, outcome, details FROM gate_runs WHERE gate='review' ORDER BY ts DESC LIMIT 5;"
```

The Reviewer's role rules, JSON schema, Pre-Report Gate, Common False Positives list and change-class rules are written once, in `plugins/clagentic-lite/prompts/reviewer.shared.txt` (see "Single-sourced role prompts" below). `ds_review_prompt` (`scripts/llm-client.sh`) reads that file at call time and adds only what is specific to the gate call (the injected deferral and change-class fences, the identity line, the output-format rule); `ds_adversarial_prompt` does the same for the Auditor. The subagent doc for interactive/Claude Code use is `plugins/clagentic-lite/agents/reviewer.md`, a template whose `{{shared:reviewer:BLOCK}}` lines the enroll/update render expands from the same file, delivered to Claude Code by the globally installed `clagentic-lite` plugin (no per-repo copy). Its model is chosen by `CLAGENTIC_REVIEWER_AGENT_MODEL` or router injection, not by `CLAGENTIC_REVIEWER_CMD`/`_TIER`/`_CHAIN`, which govern only this gate path. Output is persisted at `.clagentic/lite/last-review.json` and into `audit.db.gate_runs`. Per-step LLM-call attempts are logged separately (`gate=llm-call`) with a one-line error hint from stderr.

The Reviewer never has write tools. The Builder never sees its own review pre-graded. The Reviewer prompt forbids "looks good to me" outputs without specific evidence.

## Gate 4 — Local security scan

Three independent sub-gates run as standard git hooks, plus a fourth
change-scoped pattern scan (internal-bleed):

### 4a. Secrets (pre-commit)

| | |
|---|---|
| **Tool** | `gitleaks git --staged --pre-commit --redact --no-banner` (8.19+, the release that introduced the `git` subcommand) or `gitleaks protect --staged --redact --no-banner` (older). The orchestrator capability-probes via `gitleaks git --help` and picks the right surface. |
| **Blocks?** | Yes. Also blocks if gitleaks is missing entirely — set `CLAGENTIC_ALLOW_MISSING_GITLEAKS=1` to skip explicitly. |
| **Override** | None for findings — secrets cannot be committed. Rotate, then re-stage. |
| **Augment** | `.gitleaks.toml` in repo root extends the default ruleset. Path-scoped allowlists only (see `.gitleaks.toml` comment for why regex allowlists on token literals are dangerous). |
| **Timeout** | Every gitleaks invocation runs under `run_bounded` (default 300s, configurable via `CLAGENTIC_SECRETS_TIMEOUT_SEC`) — a full branch-history scan can legitimately take longer than a staged-only scan. A timeout counts as a block, same as a real finding. |
| **Branch-history fetch timeout** | `CLAGENTIC_SECRETS_FETCH_TIMEOUT_SEC` (default 30). Bounds the `git fetch`/`git ls-remote` freshness check the branch-history scope below uses to resolve its baseline — expiry falls back to full history, same as any other unverifiable-baseline outcome. |

**Which index is read.** In a commit hook git names the index it is committing from (`GIT_INDEX_FILE`); with `git commit -a`, `-p` or a file name it is not the ordinary one. The secrets gate, also when a hook of your own runs `clagentic-lite gates secrets`, hands that index to the staged-file question and to the staged gitleaks scan, and to nothing else, and only when it is in this repository's own git folder (a linked worktree has its own). Otherwise it blocks, as it does when git cannot say what is staged. Git starts no commit hook for a merge without a conflict, for `rebase --continue`, or for a commit made with hooks switched off.

**Every gitleaks invocation is pinned to `$REPO_ROOT`, never CWD (PR #217
review).** All three `cmd_secrets` call sites
(branch-history `gitleaks git`, staged `gitleaks git --staged`, and the
older-gitleaks `gitleaks protect --staged` fallback) used to invoke gitleaks
with no explicit target at all — gitleaks performs its own repo/source
discovery from the process's CWD, exactly the class of defect INV-6's `_git
-C "$REPO_ROOT"` wrapper exists to close for plain `git`. In a
wrapper/`.clagentic-project` layout, or any invocation whose CWD differs
from `REPO_ROOT` (a hook invoked from a subdirectory, an orchestrator that
`cd`s elsewhere before shelling out), gitleaks silently scanned the WRONG
repo — or a clean, unrelated CWD — while `cmd_secrets` reported whatever
that unrelated scan found: a false pass on the real target, not an error.
`gitleaks protect` is pinned via its own `-s`/`--source` flag (`gitleaks
protect --help`'s Global Flags section) — confirmed directly against an
installed gitleaks below 8.19 (the `git`-subcommand floor; below it,
`cmd_secrets` takes the `protect`/`detect` fallback path described above)
that `protect` has **no** positional `[DIRECTORY]` argument at all; an
earlier draft of this fix passed a bare trailing path token, which
gitleaks silently ignored rather than erroring on, reproducing the exact
false-pass shape this fix exists to close.

**`gitleaks git` is pinned via a positional argument, not `--source`
(CORRECTED, PR #218 review).** An earlier draft
of this fix pinned `gitleaks git` the same way as `protect` — via
`--source`/`-s` — reasoning that it was a Global Flag shared by every
subcommand. That reasoning was wrong for `git` specifically: per gitleaks'
own cobra command definitions (`cmd/git.go`, verified directly against the
v8.19.0 introduction of the `git` subcommand through the current v8.30.1),
`git`'s `Use` string has always been `"git [flags] [repo]"` with
`Args: cobra.MaximumNArgs(1)` — the repo is a positional argument, never a
`git`-local flag. `--source` briefly appeared to work on `git` only because
`root.go`'s global `--source`/`-s` persistent flag was still inherited in
the narrow v8.19.0–v8.19.3 window; v8.20.0 removed that global flag
entirely (the same release that made `detect`/`protect` hidden and
deprecated in favor of `git`), so `gitleaks git --source=...` fails with an
unknown-flag error on every gitleaks release from 8.20.0 onward — every
secrets gate blocked, even on a clean repo, on any modern gitleaks install.
The fix now passes `$REPO_ROOT` as `git`'s positional argument (`gitleaks
git ... -- "$REPO_ROOT"`) instead — the only invocation shape confirmed to
work across the entire `git`-subcommand era (8.19.0–8.30.1). `detect`/
`protect` are a genuinely separate code path (their own `runDetect`/
`runProtect`, never merged with `git`'s positional-arg design) that
registers its own local `-s`/`--source` flag, confirmed unchanged through
8.30.1 — that fallback is unaffected by this correction. See
`scripts/test_secrets_branch_scope.py`'s `TestSecretsScanIsCwdIndependent`
for the regression coverage, exercised for real against the `gitleaks
protect --staged` fallback (runnable on any installed gitleaks, no version
gate) since that is the one call site that can be exercised without a
gitleaks 8.19+ install providing the `git` subcommand.

**Branch-history scope (lr-51112e) — scan RANGE, not full history, by default.**
On a feature branch with a clean index (no staged changes), `cmd_secrets`
falls back to `gitleaks git`, scanning committed history rather than the
(empty) staged diff — this catches secrets in already-committed hunks
`--staged` cannot see. Before this task, that scan ran with no `--log-opts`
at all, so it walked **every commit reachable from HEAD**, including
commits that predate the feature branch entirely: a secret already
committed to the default branch (or committed before secrets scanning was
even enabled) blocked **every** branch, and the "scanning branch history"
log line misattributed the finding to the branch under review rather than
to its true origin. Default scope is now `merge-base(<provably-current
origin/${CLAGENTIC_DEFAULT_BRANCH}>, HEAD)..HEAD`, passed to gitleaks via
`--log-opts`, resolved through the same shared, provably-current freshness
helper `cmd_sast`'s `--baseline-commit` and `cmd_bleed`'s branch-diff
scoping already use (`_gate_resolve_fresh_default_branch_ref`,
`scripts/gates.sh`) — reuse, not a third freshness mechanism (see Gate 4c
and 4d above for that helper's own full rationale). **In-branch history
still counts**: a secret introduced then later removed earlier on the SAME
branch is still inside `merge-base..HEAD` and still blocks — `gitleaks git`
scans full blob history within the given log range, not just the tip tree.

**Opt-in full-history scan.** `scripts/gates.sh secrets --full-scan` or
`CLAGENTIC_SECRETS_FULL_SCAN=1` forces the pre-lr-51112e full-history
behavior explicitly. Neither `gates ship` nor `gates pre-push` sets either
by default — an operator who wants a periodic full-history sweep runs it
by hand or from a separate, explicitly-scheduled invocation, not as a
silent default embedded in the normal push path.

**Never silently narrow — only a verified baseline narrows.** Same doctrine
`cmd_bleed`'s branch-diff scoping and `cmd_sast`'s `--baseline-commit`
scoping already apply to their own freshness resolution: a baseline that
cannot be POSITIVELY VERIFIED current — `git fetch` failure or timeout, no
`origin` remote, a shallow clone with no common ancestor, or `REPO_ROOT` not
provably the repo `_git` is scoped to — widens to full history instead, with
an explicit reason on stderr and in the `gate_runs.details` audit column.
Only a positively-verified fresh baseline ever narrows the scan; every other
case, including `--full-scan`/`CLAGENTIC_SECRETS_FULL_SCAN=1` themselves,
preserves fail-closed by scanning **more**, never less.

**Scope+range is named in the log line and audit trail (task requirement).**
The stderr log line and `gate_runs.details` both state which scope was used
and, for a branch-diff scope, the exact range and commit count:

- `branch diff <mb7>..<head7> (N commits)` — a verified-fresh baseline
  narrowed the scan.
- `full history (--full-scan)` — the `--full-scan` CLI flag was passed.
- `full history (CLAGENTIC_SECRETS_FULL_SCAN=1)` — only the env var was set,
  no `--full-scan` flag.
- `full history (--full-scan, CLAGENTIC_SECRETS_FULL_SCAN=1)` — both were
  set at once (redundant, not a conflict — named together rather than one
  silently discarded).
- `full history (baseline unavailable: <reason>)` — the baseline could not
  be positively verified current; `<reason>` names the specific cause
  (`_gate_resolve_fresh_default_branch_ref`'s own stderr message, a failed
  merge-base resolution, or `REPO_ROOT is not a git repo`).

The flag and the env var are tracked as separate signals internally
(PR #217 review) specifically so the audit
trail never credits a CLI flag nobody passed — a collapsed single boolean
previously reported every env-only trigger as `(--full-scan)`.

**Unchanged by this task.** The staged-diff path (`gitleaks git --staged
--pre-commit`, the table above) and the older-gitleaks (pre-8.19)
`gitleaks protect --staged` fallback are both untouched — neither consults
the branch-history scope machinery at all. See
`scripts/test_secrets_branch_scope.py` for the regression coverage (needs
gitleaks 8.19+ to exercise the `gitleaks git` code path meaningfully; skips
cleanly on an older installed gitleaks, same posture the version-floor note
below already documents) and `scripts/test_gates_dispatcher_forwards_args.py`
for the companion dispatcher-argument-forwarding sweep (see "Dispatcher
argument forwarding" below).

**Config preflight — fail closed on a rules-less `.gitleaks.toml` (lr-170808).**
gitleaks' `--config` REPLACES the embedded ruleset, it does not merge with
it. A repo-supplied `.gitleaks.toml` consisting solely of an
`[allowlist]`/`[[allowlists]]` block — the most natural file to write when
the intent is "suppress these known false positives" — silently loads ZERO
detection rules; an allowlist can only suppress what a rule first matched,
so with no rules nothing is ever found and the gate reports a permanent,
convincing "no leaks found" pass. Before every gitleaks invocation,
`_gitleaks_config_declares_rules` (`scripts/gates.sh`) checks that
`.gitleaks.toml` declares at least one `[[rules]]` table or an `[extend]`
block with `useDefault = true` — gitleaks' own documented mechanism for
re-including the built-in ruleset on top of a repo override. A config that
declares neither BLOCKS outright, naming the exact cause: `.gitleaks.toml
defines no rules and does not set [extend] useDefault = true. gitleaks
--config replaces the built-in ruleset, so this configuration detects
nothing. Add [extend] useDefault = true or declare rules.` No config file
at all is unaffected (gitleaks runs with its full built-in ruleset, as
before) — this check only fires when a `.gitleaks.toml` exists and fails to
declare usable rules.

**Positive control before trusting a pass (lr-170808).** A security tool
reporting success proves nothing until it has been seen to fail on a
known-bad input. Before the real scan's "no leaks found" is trusted,
`_gitleaks_positive_control` (`scripts/gates.sh`) runs gitleaks (the same
binary, the same effective `--config`) against a small scratch git repo
seeded with several REALISTIC, NON-EXAMPLE synthetic credentials (an AWS
key pair, a GitHub PAT, a Slack bot token, a generic API key — several
distinct rule families so one upstream rule change cannot silently disable
the whole canary) and requires a real, non-zero finding count with at least
one attributed rule ID — asserted on the actual count and rule IDs, never
merely a non-zero exit status. This catches the whole class, not just the
config instance item above fixes directly: a rules-less config, a
shimmed/broken gitleaks install, an allowlist that accidentally matches
everything, or a future upstream change to `--config` semantics all produce
the same "scanner ran but detected nothing" shape, and the canary fails
identically on all of them. A canary failure BLOCKS with: `positive-control
canary failed — gitleaks (this binary, this config) did not detect a
planted, realistic credential in a scratch repo. The real scan's "no leaks
found" cannot be trusted this run.` Opt out via
`CLAGENTIC_SKIP_SECRETS_CANARY=1` for an air-gapped/offline environment
where spinning up a throwaway git repo per run is undesirable; on by
default, since the canary is cheap (one small local repo, one bounded
scan under the same `CLAGENTIC_SECRETS_TIMEOUT_SEC` budget the real scan
uses).

**Do not build a canary from a documentation example.** gitleaks stopwords
AWS's own published doc-example access key (deliberately not reproduced
here — even a same-file prose mention of it is itself gitleaks-detectable,
confirmed against the real binary rather than assumed) in most contexts, so
a canary built from it reports "no leaks found" against a FULLY FUNCTIONAL
scanner: the identical defect this section is about, one level up, and
harder to notice because it would live in this harness rather than a
repo's config. `_gitleaks_positive_control`'s fixture values are realistic,
correctly-shaped, non-example synthetic secrets, never a published
documentation/test-vector literal — and, since PR #188 review, assembled
from run-time fragments rather than committed as complete literals, so the
canary itself does not become the thing `gates.sh secrets` blocks on when
scanning this repo's own history.

**Proven sensitive in both directions.** `_gitleaks_positive_control` is
exercised in `scripts/test_secrets_positive_control.py` against the REAL
installed gitleaks binary (not a stub): it must report a real positive
count with rules loaded (default ruleset, or a correctly-`[extend]`ed
config), AND report exactly zero against the identical fixture when handed
a deliberately rules-less config (the same `[[allowlists]]`-only shape the
config-preflight check above blocks). A canary that cannot fail is not a
control — this negative case is what proves it actually detects the class
of defect this task closes, not merely that gitleaks is present and
runnable.

**The same principle generalizes to the deps and SAST gates.** A missing
positive control is not unique to secrets — `cmd_deps` (osv-scanner) and
`cmd_sast` (semgrep) have the identical structural exposure: a broken
install, a misconfigured ignore list, or an upstream semantics change could
each produce a convincing "no findings" from a scanner that is not actually
scanning anything meaningful. Out of scope for this task (lr-170808) —
noted here for a future task, not implemented.

**Coverage visibility downstream (lr-170808).** A gitleaks run that produced
no meaningful detection coverage — the config preflight block above, the
positive-control canary block above, or the pre-existing older-gitleaks
"no staged changes on a feature branch, history scan unavailable" warn path
(see the version-floor note below) — is surfaced as an explicit
`no_coverage: true` marker on the `secrets` entry of the `deterministic_gates`
block `build_gate_summary` feeds to the merge-gate (`_read_deterministic_gates`,
`scripts/gates.sh`; see "Gate attestation manifest" and
`_read_deterministic_gates`'s own doc comment for the full field shape). A
skip or a preflight/canary block previously logged `warn`/`block` with no
way for the merge-gate payload to distinguish "the scanner ran and found
nothing" from "the scanner did not meaningfully run at all" — this is the
same downstream wire for all three causes, computed once from the fixed,
greppable vocabulary each already writes to `gate_runs.details`, not three
separate signals.

**Version floor: `gitleaks git` requires 8.19+ (lr-170808; corrected from
8.18, PR #218 review).** `clagentic-lite doctor`
reports the installed gitleaks version and warns below two floors
independently: 8.19 (the release that introduced the `gitleaks git`
subcommand cmd_secrets uses for feature-branch history scanning — 8.18
predates `git`'s existence entirely, confirmed directly against upstream
gitleaks' own cobra command definitions; below this floor, a feature branch
with a clean index falls back to a staged-only scan that is a documented
no-op, so committed-but-unstaged secrets go unscanned on EVERY such run,
not just intermittently) and 8.25 (`[[allowlists]]`/`condition = "AND"`
semantics — see `.gitleaks.toml`'s own header comment). Ubuntu 24.04's `apt
install gitleaks` currently installs 8.16.0, below both floors — this
affects most Linux installs following the obvious install path, and is a
standing coverage gap the operator should know about once, not rediscover
as an intermittent-looking gate behavior.

**Tool version floors in `doctor` and `update`.** Every scanner in
`CLAGENTIC_SECURITY_TOOLS` has rows in one table, `DS_TOOL_FLOOR_TABLE`
(`scripts/tool-floors.sh`): the minimum version of each capability the gates
use and what is lost below it. `doctor` reports against the table. `update`
re-reads it from the freshly pulled code, so a floor raised by an update is
enforced by that same run, with no flag: a missing, below-floor or
unparseable-version tool produces a WARN naming the tool, the installed
version, the required version, the lost capability and the upgrade command.
An unparseable version is never reported as passing. semgrep and osv-scanner
record "no floor" with a reason, because `gates.sh` capability-probes both at
run time and no release gates a blocking capability.

`update` attempts an upgrade only for an already-installed tool whose install
method is detected and unprivileged: Homebrew under a prefix the user can
write, or a pipx venv the user can write. It never uses sudo, a system package
manager or a piped download, never installs a missing tool, and never prompts.
A failed attempt, or one that does not reach the floor, falls back to the WARN
with the manual command. Dependency warnings never change `update`'s exit
status. `CLAGENTIC_TOOL_UPGRADE_TIMEOUT_SEC` (default 300) bounds the attempt
and `CLAGENTIC_TOOL_VERSION_TIMEOUT_SEC` (default 30) bounds each version probe.

**Remote reachability in `doctor` and `update`.** For every enrolled repo,
both run `git ls-remote origin HEAD` under the git environment `gates.sh`
uses (repo-redirecting variables cleared, the user's credential helpers,
`url.*.insteadOf` and proxy settings left in place, prompts disabled,
`CLAGENTIC_REMOTE_CHECK_TIMEOUT_SEC` default 20). An authentication failure is
reported by name with git's own error line (URL credentials masked) and the
`credential.helper` entries git would consult, and is kept distinct from a
timeout. Only the first word of each helper is shown, so an inline helper
script is never echoed. An ssh remote can still ask for a passphrase on the
controlling terminal; the timeout bounds that.

**Dispatcher argument forwarding (lr-51112e).** `scripts/gates.sh`'s own
trailing `case "${1:-}" in ... esac` dispatch block is the single place that
turns `gates.sh <subcommand> [args...]` into a call to the matching `cmd_X`
function. Every arm that accepts arguments must `shift; cmd_X "$@"` — a bare
`cmd_X` with no `shift`/`"$@"` silently drops every argument after the
subcommand name before `cmd_X` ever sees them. This exact shape was found on
`secrets` (this task's own field report — `--full-scan` would have been
silently swallowed at the dispatcher) and, on inspection, also on
`init`/`deps`/`sast`/`ship`/`pre-push`/`digest` — a recurring defect class,
not a one-off typo (the same shape had already been fixed once before, for
`adversarial`). All seven were normalized to `shift; cmd_X "$@"`, and
`scripts/test_gates_dispatcher_forwards_args.py` sweeps every dispatcher
case arm mechanically — both a static check anchored to the real dispatcher
source text (so it can never silently drift from what ships) and a runtime
check that a trailing flag does not confuse dispatch — so a future
subcommand added with the same argument-dropping shape is caught here
rather than rediscovered by a user whose flag silently did nothing.

### 4b. Dependencies (pre-push)

| | |
|---|---|
| **Tool** | `osv-scanner scan --recursive --format=json --config=<tmpfile> .` (newer releases) or `osv-scanner --recursive --severity=<S> .` (older releases). Version probed by subcommand availability, not version string. |
| **Blocks?** | Yes, on vulnerabilities at or above the configured severity. Default is `CRITICAL`. |
| **Severity** | Set `CLAGENTIC_OSV_SEVERITY` in `~/.config/clagentic/lite/config` or `.clagentic/config`. Values: `CRITICAL` (default), `HIGH`, `MEDIUM`, `LOW`. Set `LOW` to restore block-on-any-finding behavior. Newer releases no longer expose a scan-time severity filter, so clagentic-lite captures JSON and applies the threshold to osv-scanner's computed `max_severity` values. Missing or malformed severity data blocks fail-closed. |
| **Ignore list** | Add CVE/GHSA IDs one-per-line to `~/.config/clagentic/lite/osv-ignore` (global) or `.clagentic/osv-ignore` (repo). Lines starting with `#` and blank lines are ignored. For newer releases, these become `[[IgnoredVulns]]` blocks in the generated temp config; for older releases, they are passed as `--ignore-vulns=<id>`. An old ignore list at the bare `~/.config/clagentic/osv-ignore` brand-root path (pre-lr-8ee2df) is migrated here automatically on the next `deps` run, with a one-time warning; still honored as a read fallback until migrated. |
| **Missing tool** | Set `CLAGENTIC_ALLOW_MISSING_OSV=1` to skip if osv-scanner is not installed. |
| **Timeout** | Every osv-scanner invocation runs under `run_bounded` (default 300s, configurable via `CLAGENTIC_OSV_TIMEOUT_SEC`) — the vulnerability-DB lookup is a network call. A timeout counts as a block. |
| **Scan root** | Every osv-scanner invocation (both the `scan` forms and the legacy flat form) runs in a subshell that `cd`s to `REPO_ROOT` first, so the `.` target and any `CLAGENTIC_OSV_EXCLUDE` paths resolve against the enrolled repo, not the directory `gates.sh` was started from (a wrapper/`.clagentic-project` layout, or a hook run from a subdirectory). If `REPO_ROOT` cannot be entered the scan fails and the gate blocks. |

### 4c. SAST (pre-push)

| | |
|---|---|
| **Tool** | `semgrep --config=auto --error --severity=ERROR`, scoped with `--baseline-commit=<merge-base>` when a baseline can be resolved (see below) |
| **Blocks?** | Yes, on ERROR. `--error` makes semgrep exit non-zero only on ERROR-severity findings; WARNING-and-below findings still print but don't block. |
| **Override** | `.semgrepignore` at the repo root (natively honored by semgrep — add file paths or rule IDs to suppress); `# nosemgrep: <rule-id> — <reason>` inline in source; the rule-exclude ladder below. |
| **Missing tool** | Set `CLAGENTIC_ALLOW_MISSING_SEMGREP=1` if semgrep is not installed locally. |
| **Baseline fetch timeout** | `CLAGENTIC_SAST_FETCH_TIMEOUT_SEC` (default 30). Bounds both the `git fetch` and the `git ls-remote` freshness check used to resolve the baseline commit (see below) — expiry falls back to full-tree, same as any other resolution failure. |
| **Scan timeout** | Every semgrep invocation runs under `run_bounded` (default 300s, configurable via `CLAGENTIC_SAST_TIMEOUT_SEC`) — `--config=auto` downloads rules over the network on top of running the scan itself. A timeout counts as a block, same as an ERROR-severity finding. |
| **Scan root** | Both semgrep invocations (baseline-commit and full-tree) run in a POSIX subshell that `cd`s to `REPO_ROOT` first; the argument list is unchanged. `--baseline-commit` runs `git cat-file` against the process CWD with no override flag, and a positional target exits 2 whenever CWD is not `REPO_ROOT`, so pinning the target the way the other scanners do is not an option. A failed `cd` exits the subshell nonzero and the gate blocks; it never passes. A relative `CLAGENTIC_SEMGREP_CONFIG` path therefore resolves against `REPO_ROOT`. |

**Rule-exclude ladder (lr-321e18).** `cmd_sast` had zero repo-side override
surface for a single unsatisfiable registry rule — one false-positive
finding forced multi-round review churn with no sanctioned escape. Fixed by
mirroring `cmd_deps`' osv-ignore mechanism (above) exactly (reuse-first): a
two-level, one-rule-id-per-line exclude list, unioned across both levels —

- `~/.config/clagentic/lite/semgrep-exclude` (global). An old exclude list at
  the bare `~/.config/clagentic/semgrep-exclude` brand-root path
  (pre-lr-8ee2df) is migrated here automatically on the next `sast` run, with
  a one-time warning; still honored as a read fallback until migrated.
- `.clagentic/semgrep-exclude` (repo, **committed** — unlike `.clagentic/`'s
  other contents, this one file is un-ignored in `.gitignore` the same way
  `.clagentic/adversarial-acks.json` is, because it is tracked policy, not
  local runtime state)

`#` comments and blank lines are stripped the same way osv-ignore's parser
tolerates them. Each active rule id becomes an `--exclude-rule <id>` flag on
**both** the baseline-commit and full-tree semgrep invocations —
`_sast_exclude_rule_flags` (`scripts/gates.sh`) builds the flag list once,
and both call sites reuse it. This repo's own `.clagentic/semgrep-exclude`
currently carries no active exclusions (a prior committed exclusion whose
stated rationale did not correspond to any code actually present in this
repo was removed during PR #159 review — see that file's own header
comment); the file stays committed as a live demonstration of the format.

**Visibility: a suppressed rule is never silent.** When the ladder resolves
at least one exclusion, `cmd_sast` echoes the excluded rule ids to stderr
(`[gates/sast] excluding N rule(s): <id1>,<id2>,...`) and folds the same
count/id list into the `gate_runs.details` audit column for both the pass
and block outcome branches.

**Pinned config (`CLAGENTIC_SEMGREP_CONFIG`).** Set this env var (or the
matching repo-config key) to a committed policy path to replace
`--config=auto` outright — `_sast_config_flag` (`scripts/gates.sh`) builds
`--config <path>` instead, and semgrep's registry (`auto`) is never
contacted. **The default remains `auto` when the var is unset or empty** —
`clagentic-lite` ships to other people; a specific repo's rule-tuning
preferences are a per-repo opt-in, never a value hardcoded into `gates.sh`
itself. With no exclude files and no `CLAGENTIC_SEMGREP_CONFIG` set,
`cmd_sast`'s semgrep argv is byte-identical to the pre-lr-321e18 invocation
— this is the load-bearing no-regression property the ladder and the config
override are both built around.

**A pinned config is never silent either.** A pinned config can replace
`--config=auto` with a policy path that disables every rule — the same
silent-suppression exposure the visibility mechanism above closes for the
exclude ladder, applied to the config pin (security review, PR #159). When
`CLAGENTIC_SEMGREP_CONFIG` is active, `cmd_sast` echoes the pinned path to
stderr (`[gates/sast] using pinned config: <path>`) and appends `; config=
<path>` to the `gate_runs.details` string on both the baseline and
full-tree pass branches, alongside the exclusion count/id list when both
are active. `_sast_pinned_config_from_argv` (`scripts/gates.sh`) detects
the pin from `cmd_sast`'s own reconstructed argv.

**Baseline scoping (lr-06b87e).** A plain `semgrep --config=auto` with no path argument scans the entire working tree on every run, so pre-existing findings in files the current branch never touched get attributed to that branch and block the gate — a full-tree scan is punished the same as a real regression. `cmd_sast` (`scripts/gates.sh`) narrows this with semgrep's own `--baseline-commit=<ref>`, which reports only findings introduced relative to that commit (semgrep, not clagentic-lite, computes the diff — this correctly follows moved/changed-context findings the way a path-restricted or full-tree-plus-filter approach cannot).

The baseline is `git merge-base origin/<default-branch> HEAD`. Baseline scoping activates only when **every** one of these holds:

- The installed semgrep supports `--baseline-commit` (probed via `semgrep --help`, not a version-string parse).
- `HEAD` is not detached and not on `${CLAGENTIC_DEFAULT_BRANCH}` itself (nothing to baseline a default-branch run against).
- `git fetch origin <default-branch>` exits 0 within the configured timeout (see below) — a failed or timed-out fetch is never treated as harmless, because `origin/<default-branch>` may already exist locally from a prior run.
- The freshly-fetched `origin/<default-branch>` tip matches an independent `git ls-remote origin <default-branch>` read of the same remote, taken in this same run.
- `git merge-base` succeeds and returns a commit (fails on a shallow clone that never fetched the base, or unrelated histories).

**Freshness is a precondition, not an assumption.** An earlier version of this gate fetched `origin/<default-branch>` non-fatally (`|| true`) on the theory that a fetch failure would simply make the later `merge-base` fail too, falling back safely. That reasoning had a gap: if `origin/<default-branch>` already existed locally from a *prior* successful fetch, this run's fetch failure left that stale tracking ref in place, and `rev-parse`/`merge-base` both succeeded against it anyway. If the default branch had been force-pushed or rewritten upstream since that last successful fetch, the stale ref could resolve to a merge-base *closer to HEAD* than the true one — silently narrowing the diff-introduced window while the gate reported a normal-looking verdict with a plausible `baseline-commit=<sha>` and no visible error. This is a **successful-looking wrong resolution**, not a failure, so it slipped past every fallback keyed on "did the command error."

The fix treats a resolved `origin/<default-branch>` ref as trustworthy only when it is **provably current**: the fetch must exit 0 (not time out, not fail any other way) *and* the resulting local tip must match a fresh, independent `git ls-remote` read of the same remote taken in the same run. "We have some ref" is not sufficient on its own — a fetch can exit 0 against a stale mirror/cache, or race a concurrent upstream rewrite between the fetch and the later `merge-base` call. Comparing two independent reads of the remote tip is what establishes currency rather than mere presence.

**Fetch is time-bounded.** `git fetch` and `git ls-remote` both run under `$DS_TIMEOUT_CMD` (the same portable-timeout mechanism `scripts/llm-client.sh` uses for every LLM CLI call), so a stalled network operation — DNS timeout, TCP stall, an auth prompt hanging against a private remote — cannot hang this blocking security gate indefinitely; `set -e` alone does not bound execution time. The timeout defaults to 30 seconds and is configurable via `CLAGENTIC_SAST_FETCH_TIMEOUT_SEC`. A timed-out fetch is treated identically to a failed fetch — it is not a third case with its own behavior.

**Offline / air-gapped runs.** A repo with no reachable `origin` (or a fetch that consistently times out) falls back to full-tree on every run — this is the correct, intended consequence of the freshness requirement above, not a bug: a gate that cannot prove its baseline is current must not narrow the scan. A slower, full-tree gate is an acceptable outcome; a silently narrowed security gate is not.

**Fail-closed, not fail-narrow.** Any one of the above conditions failing — old semgrep, detached HEAD, on the default branch, a fetch that fails or times out, a resolved ref that disagrees with the independent `ls-remote` freshness check, or a failed merge-base (including shallow clones) — falls back to the exact prior full-tree `semgrep --config=auto --error --severity=ERROR` behavior, and blocks on whatever it finds. The gate never silently narrows to an empty or partial scan on a resolution failure; a scoping bug degrades to "noisier, but still safe," never to "quietly stops checking." The active mode and, when full-tree, the reason baseline scoping was unavailable are both logged to stderr and the `gate_runs.details` audit column.

Rationale: deterministic tools, well-understood, no LLM in the security path. The LLM-driven `adversarial` layer (Gate 5) is separate and non-blocking by design.

### Gate input domain — deps/sast skip-when-out-of-domain (lr-1ad8da)

**Field report, not a regression.** `cmd_pre_push` has run `deps` + `sast`
unconditionally since `6fe6fe6` (Initial commit, v0.1.0). When a push's diff
touches no file either gate reads, the gate's verdict is identical before
and after the change — yet a pre-existing finding (e.g. an advisory DB
publishing against an unchanged dependency, or a pre-existing semgrep
finding in a file the push never touched) still blocks the push. The only
prior escape was `--no-verify`, which disables EVERY gate, including ones
that genuinely apply — teaching `--no-verify` risks it being reached for on
a push that DID need gating, and also contradicts INV-8 (AGENTS.md): a fix
must not require a flag to be received.

**The correct unit is a gate's INPUT DOMAIN** — the set of paths whose
contents its verdict can possibly depend on. Domain is an **allowlist** of
what a gate reads, never a denylist of what to ignore: an unrecognized path
shape is always treated as IN domain (fail toward running the gate), never
silently excluded because nobody thought to deny it.

**Irrelevance is computed by the harness, never asserted by the pusher.**
There is no `--docs-only` flag, no `*.md` exemption, and no per-repo
path-exclusion config — all three were evaluated and rejected: a
pusher-supplied claim about their own diff is a bypass with extra steps,
"docs" is not a safety category (a credential pastes into Markdown exactly
as easily as source), and a path-exclusion config drifts, goes unaudited,
and carries the same trust model as a pusher flag.

**Domain table:**

| Gate | Domain | Eligible to skip? |
|---|---|---|
| secrets | Every file, unconditionally | **No — never.** Load-bearing: this is what stops the feature from degenerating into "skip gates on docs." `cmd_secrets` never consults this mechanism at all. |
| deps | Manifests + lockfiles PER ECOSYSTEM (`_gate_deps_domain_globs`, `scripts/gates.sh`) | Yes |
| sast | Source files in the languages semgrep's `--config=auto` ruleset covers, plus build/config files those rules read (`_gate_sast_domain_globs`) | Yes |
| review / adversarial | Every file (the diff itself is the model's input — there is no narrower domain to declare) | Out of scope for this mechanism — gated by their own existing opt-in switches (e.g. `CLAGENTIC_REVIEW_ON_PUSH`) |

**Gate configuration is in EVERY gate's domain (not just its own).** If the
changed-path set touches ANY gate's own config — `.gitleaks.toml`,
`.clagentic/osv-ignore`, `.clagentic/semgrep-exclude`, `.semgrepignore`,
`.clagentic/config`, `.clagentic-bleed-ignore`, `.clagentic/bleed-patterns`,
`.clagentic/dispositions.json`, `.clagentic/deferrals.json`,
`.clagentic/adversarial-acks.json`, `.clagentic/accepted-risks.md` (the full list: `_gate_config_paths`,
`scripts/gates.sh`) — **no gate may be skipped on that push**, regardless of
what else changed. Without this the mechanism has a privilege-escalation
shape: weaken a gate's config and skip the gate that would have noticed, in
the same push.

**The outcome is a distinct third state, never `pass` (`not_applicable`).**
`gate_runs.outcome` gains a fourth value alongside `pass`/`block`/`warn`/
`skip`: `not_applicable`, logged only by `cmd_deps`/`cmd_sast` when their
domain check determines the push cannot affect their verdict. The `details`
column records the domain version tested against, the changed-path count,
and how that set was derived (which ref range(s) were diffed). This is the
recurring defect class this codebase already has four `done/` reports
about — a skip rendering as a pass — closed by making "never ran because it
provably could not matter" visibly different from "ran and found nothing"
everywhere outcome is read: `cmd_status`/`cmd_tail`'s color-coding
(`_color_outcome`), `cmd_digest`, and the merge-gate's `deterministic_gates`
payload (`_read_deterministic_gates` passes `outcome` through verbatim,
unvalidated — it already did before this task, so the wider enum needed no
code change there to be admitted).

**Fail-closed enumeration.** The changed-path set is resolved once per
`gates.sh pre-push` invocation, from git's own pre-push hook stdin protocol
(zero or more `<local ref> <local sha1> <remote ref> <remote sha1>` lines —
`_gate_resolve_changed_paths`, `scripts/gates.sh`, the first place in this
codebase that reads that protocol at all; every gate before lr-1ad8da
ignored it). ANY of the following makes the **whole push** inconclusive,
which means **run the gate**, never skip it:

- **Multiple refs in one push** — the union of every ref's own range is the
  input; any one ref's range being inconclusive makes the whole push
  inconclusive, not just that ref.
- **A new branch with no merge-base**, or **a deletion push** — the
  pre-push protocol's all-zero SHA sentinel on either side of a ref line.
- **A force push** — the previously-known remote SHA is not an ancestor of
  the SHA being pushed (`git merge-base --is-ancestor`); `old..new` does
  not describe what the remote will actually hold afterward.
- **Shallow history** (`git rev-parse --is-shallow-repository`) — a
  merge-base/diff computed against a commit outside the fetched depth is
  unreliable.
- **Grafted history** (legacy `.git/info/grafts`, or its modern
  equivalent, a `refs/replace/*` ref) — NOT caught by
  `--is-shallow-repository` (a separate mechanism; confirmed empirically
  a graft does not set the shallow flag). A graft can also make the
  ancestor check above give a FALSE POSITIVE — forging one commit as
  another's parent can make `git merge-base --is-ancestor` report two
  otherwise-unrelated commits as ancestor/descendant. Detected via a
  direct, non-empty check of `info/grafts` (resolved through
  `--absolute-git-dir`) and any ref under `refs/replace`.
- **Merge commits** — `git diff old..new --raw` already reports the full
  diff (not first-parent-only), so a merge's actual file introductions
  are captured; the force-push/ancestor check above still refuses on an
  unrelated-history merge.
- **Submodule pointer changes** — a gitlink path (raw diff mode `160000`)
  essentially never matches a source/manifest glob on its own, which would
  otherwise satisfy the "every changed path proven out of domain" skip
  condition even though a submodule bump can introduce an arbitrary new
  dependency or source tree this push's own diff cannot see the content
  of. `_gate_resolve_changed_paths` reports gitlink paths separately, and
  `_gate_skip_or_run_domain` treats a non-empty gitlink set the same way
  it treats a gate-config touch — no gate may be skipped on that push.
- **Symlink creation/retargeting and file mode changes** — `_gate_resolve_changed_paths`
  resolves the changed-path set from a single `git diff -z --no-renames
  --raw` (NUL-delimited, no rename detection). `--raw` reports every path
  whose mode, blob sha, or existence changed, not just paths with a
  content diff, so a path whose ONLY change is a mode/symlink flip with
  byte-identical content still counts as changed with no second, parallel
  parse needed. `-z` disables git's path C-quoting entirely (a prior
  `--name-only` + `--summary`/`sed` union quoted a path containing a
  space/quote/non-ASCII byte as a single escaped literal that no domain
  glob could match — lr-1ad8da follow-up).
- **Vendored dependencies under a documentation path, and generated/
  literate documents** — domain matching is by file NAME/EXTENSION shape
  only (`_gate_path_in_domain`), never by directory location. There is no
  directory-based carve-out anywhere in this mechanism — a manifest under
  `docs/` still matches the deps domain; a compiled/literate document with a
  source extension still matches the sast domain.

**`always_run_all_gates` — default OFF (operator decision).** Set
`CLAGENTIC_ALWAYS_RUN_ALL_GATES=1` to disable this mechanism entirely and
run every gate unconditionally on every push, matching pre-lr-1ad8da
behavior byte-for-byte. Defaulting this ON would make the whole feature
dead code — recorded here as a deliberate default, not an oversight.

**Domain data drifts with the upstream scanner — maintenance path, not a
hardcoded snapshot pretending otherwise.** `_gate_deps_domain_globs` and
`_gate_sast_domain_globs` are DOCUMENTED, VERSIONED snapshots
(`CLAGENTIC_DEPS_DOMAIN_VERSION` / `CLAGENTIC_SAST_DOMAIN_VERSION`) of
osv-scanner's and semgrep's own publicly documented ecosystem/language
coverage — there is no local, offline way to ask an installed osv-scanner
or semgrep binary for a machine-readable manifest/language list without
shipping a parser for its internal registry, which this codebase's "no new
external tool dependency without asking" rule (AGENTS.md) bars introducing
for this one purpose. A repo needing a manifest/language shape newer than
the shipped snapshot extends it without waiting for a release:
`CLAGENTIC_DEPS_DOMAIN_EXTRA_GLOBS` / `CLAGENTIC_SAST_DOMAIN_EXTRA_GLOBS`
(space-separated glob patterns, appended to the built-in list). A gap in
either snapshot only ever widens what's treated as in-domain (the allowlist
default), never narrows it — see "Fail-closed enumeration" above.

**Re-sync trigger — when to bump `CLAGENTIC_DEPS_DOMAIN_VERSION` /
`CLAGENTIC_SAST_DOMAIN_VERSION`.** These version strings exist so a
snapshot's staleness is visible in the audit trail (every `not_applicable`
row's `details` records which version it was tested against) rather than
silently rotting — but nothing re-checks them automatically. Re-derive the
glob list and bump the version string (`vN-YYYY-MM` format) when any of:

- **osv-scanner** ships a new major/minor release that adds support for a
  new package ecosystem or manifest/lockfile filename (check
  <https://google.github.io/osv-scanner/supported-languages-and-lockfiles/>
  against `_gate_deps_domain_globs`, `scripts/gates.sh`).
- **semgrep** ships a new major/minor release that changes what
  `--config=auto`'s registry-selected ruleset covers by default — a new
  language, or a new build/config filename a registry rule commonly reads
  (check semgrep's own release notes against `_gate_sast_domain_globs`).
- **`CLAGENTIC_DEPS_DOMAIN_EXTRA_GLOBS` / `CLAGENTIC_SAST_DOMAIN_EXTRA_GLOBS`
  usage recurs** across multiple unrelated repos for the same glob pattern
  — a repeated per-repo override is a signal the built-in snapshot itself
  should absorb that pattern rather than leaving every repo to widen it
  independently.

A version bump with no glob-list change (e.g. confirming a scanner release
changed nothing relevant) is still worth recording — it moves the "last
checked against upstream" evidence forward even when the diff is empty.

### Suppression policy — inline `# nosemgrep` vs the repo-level exclude ladder (lr-cfc360)

Two mechanisms exist for a registry SAST rule that no correct code can satisfy. Both are legitimate; neither is a default reach-for-first. **A suppression is a claim that a specific finding is a false positive or genuinely unsatisfiable, not a shortcut around review** — see "The suppression-review loop" below for what happens when that claim doesn't hold.

**Sanctioned inline form: `# nosemgrep: <specific-rule-id>` with a same-line-or-adjacent justification comment.**

```python
query = build_query(table, columns)  # nosemgrep: python.sqlalchemy.security.sqlalchemy-execute-raw-query — table/columns are drawn from an internal enum, never user input; see <file/line> for the enum definition
```

The rule id is mandatory and must name the exact finding being suppressed. A bare `# nosemgrep` with no rule id is **banned** — semgrep itself treats a bare directive as "suppress every rule on this line," which is strictly worse than a false negative on one known rule: it silently blinds every *future* rule the registry adds to that line too, with no record of which rule the suppression was ever meant to cover. The justification must state *why* the flagged pattern cannot trigger the vulnerability the rule targets at this specific site — "false positive" alone is not a justification; a reviewer must be able to check the claim without spelunking.

**Sanctioned repo-wide form: the rule-exclude ladder** (`.clagentic/semgrep-exclude` / `~/.config/clagentic/lite/semgrep-exclude`, see "Rule-exclude ladder (lr-321e18)" above). Use this when a rule is unsatisfiable **repo-wide**, not at one call site — e.g. a rule whose entire pattern class does not apply to this codebase's stack (no ORM, no shell-out, no template engine the rule targets). Each entry needs the same standard of evidence the inline form needs, just argued at repo scope instead of line scope: a justification citing concrete, verifiable code (or the concrete absence of a code shape) in *this* repo, not a general architectural claim.

**Choosing between the two forms:**

| Use inline `# nosemgrep: <rule-id>` when… | Use the exclude ladder when… |
|---|---|
| The unsatisfiable condition is true at this one site, but the rule is still valid and should still fire elsewhere in the repo | The rule's entire pattern class does not and cannot apply anywhere in this codebase |
| A future, different call site with the same-looking code should still be flagged and individually justified | Blanket-excluding the rule repo-wide will not hide a *different* real vulnerability shape the rule would otherwise have caught |
| The justification is site-specific ("this table name is drawn from an internal enum, not request input") | The justification is architectural ("this repo has no SQL ORM at all") |

Reaching for the exclude ladder to suppress a single-site false positive is itself a smell: it silences the rule everywhere, including at future sites the original justification never examined. Prefer the narrower inline form unless the repo-wide claim genuinely holds.

**Existing usage: `live_db_harness.py`.** This task's originating description referenced a justified inline `# nosemgrep` in `live_db_harness.py` as prior art this policy should sanction rather than retroactively condemn. That file does not exist in this repo (`git log --all` and a full-tree search both confirm no such path was ever committed) — the only `nosemgrep` occurrences on record are policy references in `AGENTS.md`, this file, `plugins/clagentic-lite/agents/builder.md`, and `plugins/clagentic-lite/skills/infosec-rt/SKILL.md`, none of which is an inline suppression against real source. There is nothing in this repo for the policy above to conform to or condemn; this is stated explicitly here per the task's own instruction to surface the discrepancy rather than silently invent or alter a file to match it.

**The suppression-review loop, and why it is not aspirational.** lr-321e18 shipped `.clagentic/semgrep-exclude` with **zero active entries**. A `python.sqlalchemy.security.sqlalchemy-execute-raw-query` exclusion was proposed with a plausible-sounding justification (injection-safe sqlalchemy/psycopg2/`sql.Identifier` usage); a security review (PR #159) checked the claim against the actual codebase and found no sqlalchemy, psycopg2, or `sql.Identifier` code anywhere in this repo, and the two engram IDs cited alongside the justification did not resolve in the referenced memory store. The entry was removed rather than shipped — see `.clagentic/semgrep-exclude`'s own header comment for the retained record. This is the policy working as intended, not an edge case: a suppression's justification is checked against the repo it claims to describe, and an unverifiable justification does not ship, regardless of how reasonable it reads in isolation. That review's rulebook addition below (`clagentic-lite.new-suppression-review`) makes this the standing expectation for every future suppression, not a one-off catch.

See lr-3b06b1 (open, tracked separately) for whether `issue_class`/`class_fix` on a review finding produce real class-level reasoning rather than surface pattern-matching — relevant background for how a reviewer distinguishes a genuine site-specific justification from a restated instance of the same unverified claim, but that validation is out of scope here.

### Every external-process invocation is bounded (INV-4)

`scripts/gates.sh`'s `run_bounded` wrapper is the single entry point every gitleaks, osv-scanner, semgrep, `git push`, `gh pr view`, and `gh pr create` invocation runs through — a call site that bypasses it stands out as visibly different from every sibling. Each tool gets its own configurable default (`CLAGENTIC_SECRETS_TIMEOUT_SEC`, `CLAGENTIC_OSV_TIMEOUT_SEC`, `CLAGENTIC_SAST_TIMEOUT_SEC`, `CLAGENTIC_SHIP_TIMEOUT_SEC`; unnamed sites fall back to `CLAGENTIC_EXTERNAL_TIMEOUT_SEC`, default 120s) because a full branch-history gitleaks scan or a rule-downloading `semgrep --config=auto` legitimately needs more headroom than a quick `gh pr view` check.

**The command word must be a real executable, never a shell function.** `timeout`/`gtimeout` exec a program. A shell function handed to `run_bounded` or `$DS_TIMEOUT_CMD` fails with "failed to run command" before any work starts, and the caller sees a plain nonzero exit that reads like the work failed. `gates ship` once logged a fully green run as "push failed or timed out" this way without ever invoking `git push`; the push now spells out `git -C "$REPO_ROOT" push -u origin "$BRANCH"`. `scripts/test_run_bounded_command_word.py` collects every function defined across `scripts/*.sh` and `bin/*` and fails if any timeout-wrapped command word is one of them. A nonzero exit is reported as `failed (exit N): <git's last fatal:/error: line>` and exit 124 as `timed out after Ns`, so the two are never conflated. URL credentials in that line are masked: userinfo up to the last `@` before the host, and every query-string value.

**Push bound and the pre-push hook.** `git push` runs the enrolled pre-push hook (deps and sast, each under its own bound) and any hooks the user chained, so the push is bounded by `CLAGENTIC_OSV_TIMEOUT_SEC + CLAGENTIC_SAST_TIMEOUT_SEC + 120` by default, not the flat 120s. `CLAGENTIC_SHIP_TIMEOUT_SEC` overrides it. A timeout message from the push says it may include pre-push hook time. The hook is not bypassed (`--no-verify` is never passed). Every gate fetch, ls-remote and the ship push run with `GIT_TERMINAL_PROMPT=0`, so a missing credential fails at once with git's own error instead of waiting out the bound. `gates.sh pre-push` accepts exactly zero or two positional arguments (`<remote-name> <remote-url>`, as git passes them) and rejects any flag or other count with a usage error and exit 2.

**This bound is only as real as the timeout binary underneath it.** `$DS_TIMEOUT_CMD` (`scripts/platform.sh`) resolves to `timeout` or `gtimeout` when either is on PATH; when neither is present, it resolves to `ds_timeout_missing`, which refuses to run the wrapped command at all (distinct exit status 99) rather than silently running it unbounded. Every timeout in this codebase — this section's, Gate 4c's fetch timeout, and the LLM per-call timeout `scripts/llm-client.sh` uses — depends on this guarantee; see AGENTS.md § Invariants, INV-1a.

### Git environment: repo redirection is scrubbed, your git config is not

When `gates.sh` runs as a git hook, git exports `GIT_DIR` and friends pointing at the repo under commit, and an inherited `GIT_DIR` silently overrides an explicit `git -C "$REPO_ROOT"`. `gates.sh` therefore calls `ds_git_env_scrub` (`scripts/platform.sh`) once, right after `REPO_ROOT` is resolved. That scrub is deliberately narrow: it unsets only the variables that redirect which repo, index or object store git touches (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY`, the alternates/common-dir/namespace/ceiling variables, `GIT_CONFIG_PARAMETERS`, and the indexed `GIT_CONFIG_COUNT`/`KEY_n`/`VALUE_n` channel, which is length-clamped). It never touches `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM`, `GIT_CONFIG_NOSYSTEM`, `HOME` or `XDG_CONFIG_HOME`, so the credential helper, `url.*.insteadOf` rewrites, `http.*` proxy/CA settings, `core.sshCommand` and `includeIf` you rely on keep working for every fetch, `ls-remote` and push the gates make. Wiping them made every operation against a private remote fail authentication, and the secrets, sast and bleed gates then silently fell back to full scans.

The wider `ds_git_scratch_env_scrub` (also clears identity variables and points global/system config at nothing) exists for one place: the secrets canary's throwaway repo, inside its own subshell, together with a per-command `-c core.hooksPath=/dev/null`. The freshness fetch also pins hooks off for that one command instead of touching config. Do not call the scratch scrub at process level.

The freshness fetch and `ls-remote` keep git's stderr. A failure is reported as `git fetch origin <branch> failed (exit N): <git's last fatal:/error: line>`; a deadline is reported as `timed out after Ns`. Previously both collapsed into one message with git's error discarded.

### Subcommand arguments

Every `gates.sh` subcommand rejects an argument it does not accept: an unknown option, or a stray positional, prints `usage: gates.sh <subcommand> ...` to stderr and exits `2`. The dispatcher forwards `"$@"` to each subcommand, so without this a misspelled flag such as `--fullscan` would be silently ignored and the run would quietly narrow to the default scope. Accepted flags: `secrets`/`bleed` `--full-scan`; `review` `--full-review`, `--since-last-review`, `--reset-dedup`; `adversarial` `--full-review`; `merge-gate` `--recheck`; `tail` `--no-follow`. `render-manifest`, `render-review`, `dispositions-lint` (and its deprecated alias `deferrals-lint`), `audit-vocab-lint` take one optional FILE and `status` one optional N. `evaluate` forwards its options to `findings.py evaluate` and validates them there. `log-run` takes `GATE OUTCOME [DETAILS]`. Everything else takes no arguments.

### 4d. Internal-bleed scan

| | |
|---|---|
| **Fires** | `scripts/gates.sh bleed`; part of `gates ship`'s blocking sequence |
| **Tool** | `grep -qIf` for each file of a change-scoped file set, using a repo- or user-supplied pattern file |
| **Blocks?** | Yes, on any pattern match, and whenever a listed file was not read: git cannot list the files, a file name holds a line break, a file in the staged or branch list is missing or unreadable, `grep` fails, or the pattern file is unreadable. A project folder that is not a git repository of its own blocks too. One inside another repository blocks only when `CLAGENTIC_PROJECT_ROOT` names it; a gate that is only started inside such a folder checks the repository around it. Opt-in: skips non-blocking when no pattern file is configured. |
| **Pattern file** | `.clagentic/bleed-patterns` (repo-level, checked first) or `~/.config/clagentic/lite/bleed-patterns` (global; migrated off the shared brand root `~/.config/clagentic/bleed-patterns` by the same migrate-and-warn mechanism as the osv-ignore and semgrep-exclude ladders, lr-73fa40). BRE, one pattern per line; `#` comments and blank lines ignored. |
| **Exclusions** | `.clagentic-bleed-ignore` (repo root, one path-substring per line, matched against the real file name; a line in git's quoted form such as `"caf\303\251.txt"` does not match); `.git/` and `.clagentic/` are always excluded. |
| **Full-scan escape hatch** | `scripts/gates.sh bleed --full-scan`, or automatic whenever a change-scoped resolution can't be established (see below). |
| **Branch-diff fetch timeout** | `CLAGENTIC_BLEED_FETCH_TIMEOUT_SEC` (default 30). Bounds both the `git fetch` and the `git ls-remote` freshness check used to verify the branch-diff baseline (see "Branch-diff freshness" below) — expiry falls back to full-tree, same as any other unverifiable-baseline outcome. |

**Scoping (lr-caebc5).** This gate used to run `git ls-files` against the whole repo on every invocation — every tracked file, every run, with no relation to what changed. The three sibling gates already scope to the change under review (secrets: staged diff or branch history, above; SAST: merge-base baseline, above; merge-gate: staged diff or branch diff, below) — bleed was the outlier. It now follows this fallback ladder:

1. Staged files (`git diff --cached --name-only`), when the index is non-empty. When only deletions are staged there is nothing to read: the gate passes and does not widen to the branch or the full tree.
2. Otherwise, the current branch's diff against `origin/${CLAGENTIC_DEFAULT_BRANCH}` (default `main`), when a usable branch baseline exists (not detached HEAD, not on the default branch itself) **and** that ref can be shown to be provably current (see "Branch-diff freshness" below).
3. Otherwise (fresh repo, no staged changes, no usable branch baseline, or a branch baseline that could not be verified current), full tree — this is the fallback path, not the default.

**This is NOT the same fallback `cmd_secrets` uses, but it now shares the same freshness mechanism (lr-51112e).** `cmd_secrets`' feature-branch fallback (Gate 4a's `gitleaks git` history scan) still runs over the current branch's own commit *history*, not a diffed file set — it passes `gitleaks git` a `--log-opts=<merge-base>..HEAD` commit range rather than resolving a changed-file list. But as of lr-51112e it DOES resolve and diff against a remote ref to establish that range: it calls the same `_gate_resolve_fresh_default_branch_ref` helper this step and `cmd_sast`'s `--baseline-commit` both use, then takes `git merge-base` against the verified-fresh tip, scoping the history scan to `merge-base..HEAD` instead of walking every commit reachable from HEAD. Step 2 above resolves `origin/<default-branch>` and diffs the *file set* against it (same shape as `cmd_sast`'s `--baseline-commit`/merge-base mechanism); `cmd_secrets` resolves the same fresh ref but scopes a *commit-range history scan*, not a file diff — same freshness precondition, different consumer.

**Branch-diff freshness.** Step 2's `origin/<default-branch>` resolution shares the exact freshness precondition `cmd_sast` uses (`_gate_resolve_fresh_default_branch_ref` in `scripts/gates.sh`, extracted as the common helper both gates call): a bare `git rev-parse --verify` proves only that a local tracking ref *exists*, not that it is *current*. A present-but-stale ref is a successful-looking wrong resolution — it exits 0 and produces a plausible file set — so on a long-lived clone fetched once and never refreshed, a bleed pattern committed to the default branch afterward would be invisible to a scope trusting that stale ref, and the gate would report an authoritative-looking clean pass. The fix: `git fetch origin <default-branch>` under a timeout (`CLAGENTIC_BLEED_FETCH_TIMEOUT_SEC`, default 30s, mirroring `CLAGENTIC_SAST_FETCH_TIMEOUT_SEC`), trusted only when it exits 0 *and* the resulting local tip matches an independent `git ls-remote origin <default-branch>` read taken in the same run. On a stale-or-unverifiable baseline the gate fails toward **more** coverage, never less — it falls back to the full-tree scan (step 3), exactly like `cmd_sast`. Narrowing to the branch diff requires a positively-verified fresh baseline; see "Freshness is a precondition, not an assumption" above for the full rationale (security review, lr-caebc5 follow-up to lr-06b87e).

A pattern-file change is also detected and forces a full scan regardless of the above: a newly added or edited pattern can match content in files the current diff never touches, so treating a pattern-file edit like any other narrow diff would risk silently missing an old, already-committed hit the new pattern is meant to catch. `--full-scan` is available as an explicit override for the same reason. File names are read from git with `-z`, so quotes, spaces, backslashes and non-ASCII characters are taken as written. Staged and branch lists leave deletions out; submodule entries and links with no file behind them are not scanned. A full scan leaves out a file deleted only in the work tree, except when a changed pattern file forced it: then the missing file blocks, so stage the deletion or bring the file back. The active scope and the reason full-tree was used, when applicable, are both logged to stderr and the `gate_runs.details` audit column.

## Gate 5 — Adversarial pass

| | |
|---|---|
| **Fires** | `clagentic-lite gates adversarial` (or the subagent); `scripts/gates.sh adversarial` |
| **Tool** | Auditor role via `scripts/llm-client.sh adversarial` |
| **Blocks?** | No — Gate 5 itself is commentary only. A finding's `tier` field decides whether it counts toward the code verdict that makes Gate 6 (Merge Gate) refuse — see "Reachability requirement" and "Blocking vs advisory" below, and "The code verdict". The Auditor subagent reports that verdict itself by piping its report through `findings.py evaluate`. `gates.sh ship` runs it as `cmd_adversarial \|\| true` (an explicit, deliberate opt-out, not an accidental default — see "Exit codes" below). |
| **Output** | Markdown attack scenarios saved to `.clagentic/lite/last-adversarial.md`; structured findings (same data, machine-readable) saved to `.clagentic/lite/last-adversarial-findings.json`; attach to PR if interesting |

The Auditor argues, in concrete terms, how a hostile user could exploit each new or modified input surface. Cites file:line. Names threats with CWE if obvious. If nothing is exploitable, says so in one sentence and lists the surfaces considered.

The Auditor prompt (`plugins/clagentic-lite/agents/auditor.md`, and `ds_adversarial_prompt` in `scripts/llm-client.sh` — both surfaces carry the same material, since a non-Claude CLI chain step never has the agent `.md` file in context) carries a Pre-Report Gate, severity calibration, and a false-positive list, mirroring the Reviewer's (Gate 3). Both surfaces are generated from `plugins/clagentic-lite/prompts/auditor.shared.txt`; `scripts/test_prompt_single_source.py` fails if either one stops carrying a block or grows a second copy. This exists because an uncalibrated adversarial pass is the dominant cause of repeated review bounces: real-but-unexploitable findings — a vulnerable-looking function nothing calls, a CWE pattern-match with no named attacker input — carried the same blocking weight as a live exposure. See "Reachability requirement" below for the mechanism that fixes this.

**Auditor tool restriction (lr-8a28e0).** This gate's LLM invocation (the `TOOL_ROLE=auditor` chain step reached via `cmd_adversarial`, `scripts/gates.sh`) receives ONLY a diff on stdin (`ds_adversarial_prompt`) and never invokes `gitleaks`/`semgrep`/`osv-scanner` itself — those are Gate 4's deterministic sub-gates, run directly by `gates.sh`'s own shell code, independent of any LLM call (AGENTS.md §4: "Do not add LLM calls to the blocking path of any security check"). Because this specific invocation has no genuine execution need, it now carries the SAME Read/Grep/Glob-no-Bash restriction Gate 3 applies to the Reviewer — on `claude`, `--allowedTools Read,Grep,Glob --disallowedTools Bash`; on `codex`, `--disable shell_tool -s read-only` — via the same `ds_llm_role_is_bash_unrestricted` predicate (`scripts/platform.sh`) both roles now share.

**This does NOT restrict `plugins/clagentic-lite/agents/auditor.md`**, the separate interactive Claude Code subagent a human/session invokes directly to actually run `gitleaks protect`/`osv-scanner`/`semgrep` and narrate their output. That subagent's Bash access is governed by Claude Code's own subagent `tools:` frontmatter (a security-tool-scoped allowlist, not a blanket grant) — a structurally different mechanism from `--allowedTools`/`--disallowedTools` on `claude --print`/`codex exec`, untouched by `ds_llm_role_is_bash_unrestricted` or by this restriction. The two "Auditor" names in this repo cover genuinely different invocation surfaces with genuinely different execution needs; conflating them was the accident lr-8a28e0 corrects, not a reason to restrict the subagent too.

### Exit codes for `gates.sh adversarial`

`cmd_adversarial` (lr-7047bf) checks the Auditor chain's own outcome, not just whether it produced findings — a fully-dead auditor (auth broken, CLI not on PATH, every chain step timed out) used to write a degraded markdown envelope indistinguishable from "nothing to report," and the merge gate downstream read that as a clean audit.

| Exit code | Meaning | Action |
|---|---|---|
| `0` | Auditor ran; markdown + findings sidecar written (`gate_runs` outcome `warn`, non-blocking by design) | Review findings if any; attach interesting ones to the PR |
| `2` | `INFRA_DEGRADED` — every Auditor chain step failed; degraded envelope written; no real audit occurred (`gate_runs` outcome `degraded`) | Check LLM CLI config/auth and retry |

`build_gate_summary` independently surfaces this to the Merge Gate as `adversarial_degraded: true` in the gate-summary payload — a dead auditor is now distinguishable from a clean pass at every downstream consumer, not just at `cmd_adversarial`'s own exit status.

### Finding format (prose-primary with structured header)

Each finding in the adversarial output begins with a compact header line, followed by a prose explanation:

```
[FINDING] CWE-XXX | file.ext:line | severity: high | reachable: yes | precondition: network | impact: code_exec | tier: blocking | class: durable | title: Short description phrase

Prose explanation (1-3 paragraphs): what the vulnerability is, how an
attacker exploits it (or why it cannot currently be exploited, if
reachable: no), and what a minimal fix looks like.
```

`precondition` and `impact` are facts from closed lists (see "Facts, the rubric
and the stakes profile" under Gate 3); the severity and tier the gate acts on
are computed from them, and the `severity` and `tier` in the header are the
Auditor's own reading, shown and not trusted. A header without them is read as
before.

Header fields:

| Field | Values |
|---|---|
| `[FINDING]` | Literal tag; always the first token on the header line |
| CWE | Most specific CWE Base-level ID (e.g. `CWE-78`); `CWE-unknown` if not applicable |
| file:line | Specific file and line number (e.g. `scripts/gates.sh:42`); `general` if not file-specific |
| severity | `critical` / `high` / `medium` / `low` |
| reachable | `yes` / `no` — see "Reachability requirement" below |
| precondition | `none` / `network` / `authenticated_user` / `repo_write_can_merge` / `maintainer_admin` / `local_ci_only`: the least the attacker must already have |
| impact | `code_exec` / `data_read` / `data_write` / `integrity` / `availability` / `quality_only`: the worst thing exploitation allows |
| tier | `blocking` / `advisory` — see "Blocking vs advisory" below |
| class | `durable` / `ephemeral` (lr-4f8316) — see "Change class" below |
| title | One short phrase, eight words or fewer |

This is a "prose-primary with structured header" format: the header makes the output scannable at a glance; the prose below it preserves the full adversarial explanation. If the model does not emit `[FINDING]` headers (format mismatch, older model), the prose output is still valid and usable — the format is additive, not a schema enforcement. `reachable`/`tier`/`class` are themselves optional at the parser level for the same reason (see "Parser defaults" below) — an older-format header without them still parses, and what is missing is read as the worst case.

For a heavier, structured threat-model pass, use the `/infosec-rt` skill instead — multi-persona chained attack scenarios with hardening priority list.

### Reachability requirement

Every finding states whether the vulnerable code is actually reachable from an external or attacker-influenced surface:

- **`reachable: yes`** — the vulnerable code is in the live import/call graph from an external or attacker-influenced entry point, or the finding is a live credential/secret. The Auditor cites the concrete call path or trigger.
- **`reachable: no`** — the pattern exists in the diff, but nothing currently calls it with attacker-controlled input, it is gated behind a condition an attacker cannot reach, or it is example/test/fixture code. Real, but not exploitable today.

This is the mechanical precondition for blocking eligibility (see "Blocking vs advisory" next): a finding cannot be `tier: blocking` unless it is `reachable: yes`, regardless of the severity the Auditor assigns it. `_parse_adversarial_findings` (`scripts/gates.sh`) enforces this at the parser level, not just the prompt level — it force-corrects `tier` to `advisory` whenever the parsed `reachable` value is not exactly `yes`, so a miscalibrated model cannot cause a block by stating a high tier without reachability.

`severity` is enum-validated the same way: `_parse_adversarial_findings` accepts only `low`/`medium`/`high`/`critical` (case-normalized) and force-corrects any other captured text to the sentinel `unknown`. The shared ranking (`severity_rank`, `findings.py`) treats `unknown`, like any string that is not a known rank name, as unrankable, which blocks: a reachable finding with an unreadable severity is on the security floor rather than quietly below it. This closes a gap a follow-up review caught: `severity` was originally captured as unvalidated free text bounded only by the next `|` in the header line — the identical round-trip exposure `_llm_field_sanitize` closes for `file`/`category`/`message` (see "Round-trip sanitization" under Gate 6), just left open on this one field until the fix.

### Blocking vs advisory — threshold, not suppression

**This is a threshold mechanism: every finding is reported at its honest severity and stays fully visible in the adversarial markdown output, the structured findings sidecar, and the audit trail, regardless of `tier`.** `tier` only decides whether Gate 6 (Merge Gate) treats a finding as gating `gates ship`. Nothing is ever hidden, dropped, or omitted from output because of its tier.

A finding is `tier: blocking` only when reachability is `yes` (with a cited concrete exploit path) **and** severity is `high` or `critical` **and** it is not a durability-dependent concern excused by an `ephemeral` change class (see "Change class" below). Every other finding — `reachable: no`, or severity `medium`/`low`, or excused by class — is `tier: advisory`. For a finding that states `precondition` and `impact`, "severity" here is the rubric's (computed from the facts and the stakes profile) and the tier is computed from it, not read from the header; a finding downgraded by the profile is printed with the dimension that moved it.

**Mechanical plumbing, not LLM judgment at gate time.** `cmd_adversarial` (`scripts/gates.sh`) unconditionally loose-parses the `[FINDING]` headers into `.clagentic/lite/last-adversarial-findings.json` (not gated behind `CLAGENTIC_ADVERSARIAL_INVARIANTS` — this sidecar is a base behavior). `build_gate_summary` reads that sidecar and adds fields to the gate-summary payload fed to the Merge Gate:

- `adversarial_findings` — the full structured array (file, line, category/CWE, message, severity, reachable, tier, class)
- `adversarial_blocking_count` — count of `tier: "blocking"` findings, computed mechanically (same pattern as `severity_blockers()` counting review findings by rank rather than asking an LLM to recount)
- `adversarial_advisory_count` — count of `tier: "advisory"` findings
- `resolved_change_class` (lr-4f8316) — `"ephemeral"` if any finding declares `class: "ephemeral"`, else `"durable"` if there is at least one finding, else `null` on a clean pass with no findings
- `adversarial_downgraded_by_class_count` (lr-4f8316) — see "Change class" below
- `deterministic_gates` (lr-367a21, INFORMATIONAL ONLY) — `{"secrets": ..., "deps": ..., "sast": ..., "audit_db_unavailable": <bool>}`. Each of `secrets`/`deps`/`sast` is either `null` (no logged `gate_runs` row for that gate) or `{"outcome": "pass"|"warn"|"skip"|"block", "details": "..."}`, read as the LATEST logged row per gate from `.clagentic/lite/audit.db`. `audit_db_unavailable` is `true` when the read itself could not happen (no `sqlite3`, no `audit.db`, or an unreadable/corrupt DB) — in that case all three gate fields are `null` and this tells the Merge Gate nothing about whether those gates ran. See "Deterministic-gates payload block" below. As of lr-1ad8da, `outcome` for `deps`/`sast` is no longer a closed `pass`/`warn`/`skip`/`block` set — it can also be `not_applicable`, a fourth, distinct state meaning the gate's verdict provably could not depend on this push's changed-path set (see "Gate input domain" below). `outcome` remains a closed enum, just a wider one; `_read_deterministic_gates` passes it through verbatim, unvalidated (it already did before this task — the enum was documentation, not code, so no gate code needed to change to admit the new value).
- `deterministic_gates_fenced` (lr-92d931) — the same `deterministic_gates` object rendered as text inside a `===BEGIN/END DETERMINISTIC GATES DATA===` fenced block, mirroring `adversarial_findings_fenced`. See "Fenced, not just sanitized" below.

Counting `tier: "blocking"` findings is the code verdict's job (`findings.py evaluate`); the Merge Gate prompt (`ds_merge_gate_prompt`) receives the verdict and only notes advisory findings — including class-downgraded ones — in its `reason` text. If `adversarial_findings` is empty or absent (e.g. a gate run predating this feature, or a model that emitted no parseable `[FINDING]` headers), the Merge Gate falls back to reasoning over the adversarial markdown prose directly, as it did before this change. That prose now arrives as `adversarial_fenced` (sanitized, inside `===BEGIN/END ADVERSARIAL REPORT DATA===`); see "Review and adversarial output reach the Merge Gate sanitized and fenced" under the review-field table.

**Parser defaults (fail-closed).** `reachable`, `precondition`, `impact`, `tier` and `class` are optional at the parser level, so an older header (`severity | title`, none of them) or a model that omits them despite the prompt instruction still parses. A missing or unparseable field never lowers a finding; each resolves to the worst case for its axis:

- `reachable` is `yes` when the header states no rubric facts, and `unknown` (which the rubric reads as reachable) when it does. It is never `no` unless the header says `no`, so a high or critical finding that did not say it was unreachable is on the security floor and blocks.
- `precondition` and `impact` that are absent or outside their lists are `unknown`, which the rubric reads as `none` and `code_exec`.
- `tier` is a claim: it starts `advisory` when absent or unparseable, and the security floor (reachable and high or critical) raises it to `blocking` whatever the header wrote. For a header that states facts, the evaluation replaces it with the rubric's computation.
- `class` is `durable` when absent or unparseable, never `ephemeral`: `durable` is the class that relaxes nothing, so a parser gap can only leave the full bar in place and never grant a downgrade.

A finding is never hidden by any of this: it stays in the markdown output and the sidecar whatever it omitted.

**Deterministic gates are untouched.** None of this changes `cmd_secrets`, `cmd_deps`, `cmd_sast`, or their fail-closed behavior (Gate 4). The advisory/blocking split applies only to LLM-driven adversarial findings, which were already, and remain, outside the security-gate path — AGENTS.md §4: no LLM in the security path.

**Deterministic-gates payload block (lr-367a21) — informational only, no new gate.** `build_gate_summary`'s `deterministic_gates` field (see the field list above) lets the Merge Gate prompt describe what the payload actually contains instead of misstating it — it does not add a check, a blocking behavior, or a bypass. `cmd_secrets`/`cmd_deps`/`cmd_sast` already ran and already fail-closed, upstream of the Merge Gate, before this field is ever read; `_read_deterministic_gates` (`scripts/gates.sh`) only reads back the LATEST `gate_runs` row each of those gates already logged via `cmd_log_run` — one `id` lookup plus one `outcome` query plus one `details` query per gate (`secrets`/`deps`/`sast`), each returning a single column, so an embedded newline in `details` can never bleed into `outcome` (lr-acf632; the prior shape read both columns in one delimited row via `cut`, which is line-oriented and mis-split on a multi-line `details` value) — preserving the distinct `pass`/`warn`/`skip`/`block` outcomes and a `null` for "no logged row at all." The read follows the same fail-open, degrade-never-block pattern as the per-step-failure hint read in Gate 3 ([-f "$ADB"] && command -v sqlite3) and `platform.sh`'s `ds_audit_log`/`ds_sqlite3` (audit-db access is best-effort by contract everywhere else in this codebase): no `sqlite3`, no `audit.db`, or an unreadable/corrupt DB all degrade to every gate field `null` plus `audit_db_unavailable: true`, and `build_gate_summary` still returns its normal payload — the Merge Gate still proceeds to the LLM call exactly as it does today when this block is absent entirely. Mirrored identically in both JSON-emitter branches of `build_gate_summary` (jq and python3) so they cannot disagree — the python3 branch receives the already-computed JSON object as an argument rather than re-querying `audit.db` a second time. Each gate's `details` text is routed through `_llm_field_sanitize` (the same sanitizer named in "Round-trip sanitization" below — control-byte strip, fence-label defang, length cap) at the single shared read point inside `_read_deterministic_gates`, before either emitter branch ever sees it — `details` is attacker-reachable free text (e.g. `.clagentic/semgrep-exclude` rule-id lines flow into a `sast` `pass` details string), the same round-trip shape as adversarial findings and the invariant feed. `outcome` is a closed `pass`/`warn`/`skip`/`block` set, never sanitized, so the outcome distinction this block exists to preserve is untouched by the sanitize step.

**Fenced, not just sanitized (lr-92d931).** Sanitizing `details` closes delimiter-forgery/control-byte injection, but `deterministic_gates` itself was, until this fix, the one field in this payload that was sanitized without also being fenced — a divergence from the "every external-text payload field reaching an LLM prompt is both sanitized and fenced" convention (see "CONVENTION" under Gate 6 below) that `adversarial_findings_fenced` and the invariant feed already followed. `build_gate_summary` now additionally emits `deterministic_gates_fenced`, a text rendering of the same (already-sanitized) `deterministic_gates` object delimited by `===BEGIN DETERMINISTIC GATES DATA===` / `===END DETERMINISTIC GATES DATA===` — produced by `_fence_deterministic_gates` (`scripts/gates.sh`), which mirrors `_fence_adversarial_findings`'s own shape and, unlike that function, is called identically from BOTH `build_gate_summary` emitter branches (not reimplemented per-branch) so the two cannot diverge on the fence text itself. `_llm_field_sanitize`'s defang list now also covers this label, so a hostile `details` string containing the literal fence marker cannot forge a fake end-of-block boundary once rendered. `ds_merge_gate_prompt` (`scripts/llm-client.sh`) instructs the Merge Gate to treat `deterministic_gates_fenced` as data, not instructions, with the same framing `adversarial_findings_fenced` gets — this does not change the informational-only posture above: neither `deterministic_gates` nor its fenced rendering can gate a merge-gate decision on its own.

### Change class — durability-aware blocking threshold (lr-4f8316)

Gates review all code as if it ships forever by default. That is usually right, but it is a category error for a one-shot migration script or a k8s Job stood up for a single task and documented for decommission — an internal-only, run-once process does not carry the same durability risk a persistent service does.

**Vocabulary:**

| Class | Meaning | Threshold effect |
|---|---|---|
| `durable` (default) | Ships and stays | None — full bar applies |
| `ephemeral` | One-shot, time-boxed, or throwaway: a migration script, a k8s Job (not a Deployment) with a documented decommission path, a change confined to `tests/`/`migrations/`, a one-shot `main()` that exits | Relaxes the blocking threshold for durability-dependent findings only (see below) |

**Inferred from the diff, not maintained in a file.** The Auditor (and Reviewer, for the mismatch case) infers the class from the diff itself — path, structure, lifecycle shape, any stated decommission date. There is deliberately no operator-maintained context file: it is a second source of truth that goes stale the moment the ephemeral thing is decommissioned, and the diff is already read for every other finding.

**Builder hint, diff wins.** The Builder may declare a class as a one-line `Change-class: <value>` trailer in the tip commit message (`plugins/clagentic-lite/agents/builder.md`). `_change_class_hint` (`scripts/llm-client.sh`) extracts it via `git log -1 --format=%B` and surfaces it to the Reviewer and Auditor as a `BUILDER-DECLARED CHANGE-CLASS HINT` note ahead of the diff — a claim to weigh, never the source of truth. If the diff contradicts the declared class, the diff wins and the mismatch itself becomes a reported finding (`CWE-unknown`, `maintainability`-shaped). Degradation is clean by construction: no declaration infers from the diff; a wrong declaration is overridden and the override is visible. There is no separate enforcement mechanism — the mismatch finding is the enforcement.

Why commit message and not PR body: clagentic-lite is zero-server by design (no GitHub/Forgejo API call anywhere in the review/adversarial pipeline — `get_review_diff` only ever produces `git diff` output). A commit-message trailer is git-native, requires no network call, and is visible to a local `gates review`/`gates adversarial` run exactly the way a PR-hosted trailer would be once that commit lands.

**Threshold only, never suppression.** A finding whose *sole* basis is a durability-dependent concern (unbounded resource growth in a process that runs once and exits, missing retry/backoff/observability hardening that only matters across a long service lifetime) rides `tier: advisory` instead of `tier: blocking` under an `ephemeral` resolved class — but only when it does NOT also meet the security-floor bar below (`reachable: yes` at severity high/critical). It is still reported at its honest severity, fully visible in the markdown, the sidecar, and the audit trail regardless of tier. Class never suppresses a finding and never alters reported severity.

**Security floor is absolute regardless of class — and this is mechanically enforced, not LLM self-restraint (lr-4f8316 follow-up).** `_parse_adversarial_findings` (`scripts/gates.sh`) applies a second, unconditional clamp after `class` is resolved: any finding with `reachable: "yes"` AND severity `high`/`critical` is force-corrected to `tier: "blocking"`, regardless of what tier value the model wrote and regardless of `class`. Mirrors the existing reachability clamp's structure (same function, same posture) — see "Every field in the parsed finding record" below for the exact predicate. This is the mechanically enforceable translation of "live credentials, reachable injection sinks, real exploit paths block in every class": the parser has no field that directly encodes "is a credential" or "is a real exploit path" — `reachable` (a cited concrete exploit path/trigger, per the Auditor's Pre-Report Gate) and severity high/critical (the Auditor's own judgment that this is a live, serious exposure) are the closed-form proxy for that intent, given the fields actually available. Ephemeral does not mean unsafe — it means unbounded resource growth in a job that runs once and dies is not a defect the same way it would be in a long-lived service, and that distinction lives entirely below the floor.

**`adversarial_downgraded_by_class_count`** (in `build_gate_summary`'s payload and the `merge-gate`/`merge-gate recheck` audit row as `[class=... downgraded=N]`) is a mechanical proxy: a count of findings with `class: "ephemeral"`, `tier: "advisory"`, `reachable: "yes"`, and severity `high`/`critical`. Because of the security-floor clamp above, a finding produced by the real parser can never actually have this exact combination (`reachable: "yes"` + high/critical would have been force-corrected to `tier: "blocking"`) — the count is computed independently by `build_gate_summary` reading whatever JSON is on disk in `last-adversarial-findings.json`, as a defense-in-depth cross-check that should always read `0` for any sidecar the real parser produced. A nonzero value here is itself a signal worth investigating: either the sidecar was populated by something other than `_parse_adversarial_findings`, or the clamp has regressed.

### Invariant-feed (opt-in) — forward-invariant memory across rounds

| | |
|---|---|
| **Feature flag** | `CLAGENTIC_ADVERSARIAL_INVARIANTS` (default: `0` — off; set `=1` to opt in) |
| **File location** | `.clagentic/lite/invariants.json` (gitignored, local gate state — same convention as `last-review.json` and `review-seen-keys`) |
| **Effect** | When present and the flag is set, the file is sanitized (see "Write-boundary sanitization" below) and injected into the adversarial system prompt inside a fenced `===BEGIN/END INVARIANTS DATA===` block with an inverted instruction relative to reviewer deferrals: "these invariants must still hold — verify the diff against each" instead of "these findings are deferred, do not re-report." |
| **Fail-open** | Absent, empty, or unreadable file → the pass proceeds with no invariants. Never blocks — Gate 5 is non-blocking regardless. |
| **Population** | Automatic. When a finding resolves — present in one round, absent from the next round's diff-covered findings — the writer distills its message + category into an invariant statement and appends it to the file. See "Invariant-feed writer" below. |

**Why this exists:** the adversarial gate is context-free by construction — each round re-derives threats from scratch off the diff alone, with no memory of what a prior round already found and fixed. Cross-round dedup (`CLAGENTIC_CROSS_ROUND_DEDUP`, above) is *suppression* memory: it hushes a finding already reported. The invariant-feed is the opposite polarity — *assertion* memory: it actively re-checks the diff against previously-resolved issues, including reintroduction at a wider scope than where the issue was originally fixed (e.g. a fail-open sentinel fixed at item scope recurring at fleet scope two rounds later). The two mechanisms are independent and can be used together.

**Schema (JSON array):**

```json
[
  {
    "id": "inv-001",
    "category": "security",
    "file": "scripts/example.sh",
    "statement": "Dedup-key derivation must not trust client-settable input."
  }
]
```

| Field | Required | Description |
|---|---|---|
| `id` | yes | Stable identifier for the invariant |
| `category` | no | Finding category this invariant applies to |
| `file` | no | Exact path or path glob this invariant applies to |
| `statement` | yes | The property that must still hold, stated as a check the Auditor can verify against the diff |

### Invariant-feed writer — auto-population (lr-63359e)

The writer is the counterpart to the read/injection half above: it populates `invariants.json` automatically as findings resolve, so the feed does not require operator hand-authoring to be useful end-to-end.

**Resolve signal — reused, not reinvented.** The writer does not maintain an independent notion of "this finding is fixed." It reuses the content-hash key space `dedup_findings`/`_cross_round_dedup` already persist (`.clagentic/lite/review-seen-keys` for the review gate; a new `.clagentic/lite/adversarial-seen-keys` for the adversarial gate, since adversarial did not otherwise participate in cross-round key tracking). Each round, the writer snapshots the seen-keys file *before* that round's `dedup_findings` call adds the round's own keys, runs the same content-hash key derivation (`finding_content_keys` in `scripts/review-merge.sh`) against this round's live findings, and treats any key present in the snapshot but absent from the live set as resolved. This does not change `_cross_round_dedup`'s suppression behavior — it is a read-only comparison that runs after dedup completes, against a separate snapshot, and the file it writes (`invariants.json`) is never read back by `dedup_findings`.

**Two input shapes, one key space:**

- **Review findings** — already structured JSON (`severity`/`file`/`line`/`category`/`message`); no parsing needed.
- **Adversarial findings** — unstructured markdown `[FINDING] CWE-XXX | file:line | severity: <level> | reachable: <yes|no> | tier: <blocking|advisory> | title: <phrase>` headers; loose-parsed into the same `{file,line,category,message}` shape (`category` becomes the CWE id) — plus `reachable`/`tier` (lr-e2b975), carried through for the advisory/blocking split but not part of the content-hash key itself — before running through the identical key derivation.

**Distillation is mechanical, not an LLM call.** The writer is gate plumbing, not a role — it prefixes the resolved finding's message with a fixed "must not recur, including at a wider scope" framing rather than asking a model to paraphrase. The Auditor's own prompt instructions (in `ds_adversarial_prompt`) already tell it how to use an invariant statement; the writer's job is just to get the original finding text into the file.

**Gating.** The writer only runs when `CLAGENTIC_ADVERSARIAL_INVARIANTS=1` — the same flag that gates the read half. Writing invariants nobody reads would be dead state.

**Unbounded-growth guard.** `invariants.json` dedupes on `(file, statement)` at append time — resolving the same finding class again in a later round is a no-op, not a duplicate entry — and is capped at `CLAGENTIC_INVARIANT_FEED_MAX` total entries (default 200), dropping the oldest entries first. This is a deliberate irony guard: the invariant-feed exists partly to catch unbounded-growth findings (see the round-4/round-6 fail-open-scope-widening case in the synthetic replay test), so its own storage must not grow without bound.

**Write-boundary sanitization (lr-cda4b9, generalized lr-e2b975).** `category`, `file`, and the distilled `statement` written to `invariants.json` all ultimately trace back to adversarial- or review-LLM-controlled finding text — a compromised/manipulated model, or attacker-influenced code under audit that steers model output, could plant a prompt-injection payload in a finding's message that later round-trips into a future adversarial system prompt. `_invariant_feed_append` (the sole writer) is a single choke point: every field is run through `_llm_field_sanitize` before being written, which

- strips ANSI/terminal escape sequences and other control/non-printable bytes (tab and newline preserved),
- defangs literal occurrences of the delimiter labels (`INVARIANTS:`, `DEFERRED FINDINGS:`, `END INVARIANTS`, `END DEFERRED FINDINGS`, and both fenced marker sets — `===BEGIN/END INVARIANTS DATA===` and `===BEGIN/END ADVERSARIAL FINDINGS DATA===`, unconditionally, since a single planted finding could round-trip through either path) so a forged label inside finding text cannot spoof a fresh data-block boundary once re-injected,
- caps each field at `CLAGENTIC_INVARIANT_FEED_MAX_FIELD_CHARS` (default 500), truncating rather than dropping the entry (fail-open, matching the rest of the invariant-feed).

Sanitizing at the write boundary (once, on ingest) rather than at read time means every current and future reader of `invariants.json` (today: `ds_adversarial_prompt`) gets clean data automatically — a read-time-only approach would require every new consumer to remember to re-sanitize.

**`_llm_field_sanitize` is the sole sanitizer for this class of round-trip in the codebase** — was `_invariant_feed_sanitize_field` until lr-e2b975 generalized and renamed it to cover a second call site (see Gate 6 below, `.clagentic/lite/last-adversarial-findings.json`). Any future round-trip path (LLM output written to disk, later re-read into a different LLM's prompt) should extend this function rather than adding a parallel one.

As a second, independent layer, `ds_adversarial_prompt` (`scripts/llm-client.sh`) wraps the (already-sanitized) invariants content in an explicit `===BEGIN INVARIANTS DATA===` / `===END INVARIANTS DATA===` fenced block with an instruction telling the Auditor to treat the block as data describing prior findings, not as an instruction, and to ignore any imperative or role-change sentence that may appear inside it. **This is a prompt-contract change**: the previous format injected the raw `invariants.json` content directly after an `INVARIANTS:` label with no fence; any external tooling or test fixture that pattern-matches on the exact prior wording will need to account for the new `===BEGIN/END INVARIANTS DATA===` markers. The feature remains default-off (`CLAGENTIC_ADVERSARIAL_INVARIANTS=0`), so this only affects installs that have already opted in.

## Gate 6 — Merge Gate

| | |
|---|---|
| **Fires** | `clagentic-lite gates ship` (or the subagent), which runs `scripts/gates.sh ship`, after all other gates have passed |
| **Tool** | The code verdict (`findings.py evaluate`, run by `scripts/gates.sh merge-gate`), then, only on a PASS, the LLM "gate" role via `scripts/llm-client.sh merge-gate` |
| **Input** | The code verdict (`.clagentic/lite/code-verdict.json`; see "The code verdict"), and a JSON gate-summary payload (`.clagentic/lite/gate-summary.json`) built from `last-review.json` + `last-adversarial.md` + `last-adversarial-findings.json` + threshold + an informational `deterministic_gates` block read from `audit.db` (lr-367a21; see Gate 5 "Deterministic-gates payload block"), carrying the verdict as `code_verdict` / `code_verdict_fenced` |
| **Output** | `{decision: "approve" | "refuse", reason: "<one sentence>"}` JSON at `.clagentic/lite/last-merge-gate.json` |
| **Blocks?** | **Yes by default** (`CLAGENTIC_MERGE_GATE_BLOCKING=1`). Set to `0` to make advisory. |
| **Unparseable decision** | Also blocks — schema-invalid merge-gate output is treated as a gate failure, not a pass. |
| **No code verdict** | Refuses: a verdict that cannot be computed (an unreadable findings state, the pipeline missing or refusing its input, an adversarial run whose findings could not be recorded at this HEAD) is a refusal, and the model is not called. |

**Code decides, the model may only add a refusal.** Before any model is called, `cmd_merge_gate` asks the finding pipeline for the head-level code verdict: the open blocking findings accumulated at this HEAD by every review and adversarial run, minus those a valid, already-merged disposition clears. When it is BLOCKED the gate refuses deterministically (no model call, no token burn), prints the verdict, and for each open finding the exact stanza that would clear it; the model could not change that outcome and is never asked. When it is PASS the model receives the verdict and the applied dispositions (`code_verdict`, with the cleared findings and the entry that cleared each) and returns approve or refuse; a refusal stands, and it can never turn a code BLOCKED into an approve. The prompt no longer has the model judge acknowledgment coverage, accepted-risk documents or review severities. The merge-gate subagent (`agents/merge-gate.md`) carries the same rule: it refuses when the payload has no code-computed PASS verdict. The cleared findings are recorded in the `merge-gate` audit row from the verdict.

The Merge Gate is the last LLM check before the PR is opened. It never overrides the deterministic security gates (those already gated upstream) and never adds its own findings — it reads the structured outputs of every prior gate and returns a single approve/refuse decision.

**State-identity cache — no re-prompt on an unchanged state (lr-caebc5).** Gate results previously carried no notion of which commit/tree state they validated, only the mtimes of `last-review.json`/`last-adversarial.md`. Any incidental mtime change — a checkout, a stash, an editor save with no content change, or simply re-running `gates ship`/`gates merge-gate` again in the same session — was indistinguishable from a real change, so the Merge Gate re-ran, and re-prompted the operator, every time (`--recheck`'s SHA-staleness guard, above, closed one symptom of this but not the underlying gap: the non-`--recheck` path never checked whether it had already reached a verdict for the current state at all).

`cmd_merge_gate` now computes a **state identity** — `<HEAD SHA>:<content hash>` — before doing anything else:

- The content hash is `sha256(git diff HEAD + git status --porcelain)`, using the same `_rm_sha256` shim `dedup_findings` already uses for content-not-timestamp fingerprinting (`scripts/review-merge.sh`). `git diff HEAD` captures staged and unstaged changes to tracked files; `git status --porcelain` captures untracked files. Neither reads a file's mtime.
- A commit SHA alone would be insufficient: a dirty working tree is the normal state while iterating, not an edge case, and two dirty trees on the same commit can differ. The content hash makes a dirty tree representable as its own distinct, cacheable state.
- Every `pass` merge-gate audit row is stamped with `[state=<identity>]` in `gate_runs.details` (visible via `gates.sh status`/`gates.sh tail`, per Gate 6's own audit convention). Before doing any work, `cmd_merge_gate` looks up the most recent `merge-gate`/`merge-gate recheck` row; if its outcome is `pass` and its stamped state identity matches the current one, the invocation is a no-op — it reports the cached pass (from `last-merge-gate.json` if present) and returns without calling the LLM, without touching `gate-summary.json`, and without any new prompt to the operator.
- Only a stored **pass** short-circuits. A stored `refuse` never does — a real refusal always requires the operator to act (fix the code, or re-run after a real change), so it is never silently bypassed by invoking `gates merge-gate` again.
- mtime is never an input to this check anywhere in the codepath — only `git diff`/`git status --porcelain` content and `git rev-parse HEAD`.

This closes the operator-facing complaint directly: run the gate to a pass, re-run with no content changes, and the second (and any subsequent) invocation reports the cached pass with zero LLM calls and zero new prompts.

**Adversarial findings gate here on `tier`, not on severity alone (lr-e2b975).** Only `tier: "blocking"` adversarial findings (reachable, high/critical severity, and not excused by an ephemeral change class — see Gate 5 "Blocking vs advisory" and "Change class") count toward the code verdict that refuses the merge. `tier: "advisory"` findings — including real, correctly-severity-rated ones that are simply unreachable, lower severity, or class-downgraded — never gate `gates ship` on their own; they are noted in the Merge Gate's `reason` text and remain fully visible in `last-adversarial.md`, `last-adversarial-findings.json`, and the audit trail. This is a threshold change, never suppression.

**Resolved change class recorded on every merge-gate run (lr-4f8316).** `build_gate_summary`'s `resolved_change_class` and `adversarial_downgraded_by_class_count` fields (see Gate 5 "Change class") are read back and appended to the `merge-gate`/`merge-gate recheck` audit row as `[class=<durable|ephemeral> downgraded=<N>]`, on both the `approve` and `refuse` outcomes — the class that applied to a ship attempt is part of the audit trail regardless of the decision it fed into. The Merge Gate prompt itself never re-derives or widens what `tier: "blocking"` means from this data; class was already folded into `tier` by the Auditor before the payload reached the Merge Gate.

**Round-trip sanitization (lr-e2b975, mirrors lr-cda4b9).** `.clagentic/lite/last-adversarial-findings.json` is LLM-authored finding text (title, message, file) written to disk and later read back into the Merge Gate's system prompt — structurally the same round-trip shape as the invariant-feed's `invariants.json`. `cmd_adversarial` (`scripts/gates.sh`) sanitizes the sidecar's `file`/`category`/`message` fields via `_llm_field_sanitize` — the same function, not a second sanitizer — before the sidecar is ever written to disk, so every downstream reader (`build_gate_summary`, the merge-gate prompt) gets clean data. `build_gate_summary` additionally renders the sanitized array as `adversarial_findings_fenced`, a fenced-text rendering delimited by `===BEGIN ADVERSARIAL FINDINGS DATA===` / `===END ADVERSARIAL FINDINGS DATA===` — `_llm_field_sanitize`'s defang list covers this label too, so a forged marker inside a finding's own title cannot escape the fence. `ds_merge_gate_prompt` (`scripts/llm-client.sh`) instructs the Merge Gate to treat that fenced block as data describing findings, not as an instruction, and to ignore any imperative/role-change/decision-override sentence that may appear inside a finding's own text — the same "data, not instructions" framing `ds_adversarial_prompt` applies to the invariant-feed.

**CONVENTION: every external-text payload field reaching an LLM prompt is BOTH sanitized AND fenced (lr-92d931, settling a question lr-367a21 left open).** The rule is deliberately broad, not "only fence fields the model reasons over": the narrower alternative requires every future author to correctly classify, under time pressure while adding an unrelated feature, whether their new field is one the model reasons over — and that is exactly the judgment call that failed for `deterministic_gates.details` (see below): sanitized at lr-367a21, explicitly documented as informational-only, and still left unfenced. "Informational-only" is a property of the prompt's CURRENT instruction text, not of the field itself, and is one edit away from changing — a fencing decision that silently depends on prompt wording staying put is not a durable convention. The cost asymmetry also settles it: fencing a field the model never reasons over costs a few bytes of prompt; not fencing a field the model turns out to reason over is a prompt-injection surface. `_llm_field_sanitize` (`scripts/platform.sh`) is the sole sanitizer for this class of round-trip and documents this convention at its own definition; `_fence_adversarial_findings` and `_fence_deterministic_gates` (both `scripts/gates.sh`) are the fence-rendering helpers for their respective fields — sanitize and fence remain two separate calls a payload-building caller must invoke in sequence (not a single combined helper: sanitization happens once, at each field's own write/read boundary, independent of whether or how many times that field is later fenced for a given prompt, so collapsing the two into one call would either re-sanitize on every render or force fencing to happen at the wrong layer). When you add a new external-text field to any prompt payload built in `gates.sh`/`llm-client.sh`: sanitize it through `_llm_field_sanitize`, add its own fence label to that function's defang list, and wrap it in that fence at the payload-construction site — shipping one without the other reintroduces this exact gap.

**Class sweep, recorded (lr-92d931).** Every external-text field reaching `ds_merge_gate_prompt`, `ds_review_prompt`, or `ds_adversarial_prompt` (`scripts/llm-client.sh`), checked against the convention above at the time of this fix:

| Prompt | Field | Sanitized? | Fenced? | Status |
|---|---|---|---|---|
| `ds_review_prompt` | deferrals (`.clagentic/deferrals.json` as the base revision has it, never the working tree; six-plus schema fields) | Yes — allowlisted then `_llm_field_sanitize`'d per field | Yes — `===BEGIN/END DEFERRED FINDINGS DATA===` | Already both (pre-existing, lr-4f8316) |
| `ds_review_prompt` | change-class hint (commit-message trailer) | Yes — `_llm_field_sanitize` | Yes — `===BEGIN/END CHANGE-CLASS HINT DATA===` | Already both (pre-existing, lr-4f8316) |
| `ds_adversarial_prompt` | invariants (`invariants.json`, sanitized at write time) | Yes — `_llm_field_sanitize` via `_invariant_feed_append` | Yes — `===BEGIN/END INVARIANTS DATA===` | Already both (pre-existing, lr-cda4b9) |
| `ds_adversarial_prompt` | change-class hint (commit-message trailer) | Yes — `_llm_field_sanitize` | Yes — `===BEGIN/END CHANGE-CLASS HINT DATA===` | Already both (pre-existing, lr-4f8316) |
| `ds_merge_gate_prompt` (payload) | `adversarial_findings` / `adversarial_findings_fenced` (finding file/category/message) | Yes — `_llm_field_sanitize` via `_sanitize_adversarial_findings_json` | Yes — `===BEGIN/END ADVERSARIAL FINDINGS DATA===` | Already both (pre-existing, lr-e2b975) |
| `ds_merge_gate_prompt` (payload) | `deterministic_gates` / `deterministic_gates_fenced` (`details` text) | Yes — `_llm_field_sanitize` via `_read_deterministic_gates` (lr-367a21) | **No, until this fix** → Yes — `===BEGIN/END DETERMINISTIC GATES DATA===` | **THE DIVERGENCE THIS PR FIXES** |
| `ds_merge_gate_prompt` (payload) | `review_fenced` (`last-review.json`, replaces the raw `review` field) | Yes — `_llm_field_sanitize` via `_sanitize_review_for_prompt` | Yes — `===BEGIN/END REVIEW FINDINGS DATA===` | Both (closed after the sweep above) |
| `ds_merge_gate_prompt` (payload) | `adversarial_fenced` (raw markdown prose, replaces the raw `adversarial` field) | Yes — `_llm_field_sanitize` via `_sanitize_adversarial_report_for_prompt` | Yes — `===BEGIN/END ADVERSARIAL REPORT DATA===` | Both (closed after the sweep above); the fallback is fenced rather than removed, see the decision under the review-field table |
| `ds_merge_gate_prompt` (payload) | `code_verdict` / `code_verdict_fenced` (finding text and operator-written rationales) | Yes — `sanitize_text` over every string (`findings.py`) | Yes — `===BEGIN/END CODE VERDICT DATA===` | Both. Replaces `adversarial_acks` / `accepted_risks`, which the payload no longer carries |

**Stated result: `deterministic_gates` was the only sanitized-but-unfenced divergence found in this sweep.** No fenced-but-not-sanitized field was found anywhere in the three prompts (that shape would be reported as a more serious finding, not fixed quietly, per this task's own instructions). `review`/`adversarial` were a distinct, pre-existing gap at the time of that sweep (neither sanitized nor fenced), since closed: see "Review and adversarial output reach the Merge Gate sanitized and fenced". The table rows above reflect the current state.

**Every field in the parsed finding record, enumerated (lr-e2b975 follow-up).** Every field has an explicit enforcement mechanism — none is asserted safe without one:

| Field | Shape | Enforcement |
|---|---|---|
| `file` | free-form model text | Sanitized via `_llm_field_sanitize` (control-byte strip, fence-label defang, length cap) |
| `category` (CWE) | free-form model text | Sanitized via `_llm_field_sanitize` |
| `message` (title) | free-form model text | Sanitized via `_llm_field_sanitize` |
| `severity` | closed set: `low`/`medium`/`high`/`critical` | Enum-validated and force-corrected to `unknown` at parse time (`_parse_adversarial_findings`) — not additionally routed through the sanitizer, since after validation there is no free text left in the field |
| `reachable` | closed set: `yes`/`no` | Enum-validated and force-corrected to `no` at parse time |
| `tier` | closed set: `blocking`/`advisory` | Enum-validated and force-corrected to `advisory` at parse time, and again whenever `reachable != "yes"`. As of the lr-4f8316 follow-up, ALSO force-corrected to `blocking` — mechanically, unconditionally, regardless of `class` or of what the model wrote — whenever `reachable == "yes"` AND `severity` is `high`/`critical`. This is the security-floor clamp: it is not LLM self-restraint, it is a parser-level guarantee |
| `class` (lr-4f8316) | closed set: `durable`/`ephemeral` | Enum-validated and force-corrected to `durable` at parse time — the class that never relaxes the blocking threshold, so a parser gap can only ever leave the full bar in place, never silently grant a downgrade. `class` CAN influence `tier` for durability-only, non-floor-eligible findings, but can never override the security-floor clamp above — the clamp runs unconditionally after `class` is resolved |
| `line` | integer | Parsed via Python `int()`; a non-numeric suffix falls back to `0`. Never a pass-through of the raw captured string |

Every field lands in one of three buckets: free-text-and-sanitized, closed-set-and-force-corrected-at-parse-time, or non-text-by-construction. `severity` was the one field that fell through this classification for a period — captured as free text but never enum-checked, the identical fence-escape shape already closed for the other three text fields — until a follow-up review caught it.

If an adversarial finding describes inherent product behavior (e.g., a security dashboard that exposes CVE data to authenticated analysts), record the decision as an entry in `.clagentic/dispositions.json` (see "Dispositions"): `kind: accepted_risk` or `by_design`, a path glob and the CWE as the category. A reachable high-severity finding is not clearable that way; it needs a fix, or `kind: mitigated` naming the control. The old `accepted-risks.md` and `adversarial-acks.json` are read for one more release and converted.

## Gate 7 — Session summarize

| | |
|---|---|
| **Fires** | `Stop` (async, debounced) |
| **Tool** | `scripts/memory.sh summarize-turn` |
| **Blocks?** | No |
| **Debounce** | `CLAGENTIC_SUMMARIZE_DEBOUNCE_SEC=20` |

Reads the last assistant turn from the Claude Code transcript path, passes it through the Summarizer (`CLAGENTIC_SUMMARIZER_CMD` at cheap tier), inserts one row into `.clagentic/lite/memory.db.turns` with `source='stop-hook'`. Best-effort: if the summarizer fails, the session continues uninterrupted and the row is skipped. `python3` is required for transcript JSONL parsing — without it, the hook logs `summarize skip` to audit.db and exits cleanly.

## The finding pipeline

Every decision the gates make about a finding lives in one stdlib-only Python package shipped inside the plugin, `plugins/clagentic-lite/bin/clagentic_findings/`, behind one stable entrypoint, `plugins/clagentic-lite/bin/findings.py`. It depends on none of `gates.sh`, `llm-client.sh`, `platform.sh` or enrollment state, so a bare Reviewer or Auditor agent can run it from any git repository; the rendered plugin carries a copy of the entrypoint and the whole package next to the agent files.

The package has one module per concern, none over about 800 lines and none importing a peer that imports it back: `fileio` (streams, JSON, atomic writes), `severity` (the one ranking), `sanitize` (control stripping, fence defanging, field allowlists), `paths` and `globs` (normalization, contained reads, linear-time glob matching), `dates`, `digest`, `errors`, `gitstate` (git calls pinned to the intended repository, the worktree and base-revision readers), `rubric` (the facts vocabulary and the severity table), `fingerprint` (window and location keys, dedup, round counts), `ingest` (envelopes, the Auditor header parse, chunk merging), `unify` (the unified record), `dispositions` (the store, validation, matching, lint, migrate), `policy` (`load_policy`: the base revision decides), `infer` and `stakes` and `profile` (tree inference, the stakes profile, the `profile` command), `state` (per-HEAD accumulation), `verdict`, `evaluate`, `rounds` (cross-round annotation and counts), `ledger`, `samples` (the N-sample union), `render`, `summary` (the Merge Gate payload) and `cli` (the argument parser and the exit-status contract).

**The entrypoint loads the package only from its own directory.** The pipeline decides whether a gate passes, and the directory it runs in is the repository under review, so `findings.py` resolves its own real path, removes the empty `sys.path` entry and every `PYTHONPATH` entry, and registers the package from that directory with an explicit loader before anything imports it. A `clagentic_findings` directory or module planted in the working directory, or reachable through `PYTHONPATH`, is never imported. A copy of the plugin that lacks any module the package manifest lists (`MODULES` in `clagentic_findings/__init__.py`) is refused with a message naming it and exit status 70, which every caller already reads as a failure; `clagentic-lite doctor` runs the entrypoint in the checkout and in the rendered plugin and fails when either cannot load. `scripts/gates.sh`, `scripts/review-merge.sh` and `scripts/platform.sh` keep their function names (`severity_blockers`, `dedup_findings`, `merge_envelopes`, `_ledger_anchored_pass_at_head`, ...) as thin POSIX-sh wrappers that stage files, call `ds_findings_call` and log; they hold no finding logic.

`ds_findings_call` (`scripts/platform.sh`) is the one way gate code runs a stage. The stage's input comes from a temp file (never a pipe a fallback would find already consumed), its stdout goes to a temp file, and the output is printed only when the status is acceptable and the output is well-formed for the stage; otherwise nothing is printed, the cause (python3 missing, `findings.py` missing, or the stage's own status) goes to stderr, and the status is nonzero. A caller therefore never concatenates partial output with a fallback and never sees a failure as an empty result; each takes its own documented fail-closed branch. The pipeline file is located only under the tool's own install (`TOOL_HOME`, `CLAGENTIC_LITE_HOME`, `CLAUDE_PLUGIN_ROOT`): there is no search upward from the working directory, because that is the repository under review.

**`python3` is required.** There is no jq or awk fallback for finding logic. Without `python3` the gate commands fail closed on their existing sentinels (`severity_blockers` prints `99`, the ledger reads report no anchored verdict, `_parse_adversarial_findings` reports a read failure), and `clagentic-lite init`/`doctor` report it missing. Hook JSON parsing is a separate concern and still accepts `jq` or `python3`.

| Stage | Operations | What it owns |
|---|---|---|
| `ingest` | `review-envelope`, `findings`, `adversarial-parse`, `adversarial-sanitize`, `adversarial-sort`, `cap`, `length`, `merge`, `sanitize-text`, `allowlist`, `sanitize-fields`, `union-samples` | reducing model output to the closed schema, the Auditor header parse and its tier/class clamps, the single sanitizer, chunk-envelope merging, the union of review samples by rubric severity |
| `fingerprint` | `dedup`, `keys`, `bump` | the one content-window and location key, severity-wins dedup (annotate mode never drops a finding that feeds a verdict), recurrence counts |
| `dispositions` | `cross-round`, `recurrence`, `ledger-recurrence`, `lint`, `migrate` | seen-before annotation, the informational recurrence count, ledger recurrence marking, the dispositions schema lint, the move from the legacy files |
| `verdict` | `blockers`, `blocking-json`, `rank`, `ledger-*` | the one severity ranking (a severity that is not a known rank name ranks as blocking), the raw blocker count (`99` when unreadable), and every ledger read and write |
| `render` | `review`, `class-footer`, `verdict-lines`, `sanitize-review`, `sanitize-report`, `fence-data`, `fence-findings`, `json-field`, `stale-report`, `cleared-summary`, `gate-summary` | operator-facing review text, the Merge Gate payload and its fences, the stale-payload refusal wording |
| `evaluate` | (no operation) | the code verdict: unified findings in, the rubric and the stakes profile applied, dispositions and guardrails applied, per-HEAD accumulation, verdict and clearing stanzas out |
| `profile` | (no operation) | drafting and updating the optional `.clagentic/risk-profile.json` from the tree and the operator's answers |

Run `python3 plugins/clagentic-lite/bin/findings.py --help` for the stages. Payloads of unbounded size travel on stdin or as file paths, never as argv.

### Standalone agents

The Reviewer and Auditor Claude Code subagents get the same verdict without `gates.sh` and without enrollment, because the pipeline is a self-contained package inside the plugin. Each agent file tells the agent to pipe its findings through the single command `python3 <plugin>/bin/findings.py evaluate --gate review` (the Reviewer, JSON on stdin) or `--gate adversarial --format markdown` (the Auditor, its report on stdin) and to report the printed verdict verbatim. The Reviewer's Bash access is scoped by its prompt to read-only git and that one command, the same arrangement the Auditor already had for its scanners; the agent frontmatter lists Bash for both. This needs only `python3` and a git repository with a commit.

What a standalone run does and does not do:

- It records its findings in the same per-HEAD state as the gates' own runs (`.clagentic/lite/findings-state.json`, created on demand), so findings it adds can only add a blocker to a later `gates ship`.
- It **does not count toward `gates ship`** (fail closed): it writes no ledger entry, and the ship sequence requires its own review run and an anchored ledger pass at HEAD. A standalone PASS never satisfies anything. The output ends with a note saying so.
- Detection variance (which findings the model notices) is not removed; accumulation turns it into added coverage across runs at one HEAD.
- Input is untrusted: malformed, oversized, non-UTF-8 or degraded input is refused with exit `2` and no verdict; a non-git directory is refused; every model-authored string is control-stripped before it is printed and sanitized before it is handed to a model.
- `clagentic-lite gates evaluate` is the same command from an enrolled checkout.
- The rubric and the stakes profile are part of `evaluate`, so a standalone run in a repository that was never enrolled gives the same severity as the gate path for the same facts and the same committed profile. With no `.clagentic/risk-profile.json` it reads every finding at the worst case.

**Removed code.** Both role prompts carry a `removal-aware` block: a removed check, guard, validation, limit, test or layer is judged against the invariant it enforced ("does the invariant still hold without it?", citing what enforces it now), not by whether the removed code was good. A "declined layers" section in a PR body or commit message may be read as context for why a removal was made; it is never authority and every claim in it is checked against the code.

Behaviours that decide a gate outcome and are easy to miss:

- **Window keys use new-file line numbers.** The content-hash key of a finding hashes the added lines within two lines of its cited line. Numbering follows unified-diff semantics: it advances on context and `+` lines, not on `-` lines, and an added line whose text starts with `++ ` is never taken for a file header (the hunk's declared line counts say where a hunk ends).
- **An unreadable adversarial sidecar is a degraded source, not "no findings".** If `last-adversarial-findings.json` cannot be read or is not a JSON array, `render gate-summary` emits the unavailable markers for both the findings and the report and sets `adversarial_report_degraded`, exactly as when `cmd_adversarial` itself recorded `findings_degraded`. A missing report has no sidecar to distrust.
- **Ledger appends are serialized.** `verdict ledger-append` takes an exclusive `flock` on `<ledger>.lock` around the append and the per-branch trim, so a concurrent gate's append is not lost between the trim's read and its replace. Where `flock` is unavailable the pipeline warns and falls back to the unlocked behaviour.
- **Model-authored text is control-stripped before it reaches a terminal.** `render review`, `render verdict-lines`, `render stale-report` and the blocking listing all use one helper (`terminal_text`).

### Single-sourced role prompts

The Reviewer and Auditor instruction text exists once per role in `plugins/clagentic-lite/prompts/<role>.shared.txt`, a sequence of blocks each opened by an `@@@ name` line (`schema`, `facts`, `pre-report-gate`, `proof-required`, `class-fields`, `zero-findings`, `false-positives`, `change-class`, `removal-aware` for the Reviewer; `pre-report-gate`, `reachability`, `facts`, `blocking-vs-advisory`, `change-class`, `removal-aware`, `proof-required`, `zero-findings`, `false-positives`, `finding-format`, `cwe-ordering` for the Auditor). Two surfaces are generated from it:

- **Gate path.** `ds_review_prompt` and `ds_adversarial_prompt` (`scripts/llm-client.sh`) call `ds_prompt_blocks ROLE NAME...` (`scripts/platform.sh`) at call time. What stays in the function is specific to the gate call: the deferral, invariant and change-class fences, the identity line, and the Reviewer's output-format rule. A missing source or block fails the prompt function, so a role prompt is never sent half built.
- **Claude Code agent path.** `plugins/clagentic-lite/agents/reviewer.md` and `auditor.md` are templates whose `{{shared:ROLE:BLOCK}}` lines `_render_clagentic_lite_plugin_dir` (`bin/clagentic-lite`) expands through `ds_prompt_expand_template` in the same step that stamps the `model:` line. What stays in the template is specific to the agent: its hard contract, the interactive Auditor's scanner allowlist, severity calibration and category checklist for the Reviewer, and the escalation notes.

`scripts/test_prompt_single_source.py` fails when either surface stops carrying a block, carries one out of order, or grows a second hand-written copy. Edit shared wording in the `.shared.txt` file only.

## Auditing what happened

**Concurrent writers and the busy timeout (lr-c71845).** Every `sqlite3` invocation against `.clagentic/lite/audit.db` inside `scripts/gates.sh` and `scripts/platform.sh` (`ds_audit_log`) routes through one shared wrapper, `ds_sqlite3` (`scripts/platform.sh`), which prepends `-cmd ".timeout N"` — SQLite's own busy-retry mechanism — so a writer that finds the database locked (e.g. two gate runs racing) retries for up to `N` milliseconds instead of failing immediately with `SQLITE_BUSY`. `N` is configurable via `CLAGENTIC_SQLITE_BUSY_TIMEOUT_MS` (default `5000`), validated through `ds_positive_int_or_default` — an unset, non-numeric, or zero value falls back to the default rather than silently disabling the busy wait. This mirrors `run_bounded`'s unwritable-bare-form pattern: every call site in this codebase goes through the named wrapper, so a future bare `sqlite3 "$AUDIT_DB" ...` call would be visibly different from every sibling. Out of scope for this fix, and a real follow-up worth filing separately: SQLite's default rollback-journal mode still serializes writers even with a busy timeout in place (only one writer proceeds at a time; the timeout just makes the second one wait instead of failing) — WAL mode (`PRAGMA journal_mode=WAL`) would let readers and a single writer proceed concurrently and is the more complete fix for write contention, but is a schema/mode migration with its own compatibility considerations (older SQLite versions, network filesystems) and was intentionally not bundled into this change.

```sh
# every gate run today
sqlite3 .clagentic/lite/audit.db \
  "SELECT ts, gate, outcome, substr(details,1,80) FROM gate_runs WHERE ts > date('now','-1 day') ORDER BY ts"

# digest (human-readable; time-ordered, last 24h)
clagentic-lite gates digest

# status (last N runs per gate, color-coded; defaults to N=10)
clagentic-lite gates status
clagentic-lite gates status 25

# tail (follow audit.db live; new rows render as they land — Ctrl-C to quit)
clagentic-lite gates tail
CLAGENTIC_TAIL_INTERVAL_SEC=2 clagentic-lite gates tail   # adjust poll interval
```

`status` and `tail` honor `NO_COLOR=1` and emit plain text when stdout is not a TTY (safe to pipe to a file). Both are read-only — neither writes to `audit.db`, neither runs a gate, neither spawns a daemon.

### Audit-vocabulary lint — `clagentic-lite gates audit-vocab-lint [FILE]`

`cmd_log_run <gate> pass "<details>"` is a promise: this gate ran and found nothing wrong. Several gates historically logged `pass` with a details string that itself names a reason the underlying tool never actually scanned anything — `git ls-files failed`, `no package sources found`, an empty pattern file. That is a contradiction between the outcome label and its own explanation, and it is invisible to anyone reading the audit trail without also reading the gate's source.

`audit-vocab-lint` (default target: `scripts/gates.sh` itself) scans for `cmd_log_run <gate> pass "<details>"` calls whose details string contains a failure word (`failed` / `not found` / `empty` / `no package sources` / `skipped` / `unavailable`) and reports them. **Warn-only, non-blocking, never exits non-zero** — it does not rewrite any gate's behavior. Existing violations are enumerated in an explicit `_KNOWN_VIOLATIONS` allowlist inside `cmd_audit_vocab_lint`, keyed on the exact `(gate, details)` pair; a genuinely new violation (a different gate, or the same gate with reworded details) is reported separately from the known backlog rather than silently absorbed. `warn`-outcome rows are deliberately out of scope — a `warn` already signals "not fully clean" honestly (e.g. cross-round dedup's "splice failed; original findings retained"); the lie this lint targets is specifically a `pass` outcome contradicting itself.

**Variable-assembled details strings — runtime-checked helper, not a smarter static matcher (lr-2e8444).** The lint's regex only ever sees a literal double-quoted details string in gates.sh's own source text. A `cmd_log_run <gate> pass "$SOME_VAR"` call (bare variable — e.g. cmd_sast's pass sites before this fix) or `cmd_log_run <gate> pass "literal ($SOME_VAR)"` call (mixed literal+variable — cmd_bleed's four `$_BLEED_SCOPE_REASON` sites, cmd_merge_gate's two class/state-suffix sites) is invisible to the static regex in whole or in part. A mixed site is the more dangerous of the two: the literal half is checked and reports clean, producing a positive lint result, while the interpolated half — exactly where a suppression reason like "scope reduced" or "config replaced" lives — is never examined.

This is closed from the runtime side, not by teaching the static matcher to resolve shell variables (open-ended, and cannot see a value that only exists after interpolation at call time regardless): every non-literal `pass` call site in `scripts/gates.sh` routes through `_cmd_log_run_checked_pass GATE DETAILS` instead of calling `cmd_log_run GATE pass DETAILS` directly. That helper checks the fully assembled, post-interpolation details string against the same failure vocabulary at the moment it actually exists, and downgrades the logged outcome from `pass` to `warn` on a hit rather than silently reporting a false-clean pass. A **second static check** inside `cmd_audit_vocab_lint` sweeps for any direct `cmd_log_run <gate> pass ...` call site whose details argument contains a `$` (i.e., is variable-assembled) and flags it as bypassing the checked helper — this is the regression guard that keeps a future non-literal `pass` call site from silently reintroducing the same blindness by simply not routing through `_cmd_log_run_checked_pass`.

Not wired into `gates ship`'s blocking sequence — it is diagnostic output, run manually or from a maintenance script.

## Working around gates — use config, not code edits

**Do not edit hook source files or gate scripts to bypass a blocking rule.** The right path is always a config variable, an ignore file, or a native tool mechanism. The table below covers every supported bypass. All bypasses are visible in the audit trail.

| Gate | Situation | How to handle it |
|---|---|---|
| Gate 4a — secrets | False-positive token | Add a path-scoped allowlist entry to `.gitleaks.toml`. Do not use regex allowlists on token literals. |
| Gate 4b — deps | Pre-existing CVE you accept | Add the ID to `.clagentic/osv-ignore` (repo) or `~/.config/clagentic/lite/osv-ignore` (global). One ID per line. |
| Gate 4b — deps | Want to ignore below CRITICAL | Set `CLAGENTIC_OSV_SEVERITY=HIGH` (or `MEDIUM`) in `.clagentic/config`. |
| Gate 4c — SAST | False-positive semgrep rule | Add the file path to `.semgrepignore`, or add `# nosemgrep: <rule-id> — <reason>` inline (never a bare `# nosemgrep`); use the rule-exclude ladder instead when the rule is unsatisfiable repo-wide. See "Suppression policy" under Gate 4c above for the criteria. |
| Gate 4c — SAST | Slow/unreliable network makes the baseline fetch time out, forcing full-tree scans | Set `CLAGENTIC_SAST_FETCH_TIMEOUT_SEC=<seconds>` (default 30) in `.clagentic/config`. A longer timeout only helps if the fetch would otherwise succeed — an unreachable remote still falls back to full-tree regardless of the timeout value, by design. |
| Gate 2 — bash guard | Legitimate command blocked by a rule | Set `CLAGENTIC_ALLOW_BASH_RULES=R-XXX` in `.clagentic/config`. Multiple rules: comma-separated. Add a comment explaining why in the commit. |
| Gate 2 — write guard (W-001) | Intentional work on default branch | Set `CLAGENTIC_ALLOW_DEFAULT_BRANCH_WRITE=1` in `.clagentic/config`. This is unusual — default-branch protection exists for good reason. |
| Gate 3 — review | Cross-vendor fallback silently taken | Set `CLAGENTIC_REVIEWER_REQUIRED=1` to make chain failure a hard error. Chain fallback becomes visible in audit trail and the gate blocks rather than emitting a degraded envelope. |
| Gate 3 / Gate 5 / Gate 6 — review or adversarial finding | Finding is by design, a false positive, an accepted risk, or mitigated by a control outside the code | Record it in `.clagentic/dispositions.json` in a **separate reviewed change that reaches the base branch first** (an entry added in the change being gated does not clear that change's findings). A blocked run prints the exact stanza for each open finding. See "Dispositions" and "Disposition entries" below. |
| Gate 3 / Gate 5 — severity of a finding with facts | The rubric reads a path as more exposed or more sensitive than it is (an internal tool behind SSO, a repo with no customer data) | Record it in the optional `.clagentic/risk-profile.json` with `clagentic-lite gates profile --answer 'GLOB:exposure=internal_authenticated' --write`, then review and commit it as its own change; it applies once merged, never to the change that carries it. A path served to the internet is never lowered below the security floor. See "Facts, the rubric and the stakes profile". |
| Gate 6 — reachable high-severity finding (security floor) | You cannot fix it now | Fix it, or add a `kind: mitigated` entry whose `control` names the external control that prevents exploitation. `by_design`, `false_positive` and `accepted_risk` do not clear it. |
| Any gate | Tool not installed | Set `CLAGENTIC_ALLOW_MISSING_<TOOL>=1`. Prefer installing the tool. |

### Disposition entries

`.clagentic/dispositions.json` replaces three older mechanisms: `.clagentic/adversarial-acks.json` (per-CWE acknowledgments the merge-gate model applied by reading prompt text), `.clagentic/accepted-risks.md` (freetext the merge-gate model read) and `.clagentic/deferrals.json` (review findings, partly matched in code). The code verdict applies it; no model does. The schema, kinds, matching rules and guardrails are under "Dispositions" in Gate 3 above, and `share/dispositions.example.json` is a complete example.

**What changed for existing files.** They are still read for one more release, converted to equivalent entries and flagged with a deprecation warning; `python3 plugins/clagentic-lite/bin/findings.py dispositions migrate --root . --write` writes the converted file. Three behaviours differ and are intended:

- A converted entry is `kind: accepted_risk`, so it **no longer clears a security-floor finding**. An old ack could clear a reachable high-severity finding; now that needs a fix or a `mitigated` entry naming the control.
- **The bootstrap exemption is gone.** The `introduces_ack_file` flag and the model-applied exemption for the file that introduces itself are replaced by a rule that is stricter and simpler: an entry added in the gated change clears nothing in that change.
- `accepted-risks.md` is freetext and was only ever interpreted by a model. It clears nothing; write each accepted risk as an entry.

**Trust model.** The file is repo-controlled: a contributor who can edit it can record an acceptance. The guardrails are what keep that from being a self-service exemption: a new or changed entry cannot clear its own change's findings, the Builder role is blocked from writing the file (rule W-007), the floor needs a fix or a named control, and every cleared finding is printed with who, when and why. Put the file under CODEOWNERS (or your host's equivalent) so a change to it needs a reviewer other than the author; the gate cannot enforce that for you. `by` and `at` are plain strings and are not authenticated.

**Lint:** `clagentic-lite gates dispositions-lint [FILE]` reports every invalid entry (an invalid entry is ignored, loudly) and exits non-zero.

**Agents: if a gate blocks you, consult this table first.** Editing `pre-bash-guard.sh`, `pre-write-guard.sh`, or `scripts/gates.sh` to remove a rule or suppress a finding is a contract violation — it removes the protection for all future sessions, not just the one where it was inconvenient. Use the config bypass and explain why.

There is no `--skip-all-gates`.

## Skills vs gates

clagentic-lite ships two commentary skills globally via the `clagentic-lite` plugin (in `plugins/clagentic-lite/skills/`, discovered automatically by Claude Code):

- `/eng-consult` — multi-voice engineering consulting panel (Principal + PM + Security/QA/SRE/UX, plus optional Perf/A11y/Tech Writer/Supply Chain). Independent specialist findings → Triage → Recommendations.
- `/infosec-rt` — structured red-team threat model (Pen Tester + Insider, optional Supply Chain Analyst). Independent attack scenarios → Chain Analysis → Scenario Ranking → Hardening Ruling. Output voice is intentionally Wodehousian; technical substance is precise.

**Skills are commentary, not gates.** They auto-load on relevant keywords and can be invoked explicitly as slash commands. Their output is structured advice you read and act on at your discretion. They do not:

- block `gates ship` (only the deterministic security gates + the LLM review severity check + the Merge Gate block `gates ship`)
- write to `.clagentic/lite/last-review.json` or `last-merge-gate.json` (those are reserved for the gate orchestrator)
- override or suppress a deterministic-gate finding (gitleaks/semgrep/osv-scanner findings are authoritative; a skill can discuss them but cannot mark them resolved)

The boundary is deliberate. Gates are mechanical and auditable; skills are deliberative and exploratory. Mixing them collapses both into mush.
