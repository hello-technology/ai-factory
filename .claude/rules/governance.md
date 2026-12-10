## Agent governance

How factory runs are staged, who may do what, and when a human decides.
Mechanics live in the controller scripts and agent definitions; this module
is the contract they implement. Hook enforcement and the security model are
described in CLOUD.md (section 3).

### Roles

| Role | Runs as | May write | May run | Never |
|---|---|---|---|---|
| Controller | main session | run worktrees, `runs/<id>/`, factory scripts' outputs | factory scripts, builds/tests, gated git/PR steps | merge, deploy, write to Jira |
| Analyst | `factory-analyst` subagent | `runs/<id>/analyst/` | read-only tools, Jira/Figma reads | edit code, run builds |
| Implementer | `factory-implementer` subagent | worktree code and unit tests, `runs/<id>/implementer/` | builds/tests in worktrees | commit, push, edit acceptance tests |
| QA | `factory-qa` subagent | acceptance tests in worktrees, `runs/<id>/qa/` | tests in worktrees | edit implementation code or other tests |
| Reviewer | `factory-reviewer` subagent | `runs/<id>/reviewer/` | read-only tools | edit any code, run builds, commit |

Subagents cannot start subagents, so the main session is the only
coordinator. Analysis and planning are phases, not standing agents.

The controller does not decide what happens next: `factory.py step` does. It
performs every due scripted action and returns either an agent handoff (run
the named subagent with the generated prompt, verbatim), a human gate, the
ship commands, or a halt. Progress is derived from files on disk, so `step`
after any interruption continues safely. Each handoff is recorded under
`runs/<id>/handoffs/` with the SHA-256 of every input the agent was given.

Agent identity: subagent tool calls carry `agent_id` and `agent_type` in the
hook payload (verified on Claude Code 2.1.326); the guard maps
`factory-<role>` to role rules, treats any other subagent as read-only, and
lets only the main session run controller commands, including gate approvals.

### Independence

- QA receives only the approved requirements baseline
  (`runs/<id>/analyst/requirements.md`), never `plan.md` or implementer output.
  The guard blocks QA and the reviewer from reading the plan, analysis,
  implementer reports, fix requests, handoffs and each other's folders, and
  from searching across the run folder.
- QA writes `runs/<id>/qa/scenarios.md` before the implementer starts. A
  factory script then records `scenarios.sha256`; after that the scenarios are
  frozen (enforced by the guard) and the hash is re-checked at every
  verification step.
- QA owns acceptance tests (an `acceptance` directory inside a test tree, or
  `*AcceptanceTest*` / `*.acceptance.*` names). The implementer may not edit
  them; disagreements become findings for a human.
- Reviewer and QA run with fresh context in every iteration and see the
  requirements, the diff and the evidence, never the implementer's reasoning.

### Iteration sequence

Writers never run concurrently. Within each verification iteration:

1. Implementer finishes (or fixes the listed findings) and stops.
2. QA writes or updates acceptance tests and may run them; nothing else runs.
3. The controller runs the registry build/test commands itself and stores
   logs and exit codes under `runs/<id>/iter-<n>/checks/`. Only these results
   count as evidence.
4. The controller records a stable revision of every worktree (base SHA plus a
   tree hash of the working state) in `runs/<id>/iter-<n>/revision.json`.
5. The reviewer reviews exactly that revision, read-only. The controller
   confirms afterwards that the tree hashes are unchanged; if anything changed,
   the review is discarded and repeated.
6. The controller validates and merges findings, then decides: done, fix, or
   halt.

### Findings

- QA, Review and checks report JSON findings validated against
  `schemas/findings.schema.json` (Phase B): id, source, severity
  (blocking | major | minor), story and acceptance criterion where applicable,
  file and line, evidence, reproduction steps, suggested fix.
- Only blocking and major findings return to the implementer. Minor findings go
  to the final report.
- A finding is resolved only when a later controller-run check or a fresh
  QA/Review pass shows it resolved, not when the implementer says so.

### Gates and limits

Runs are unattended. Submitting a task within its scope authorizes routine
work (analysis, repository selection inside the scope, and, after the plan is
approved, implementation, tests, QA, review and up to two fix iterations). The
repository-selection gate is recorded automatically for the submitter
(`via: task-submission`) when policy allows. The plan and publishing are never
automatic. Everything that needs a person stops the run in a durable state;
nothing waits for a prompt.

| Gate | Automatic when | Otherwise |
|---|---|---|
| Clarification | no blocking questions | BLOCKED: `clarification` decision |
| Repository selection | all repositories registered, AI-policy approved and in scope | BLOCKED: `ai_policy` / `scope_expansion` |
| Plan | never (`[workflow] plan_approval = "human"`; `auto` only for synthetic sandbox runs, never live) | BLOCKED: `plan_review` (approve, revise, reject), after `restricted_change` / `senior_reviewer` if those apply |
| Governed files (CI/git hooks, migrations, Gradle wrapper and build files) | never changed without a decision | BLOCKED: `governed_change` |
| Correction limit | at most 2 fix iterations | FAILED with the open findings |
| Ship / publish | never automatic | COMPLETED; the run owner runs `bin/factory publish` |

There is no automatic merge or deployment, and no Jira write, at any stage.

### Human approvals

Every human approval (plan review, every other decision, publishing) is
accepted only when:

- **the run owner** gives it: the session's creator, verified from the
  Anthropic-signed session token (`act.sub`), equals the run's `owner_sub`;
  any other developer is refused;
- **typed by the person**: the developer types the confirmation phrase
  (`approve <KEY> D<n> <code>`, `publish <KEY> <code>`) as their own message.
  The managed UserPromptSubmit hook checks the prompt's origin, and the code is
  derived from the digest of exactly what is approved (for the plan, the plan
  digest; the approval is refused if the plan changed since it was presented);
- **inside the developer's scope** (developer policy: environments, work
  types, repositories, publish right), re-checked at approval time.

Chat is never an approval: Claude replies, AskUserQuestion answers and agents
cannot decide, and the guard refuses approval commands from Claude. Every
approval records the verified identity, session, prompt digest and subject
digest. The controller refuses to continue when the subject changed after
approval, and publishing refuses commits whose tree differs from the approved
one. Push access is requested only after publishing is authorized.

### Workspace rules

- Only the controller's `factory.py ws fetch` fetches, and only for
  registered repositories whose checkout `origin` matches the registry and
  whose AI policy is approved. It fetches exactly
  `+refs/heads/<base>:refs/remotes/origin/<base>` (no tags, no FETCH_HEAD, no
  hooks, no prompts) and records the base SHA. `ws create` then adds one
  worktree per repository under `worktrees_root/<run-id>/<repo>` on branch
  `factory/<run-id>` at that SHA. Both operations fingerprint the developer
  checkout (HEAD, branch, status, stash) before and after, and stop if it
  changed. Agents never fetch, pull, switch, reset, stash, rebase or create
  branches.
- Before shipping, `ws drift` re-fetches and reports whether a base moved; it
  never rebases.
- Each developer has their own Claude, GitHub and Jira accounts, their own
  runner container per session and their own state volume (runs, worktrees).
  Run ids contain the owner's handle (`<stamp>-<handle>-<story>-<hex>`), so
  branches `factory/<run>` never collide. Every controller and agent process
  carries its own run (`FACTORY_RUN_ID`). Operations on one checkout (fetch,
  worktree add, drift) are serialized per repository.
- A run whose controller died (crash, kill, host restart; detected by its
  driver lock, not its pid) is continued only by `bin/factory recover`, after
  its state, approvals, frozen scenarios and worktrees are verified. It
  resumes from the last completed step, sets aside half-written outputs of
  the interrupted agent (`runs/<id>/interrupted/`, hidden from QA and the
  reviewer), stops only this run's compose environments and never repeats an
  approval, commit, push or PR. `publish` is resumable the same way.
- Agents work unattended inside an OS sandbox: ordinary development work
  (dependency installs, network, builds, local servers) runs without prompts;
  writes are confined to the run's worktrees and build caches, credentials are
  unreadable. Containers run only through the environment broker
  (`factory.py env`), as compose project `factory-<run>-<repo>`, torn down when
  the run stops.
- Commits use `git -c core.hooksPath=.githooks commit -F <message file>` so the
  repository's own secret scan runs without changing git configuration.
- Push only `factory/*` branches to `origin`, never with force.

### Repository AI policy

Before planning, the analyst reads the target repository's `CLAUDE.md` and
reports its AI rules. The plan must show:

- the AI code tagging convention and the named senior reviewer
  (e.g. `[AI-GENERATED] - reviewed by: @<senior>`);
- any change in a category the repository reserves for senior developers
  (database migrations, rating/scoring logic, messaging contracts). Such a
  change stops the run unless a senior developer owns it explicitly;
- the PR template's AI usage declaration, completed in the PR body.

### Live-run preconditions

No live agent run on an application repository starts until all of these are
confirmed and recorded in the run's approval record:

1. **AI policy confirmation.** The repository owners confirm that Claude
   processing of the target repositories is permitted for this use, with an
   organization account, and `ai_policy.approved` is set in the registry with
   `approved_by` and `approved_on`. The scripts refuse unapproved repositories.
2. **Environment.** `cloud/deploy.sh preflight` ends OK and `factory cloud doctor`
   passes in the developer's session.
3. **Integrations.** The Jira connector is connected (v2 endpoint) and readable.
4. **Story.** The story avoids senior-only categories, and a senior
   reviewer is named for AI tagging.
5. **Baseline.** The target worktree builds and its tests pass, or known
   failures are recorded, before implementation starts.
6. **Isolation.** Runner egress is default-deny (`cloud/egress/allowlist.txt`);
   production hosts are never on the allowlist.

The read-only GitHub Packages token embedded in the service build files is an
accepted POC risk (decision recorded 2026-11-26). The factory must still never
read, log or expose it: build files are only shown through `safe-view`, logs
and error messages are redacted, and the build files are never modified.
