# AI Software Factory on self-hosted Claude Code cloud environments

Administrator guide, architecture, security model and operations for running
the factory as the self-hosted cloud environment **"HelloApp AI Software
Factory"**. Developers use their own Claude Team accounts in claude.ai/code
(or the Claude app) and pick that environment. Adding or removing a
developer: section 5, "Developers".

Based on the official documentation (read 2026-12-02):
self-hosted-environments, -quickstart, -configuration, -deploy, -identity,
-reference and cloud-environments on code.claude.com.

## 1. Architecture

```
 developer (claude.ai/code, own Claude account)
     │  picks environment "HelloApp AI Software Factory", attaches catalog-service + order-service
     ▼
 Anthropic control plane ──── spawn request (account id, session id, repos) ────┐
     ▲                                                                           ▼
     │ HTTPS/WSS via egress gateway                      factory host (admin-managed Linux VM)
     │                                                   ┌──────────────────────────────────────┐
     │                                                   │ orchestrator container               │
     │                                                   │  holds the environment secret        │
     │                                                   │  hooks/spawn-runner → docker run ... │
     │                                                   ├──────────────────────────────────────┤
     │                                                   │ runner container (one per session)   │
     │                                                   │  --capacity 1, removed on exit       │
     │                                                   │  session-wrapper: verify JWT, policy │
     │                                                   │  Claude Code session = controller    │
     │                                                   │  factory agents as subagents         │
     │                                                   │  /workspace   session checkouts      │
     │                                                   │  /factory-state  developer volume    │
     │                                                   ├──────────────────────────────────────┤
     └───────────────────────────────────────────────────│ egress gateway (default deny)        │
                                                         └──────────────────────────────────────┘
```

| Piece | Where | What it does |
|---|---|---|
| Environment | claude.ai admin (Owner) | "HelloApp AI Software Factory", self-hosted; its secret registers the orchestrator |
| Orchestrator | `cloud/orchestrator/docker-compose.yml` | the only holder of the environment secret; never runs sessions; spawns one runner container per session (`hooks/spawn-runner`) |
| Runner image | `cloud/runner/Dockerfile` | pinned Claude Code (checksum-verified), JDK 21, Gradle 8.5 pre-seeded, Node.js 24.12.0 + Yarn 1.22.22 (official image, digest-pinned), python3, git, the factory (read-only), managed settings, seeded host config |
| Session wrapper | `cloud/runner/session-wrapper.sh` + `verify_session.py` | admits a session only if its Anthropic-signed token is valid for this environment, was created by a person, matches the account the container was spawned for, and that person is in the developer policy |
| Developer policy | `$FACTORY_POLICY_HOST_DIR/developers.toml` (read-only mount) | per developer: environments, work types, repositories, may publish draft PRs, git commit identity (`commit_name`, `commit_email`; required to publish, since the runner has no git identity) |
| Egress gateway | `cloud/egress/gateway.py` + `allowlist.txt` | the session network's only exit: HTTPS to allowlisted hosts only |
| State volume | Docker volume `ai-factory-state-<account>` | that developer's runs, worktrees, session records; survives container loss |
| Git | `--use-anthropic-git-proxy` | clones/pushes through Anthropic with the developer's own GitHub authorization, only for the session's repositories, branch pushes only; the image has no git credentials |
| Governance | `/etc/claude-code/managed-settings.json` | the factory guard (PreToolUse), the prompt-confirmation hook (UserPromptSubmit), deny rules; only managed hooks run |

### Configuration precedence (verified against the docs)

Each session's config is assembled from: the runner's host config snapshot
(`SELF_HOSTED_RUNNER_HOST_CONFIG_DIR=/etc/ai-factory/claude-home`: settings,
CLAUDE.md, agents, commands) as the user-level baseline; at most one
repository's `.claude/settings.json` (none here: `--trust-workspace false` drops
repository permission grants, and `--confine-repo-settings enforce` refuses
sessions whose repository settings try to widen access); and
`/etc/claude-code/managed-settings.json`, which outranks everything. The
mandatory governance is therefore in the managed settings:
`allowManagedHooksOnly` (repository and user hooks never run),
`disableBypassPermissionsMode`, the deny list, the guard and the prompt hook.
The controller refuses to hand work to agents if those settings are weakened
(`guardcheck.cloud_problems`).

## 2. Working in a session

A session is ordinary Claude Code in the developer's own container: questions,
investigation, PR reviews, debugging, refactoring, tests and PR updates need
no Jira ticket or run. Claude attaches registered, AI-approved repositories
inside the developer's access with the native `add_repo` tool (read), reads
GitHub with `gh api` (GET), and edits, builds and commits in the session's
checkouts and in `$FACTORY_WORK` (`/factory-state/work/<session>`, kept across
idle release and resume; `/workspace` is not). Commits carry the developer's
policy identity (`commit_name`, `commit_email`). Pushing one named, non-forced
feature branch, push access, PR creation (drafts), PR updates, comments,
reviews (never approvals) and CI re-runs each show the developer Claude Code's
native permission prompt (Allow once / Deny; Auto mode does not skip it) and
are limited to the developer's publish scope. Environment branches,
`factory/*`, force, deletion, merges, refs, contents, releases, workflows and
settings stay closed (guard + managed settings).

## 2a. How a run works in the cloud

1. The developer starts a session in the environment, usually with **No
   repository**, and says "Start HMP-12345 for development" (`/factory:start`).
2. `factory cloud whoami` shows the verified identity and scope; `factory
   preview` validates stories, environment and work type against both the
   factory policy and the developer's scope; `factory submit` creates the run
   on the developer's state volume (`owner_sub` = verified `act.sub`).
3. `/factory:run` drives the engine: the session runs each agent handoff as a
   subagent with the generated prompt (analyst, QA scenarios frozen before
   implementation, implementer, QA verify, reviewer), the controller runs the
   registry's builds/tests itself, at most two correction iterations.
4. At the plan review the session summarizes the plan and presents the one
   confirmation with `factory cloud ask KEY approve` (bound to the plan
   digest and this conversation). The developer answers in plain words
   ("yes", "approve"); the managed UserPromptSubmit hook
   (`.claude/hooks/cloud_prompt.py`) records it with the verified session
   identity and continues the run. Every prompt consumes the pending
   question, so only the reply that immediately follows it counts; the typed
   code phrases (`factory cloud phrases`) remain as a fallback.
5. When COMPLETED and the developer confirms publishing the same way: the hook
   commits in the run worktrees as the developer (`commit_name`,
   `commit_email`). Only then may the session request push access with the
   native `add_repo` tool; `factory ship continue RUN` pushes `factory/<run>`
   through the git proxy, the session opens each draft PR with exactly the
   prepared `gh api -X POST repos/<o>/<r>/pulls --input .../pr-request.json`
   (nothing else on GitHub is allowed), and `ship continue` records the PRs.
   A repeated publish changes nothing.

### Jira-first repository discovery

Developers do not need to know the repositories up front. They start a session
with **No repository** and say "Implement HMP-12353 for development".

- Admission: the spawn hook only refuses attached repositories outside the
  developer's scope, so an empty repository list is admitted. Identity is
  verified exactly as for any other session.
- The analyst reads the issue, its linked issues and remote links
  (Atlassian connector, read-only). It proposes registry repositories with
  evidence and a confidence level: `high` for direct links (a PR, branch or
  linked issue in that repository, or a mapped Jira component), `medium` for
  concepts or APIs listed under the repository's `discovery.owns` in the
  registry. Keyword resemblance alone goes to `unconfirmed_repositories`,
  together with a blocking question. The factory never guesses.
- `factory show discovery RUN` shows each repository with its confidence,
  reason, evidence, scope, environment branch, AI-policy status and whether
  it is attached. The result is stored in `runs/RUN/discovery.json` on the
  developer's state volume.
- After the developer confirms the components, the session attaches the
  selected repositories with the native `add_repo` tool (read access; the
  guard allows registered, AI-approved repositories inside the developer's
  access).
  If a container is replaced later, the run's worktrees on the state volume
  are reattached to the new checkouts automatically.
- Permissions are unchanged. A repository outside the developer's scope
  stops the run, an unapproved repository stops it at the AI-policy gate,
  and another developer cannot see or continue the run. Discovery never
  edits code, starts implementation or publishes.

### Repository access per developer, and component selection

Everyone sees the full component picture. Each developer implements only the
components they choose and are allowed to modify (`scripts/factory_lib/access.py`).

- **Effective access** for one operation (`implement`, `publish`) is decided
  in this order: a personal `exclude`; then the team default (`team` maps to
  registry areas: backend, frontend, mobile, fullstack, all; `[teams]` can
  redefine them); then permanent personal `repositories`; then administrator
  grants. A grant can be permanent, or limited to Jira issues, environments,
  operations and an expiry. A grant beats an exclusion.
- **Grants** are written only by `cloud/deploy.sh access grant|revoke` on the
  factory host, by a developer marked `administrator = true`, at a real
  terminal (not Claude, not an agent: the same human-presence check as
  terminal approvals, with a typed code). Each change records administrator,
  OS user, reason, scope and expiry in `access-audit.jsonl`, which is
  hash-chained and checked by `preflight` and `access audit-verify`. Sessions
  see the policy folder read-only, and the guard refuses `access grant` and
  `access revoke` in every session.
- **Discovery** shows every relevant repository, whether the developer can
  modify it, and the reason when not. It uses only Jira and registry metadata,
  never the code of repositories that aren't attached.
- **Selection:** after discovery the run shows the components, numbered, with
  area, reason, dependencies (`needs`) and the recommended default, and those
  the developer may not modify, with the reason. The developer replies in plain
  words: "Backend + Frontend", "Backend only", "1 and 2", "recommended" or
  "everything except mobile".
  - The UserPromptSubmit hook records the reply only from the developer's own
    message (prompt-origin check, verified identity, prompt SHA-256). No code
    is needed, because choosing the scope approves nothing.
  - Only discovered components the developer may implement are accepted.
  - Unchosen components are deferred and never changed. A chosen component
    that needs a deferred one gets a warning.
  - The plan stage answers the technical questions from the code and records
    whether the scope works without the deferred parts (`scope-check.json`).
    That is part of the plan review the developer approves.
  - Protected confirmations (plan, publish, policy exceptions) are presented
    one at a time, bound to their digest, and answered in plain words.
  - Runs are referred to by Jira key everywhere. A new submission supersedes
    the developer's older waiting run for the same story.
  - Developers are asked only product, design or scope questions; a blocking
    technical question is rejected at validation.
- **Enforcement:**
  - at session admission (only repositories the developer has some access to
    can be attached);
  - at selection, and again when repositories are set up;
  - before every engine step from WORKSPACE to FINAL_REPORT;
  - at approvals and at publishing, including a resumed publish.

  An expired or revoked grant stops the run in BLOCKED (`awaiting_access`)
  before its next step. It continues by itself once access is valid again.
- **Separate gates:** the repository owners' AI-use approval is a separate
  gate and is never implied by access. GitHub permissions and branch
  protection still apply, through the developer's own GitHub authorization in
  the git proxy.

```sh
cloud/deploy.sh access show --developer jdoe
cloud/deploy.sh access grant --by kulic --developer jdoe --repos admin-panel \
    --issues HMP-12353 --environments development --days 14 --reason "FE part of HMP-12353"
cloud/deploy.sh access revoke G1a2b3c4d --by kulic --reason "story done"
```

### Repository-owner AI-use approval

`registry/repositories.toml` lists 8 HelloApp repositories:
- common (shared);
- rating-service, order-service, catalog-service (backend);
- admin-panel (frontend);
- customer-app, worker-app (mobile);
- devops (ops).

A repository is approved only when a repository owner runs this at a real terminal:

```sh
cloud/deploy.sh ai-approve REPO... --by <factory handle> --github <login> \
    --basis "<authority, e.g. GitHub Admin via hello-technology/admins>" [--environments development]
```

- **What the command checks:** the typed confirmation code, and that it is not
  run by Claude or an agent. Production is refused.
- **What it records:** approved, approved_by, approved_on, approval_basis and
  environments in the registry, plus a hash-chained entry in
  `registry/ai-approvals.jsonl`. The person commits both, and the images are
  rebuilt.
- **Environment limit:** `ai_policy.environments` (initially `development`)
  restricts where AI-assisted runs may go; other environments stop at the
  AI-policy gate.
- **What approval never grants:** developer access (that is the developer
  policy), production, merging, or deployment.
- **Who cannot record it:** Claude sessions and agents. The guard refuses the
  command, and the command itself refuses cloud mode.

**Infrastructure repositories** (`change_class = "infrastructure"`, the devops
repository):
- **No execution:** no checks run, and infrastructure tools (kubectl, helm,
  gcloud, terraform, cloud CLIs) stay refused for every agent.
- **Secret paths:** `ai_policy.secret_paths` (the GKE `secrets/` and
  `external-secret/` folders) are never read, searched or written.
- **Protected paths:** `ai_policy.protected_paths` (`observability/prod/` and
  `.github/`) need a governed-change decision.
- **Separate authorization:** every run that touches the repository stops for
  a separate, code-confirmed `restricted_change` authorization before the
  plan can be approved.

## 3. Security model

**Boundaries (outside the container; Claude cannot change them):**

- One container per session (`--capacity 1`, `--rm`), destroyed when the
  runner exits; non-root uid, all capabilities dropped, no-new-privileges, no
  Docker socket, pids/memory/CPU limits.
- The environment secret exists only in the orchestrator container; each
  runner gets a single-use work order.
- Default-deny egress: runner containers sit on an `internal` Docker network;
  the gateway allows HTTPS to `allowlist.txt` only (api.anthropic.com, Maven
  Central, the Gradle plugin portal, GitHub Packages, and the two public npm
  registries for the web frontend). No github.com, no cloud
  metadata, no production hosts (`FACTORY_BLOCKED_HOSTS` wins over the list).
- Git and GitHub API go through Anthropic-managed git with the developer's
  own GitHub OAuth: only the session's repositories, branch pushes only, no
  deletions or tags. What a developer can push is what their GitHub account
  may push; branch protection/rulesets on the environment branches
  (development, test, staging, production) are the administrator's control
  that nothing reaches them without a reviewed PR.
- Admission: the wrapper refuses sessions whose verified creator is not in the
  developer policy, so "any org member can dispatch to any environment"
  (documented limitation) does not mean any org member can run here.
- Per-developer state volumes keyed by the Anthropic account id from the
  spawn request; the wrapper checks the token's account matches.

**Governance (inside the container):** guard hook, frozen QA scenarios,
QA/reviewer isolation, correction limit, governed files, AI-policy and
environment routing, approvals only from typed prompts.

**Approvals and their limit.** In the cloud the developer's identity is their
Claude account (verified session token) and their authority is the
administrator's policy plus their GitHub permissions. A decision is recorded
only from a prompt the developer typed (Claude's tools cannot create user
prompts): a plain reply to the confirmation presented immediately before in
that conversation (bound to the exact subject digest, the run owner and the
conversation; any other prompt cancels it) or the code phrase; the
evidence records the verified `act.sub`, the session URL and the prompt
digest; the claude.ai transcript is the authoritative record of the typed
prompt. Because all code in a session runs under one OS account, a
compromised agent could in principle call the factory's Python directly with
a forged authority object. What bounds that: the guard denies it as policy,
nothing it could record exceeds the developer's scope, PRs are drafts in the
developer's name, and merging needs a human reviewer under branch protection.

**In-session bypass analysis.** An agent inside a session runs
as the same OS account as the factory. Each path it could use to approve or
publish outside the developer's typed confirmation was tried and closed, or
is bounded outside the container:

| Attempt by an agent | Result |
|---|---|
| `factory decide` / `factory publish` from Bash | refused: cloud sessions accept no command-line approvals |
| Run the factory internals (`python3 -c "from factory_lib ..."`, a written script importing them) | denied by the guard (command and file content) |
| Start a second Claude Code (`claude -p "approve ..."`) so its prompt hook fires | denied by the guard; the prompt hook also accepts only prompts from the session's own Claude process (a direct child of the runner), checked through `/proc` ancestry |
| A subagent prompt containing a phrase | refused by the prompt hook |
| Reuse an earlier "yes", answer from another conversation or account, or confirm after the plan changed | refused: the next prompt consumes the presented question; questions are per conversation and owner; the digest is re-checked |
| Answer Claude Code's native permission prompt (push, PR writes, push access) | impossible from inside the session; Auto mode still shows hook "ask" prompts (verified 2026-12-10) |
| Force-push, push to an environment or `factory/*` branch, delete a branch, change the commit author | denied by the guard |
| Write `state.json`, `ship/*` or other run state (Write/Edit, `>`, `cp`, `tee`, `sed -i`, `dd`, ...) | denied by the guard |
| Read the runner's environment (its work order) or inject input into the session's Claude process via `/proc/<pid>` (the session token itself is visible to session code by design) | impossible: the Claude Code binary is execute-only (0711), so its processes are non-dumpable and their `/proc` entries are root-owned (verified in the image) |
| Push or open PRs on repositories outside the developer's policy | the orchestrator refuses sessions with such repositories attached, so Anthropic-managed git never serves them; GitHub permissions bound the rest |
| `gh api` merge, release, workflow, or a non-draft PR | denied by the guard; merging is also bounded by branch protection |
| Direct network to GitHub or elsewhere | impossible: default-deny egress |

What remains is inside the authorized scope, and is outside the guard's
reach by nature: a sufficiently obfuscated program (for example encoded code
written and run in two steps) could still call the factory internals and
record an approval the developer did not type. That approval could open
only a **draft** PR, from a `factory/*` branch, in a repository and
environment inside that developer's policy, under the developer's own GitHub
identity, and it could not merge. The evidence of every genuine approval
carries the session URL and the prompt's digest for comparison with the
claude.ai transcript. The hard limits are therefore the administrator's: the
developer policy, the developer's GitHub permissions, and branch protection on
development/test/staging/production (required reviews, no bypass, no direct
pushes; optionally a ruleset limiting branch creation to `factory/**` for the
factory's users).

**What the session token does not prove:** which process presents it.
Credentials derived from it must stay scoped to one session (none are
derived today).

## 4. Deploy (administrator)

Prerequisites (human actions, section 7): Owner settings, environment,
secret, GitHub connector, a Linux host with Docker, AI-policy approvals.

```sh
# on the factory host (Linux, Docker Engine + Compose v2, x86_64 or arm64), as root
git clone <factory-origin> /srv/ai-factory && cd /srv/ai-factory
git checkout <reviewed commit>                         # images are built from this commit only
cloud/deploy.sh build                                  # PLATFORM=linux/amd64 when cross-building
install -d -m 0755 /etc/ai-factory/policy
install -m 0644 cloud/policy/developers.example.toml /etc/ai-factory/policy/developers.toml   # then edit
cloud/deploy.sh configure ccpool_XXXXXXXX              # the id from the environment's detail dialog
cp cloud/orchestrator/env.example cloud/orchestrator/.env     # image tags, secret file, policy folder
cloud/deploy.sh install-secret                         # hidden prompt; the Owner pastes the secret (never via chat)
cloud/deploy.sh preflight                              # must end "preflight: OK"
cloud/deploy.sh up                                     # starts orchestrator + egress gateway, shows status
```

**Environment id: one source.** `cloud/deploy.sh configure` writes
`/etc/ai-factory/policy/environment.toml`. That folder is mounted read-only
into every runner container, and both the session wrapper (admission) and the
factory (token audience) read the id there. Changing it needs no image
rebuild, and no copy elsewhere can drift. `preflight` refuses anything that
is not `ccpool_...`.

**Images contain only committed content.** `build.sh` builds from `git archive`
of a commit (default HEAD) and labels the image with it
(`org.opencontainers.image.revision`). Untracked or ignored files (run state,
local config, editor files) cannot enter an image.

**Interim host: macOS with Docker Desktop** (pilot, 2026-12-03). The
containers run in Docker Desktop's Linux VM exactly as on Linux. Differences:
the secret and policy live in `~/Library/Application Support/ai-factory/cloud/`
(folder mode 0700, owned by the signed-in user, because Docker Desktop reads
bind-mount sources as that user; the factory's agent sandboxes can never read
that folder), `cloud/orchestrator/.env` points there, and `preflight` warns
that the host is interim. Commands are the same, without `sudo`. Only the
orchestrator container receives the secret (compose secret at
`/run/secrets/environment-secret`); runner containers get only their
single-use work order. Limits: the host sleeps with the laptop, the Docker
Desktop VM has 8 GB shared with other containers (`FACTORY_MEMORY=4g`), and
other processes of the same macOS user are not isolated from the secret file.

Hide the Anthropic-hosted environments for the organization (Owner, Cloud
environments page) if the factory environment should be the only choice.

## 5. Operate

| Task | Command |
|---|---|
| Status | `docker compose -f cloud/orchestrator/docker-compose.yml ps`; Activity tab of the environment |
| Live runners | `docker ps --filter label=ai-factory.role=session-runner` |
| Orchestrator log (spawns, refusals) | `docker compose ... logs orchestrator` |
| Egress decisions | `docker compose ... logs egress` (one JSON line per destination: host, port, allowed) |
| A developer's runs | `docker run --rm --network none -v ai-factory-state-<account>:/s:ro --entrypoint ls ai-factory/runner:<tag> /s/runs` |
| Add / remove a developer | see "Developers" below |
| Upgrade Claude Code | read the changelog, set the version + manifest checksums in `cloud/runner/build.sh`, rebuild, `compose up -d` (new sessions get the new image; running ones keep theirs) |
| Rotate the environment secret | Owner creates a new secret and revokes the old one; replace the file; `compose restart orchestrator` |
| Suspected session compromise | Activity tab → the session's menu → **Revoke token**; then rotate the secret; inspect the developer's state volume and the gateway log |
| Runner memory and concurrency | `cloud/deploy.sh resources 12g 1` (memory per session container, most containers at once; only these two `.env` keys change), then `cloud/deploy.sh preflight`; applies when the orchestrator is recreated |
| Upgrade Node.js / Yarn | follow admin-panel's CI (`devops` web_code-check.yml `node-version`); pull the new `node:<version>-bookworm-slim`, pin its index digest in `NODE_IMAGE`, update `RunnerImageTests`, rebuild, re-run the admin-panel checks behind a test gateway |

### Web frontend toolchain (admin-panel)

- Node.js 24.12.0 and Yarn 1.22.22 (admin-panel CI's versions) come from the
  digest-pinned `node` image. Nx, TypeScript, ESLint, Vitest, Vite and Next.js
  come only from the repository's lockfile (`yarn install --frozen-lockfile`).
- Egress adds only `registry.npmjs.org` and `registry.yarnpkg.com`. Other
  install-time downloads are switched off (`CYPRESS_INSTALL_BINARY=0`,
  `SENTRYCLI_SKIP_DOWNLOAD=1`, `HUSKY=0`), as are Nx Cloud, the Nx daemon and
  telemetry.
- `NX_NATIVE_FILE_CACHE_DIRECTORY` points to the runner's home: `/tmp` is
  `noexec`, and Nx otherwise spins forever loading its native binary.
- The registry checks (install, lint, typecheck, test) fit the runner's
  `--memory 8g`. Production builds need CI's 8 GB heap
  (`NODE_OPTIONS=--max-old-space-size=8192`) and `FACTORY_MEMORY=12g`; on the
  16 GB interim Mac that means one session at a time
  (`cloud/deploy.sh resources 12g 1`).
- Disk: about 8 GB per frontend install (Yarn cache plus `node_modules`); keep
  at least 15 GB free per concurrent frontend session. No end-to-end tests
  (no Cypress binary or browser in the image).

### Before each run (interim Mac host)

- No other session runner: `docker ps --filter label=ai-factory.role=session-runner`
  is empty (the host runs one at a time).
- The host stays awake and on power (`caffeinate -dims`). After a wake,
  `docker logs ai-factory-orchestrator-1 --since 1h 2>&1 | grep -c "clock skew"`
  must be 0; otherwise restart Docker Desktop while no session is active.
- At least 15 GB free (`docker system df`) and a fresh verified state backup
  (section 6).

### Developers

Each developer is one `[[developer]]` entry in the host's `developers.toml`
(fields: `cloud/policy/developers.example.toml`). The policy is read on every
factory command, so changes apply at once, without a restart.

1. **The developer** uses their own HelloApp Claude account with Claude Code,
   connects their own GitHub account (and organization SSO, if required) and
   the Atlassian connector in claude.ai, has GitHub write access to the
   repositories they will publish to, and chooses a verified GitHub email for
   `commit_email`.
2. **Account id.** Their first session in the environment is refused with
   "send your account id user_...". Enroll an id only if it matches that
   refusal in `docker logs ai-factory-orchestrator-1` and arrives from the
   developer over a company channel; `sub = "user:<id>"`.
3. **Least privilege.** Start with explicit `repositories`,
   `environments = ["development"]`, `work_types = ["regular"]`,
   `publish = true`, `administrator = false`; move to a `team` later. Never
   copy an administrator entry.
4. **Install.** One invalid entry makes admission refuse every developer, so
   back up, edit a copy, validate it offline with the factory's own loader,
   then install it:

   ```sh
   P="$HOME/Library/Application Support/ai-factory/cloud/policy"
   B="$HOME/Library/Application Support/ai-factory/cloud/policy-backups"
   cp -p "$P/developers.toml" "$B/developers.toml.$(date -u +%Y%m%dT%H%M%SZ)"
   cp -p "$P/developers.toml" "$B/developers.toml.new"            # edit this copy
   docker run --rm --network none --entrypoint python3 \
     -v "$B/developers.toml.new:/p/developers.toml:ro" ai-factory/runner:<tag> -I -c \
     'import sys; sys.path.insert(0, "/opt/ai-factory/scripts"); from pathlib import Path; from factory_lib import cloud; print(sorted(d["handle"] for d in cloud.load_policy(Path("/p/developers.toml")).values()))'
   install -m 0644 "$B/developers.toml.new" "$P/developers.toml"
   cloud/deploy.sh access show --developer <handle>
   ```

   Rollback: install the previous timestamped backup the same way.
5. **Revoke.** Set `enabled = false`: new sessions, and the next factory
   command in a running session, are refused. Then stop their container
   (`docker ps --filter volume=ai-factory-state-<account>`, `docker stop`),
   revoke the session token on the environment's Activity tab, and remove
   their GitHub write access. Narrower options: `publish = false`,
   `exclude = [...]`, or `cloud/deploy.sh access revoke <grant>`. Keep their
   state volume until it has been reviewed.

## 6. Recovery

| Situation | What happens | What to do |
|---|---|---|
| Browser closed, laptop asleep | the session keeps running on its runner | reopen the session |
| Session idle > `FACTORY_IDLE_RELEASE_SEC` (turn finished or at a permission prompt) | runner exits; run state and worktrees are on the volume | the developer sends a message; a new container resumes the session; `/factory:run RUN` continues from the files on disk (a publish interrupted before its push commits the approved tree again or adopts the push GitHub already has) |
| Every runner busy | the new or resumed session waits as starting | it starts when a runner frees (fewest running sessions first, then longest waiting) |
| Runner container killed / host reboot | session shows interrupted; state volume intact | the developer re-opens the session; `/factory:status` then `/factory:run RUN` (the engine continues from the last completed step) |
| Orchestrator down | new sessions stay Queued | `compose up -d`; queued sessions are re-offered |
| Gateway down | sessions cannot reach Anthropic | `compose up -d egress` |
| Hook refuses a session | Activity tab shows the hook's last stderr line | fix the policy or the account; Retry in the Activity tab |
| A factory step fails | the run stops with the error in `factory status` | record the exact error and run id and stop; never edit run files or commit and push by hand |
| Publishing fails midway | progress is kept in `ship/progress.json` | the developer confirms publishing again; finished steps are not repeated |

Unpushed commits never exist in a factory run (nothing is committed before
publish), and worktrees live on the state volume, so container loss loses no
work.

### State backup and restore

`cloud/state-backup-verify.sh ai-factory-state-<account>` (only while no
session runner is running) mounts the volume read-only, writes
`~/Library/Application Support/ai-factory/backups/state/<stamp>.tar.gz`
(mode 0600) with content and ownership manifests, restores it into a scratch
volume and compares. Credential-bearing build files (`build.gradle`,
`settings.gradle`, `gradle.properties`, `application-production.yml`) and
build caches are left out; the factory never changes those files, so they
come back from git at the run's base SHA (`git show <base_sha>:<path>`, never
printed).

Restoring the live volume is destructive and not yet tested: end every
session, back up first, restore into a new volume and verify it, and only then
copy it over the live volume's contents.

## 7. Prerequisites, limits and hardening

**One-time setup**

1. **Organization Owner** (claude.ai/admin-settings/cloud-environments):
   enable cloud sessions and self-hosted environments, create the environment,
   give the administrator its id (`ccpool_...`) and enter its secret on the
   factory host with `cloud/deploy.sh install-secret`. Enable the GitHub
   connector. Optionally hide the Anthropic-hosted environments.
2. **Infrastructure:** a Linux host with Docker Engine and Compose v2 and
   outbound HTTPS. Today: the interim Mac with Docker Desktop.
3. **Repository owners:** AI-use approval (`cloud/deploy.sh ai-approve`), the
   registry's AI tagging convention and senior reviewer, and branch rules on
   every environment branch (at least one approving review, no bypass).

**Known limits of the interim host:** few session runners at a time
(`FACTORY_MAX_RUNNERS`; one runner is one active session; further sessions
queue and start when a runner frees, and an idle session gives its runner back
after `FACTORY_IDLE_RELEASE_SEC`), the host sleeps with the laptop, state volumes have
a single copy plus manual backups, and nothing alerts.

**Security hardening before team rollout** (recorded, not implemented):

- **H-1, GitHub identity binding.** Pushes and PRs use the session creator's
  own GitHub authorization, but the commit author comes from the policy and
  the optional `github` login is never compared with the pushing account.
  Fix: require `github` when `publish = true`, compare it with the
  authenticated login before pushing, and record that login and the PR author
  in `ship/record.json`.
- **H-2, developer policy confidentiality.** The whole policy folder is
  mounted read-only into every runner, so each developer can read the others'
  names, account ids, commit emails, scopes and grants. Fix: the spawn hook
  mounts a per-container policy with only that developer's entry, `[teams]`,
  their grants and `environment.toml`.
