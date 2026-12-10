# AI Software Factory (V2, self-hosted Claude Code cloud)

Jira-to-draft-PR workflow for HelloApp, built on native Claude Code (subagents,
slash commands, managed hooks and permissions) plus a small deterministic
Python controller. It runs as the self-hosted cloud environment "HelloApp AI
Software Factory": one runner container per session, verified session
identity, an administrator-owned developer policy, approvals typed as the
developer's own prompt, default-deny egress, and GitHub access only through
the session creator's own native GitHub authorization.

- Overview: [README.md](README.md)
- Administration, security model, operations: [CLOUD.md](CLOUD.md)
- Roles, gates and approvals: [.claude/rules/governance.md](.claude/rules/governance.md)

## Non-negotiables

1. Never modify a developer's checkout, branch, uncommitted changes or stashes.
   Application changes happen only in the active run's worktrees.
2. Never read, print, copy, summarise or store credentials or secret files.
3. No commit, push or PR without explicit human approval. Never merge or deploy.
4. Jira, Figma and other integrations are read-only. The only external write is
   the approved PR step.
5. QA scenarios are frozen before implementation; QA and Review never receive
   the implementer's plan or reasoning.
6. At most two automated correction iterations, then stop for a human.
7. Each target repository's AI usage policy is binding.
8. Live runs on application repositories need the preconditions in
   governance.md.
9. Never weaken managed settings, `.claude/settings.json`, hooks or permissions
   to get unblocked, and never use `--dangerously-skip-permissions`. Stop and
   ask instead.

## Layout

```
cloud/runner/               runner image, session wrapper, managed settings, session commands (claude-home)
cloud/orchestrator/         orchestrator compose file and spawn-runner hook
cloud/egress/               default-deny egress gateway and allowlist
cloud/policy/               developer policy example (the real policy lives on the factory host)
cloud/deploy.sh             preflight, build, up, status, access grants, AI-use approvals
config/factory.toml         base configuration; config/factory.cloud.toml overlays it in runners
registry/repositories.toml  authorized repositories: environments, checks, AI policy, discovery hints
.claude/agents/             factory-analyst, -implementer, -qa, -reviewer (copied into the image)
.claude/hooks/              guard (PreToolUse) and cloud_prompt (UserPromptSubmit)
scripts/factory.py          controller CLI (`factory ...` inside sessions)
scripts/factory_lib/        controller: engine, state, cloud, access, discovery, ship, workspace, checks
schemas/                    findings and analysis JSON schemas
tests/                      controller and guard tests on synthetic repositories
```

## Working on the factory

- Tests: `python3 -m unittest discover -s tests`. Every change to `policy.py` or
  `guard.py` needs a test for each new allow or deny path in
  `tests/hooks/test_guard.py`.
- Images are built only from committed content (`cloud/runner/build.sh`,
  `git archive`). Building, tagging or deploying an image is an administrator
  action; a running session keeps its image.
- Commits are made by a person. Enable the pre-commit scan once per clone:
  `git config core.hooksPath .githooks`.
- Edits to `.claude/`, `config/` and this file prompt for approval.
