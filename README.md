# HelloApp AI Software Factory

Turns a Jira story into reviewed draft pull requests, inside the self-hosted
Claude Code cloud environment **"HelloApp AI Software Factory"**.

A developer opens a session in that environment (claude.ai/code or the Claude
app, own Claude account), usually with **No repository**, and says
"Start HMP-12345 for development". The factory then:

1. reads the story from Jira (read-only), discovers the affected repositories
   and asks the developer which components to implement;
2. attaches those repositories to the session (native `add_repo`), writes the
   plan and stops for the developer's typed plan approval;
3. freezes independent QA scenarios, implements, runs the registry's builds and
   tests itself, verifies with QA and a read-only reviewer, and corrects at
   most twice;
4. after the developer types the publish confirmation, commits as the
   developer, pushes `factory/<run>` with the developer's own GitHub
   authorization and opens one draft PR per repository.

Nothing is merged or deployed, and nothing is written to Jira.

## Documentation

| Document | For |
|---|---|
| [CLOUD.md](CLOUD.md) | Administrators: architecture, security model, deploy, operate, developers, recovery, hardening |
| [.claude/rules/governance.md](.claude/rules/governance.md) | Agent roles, independence, gates and approvals |
| [cloud/runner/claude-home/](cloud/runner/claude-home/) | What developers' sessions are told and the `/factory:*` commands they use |

## Tests

```sh
python3 -m unittest discover -s tests
```

Synthetic repositories only. The same suite runs inside the runner image
(CLOUD.md section 4).
