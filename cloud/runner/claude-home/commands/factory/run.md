---
description: Drive an AI Software Factory run in this session until it needs the developer or finishes.
argument-hint: "RUN"
---

Drive the run for `$ARGUMENTS` (a Jira key such as HMP-12353, or the run id;
default: the active run). Refer to it by its Jira key when talking to the
developer. After the requirements
analysis (the first analyst agent) has returned, show `factory show discovery
RUN` once so the developer sees which repositories were found and why. Loop:

1. `factory step $ARGUMENTS --executor interactive` and read the JSON.
2. By `kind`:
   - `agent`: start the subagent named in `subagent_type` with the Agent tool,
     passing `prompt` **verbatim** (nothing added, nothing removed). When it
     returns, go back to step 1. Do not summarize its work into the next
     prompt; the factory builds every prompt itself.
   - `blocked` with an `attach` list: the developer's chosen repositories are
     attached to this same session now, without asking. For each item call
     the `add_repo` tool of the claude-code-remote server once, with exactly
     its `owner`, `repo` and `access` (nothing else, no other repository),
     tell the developer in one line which repositories were attached, then
     go back to step 1. If a call is refused or fails, show its exact error
     and stop; never clone or fetch repositories yourself.
   - `blocked`: the run needs the developer.
     If the run waits for the developer's component choice, print
     `factory cloud choices KEY` as it is (numbered components with
     recommendations, reasons, dependencies, unavailable ones with the reason),
     then ask with the AskUserQuestion tool: question "Which components should
     KEY implement?" (with the Jira keys), multiSelect, one option per
     selectable component labelled with its repository name (area and reason
     as description). A plain reply ("Backend only") works too. Do not show
     run ids, decision ids or codes for this.
     For the plan review, summarise the plan and its Scope part (what is
     implemented, what is deferred, whether the scope works without the
     deferred parts and the technical answers), then run `/factory:approve KEY`.
     Otherwise (senior reviewer, clarification, governed change, ...) ask
     the developer in plain words, then `/factory:approve KEY` with their
     answer as `--text`. Then stop.
   - `completed`: show `factory show report RUN` (short), then ask to
     publish with `/factory:approve KEY` and stop.
   - `failed`: show the reason and the relevant part of the report; stop.
   - `error`: show the message. Retry once only if it is clearly transient
     (network), otherwise stop.
3. Keep going without asking while the factory hands out agents; tell the
   developer briefly what stage the run is in every few steps.

Publishing starts only when the factory reports the developer's confirmation.
When its recorded outcome has `push_access` (repositories this session attached with
`add_repo`): call the `add_repo` tool of claude-code-remote once per item,
with exactly its `owner`, `repo` and `access` (`push`), then run `factory ship
continue RUN` once. When a result has `open_draft_pr`, run each command once,
unchanged, then `factory ship continue RUN` once more: it finds the PRs on
GitHub and records them. Report the recorded PR URLs and commit SHAs from the
final result (`record`). If any step fails, show its exact error and stop; when
the developer asks to retry, run `factory ship continue RUN` again (finished
repositories are skipped, and a PR that already exists is recorded, never
opened twice). Never push, commit or open PRs any other way.
