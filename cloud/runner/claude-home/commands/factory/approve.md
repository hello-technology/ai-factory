---
description: Ask the developer for an AI Software Factory run's next protected confirmation (plan, publish or another decision) in plain words.
argument-hint: "[KEY]"
---

1. `factory status $ARGUMENTS`.
2. Pick the one confirmation the run needs now. For `plan_review`, summarize
   `factory show plan KEY` (scope, repositories, environment, base revisions,
   PR targets, risky areas); offer the full plan on request. For publishing,
   summarize `factory show report KEY` and the PR targets.
3. `factory cloud ask KEY OPTION` (`approve`, `publish`, ...; add
   `--decision D` if it says several decisions accept the option, and
   `--text "..."` with the developer's own words for `revise`, `answer`,
   `set` or `select`). Then call the AskUserQuestion tool with exactly its
   `ask_with` question and options (never fill in answers).
4. Stop. The developer decides: the factory records their click (or a plain
   yes / approve / publish reply) on its own and tells you the outcome;
   anything else cancels the question. Report the outcome; if the run is no longer
   BLOCKED, continue with `/factory:run KEY`. To reject or revise, ask again
   with that option and the developer's reason. Never say something was
   approved unless the factory says so.
