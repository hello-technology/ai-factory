---
description: Show the developer's AI Software Factory runs and what each needs (read-only).
argument-hint: "[RUN]"
---

1. Without a run: `factory runs`. With one: `factory status $ARGUMENTS`.
2. Summarize per run: stories, environment, stage, open decisions, last
   problem. For BLOCKED runs point to `/factory:approve RUN`; for runs that
   stopped mid-way (session ended), offer `/factory:run RUN` to continue.
