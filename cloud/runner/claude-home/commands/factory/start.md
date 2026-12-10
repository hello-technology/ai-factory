---
description: Start an AI Software Factory task (Jira stories, work type, target environment) in this cloud session.
argument-hint: "[KEY ...] [regular|hotfix] [development|test|staging|production]"
---

Start a factory task for the developer. Arguments: `$ARGUMENTS`.

1. `factory cloud whoami` - the developer's verified identity and scope
   (environments, work types, repositories). If it is refused, show the reason
   and stop.
2. Take what the developer already said ("Implement HMP-12353 for
   development" is complete: work type Regular). Ask only for what is missing,
   in one turn (numbered choices are fine):
   - Jira stories: one key or several related keys (e.g. HMP-10888)
   - Work type: Regular (default) or Hotfix
   - Target environment: one of the environments in their scope
   Never ask for branches or repositories: each repository maps the
   environment to its own branch, and the factory discovers the repositories
   from Jira. No repository has to be attached to this session.
3. `factory preview KEY... --environment ENV --work-type TYPE` and show it as a
   short table: stories, work type, environment, working branch, and per
   candidate repository the source branch = PR target and availability. These
   are only candidates; the run discovers the affected ones from Jira. Show
   `warnings` as notes. If `ok` is false, show `problems` and stop.
4. Ask the developer to confirm (Start / Change). This confirms the task only;
   the plan still needs their typed confirmation later.
5. `factory submit KEY... --environment ENV --work-type TYPE --preview DIGEST --no-launch`
6. Continue with the `/factory:run RUN` procedure in this same turn.
