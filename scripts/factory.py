#!/usr/bin/env python3
"""AI Software Factory controller CLI (deterministic steps only).

Workflow
  factory.py run new --stories KEY ... --scope SCOPE [--story-dep STORY=PREREQ] [--instructions TEXT]
                     [--senior-reviewer @handle] [--mock-jira DIR] [--no-activate]
  factory.py step [RUN] [--dry-run] [--executor interactive|claude-cli|simulated]
                                           perform due actions; stop at agent (interactive), gate or ship
  factory.py events [RUN] [--type PREFIX] [--tail N]
  factory.py status [RUN]
  factory.py run approve RUN --gate repo_selection|plan|ship [--by DISPLAY-NAME] [--note TEXT]
                                           human-only: a terminal, typed confirmation code
  factory.py decide RUN D<n> OPTION [--note ...] | publish RUN       human-only (terminal)
  factory.py submit KEY ... --scope SCOPE ...  start a run unattended
  factory.py runs | logs [RUN] | recover [RUN|--all] [--no-launch]
  factory.py run set-repos|set-reviewer|advance|resume|activate|deactivate|show|list ...
  factory.py ship prepare|record|continue RUN [--pr REPO=URL ...]
  factory.py report RUN
Building blocks
  factory.py registry list|show NAME|order NAME ...
  factory.py ws fetch|create|snapshot|changes|audit|drift|status|remove RUN ...
  factory.py checks run RUN --iteration N
  factory.py findings validate FILE | gate RUN --iteration N
  factory.py analysis validate FILE
  factory.py safe-view PATH/build.gradle
  factory.py env up|ps|logs|down|status [REPO] [--run RUN] [--file COMPOSE] [--service S ...]
                                           isolated compose environment `factory-<run>-<repo>` (agents: implementer, QA)
  factory.py sandbox create [--force] [--soak SECONDS] | demo

Output is JSON unless stated otherwise. Exit codes: 0 ok, 1 refused or failed
check, 2 internal error. The guard limits which subcommands agents may run.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import getpass  # noqa: E402

import os  # noqa: E402
import shutil  # noqa: E402

from factory_lib import (checks, composeenv, decisions, engine, events, findings, local,  # noqa: E402
                         report, runner, safe_view, sandbox, ship, state, workspace)
from factory_lib import common  # noqa: E402
from factory_lib.common import Factory, FactoryError, read_json  # noqa: E402
from factory_lib.registry import load_registry  # noqa: E402


def emit(data) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False))


def _run_or_active(f, value):
    run = value or f.current_run()
    if not run:
        raise FactoryError("no run given and no default run")
    return run


def cmd_registry(f, a):
    if a.action == "ai-approve":
        from factory_lib import aipolicy
        emit(aipolicy.approve(f, a.names, by=a.by, github=a.github, basis=a.basis,
                              environments=[e for e in re.split(r"[\s,]+", a.environments or "") if e]))
        return 0
    if a.action == "ai-audit":
        from factory_lib import aipolicy
        out = aipolicy.verify_log(f)
        emit(out)
        return 0 if out["ok"] else 1
    reg = load_registry(f)
    if a.action == "list":
        emit([{"name": r.name, "area": r.area, "stack": r.stack, "base_branch": r.base_branch,
               "depends_on": list(r.depends_on), "ai_policy_approved": r.ai_approved, "sandbox": r.sandbox,
               "environments": dict(r.environments), "discovery": dict(r.discovery),
               "ai_policy": {k: r.ai_policy.get(k) for k in ("approved", "approved_by", "approved_on", "environments",
                                                             "change_class")}}
              for r in reg.repos.values()])
    elif a.action == "show":
        r = reg.get(a.names[0])
        try:
            path = str(reg.local_path(r))
        except FactoryError:                 # cloud session: repository not attached
            path = None
        emit({"name": r.name, "path": path, "base_branch": r.base_branch, "stack": r.stack,
              "environments": dict(r.environments), "discovery": dict(r.discovery),
              "area": r.area, "depends_on": list(r.depends_on), "compose_file": r.compose_file,
              "checks": [{"name": c.name, "argv": list(c.argv), "timeout_s": c.timeout_s} for c in r.checks],
              "ai_policy": r.ai_policy, "sandbox": r.sandbox})
    else:
        emit({"order": reg.order(a.names), "missing_dependencies": reg.missing_dependencies(a.names)})
    return 0


def cmd_run(f, a):
    act = a.action
    if act == "new":
        s = state.new_run(f, a.stories, a.scope, a.instructions or "", a.story_dep or [],
                          mock_jira=a.mock_jira, senior_reviewer=a.senior_reviewer, submitted_by=a.by)
        if not a.no_activate:
            state.activate(f, s["run_id"])
        out = {"run_id": s["run_id"], "status": s["status"], "stories": s["work_package"]["order"],
               "jira_source": s["jira_source"], "submitted_by": s["submitted_by"], "active": not a.no_activate}
        if a.launch:
            out["controller"] = runner.launch(f, s["run_id"])
            out["note"] = ("running unattended; check with `bin/factory status`. It ends COMPLETED, BLOCKED "
                           "(needs your decision) or FAILED, never at a prompt.")
        emit(out)
    elif act == "list":
        emit(state.list_runs(f))
    elif act == "show":
        emit(state.load(f, _run_or_active(f, a.run)))
    elif act == "activate":
        state.activate(f, a.run, switch=a.switch)
        emit({"active": a.run})
    elif act == "deactivate":
        state.deactivate(f)
        emit({"active": None})
    elif act == "set-repos":
        s = state.set_repositories(f, a.run, a.repos)
        emit({"repositories": s["repository_order"], "history": s["history"][-1]})
    elif act == "set-reviewer":
        s = state.set_senior_reviewer(f, a.run, a.reviewer)
        emit({"senior_reviewer": s["senior_reviewer"]})
    elif act == "approve":
        s = state.approve(f, a.run, a.gate, a.by, a.note or "")   # human-only: terminal + confirmation code
        emit({"gate": a.gate, **s["gates"][a.gate]})
    elif act == "advance":
        s = state.advance(f, a.run, a.to, a.note or "")
        emit({"status": s["status"], "iteration": s["iteration"]})
    elif act == "resume":
        state.require_owner(f, a.run, "resume")
        s = engine.resume(f, a.run, a.note or f"resumed by {getpass.getuser()}")
        state.activate(f, a.run, switch=a.switch)
        out = {"status": s["status"], "active": a.run,
               "open_decisions": [d["id"] for d in s.get("decisions", []) if d["status"] == "open"]}
        if a.launch:
            out["controller"] = runner.launch(f, a.run)
        emit(out)
    elif act == "freeze-scenarios":
        s = state.freeze_scenarios(f, a.run)
        emit({"scenarios_sha256": s["scenarios_sha256"]})
    return 0


def cmd_step(f, a):
    run = _run_or_active(f, a.run)
    if not a.dry_run and common.cloud_session_key():
        # A cloud conversation drives the run it names (e.g. one started in another
        # chat or before per-conversation pointers): it becomes this conversation's
        # own default, which also scopes its agents; the owner check in activate
        # applies. Other conversations keep theirs.
        marker = f.active_marker
        if not marker.exists() or marker.read_text(encoding="utf-8").strip() != run:
            state.activate(f, run)
    elif not a.dry_run and f.active_run() != run:
        raise FactoryError(f"run {run} is not active; activate it (or resume it) first")
    runtime = local.local_runtime(f, local.make_executor(f, a.executor))
    result = engine.step(f, run, dry_run=a.dry_run, runtime=runtime)
    emit(result)
    return 1 if result["kind"] == "error" else 0


def cmd_submit(f, a):
    """Submit a task (interactive questions only here, before the run starts) and
    launch the unattended controller."""
    keys, scope = list(a.keys), a.scope
    if (not keys or not scope) and sys.stdin.isatty():
        if not keys:
            keys = input("Jira story keys (space separated): ").split()
        if not scope:
            scope = input(f"Scope [{'|'.join(state.SCOPES)}]: ").strip()
        if not a.instructions:
            a.instructions = input("Additional instructions or constraints (optional): ").strip()
    scope = scope or "auto"
    if not keys or scope not in state.SCOPES:
        raise FactoryError(f"stories and a scope ({', '.join(state.SCOPES)}) are required")
    from factory_lib import preview as pv
    p = pv.build(f, keys, scope, a.environment, a.work_type, a.story_dep or [], a.mock_jira)
    if not p["ok"]:
        raise FactoryError("the task was not started: " + "; ".join(p["problems"]))
    if a.preview and a.preview != p["preview_digest"]:
        raise FactoryError("the submitted values differ from the confirmed preview "
                           f"({a.preview} != {p['preview_digest']}); show the preview again")
    s = state.new_run(f, keys, scope, a.instructions or "", a.story_dep or [], mock_jira=a.mock_jira,
                      senior_reviewer=a.senior_reviewer, submitted_by=a.by,
                      environment=a.environment, work_type=a.work_type)
    state.activate(f, s["run_id"])   # the default run for later commands; other runs keep running
    out = {"run_id": s["run_id"], "owner": s["owner"], "stories": s["work_package"]["order"], "scope": scope,
           "environment": s["environment"], "work_type": s["work_type"], "working_branch": s["branch"],
           "submitted_by": s["submitted_by"], "plan_approval": s["plan_approval"]}
    if not a.no_launch:
        out["controller"] = runner.launch(f, s["run_id"], a.executor)
        out["note"] = ("running unattended; `bin/factory status` shows progress. It ends COMPLETED, BLOCKED "
                       "(a decision for you) or FAILED, never at a prompt.")
    emit(out)
    return 0


def cmd_show(f, a):
    """Read-only views for chat: the plan, the code changes, the failures."""
    from factory_lib import workspace, report as rep
    from factory_lib.redact import redact
    run = _run_or_active(f, a.run)
    s = state.require_owner(f, run, "see")
    rd = f.run_dir(run)
    if a.what == "plan":
        p = rd / "analyst" / "plan.md"
        print(p.read_text(encoding="utf-8") if p.exists() else "No implementation plan yet "
              f"(stage {s['status']}).")
        return 0
    if a.what == "discovery":
        from factory_lib import discovery
        r = discovery.build(f, run)
        if getattr(a, "json", False):
            emit(r)
        else:
            print(discovery.text(r))
        return 0
    if a.what == "requirements":
        p = rd / "analyst" / "requirements.md"
        print(p.read_text(encoding="utf-8") if p.exists() else f"No requirements baseline yet (stage {s['status']}).")
        return 0
    if a.what == "changes":
        if not any(i.get("worktree") for i in s["repositories"].values()):
            print(f"No code yet (stage {s['status']}).")
            return 0
        ch = workspace.changes(f, run, "base", "current")
        lines = []
        for name, d in ch["repositories"].items():
            i = s["repositories"][name]
            lines.append(f"## {name}: {i['base_branch']} @ {(i.get('base_sha') or '')[:12]} -> {s['branch']} "
                         f"(PR target {i.get('pr_target', i['base_branch'])})")
            lines += [f"{x['status']}\t{x['path']}\t[{x['class']}]" for x in d["files"]] or ["(no changes)"]
            if a.diff and d["files"]:
                wt = workspace.wt_path(f, i["worktree"])
                diff = subprocess.run(["git", "diff", "--no-color", d["from"], d["to"]], cwd=wt, capture_output=True,
                                      text=True).stdout
                lines.append(redact("\n".join(diff.splitlines()[:a.lines])))
        print("\n".join(lines))
        return 0
    if a.what == "failures":
        out = []
        iters = sorted(rd.glob("iter-*/checks/results.json"), key=lambda p: int(p.parent.parent.name[5:]))
        if iters:
            res = read_json(iters[-1])
            for r in res["results"]:
                if not r["passed"]:
                    log = rd / r["log"] if r.get("log") else None
                    tail = "\n".join(log.read_text(encoding="utf-8").splitlines()[-a.lines:]) if log and log.exists() else ""
                    out.append(f"## {r['repository']} {r['check']}: exit {r['exit_code']}"
                               f"{' (timed out)' if r['timed_out'] else ''}\n{redact(tail)}")
        gate = rep._last_gate(f, s)
        for item in (gate or {}).get("open", []):
            out.append(f"- open finding {item['id']}: {item['title']}")
        print("\n\n".join(out) or f"No failed checks or open findings (stage {s['status']}).")
        return 0
    print((rd / "report.md").read_text(encoding="utf-8") if (rd / "report.md").exists()
          else f"No report yet (stage {s['status']}).")
    return 0


def cmd_preview(f, a):
    from factory_lib import preview as pv
    out = pv.build(f, a.keys, a.scope, a.environment, a.work_type, a.story_dep or [], a.mock_jira)
    emit(out)
    return 0 if out["ok"] else 1


def cmd_drive(f, a):
    run = _run_or_active(f, a.run)
    runtime = local.local_runtime(f, local.make_executor(f, a.executor))
    if runtime.executor.interactive:
        raise FactoryError("drive is unattended; use --executor claude-cli (or simulated for the sandbox)")
    outcome = runner.drive_locked(f, run, runtime)
    emit({k: v for k, v in outcome.items() if k != "performed"})
    return 0 if outcome["kind"] in ("completed", "done") else 1


def _ask_answers(f, a, answers: dict) -> dict:
    """Clarification answers not given with --answer are asked in the terminal
    (the decision is human-only and already needs one)."""
    s = state.require_owner(f, a.run, "decide")
    d = next((x for x in s.get("decisions", []) if x["id"] == a.decision and x["status"] == "open"), None)
    if not d or d["kind"] != "clarification" or not (sys.stdin.isatty() and sys.stdout.isatty()):
        return answers
    for qid, prev in (d["details"].get("previous_answers") or {}).items():
        print(f"\nAlready answered {qid}: {prev.get('answer', '')}", file=sys.stderr)
    for q in d["details"].get("questions", []):
        if q["id"] in answers:
            continue
        if q.get("follows_up"):
            print(f"\n(follows up {q['follows_up']})", file=sys.stderr, end="")
        print(f"\n{q['id']} ({q.get('story', '')}): {q['question']}", file=sys.stderr)
        opts = q.get("options") or []
        for i, o in enumerate(opts, 1):
            print(f"  {i}. {o}", file=sys.stderr)
        text = input(f"{q['id']} answer" + (" (number or text)" if opts else "") + ": ").strip()
        if text.isdigit() and 1 <= int(text) <= len(opts):
            text = opts[int(text) - 1]
        if text:
            answers[q["id"]] = text
    return answers


def cmd_decide(f, a):
    answers = dict(x.split("=", 1) for x in (a.answer or []))
    if a.option == "answer":
        answers = _ask_answers(f, a, answers)
    s = decisions.resolve(f, a.run, a.decision, a.option, a.by, a.note or "", answers=answers,
                          reviewer=a.reviewer)
    open_ = [d["id"] for d in s.get("decisions", []) if d["status"] == "open"]
    out = {"status": s["status"], "open_decisions": open_}
    if not open_ and s["status"] == "BLOCKED":
        if a.no_resume:
            out["next"] = "bin/factory resume " + a.run
        else:
            # Nothing left for a person: continue unattended right away (the same
            # as `bin/factory resume`, which Claude sessions may also run).
            s = engine.resume(f, a.run, f"resumed after {a.decision} {a.option} by {getpass.getuser()}")
            out.update(status=s["status"], controller=runner.launch(f, a.run))
    emit(out)
    return 0


def cmd_publish(f, a):
    emit(ship.publish(f, a.run, a.by, a.note or ""))
    return 0


def _run_summary(f, run_id: str, s: dict, detect_stopped: bool = False) -> dict:
    c = runner.controller_state(f, run_id)
    outcome = s["status"] if s["status"] in state.OUTCOMES else "RUNNING"
    if c and c.get("interrupted"):
        outcome = "INTERRUPTED"
    elif c and c.get("state") == "waiting" and c.get("alive"):
        outcome = "WAITING_FOR_SLOT"
    elif detect_stopped and outcome == "RUNNING" and not (c and c.get("alive")):
        outcome = "STOPPED"            # halted mid-way without a controller (step/drive ended)
    return {"run_id": run_id, "outcome": outcome, "status": s["status"],
            "open_decisions": [d["id"] for d in s.get("decisions", []) if d["status"] == "open"]}


def cmd_runs(f, a):
    """This developer's runs, newest first, with liveness."""
    out = []
    for item in reversed(state.list_runs(f)):
        try:
            s = state.require_owner(f, item["run_id"])
        except FactoryError:
            continue
        r = _run_summary(f, item["run_id"], s)
        out.append({"run_id": r["run_id"], "outcome": r["outcome"], "status": r["status"],
                    "stories": item["stories"], "updated_at": item["updated_at"],
                    "open_decisions": r["open_decisions"]})
    emit(out[: a.limit] if a.limit else out)
    return 0


def cmd_commit_scan(f, a):
    from factory_lib import commitscan
    paths = None
    if a.all:
        out = subprocess.run(["git", "ls-files", "--others", "--cached", "--exclude-standard", "-z"],
                             cwd=f.root, capture_output=True, text=True, check=True).stdout
        paths = [p for p in out.split("\0") if p]
    problems = commitscan.scan(f.root, paths)
    for p, why in problems:
        print(f"refused: {p}: {why}", file=sys.stderr)
    emit({"ok": not problems, "files": len(paths) if paths is not None else None,
          "problems": [{"path": p, "reason": why} for p, why in problems]})
    return 0 if not problems else 1


def cmd_access(f, a):
    """Repository access administration on the factory host (never in a session)."""
    from factory_lib import access
    if f.cloud_mode:
        raise FactoryError("access is administered on the factory host, not inside a cloud session")
    pd = Path(a.policy_dir or os.environ.get("FACTORY_POLICY_HOST_DIR") or "/etc/ai-factory/policy")
    if a.action == "show":
        emit(access.report(pd, a.developer))
        return 0
    if a.action == "audit-verify":
        out = access.verify_audit(pd)
        emit(out)
        return 0 if out["ok"] else 1
    if a.action == "grant":
        split = lambda v: [x for x in re.split(r"[\s,]+", v or "") if x]      # noqa: E731
        expires = a.expires
        if a.days:
            import datetime as _dt
            expires = (_dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(days=a.days)).replace(
                microsecond=0).isoformat().replace("+00:00", "Z")
        emit(access.grant(pd, by=a.by, developer=a.developer, repositories=split(a.repos), reason=a.reason,
                          issues=split(a.issues), environments=split(a.environments),
                          operations=split(a.operations), expires=expires))
        return 0
    emit(access.revoke(pd, a.grant_id, by=a.by, reason=a.reason))
    return 0


def cmd_cloud(f, a):
    """Self-hosted cloud sessions: verified identity, confirmation phrases, readiness."""
    from factory_lib import cloud
    if not f.cloud_mode:
        raise FactoryError("not inside a self-hosted cloud session (FACTORY_MODE=cloud)")
    if a.action == "whoami":
        from factory_lib import sessionid
        ident = sessionid.current(cloud.config(f)["environment_id"])
        try:
            ident, entry = cloud.developer(f, ident)
        except FactoryError as exc:
            emit({"sub": ident["sub"], "email": ident.get("email"), "enabled": False, "reason": str(exc)})
            return 1
        from factory_lib import access
        reg = load_registry(f)
        acc = access.evaluate(f, entry, [r.name for r in reg.repos.values() if not r.sandbox],
                              operation="implement")
        emit({"developer": entry["handle"], "name": entry["name"], "sub": ident["sub"],
              "session": ident.get("session_url"), "team": entry.get("team"),
              "environments": entry["environments"], "work_types": entry["work_types"],
              "repositories": {n: (r.get("source") if r["allowed"] else "not available: " + r["reason"])
                               for n, r in acc.items()},
              "note": "issue-limited grants apply only to runs for those issues; AI use also needs the "
                      "repository owners' approval",
              "may_publish_draft_prs": entry["publish"]})
        return 0
    if a.action == "choices":
        from factory_lib import choice
        run_id = _run_or_active(f, a.run)
        s = state.require_owner(f, run_id, "see")
        waiting = [d for d in s.get("decisions", []) if d["status"] == "open" and d["kind"] in choice.CHOICE_KINDS]
        print(choice.describe(waiting[0], choice.story_label(s)) if waiting
              else f"Nothing to choose for {choice.story_label(s)} right now.")
        return 0
    if a.action == "ask":
        if not a.option:
            raise FactoryError("usage: factory cloud ask KEY OPTION [--decision D] [--text ...]")
        emit(cloud.make_offer(f, _run_or_active(f, a.run), a.option, a.decision, a.text))
        return 0
    if a.action == "phrases":
        run_id = _run_or_active(f, a.run)
        state.require_owner(f, run_id, "see")
        emit({"run_id": run_id, "type_one_of": cloud.confirmation_phrases(f, run_id),
              "note": "fallback only: ask with `factory cloud ask KEY OPTION [--text ...]` and let the developer "
                      "reply in plain words; never ask them to type codes unless they prefer to"})
        return 0
    if a.action == "doctor":
        checks = []

        def check(name, fn):
            try:
                checks.append({"check": name, "ok": True, "detail": fn()})
            except Exception as exc:
                checks.append({"check": name, "ok": False, "detail": str(exc)})
        check("session identity (Anthropic-signed token)", lambda: cloud.developer(f)[0]["sub"])
        check("developer policy entry", lambda: cloud.developer(f)[1]["handle"])
        check("state volume writable", lambda: (f.runs_dir.mkdir(parents=True, exist_ok=True),
                                                 os.access(f.runs_dir, os.W_OK) or (_ for _ in ()).throw(
                                                     FactoryError(f"{f.runs_dir} is not writable")))[1])
        reg = load_registry(f)

        def attached():
            _i, entry = cloud.developer(f)
            out = {}
            from factory_lib import access
            mine = [n for n, r in access.evaluate(f, entry, [r.name for r in reg.repos.values() if not r.sandbox],
                                                  operation="implement").items() if r["allowed"]]
            for name in mine:
                try:
                    out[name] = str(cloud.find_checkout(f, reg.get(name)))
                except FactoryError as exc:
                    out[name] = f"not attached ({exc})"
            return out
        check("session repositories", attached)
        check("gh (REST through Anthropic-managed git)", lambda: shutil.which("gh") or "built-in gh is provided "
              "only to Claude's own shell; PRs fall back to the compare URL")
        emit({"ok": all(c["ok"] for c in checks), "checks": checks})
        return 0 if all(c["ok"] for c in checks) else 1
    raise FactoryError(f"unknown cloud action {a.action}")


def cmd_wait(f, a):
    """Block until the run needs nobody's attention to keep going any more:
    COMPLETED, BLOCKED, FAILED, SHIPPED, INTERRUPTED or STOPPED (or the timeout,
    which keeps a Claude session's single command short). Read-only."""
    run = _run_or_active(f, a.run)
    state.require_owner(f, run, "wait for")
    deadline = time.monotonic() + max(1, a.timeout)
    while True:
        r = _run_summary(f, run, state.load(f, run), detect_stopped=True)
        if r["outcome"] not in ("RUNNING", "WAITING_FOR_SLOT") or time.monotonic() >= deadline:
            r["settled"] = r["outcome"] not in ("RUNNING", "WAITING_FOR_SLOT")
            r["stage"] = r.pop("status")
            emit(r)
            return 0
        time.sleep(min(a.interval, max(0.1, deadline - time.monotonic())))


def cmd_logs(f, a):
    run = _run_or_active(f, a.run)
    state.require_owner(f, run, "read the logs of")
    log = f.run_dir(run) / "controller.log"
    if not log.exists():
        raise FactoryError(f"run {run} has no controller log")
    lines = log.read_text(encoding="utf-8", errors="replace").splitlines()
    from factory_lib.redact import redact
    print("\n".join(redact(l) for l in lines[-a.lines:]))
    return 0


def cmd_recover(f, a):
    if a.all:
        runs = runner.interrupted_runs(f)
        results = []
        for rid in runs:
            try:
                results.append(runner.recover(f, rid, not a.no_launch, a.executor))
            except FactoryError as exc:
                results.append({"run_id": rid, "refused": str(exc)})
        emit({"interrupted": runs, "results": results})
        return 0 if all("refused" not in r for r in results) else 1
    emit(runner.recover(f, _run_or_active(f, a.run), not a.no_launch, a.executor))
    return 0




def cmd_events(f, a):
    run = _run_or_active(f, a.run)
    state.require_owner(f, run, "read the events of")
    evs = events.sink(f).read(run)
    if a.type:
        evs = [e for e in evs if e["type"].startswith(a.type)]
    for e in evs[-a.tail:] if a.tail else evs:
        print(json.dumps(e, ensure_ascii=False))
    return 0


def cmd_status(f, a):
    emit(engine.status(f, _run_or_active(f, a.run)))
    return 0


def cmd_ws(f, a):
    act = a.action
    if act == "fetch":
        emit(workspace.fetch(f, a.run, a.repos))
    elif act == "create":
        emit(workspace.create(f, a.run, a.repos))
    elif act == "snapshot":
        emit(workspace.snapshot(f, a.run, a.label))
    elif act == "changes":
        emit(workspace.changes(f, a.run, a.frm, a.to))
    elif act == "audit":
        result = workspace.audit(f, a.run, a.frm, a.to, a.role)
        emit(result)
        return 0 if result["ok"] else 1
    elif act == "drift":
        result = workspace.drift(f, a.run)
        emit(result)
        return 1 if any(d["drifted"] for d in result.values()) else 0
    elif act == "status":
        emit(workspace.status(f, a.run))
    elif act == "remove":
        emit(workspace.remove(f, a.run, a.repos, a.force))
    return 0


def cmd_env(f, a):
    run = a.run or f.current_run()
    if not run:
        raise FactoryError("no run given (--run), no FACTORY_RUN_ID and no default run")
    state.require_owner(f, run, "manage environments of")
    if a.action == "status" or (a.action == "down" and not a.repo):
        if a.action == "down":
            emit({"stopped": composeenv.teardown(f, run)})
        else:
            emit({"run_id": run, "running": composeenv.running(f, run)})
        return 0
    if not a.repo:
        raise FactoryError(f"env {a.action} needs a repository name")
    if a.action == "up":
        emit(composeenv.up(f, run, a.repo, a.file, a.service or ()))
    elif a.action == "ps":
        print(composeenv.ps(f, run, a.repo))
    elif a.action == "logs":
        print(composeenv.logs(f, run, a.repo, (a.service or [None])[0], a.tail))
    elif a.action == "down":
        print(composeenv.down(f, run, a.repo))
    return 0


def cmd_checks(f, a):
    summary = checks.run_checks(f, a.run, a.iteration, a.repos, a.only)
    emit({"passed": summary["passed"],
          "results": [{k: r[k] for k in ("repository", "check", "passed", "exit_code", "timed_out", "log")}
                      for r in summary["results"]]})
    return 0 if summary["passed"] else 1


def cmd_findings(f, a):
    if a.action == "validate":
        errors = findings.validate_file(Path(a.target))
        emit({"valid": not errors, "errors": errors})
        return 0 if not errors else 1
    result = findings.gate(f, a.target, a.iteration)
    emit({k: result[k] for k in ("decision", "iteration", "counts")})
    return 0


def cmd_analysis(f, a):
    try:
        errors = engine.validate_analysis_doc(read_json(Path(a.file)))
    except FactoryError as exc:
        errors = [str(exc)]
    emit({"valid": not errors, "errors": errors})
    return 0 if not errors else 1


def cmd_report(f, a):
    emit({"report": str(report.build(f, a.run))})
    return 0


def cmd_ship(f, a):
    if a.action == "prepare":
        emit(ship.prepare(f, a.run))
    elif a.action == "continue":
        emit(ship.continue_publish(f, a.run))
    else:
        prs = dict(p.split("=", 1) for p in (a.pr or []))
        emit(ship.record(f, a.run, prs))
    return 0


def cmd_safe_view(f, a):
    print(safe_view.view(f, a.file))
    return 0


def cmd_sandbox(f, a):
    if a.action == "create":
        emit(sandbox.create(f, force=a.force, soak_s=a.soak))
    else:
        result = sandbox.demo(f)
        print(result["transcript"])
        return 0 if result["final_status"] == "SHIPPED" else 1
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="factory.py", description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("registry")
    r.add_argument("action", choices=["list", "show", "order", "ai-approve", "ai-audit"])
    r.add_argument("names", nargs="*")
    r.add_argument("--by", help="ai-approve: your factory handle")
    r.add_argument("--github", help="ai-approve: your GitHub login")
    r.add_argument("--basis", help="ai-approve: your authority over these repositories")
    r.add_argument("--environments", default="development", help="ai-approve: e.g. development,test")

    run = sub.add_parser("run")
    run.add_argument("action", choices=["new", "list", "show", "activate", "deactivate", "set-repos",
                                        "set-reviewer", "approve", "advance", "resume", "freeze-scenarios"])
    run.add_argument("run", nargs="?")
    run.add_argument("--stories", nargs="+")
    run.add_argument("--story-dep", action="append")
    run.add_argument("--scope", choices=state.SCOPES)
    run.add_argument("--instructions")
    run.add_argument("--senior-reviewer")
    run.add_argument("--mock-jira")
    run.add_argument("--no-activate", action="store_true")
    run.add_argument("--launch", action="store_true", help="start the unattended controller in the background")
    run.add_argument("--switch", action="store_true")
    run.add_argument("--repos", nargs="+")
    run.add_argument("--reviewer")
    run.add_argument("--gate", choices=state.GATES)
    run.add_argument("--by")
    run.add_argument("--to")
    run.add_argument("--note")

    stp = sub.add_parser("step")
    stp.add_argument("run", nargs="?")
    stp.add_argument("--dry-run", action="store_true")
    stp.add_argument("--executor", default="interactive", choices=["interactive", "claude-cli", "simulated"],
                     help="interactive: return agent handoffs to the Claude Code session; claude-cli: run them "
                          "headless with `claude -p`; simulated: sandbox stand-ins")

    sm = sub.add_parser("submit", help="submit a task and start it unattended")
    sm.add_argument("keys", nargs="*")
    sm.add_argument("--scope", choices=state.SCOPES)
    sm.add_argument("--story-dep", action="append")
    sm.add_argument("--instructions")
    sm.add_argument("--senior-reviewer")
    sm.add_argument("--mock-jira")
    sm.add_argument("--by")
    sm.add_argument("--executor", default="claude-cli", choices=["claude-cli", "simulated"])
    sm.add_argument("--no-launch", action="store_true")
    sm.add_argument("--environment", default="development", help="development | test | staging | production")
    sm.add_argument("--work-type", default="regular", help="regular | hotfix")
    sm.add_argument("--preview", help="the preview_digest the developer confirmed")

    sh = sub.add_parser("show", help="read-only: plan | requirements | discovery | changes | failures | report")
    sh.add_argument("what", choices=["plan", "requirements", "discovery", "changes", "failures", "report"])
    sh.add_argument("--json", action="store_true", help="discovery: machine-readable")
    sh.add_argument("run", nargs="?")
    sh.add_argument("--diff", action="store_true", help="changes: include the diff")
    sh.add_argument("--lines", type=int, default=400)

    pvp = sub.add_parser("preview", help="validate a task and show where it would go (starts nothing)")
    pvp.add_argument("keys", nargs="*")
    pvp.add_argument("--scope", default="auto")
    pvp.add_argument("--environment", default="development")
    pvp.add_argument("--work-type", default="regular")
    pvp.add_argument("--story-dep", action="append")
    pvp.add_argument("--mock-jira")

    dr = sub.add_parser("drive", help="unattended controller loop until COMPLETED, BLOCKED or FAILED")
    dr.add_argument("run", nargs="?")
    dr.add_argument("--executor", default="claude-cli", choices=["claude-cli", "simulated"])

    de = sub.add_parser("decide", help="answer a BLOCKED run's decision (a person runs this)")
    de.add_argument("run")
    de.add_argument("decision")
    de.add_argument("option")
    de.add_argument("--by", help="optional display name; the approver is your OS account")
    de.add_argument("--note")
    de.add_argument("--answer", action="append", help="Q1=answer (clarification decisions)")
    de.add_argument("--reviewer")
    de.add_argument("--no-resume", action="store_true",
                    help="record the decision only; continue later with `bin/factory resume RUN`")

    pu = sub.add_parser("publish", help="explicitly authorize publishing a COMPLETED run (a person runs this)")
    pu.add_argument("run")
    pu.add_argument("--by", help="optional display name; the approver is your OS account")
    pu.add_argument("--note")

    ev = sub.add_parser("events")
    ev.add_argument("run", nargs="?")
    ev.add_argument("--type", help="prefix filter, e.g. agent. or approval.")
    ev.add_argument("--tail", type=int)

    sts = sub.add_parser("status")
    sts.add_argument("run", nargs="?")

    ws = sub.add_parser("ws")
    ws.add_argument("action", choices=["fetch", "create", "snapshot", "changes", "audit", "drift", "status", "remove"])
    ws.add_argument("run")
    ws.add_argument("--repos", nargs="+")
    ws.add_argument("--label")
    ws.add_argument("--from", dest="frm", default="base")
    ws.add_argument("--to", default="current")
    ws.add_argument("--role", choices=workspace.AUDIT_ROLES)
    ws.add_argument("--force", action="store_true")

    c = sub.add_parser("checks")
    c.add_argument("action", choices=["run"])
    c.add_argument("run")
    c.add_argument("--iteration", type=int, required=True)
    c.add_argument("--repos", nargs="+")
    c.add_argument("--only", nargs="+")

    fd = sub.add_parser("findings")
    fd.add_argument("action", choices=["validate", "gate"])
    fd.add_argument("target", help="findings file (validate) or run id (gate)")
    fd.add_argument("--iteration", type=int)

    an = sub.add_parser("analysis")
    an.add_argument("action", choices=["validate"])
    an.add_argument("file")

    rp = sub.add_parser("report")
    rp.add_argument("run")

    sh = sub.add_parser("ship")
    sh.add_argument("action", choices=["prepare", "record", "continue"])
    sh.add_argument("run")
    sh.add_argument("--pr", action="append", help="REPO=URL")

    sv = sub.add_parser("safe-view")
    sv.add_argument("file")

    en = sub.add_parser("env", help="isolated Docker Compose environment for a run's repository")
    en.add_argument("action", choices=["up", "ps", "logs", "down", "status"])
    en.add_argument("repo", nargs="?")
    en.add_argument("--run")
    en.add_argument("--file", help="compose file inside the repository (default: registry compose_file)")
    en.add_argument("--service", nargs="+")
    en.add_argument("--tail", type=int, default=200)

    rn = sub.add_parser("runs", help="your runs, newest first")
    rn.add_argument("--limit", type=int)

    wt = sub.add_parser("wait", help="block until a run is COMPLETED, BLOCKED, FAILED or INTERRUPTED (read-only)")
    wt.add_argument("run", nargs="?")
    wt.add_argument("--timeout", type=int, default=540, help="seconds (default 540: fits one Claude Bash call)")
    wt.add_argument("--interval", type=float, default=5.0)
    lg = sub.add_parser("logs", help="controller log of a run (redacted)")
    lg.add_argument("run", nargs="?")
    lg.add_argument("--lines", type=int, default=100)

    rc = sub.add_parser("recover", help="continue a run whose controller died (crash, kill, host restart)")
    rc.add_argument("run", nargs="?")
    rc.add_argument("--all", action="store_true", help="every interrupted run of yours")
    rc.add_argument("--no-launch", action="store_true", help="validate and prepare only")
    rc.add_argument("--executor", default="claude-cli", choices=["claude-cli", "simulated"])

    cs = sub.add_parser("commit-scan", help="pre-commit check of the factory repository (staged files)")
    cs.add_argument("--all", action="store_true", help="scan every file git would add, not only staged ones")

    ac = sub.add_parser("access", help="factory host, administrators: grant | revoke | show | audit-verify")
    ac.add_argument("action", choices=["grant", "revoke", "show", "audit-verify"])
    ac.add_argument("grant_id", nargs="?")
    ac.add_argument("--policy-dir")
    ac.add_argument("--by", help="the administrator's handle in the developer policy")
    ac.add_argument("--developer", help="handle or user:<id>")
    ac.add_argument("--repos", help="registry names, comma separated")
    ac.add_argument("--issues", help="limit to these Jira keys")
    ac.add_argument("--environments", help="limit to these environments")
    ac.add_argument("--operations", help="implement,publish (default: both)")
    ac.add_argument("--expires", help="ISO 8601 time, e.g. 2026-12-31T18:00:00Z")
    ac.add_argument("--days", type=int, help="expire after this many days")
    ac.add_argument("--reason")

    cl = sub.add_parser("cloud", help="self-hosted cloud session: whoami | ask RUN OPTION | phrases RUN | doctor")
    cl.add_argument("action", choices=["whoami", "ask", "phrases", "choices", "doctor"])
    cl.add_argument("run", nargs="?")
    cl.add_argument("option", nargs="?", help="ask: approve, revise, reject, publish, ...")
    cl.add_argument("--decision", help="ask: the decision, when several accept the option")
    cl.add_argument("--text", default="", help="ask: the developer's own words (revise note, answers, reviewer)")

    sb = sub.add_parser("sandbox")
    sb.add_argument("action", choices=["create", "demo"])
    sb.add_argument("--force", action="store_true")
    sb.add_argument("--soak", type=int, default=0, help="seconds of slow integration check on sbx-api "
                                                        "(remote-execution tests)")
    return p


REQUIRED = {
    ("run", "new"): ("stories", "scope"), ("run", "set-repos"): ("run", "repos"),
    ("run", "set-reviewer"): ("run", "reviewer"),
    ("run", "approve"): ("run", "gate"), ("run", "advance"): ("run", "to"),
    ("run", "activate"): ("run",), ("run", "resume"): ("run",),
    ("run", "freeze-scenarios"): ("run",), ("ws", "snapshot"): ("label",), ("ws", "audit"): ("role",),
    ("findings", "gate"): ("iteration",), ("registry", "show"): ("names",), ("registry", "order"): ("names",),
    ("access", "grant"): ("by", "developer", "repos", "reason"),
    ("registry", "ai-approve"): ("names", "by", "github", "basis"), ("access", "revoke"): ("grant_id", "by", "reason"),
}


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    for key in REQUIRED.get((args.cmd, getattr(args, "action", None)), ()):
        if not getattr(args, key, None) and getattr(args, key, None) != 0:
            print(f"factory: --{key.replace('_', '-')} is required here", file=sys.stderr)
            return 1
    try:
        f = Factory()
        handler = {"registry": cmd_registry, "run": cmd_run, "step": cmd_step,
                   "events": cmd_events, "drive": cmd_drive, "decide": cmd_decide, "publish": cmd_publish,
                   "submit": cmd_submit,
                   "status": cmd_status, "ws": cmd_ws, "checks": cmd_checks, "findings": cmd_findings,
                   "analysis": cmd_analysis, "report": cmd_report, "ship": cmd_ship,
                   "safe-view": cmd_safe_view, "sandbox": cmd_sandbox, "show": cmd_show, "preview": cmd_preview, "commit-scan": cmd_commit_scan, "env": cmd_env, "runs": cmd_runs,
                   "logs": cmd_logs, "wait": cmd_wait, "recover": cmd_recover,
                   "cloud": cmd_cloud, "access": cmd_access}[args.cmd]
        # Runs can be named by their Jira key ("factory step HMP-12353").
        if getattr(args, "run", None) and not (args.cmd == "run" and args.action == "new"):
            from factory_lib import choice
            args.run = choice.resolve_run(f, args.run)
        # Ownership: every command naming a run is refused for anyone but its owner.
        named = getattr(args, "run", None) or (args.target if args.cmd == "findings" and args.action == "gate"
                                               else None)
        if named and not (args.cmd == "run" and args.action == "new"):
            state.require_owner(f, named, "use")
        return handler(f, args)
    except FactoryError as exc:
        print(f"factory: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # unexpected: fail visibly
        print(f"factory: internal error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
