"""Persistent run state: work package, repositories, gates and the stage machine.

runs/<run-id>/state.json is written only through this module (the guard blocks
direct tool writes). Every change is atomic and serialized with a lock file.
"""
from __future__ import annotations

import contextlib
import datetime as _dt
import fcntl
import hashlib
import os
import re
import secrets
from pathlib import Path

from . import approvals, events
from .common import (STORY_KEY_RE, Factory, FactoryError, now_iso, os_user, owner_label, read_json,
                     write_json_atomic)
from .ports import RUN_SPEC_VERSION, Actor
from .registry import SCOPE_AREAS, load_registry

SCHEMA_VERSION = 1
SCOPES = ("backend", "frontend", "mobile", "full", "auto")
GATES = ("repo_selection", "plan", "ship")
ROLE_DIRS = ("analyst", "qa", "implementer", "reviewer")

TRANSITIONS = {
    "INIT": {"ANALYSIS"},
    "ANALYSIS": {"CLARIFICATION", "REPO_SELECTION"},
    "CLARIFICATION": {"ANALYSIS"},
    "REPO_SELECTION": {"WORKSPACE"},
    "WORKSPACE": {"PLANNING"},
    "PLANNING": {"PLAN_APPROVAL", "CLARIFICATION"},
    "PLAN_APPROVAL": {"QA_SCENARIOS", "PLANNING"},
    "QA_SCENARIOS": {"IMPLEMENTING"},
    "IMPLEMENTING": {"VERIFYING"},
    "VERIFYING": {"FIXING", "FINAL_REPORT"},
    "FIXING": {"VERIFYING"},
    "FINAL_REPORT": {"COMPLETED"},
    "COMPLETED": {"SHIPPED"},
    "SHIPPED": set(),
    "BLOCKED": set(),
    "FAILED": set(),
}
# Durable outcomes. An unattended run always ends in one of these:
#   COMPLETED  implemented, verified and prepared; publishing needs explicit authorization
#   SHIPPED    published after explicit authorization
#   BLOCKED    needs a human decision (recorded in state.decisions); resumable
#   FAILED     could not complete (reason recorded); resumable after a human fix
STOPPED = {"BLOCKED", "FAILED"}
TERMINAL = {"SHIPPED", "BLOCKED", "FAILED"}
OUTCOMES = {"COMPLETED", "SHIPPED", "BLOCKED", "FAILED"}
REPO_EDITABLE_STATES = {"INIT", "ANALYSIS", "CLARIFICATION", "REPO_SELECTION"}


@contextlib.contextmanager
def locked(factory: Factory, run_id: str):
    run_dir = factory.run_dir(run_id)
    if not (run_dir / "state.json").exists():
        raise FactoryError(f"run {run_id} does not exist")
    with open(run_dir / ".lock", "w") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            state = read_json(run_dir / "state.json")
            if state.get("schema_version") != SCHEMA_VERSION:
                raise FactoryError(f"run {run_id} has an unsupported state schema")
            yield state
            state["updated_at"] = now_iso()
            write_json_atomic(run_dir / "state.json", state)
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def load(factory: Factory, run_id: str) -> dict:
    state = read_json(factory.run_dir(run_id) / "state.json")
    if state.get("schema_version") != SCHEMA_VERSION:
        raise FactoryError(f"run {run_id} has an unsupported state schema")
    return state


def owner_uid(factory: Factory, state: dict) -> int:
    """Runs created before ownership was recorded belong to the owner of their folder."""
    uid = state.get("owner_uid")
    return int(uid) if uid is not None else factory.run_dir(state["run_id"]).stat().st_uid


def require_owner(factory: Factory, run_id: str, action: str = "access") -> dict:
    """Refuse any operation on a run by an OS account other than its owner.
    (Separate developer accounts and folder permissions make this structural;
    the check makes it explicit and gives a clear message.)"""
    try:
        state = load(factory, run_id)
    except PermissionError:
        raise FactoryError(f"run {run_id} belongs to another account")
    if state.get("owner_sub") and getattr(factory, "cloud_mode", False):
        from . import cloud
        if cloud.developer(factory)[0]["sub"] != state["owner_sub"]:
            raise FactoryError(f"run {run_id} belongs to {state.get('owner') or 'another developer'}; "
                               f"only its owner may {action} it")
    if owner_uid(factory, state) != os.getuid():
        raise FactoryError(f"run {run_id} belongs to {state.get('owner') or 'another account'}; "
                           f"only its owner may {action} it")
    return state


def _event(state, kind, **data):
    state["history"].append({"at": now_iso(), "event": kind, **data})


def _story_order(stories: dict) -> list:
    order, done = [], set()

    def visit(key, stack):
        if key in done:
            return
        if key in stack:
            raise FactoryError(f"story dependency cycle: {' -> '.join(stack + [key])}")
        for dep in stories[key]["depends_on"]:
            visit(dep, stack + [key])
        done.add(key)
        order.append(key)

    for key in stories:
        visit(key, [])
    return order


def check_environment(factory: Factory, environment: str, work_type: str) -> None:
    from .common import WORK_TYPES
    from .registry import ENVIRONMENTS
    if environment not in ENVIRONMENTS:
        raise FactoryError(f"environment must be one of {', '.join(ENVIRONMENTS)} (got {environment!r})")
    if work_type not in WORK_TYPES:
        raise FactoryError(f"work type must be one of {', '.join(WORK_TYPES)} (got {work_type!r})")
    allowed = factory.environment_policy[environment]["work_types"]
    if work_type not in allowed:
        raise FactoryError(f"{environment} accepts only {' or '.join(allowed) or 'no'} work "
                           f"([environments.{environment}] in config/factory.toml); a {work_type} change "
                           f"for {environment} is not allowed")


def working_branch(run_id: str, work_type: str) -> str:
    return f"factory/hotfix/{run_id}" if work_type == "hotfix" else f"factory/{run_id}"


def new_run(factory: Factory, stories, scope: str, instructions: str = "", story_deps=(), live=False,
            mock_jira: str | None = None, senior_reviewer: str | None = None,
            submitted_by: str | None = None, environment: str = "development",
            work_type: str = "regular") -> dict:
    check_environment(factory, environment, work_type)
    cloud_ident = None
    if getattr(factory, "cloud_mode", False):
        from . import cloud   # verified session creator, inside the administrator scope
        cloud_ident, _entry = cloud.require_scope(factory, environment=environment, work_type=work_type)
    stories = list(dict.fromkeys(stories))
    if not stories:
        raise FactoryError("at least one Jira story is required")
    superseded = []
    if cloud_ident:
        # One current run per story and developer: an older run that is waiting
        # (BLOCKED) is superseded by the new submission; one still working is not.
        from .choice import runs_for_key
        for key in stories:
            for old in runs_for_key(factory, key):
                if old["status"] in ("SHIPPED", "FAILED") or old["run_id"] in superseded:
                    continue
                if old["status"] != "BLOCKED":
                    raise FactoryError(f"{key} is already being worked on ({old['status']}); say Continue {key}")
                superseded.append(old["run_id"])
    for key in stories:
        if not STORY_KEY_RE.match(key):
            raise FactoryError(f"invalid Jira key: {key!r}")
    if scope not in SCOPES:
        raise FactoryError(f"scope must be one of {', '.join(SCOPES)}")
    table = {k: {"key": k, "depends_on": [], "status": "pending", "acceptance_criteria": []} for k in stories}
    for dep in story_deps:
        story, _, prereq = dep.partition("=")
        if story not in table or prereq not in table or story == prereq:
            raise FactoryError(f"story dependency {dep!r} must be STORY=PREREQUISITE within the work package")
        table[story]["depends_on"].append(prereq)
    order = _story_order(table)
    stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    owner = os_user()
    # The owner is part of the id, so branches (factory/<run>) and compose
    # projects (factory-<run>-<repo>) never collide between developers.
    run_id = f"{stamp}-{owner_label(owner)}-{stories[0]}-{secrets.token_hex(2)}"
    run_dir = factory.run_dir(run_id)
    if run_dir.exists():
        raise FactoryError(f"run {run_id} already exists")
    mock_files = {}
    if mock_jira:
        src = Path(mock_jira)
        for key in order:
            f = src / f"{key}.md"
            if not f.is_file():
                raise FactoryError(f"mock Jira input missing: {f}")
            mock_files[key] = f.read_text(encoding="utf-8")
    if senior_reviewer is not None and not re.fullmatch(r"@?[A-Za-z0-9][A-Za-z0-9._-]{0,60}", senior_reviewer):
        raise FactoryError("senior reviewer must be a handle such as @jane.doe")
    state = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "created_at": now_iso(),
        "updated_at": now_iso(),
        "status": "INIT",
        "halted_from": None,
        "live": bool(live),
        # The OS account that owns the run. Only this account may see, decide,
        # resume, recover or publish it (require_owner).
        "owner": owner,
        "owner_uid": os.getuid(),
        # Cloud sessions: the verified session creator (act.sub) and the session.
        "owner_sub": cloud_ident["sub"] if cloud_ident else None,
        "origin_session": cloud_ident.get("session_url") if cloud_ident else None,
        # Captured at submission: a later config change never alters a running run.
        # Automatic plan approval exists only for synthetic (non-live) runs.
        "plan_approval": "human" if live else factory.plan_approval,
        "scope": scope,
        "instructions": instructions,
        "work_package": {"stories": [table[k] for k in order], "order": order},
        "repositories": {},
        "repository_order": [],
        # Chosen at submission and immutable: every repository's base and PR
        # target come from its own mapping for this environment.
        "environment": environment,
        "work_type": work_type,
        "branch": working_branch(run_id, work_type),
        "iteration": 0,
        "max_fix_iterations": factory.max_fix_iterations,
        "scenarios_sha256": None,
        "gates": {g: {"approved": False, "by": None, "at": None, "note": None} for g in GATES},
        "jira_source": "mock" if mock_files else "jira",
        "senior_reviewer": _handle(senior_reviewer) if senior_reviewer else None,
        "agent_attempts": {},
        "halt_reason": None,
        # The submitting developer. Submitting a task within its scope
        # authorizes routine analysis, implementation and testing in worktrees.
        "submitted_by": (submitted_by or "").strip() or owner,
        "decisions": [],          # BLOCKED reasons needing a human decision
        "policy_denials": [],     # guard denials ingested from the run (summary)
        "policy_grants": [],      # human-granted exceptions (e.g. a governed file)
        "history": [],
    }
    _event(state, "created", stories=order, scope=scope, live=bool(live), jira_source=state["jira_source"],
           environment=environment, work_type=work_type, branch=state["branch"])
    for role in ROLE_DIRS:
        (run_dir / role).mkdir(parents=True, exist_ok=False)
    for key, text in mock_files.items():
        (run_dir / "inputs" / "jira").mkdir(parents=True, exist_ok=True)
        (run_dir / "inputs" / "jira" / f"{key}.md").write_text(text, encoding="utf-8")
    state["spec_version"] = RUN_SPEC_VERSION
    write_json_atomic(run_dir / "run-spec.json", run_spec(state))
    write_json_atomic(run_dir / "state.json", state)
    events.emit(factory, run_id, "run.created", {"spec_version": RUN_SPEC_VERSION, "stories": order,
                                                 "scope": scope, "jira_source": state["jira_source"],
                                                 "environment": environment, "work_type": work_type,
                                                 "branch": state["branch"]}, state=state)
    for old in superseded:
        with locked(factory, old) as prev:
            if prev["status"] == "BLOCKED":
                prev["status"], prev["halt_reason"] = "FAILED", f"superseded by a new submission ({run_id})"
                for d in prev.get("decisions", []):
                    if d["status"] == "open":
                        d.update(status="superseded", resolution={"option": None, "note": f"superseded by {run_id}",
                                                                  "at": now_iso()})
                events.emit(factory, old, "run.failed", {"reason": prev["halt_reason"]}, state=prev)
    return state


def run_spec(state: dict) -> dict:
    """The versioned, executor-neutral input of a run (no paths, no secrets)."""
    return {
        "spec_version": RUN_SPEC_VERSION,
        "run_id": state["run_id"],
        "created_at": state["created_at"],
        "work_package": {"stories": [{"key": s["key"], "depends_on": s["depends_on"]}
                                     for s in state["work_package"]["stories"]],
                         "order": state["work_package"]["order"]},
        "scope": state["scope"],
        "instructions": state["instructions"],
        "jira_source": state["jira_source"],
        "senior_reviewer": state["senior_reviewer"],
        "submitted_by": state["submitted_by"],
        "policy": {"max_fix_iterations": state["max_fix_iterations"], "gates": list(GATES),
                   "routine_authorization": "task submission within scope",
                   "publish_requires_explicit_authorization": True,
                   "automatic_merge": False, "automatic_deploy": False},
        "branch": state["branch"],
        "environment": state.get("environment", "development"),
        "work_type": state.get("work_type", "regular"),
    }


def _handle(value: str) -> str:
    return value if value.startswith("@") else "@" + value


def set_senior_reviewer(factory: Factory, run_id: str, handle: str) -> dict:
    if not re.fullmatch(r"@?[A-Za-z0-9][A-Za-z0-9._-]{0,60}", handle or ""):
        raise FactoryError("senior reviewer must be a handle such as @jane.doe")
    with locked(factory, run_id) as state:
        if state["gates"]["plan"]["approved"]:
            raise FactoryError("the senior reviewer is fixed once the plan is approved")
        state["senior_reviewer"] = _handle(handle)
        _event(state, "senior_reviewer_set", reviewer=state["senior_reviewer"])
        return state


def scope_expansion(factory: Factory, state: dict) -> list:
    """Selected repositories whose area the developer's scope does not cover."""
    allowed = SCOPE_AREAS[state["scope"]]
    if allowed is None:
        return []
    registry = load_registry(factory)
    return [n for n in state["repository_order"] if registry.get(n).area not in allowed]


def _needs_senior_reviewer(factory: Factory, state: dict) -> bool:
    registry = load_registry(factory)
    return any("reviewed by" in str(registry.get(n).ai_policy.get("tagging", "")).lower()
               for n in state["repository_order"])


def _archive(run_dir: Path, rels) -> None:
    present = [r for r in rels if (run_dir / r).exists()]
    if not present:
        return
    n = 1
    while (run_dir / "analyst" / "archive" / f"v{n}").exists():
        n += 1
    dest = run_dir / "analyst" / "archive" / f"v{n}"
    dest.mkdir(parents=True)
    for r in present:
        os.replace(run_dir / r, dest / Path(r).name)


def routing(factory: Factory, state: dict, names) -> dict:
    """Each repository's base branch (= PR target) for the run's environment.
    Every repository must map the environment explicitly; one that does not
    stops the whole selection (no fallback, no mixing of environments)."""
    registry = load_registry(factory)
    env = state.get("environment", "development")
    out, missing = {}, []
    for n in names:
        try:
            out[n] = registry.get(n).branch_for(env)
        except FactoryError as exc:
            missing.append(str(exc))
    if missing:
        raise FactoryError("environment routing refused: " + "; ".join(missing))
    return out


def routing_record(state: dict) -> dict:
    """Environment, working branch and per-repository base/PR target/base SHA:
    bound into plan and publish approvals."""
    return {"environment": state.get("environment", "development"), "work_type": state.get("work_type", "regular"),
            "branch": state["branch"],
            "repositories": {n: {"base_branch": i["base_branch"], "pr_target": i.get("pr_target", i["base_branch"]),
                                 "base_sha": i.get("base_sha")}
                             for n, i in state["repositories"].items()}}


def set_repositories(factory: Factory, run_id: str, names) -> dict:
    registry = load_registry(factory)
    ordered = registry.order(names)
    with locked(factory, run_id) as state:
        if state["status"] not in REPO_EDITABLE_STATES:
            raise FactoryError(f"repositories cannot change in state {state['status']}")
        bases = routing(factory, state, ordered)
        state["repositories"] = {
            n: {"base_branch": bases[n], "remote_ref": f"origin/{bases[n]}", "pr_target": bases[n],
                "environment": state.get("environment", "development"),
                "base_sha": None, "fetched_at": None, "fetch": None, "worktree": None, "branch": None}
            for n in ordered}
        state["repository_order"] = ordered
        state["gates"]["repo_selection"] = {"approved": False, "by": None, "at": None, "note": None}
        _event(state, "repositories_set", repositories=ordered,
               missing_dependencies=registry.missing_dependencies(ordered))
        events.emit(factory, run_id, "repositories.selected",
                    {"repositories": ordered, "missing_dependencies": registry.missing_dependencies(ordered),
                     "environment": state.get("environment", "development"), "branch": state["branch"],
                     "bases": bases}, state=state)
        return state


def authorize_by_submission(factory: Factory, run_id: str, gate: str) -> dict:
    """Routine gate authorized by the task submission itself (no prompt).
    Only called by the engine after its policy checks passed (in scope, no
    restricted changes, required reviewer named). Never for publishing, and
    for the plan only when the run's plan_approval is "auto" (synthetic runs)."""
    s = load(factory, run_id)
    if gate == "ship":
        raise FactoryError("publishing is never authorized by task submission")
    if gate == "plan" and s.get("plan_approval", "human") != "auto":
        raise FactoryError("the plan of this run needs a human plan review")
    return _record_approval(factory, run_id, gate, Actor("human", s["submitted_by"], "task-submission"),
                            "authorized by task submission: routine work within the submitted scope", None, None)


GATE_STAGE = {"repo_selection": "REPO_SELECTION", "plan": "PLAN_APPROVAL", "ship": "COMPLETED"}


def _check_approvable(factory: Factory, state: dict, gate: str, note: str, via: str) -> None:
    expected = GATE_STAGE[gate]
    stage = state["halted_from"] if state["status"] == "BLOCKED" and via == "decision" else state["status"]
    if stage != expected:
        raise FactoryError(f"the {gate} gate can only be approved in state {expected} (now {state['status']})")
    if gate == "repo_selection":
        if not state["repositories"]:
            raise FactoryError("select repositories before approving the selection")
        outside = scope_expansion(factory, state)
        if outside and not note.strip():
            raise FactoryError(f"{', '.join(outside)} are outside scope '{state['scope']}'; "
                               "approving a scope expansion requires --note")
    if gate == "plan" and _needs_senior_reviewer(factory, state) and not state.get("senior_reviewer"):
        raise FactoryError("a repository's AI policy needs a named senior reviewer; "
                           "run `run set-reviewer RUN --reviewer @handle` first")


def approve(factory: Factory, run_id: str, gate: str, by: str | None = None, note: str = "", via: str = "cli",
            evidence: dict | None = None, expected_sha: str | None = None) -> dict:
    """Record a human gate approval for exactly the current subject.

    The approver is the OS account running this (the run owner); `by` is an
    optional display name. Unless `evidence` comes from an already confirmed
    decision, the approval authority requires a person at a terminal to type
    the confirmation code of the subject digest. The subject is recomputed
    under the run lock and must still be the confirmed one."""
    if gate not in GATES:
        raise FactoryError(f"gate must be one of {', '.join(GATES)}")
    if via == "task-submission":
        raise FactoryError("task-submission approvals are recorded only by the engine")
    actor = Actor("human", os_user(), via)
    s = require_owner(factory, run_id, "approve")
    _check_approvable(factory, s, gate, note, via)
    subj = approvals.subject(factory, s, gate)
    if expected_sha and subj["sha256"] != expected_sha:
        raise FactoryError(f"the {gate} subject changed since it was presented; review it again")
    if evidence is None:
        summary = [f"Owner:    {s.get('owner')}", f"Stories:  {', '.join(s['work_package']['order'])}",
                   f"Repos:    {', '.join(s['repository_order']) or '-'}"]
        if gate == "plan":
            summary.append(f"Plan:     {factory.run_dir(run_id) / 'analyst' / 'plan.md'}")
        evidence = approvals.authority(factory).authorize(run_id, gate, actor, subj["sha256"], summary)
    return _record_approval(factory, run_id, gate, actor, note, evidence, subj["sha256"], display=by)


def _record_approval(factory, run_id, gate, actor, note, evidence, confirmed_sha, display=None) -> dict:
    with locked(factory, run_id) as state:
        _check_approvable(factory, state, gate, note or "", actor.via)
        subj = approvals.subject(factory, state, gate)
        if confirmed_sha and subj["sha256"] != confirmed_sha:
            raise FactoryError(f"the {gate} subject changed while it was being approved; nothing was approved")
        state["gates"][gate] = {"approved": True, "by": actor.id, "at": now_iso(), "note": note or None,
                                "actor": actor.as_dict(), "display_name": (display or "").strip() or None,
                                "subject": subj, "presence": evidence}
        _event(state, "gate_approved", gate=gate, by=actor.id, subject=subj["sha256"])
        events.emit(factory, run_id, "approval.recorded",
                    {"gate": gate, "subject": {k: v for k, v in subj.items() if k != "trees"},
                     "note": note or None, "presence": evidence}, actor=actor, state=state)
        return state


def scenarios_hash(factory: Factory, run_id: str) -> str:
    path = factory.run_dir(run_id) / "qa" / "scenarios.md"
    if not path.is_file() or path.stat().st_size == 0:
        raise FactoryError("runs/<id>/qa/scenarios.md is missing or empty")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def freeze_scenarios(factory: Factory, run_id: str) -> dict:
    with locked(factory, run_id) as state:
        if state["status"] != "QA_SCENARIOS":
            raise FactoryError("scenarios are frozen in state QA_SCENARIOS, before implementation")
        if state["scenarios_sha256"]:
            raise FactoryError("scenarios are already frozen")
        digest = scenarios_hash(factory, run_id)
        (factory.run_dir(run_id) / "qa" / "scenarios.sha256").write_text(digest + "\n", encoding="utf-8")
        state["scenarios_sha256"] = digest
        _event(state, "scenarios_frozen", sha256=digest)
        events.emit(factory, run_id, "scenarios.frozen", {"sha256": digest}, state=state)
        return state


def verify_scenarios(factory: Factory, state: dict) -> None:
    expected = state.get("scenarios_sha256")
    if not expected:
        raise FactoryError("QA scenarios have not been frozen")
    if scenarios_hash(factory, state["run_id"]) != expected:
        raise FactoryError("QA scenarios changed after they were frozen")


def _gate_decision(factory: Factory, state: dict):
    path = factory.run_dir(state["run_id"]) / f"iter-{state['iteration']}" / "gate.json"
    if not path.exists():
        raise FactoryError(f"no findings gate for iteration {state['iteration']}; run `findings gate` first")
    return read_json(path).get("decision")


def _check_transition(factory: Factory, state: dict, to: str) -> None:
    cur = state["status"]
    if to not in TRANSITIONS.get(cur, set()):
        raise FactoryError(f"transition {cur} -> {to} is not allowed")
    gates = state["gates"]
    if to == "WORKSPACE":
        if not state["repositories"]:
            raise FactoryError("no repositories selected")
        if not gates["repo_selection"]["approved"]:
            raise FactoryError("repository selection has not been approved")
        approvals.verify(factory, state, "repo_selection")
    if to == "PLANNING" and cur == "WORKSPACE":
        for name, repo in state["repositories"].items():
            if not repo["base_sha"] or not repo["worktree"] or \
                    not (factory.worktrees_root / repo["worktree"]).is_dir():
                raise FactoryError(f"{name} has no fetched base SHA and worktree")
    if to == "QA_SCENARIOS":
        if not gates["plan"]["approved"]:
            raise FactoryError("the implementation plan has not been approved")
        approvals.verify(factory, state, "plan")
    if to == "IMPLEMENTING":
        approvals.verify(factory, state, "plan")
    if to == "IMPLEMENTING" or (to == "VERIFYING"):
        verify_scenarios(factory, state)
    if cur == "VERIFYING":
        decision = _gate_decision(factory, state)
        wanted = {"FIXING": "fix", "FINAL_REPORT": "pass"}[to]
        if decision != wanted:
            raise FactoryError(f"findings gate decided {decision!r}; cannot move to {to}")
        if to == "FIXING" and state["iteration"] >= state["max_fix_iterations"]:
            raise FactoryError("the automated correction limit is reached")
    if to == "COMPLETED" and not (factory.run_dir(state["run_id"]) / "ship" / "prepared.json").exists():
        raise FactoryError("prepare the ship step before completing the run")
    if to == "SHIPPED":
        if not gates["ship"]["approved"]:
            raise FactoryError("shipping has not been approved")
        if not (factory.run_dir(state["run_id"]) / "ship" / "record.json").exists():
            raise FactoryError("nothing has been recorded as shipped (`ship record`)")


def advance(factory: Factory, run_id: str, to: str, note: str = "") -> dict:
    with locked(factory, run_id) as state:
        cur = state["status"]
        if to in STOPPED:
            if cur in TERMINAL:
                raise FactoryError(f"run is already {cur}")
            state["halted_from"] = cur
            state["halt_reason"] = note or None
        else:
            _check_transition(factory, state, to)
            run_dir = factory.run_dir(run_id)
            if cur == "FIXING" and to == "VERIFYING":
                state["iteration"] += 1
            if cur == "CLARIFICATION" and to == "ANALYSIS":
                _archive(run_dir, ["analyst/requirements.md", "analyst/analysis.json"])
                state.get("agent_attempts", {}).pop("analyst:requirements:0", None)
                if "analyst:requirements:0" in state.get("agents_completed", []):
                    state["agents_completed"].remove("analyst:requirements:0")
            if cur == "PLAN_APPROVAL" and to == "PLANNING":
                if not (run_dir / "plan-feedback.md").is_file():
                    raise FactoryError("write runs/<run>/plan-feedback.md before sending the plan back")
                _archive(run_dir, ["analyst/plan.md"])
                state.get("agent_attempts", {}).pop("analyst:plan:0", None)
                if "analyst:plan:0" in state.get("agents_completed", []):
                    state["agents_completed"].remove("analyst:plan:0")
                state["gates"]["plan"] = {"approved": False, "by": None, "at": None, "note": None}
        state["status"] = to
        _event(state, "transition", frm=cur, to=to, note=note or None, iteration=state["iteration"])
        events.emit(factory, run_id, "stage.transitioned", {"from": cur, "to": to, "note": note or None},
                    state=state)
        if to == "BLOCKED":
            events.emit(factory, run_id, "run.blocked", {"from": cur, "reason": note or None,
                                                         "open_decisions": [d["id"] for d in state.get("decisions", [])
                                                                            if d["status"] == "open"]}, state=state)
        if to == "FAILED":
            events.emit(factory, run_id, "run.failed", {"from": cur, "reason": note or None}, state=state)
        if to == "COMPLETED":
            events.emit(factory, run_id, "run.completed", {"outcome": "verified; publishing needs explicit "
                                                                       "authorization"}, state=state)
        if to == "SHIPPED":
            events.emit(factory, run_id, "run.published", {"outcome": "shipped"}, state=state)
        return state


def open_decision(factory: Factory, run_id: str, kind: str, summary: str, details=None, options=()) -> dict:
    """Record a question only a human can answer. The engine then moves the run
    to BLOCKED; nothing waits for a prompt."""
    with locked(factory, run_id) as state:
        decisions = state.setdefault("decisions", [])
        same = [d for d in decisions if d["status"] == "open" and d["kind"] == kind and d["summary"] == summary]
        if same:
            return same[0]
        d = {"id": f"D{len(decisions) + 1}", "kind": kind, "status": "open", "stage": state["status"],
             "iteration": state["iteration"], "summary": summary, "details": details or {},
             "options": list(options), "opened_at": now_iso(), "resolution": None}
        decisions.append(d)
        _event(state, "decision_required", id=d["id"], decision_kind=kind)
        events.emit(factory, run_id, "decision.required",
                    {"id": d["id"], "kind": kind, "summary": summary, "options": d["options"]}, state=state)
        return d


def resume(factory: Factory, run_id: str, note: str) -> dict:
    """Return a BLOCKED (after decisions) or FAILED run to the stage it stopped in."""
    if not note.strip():
        raise FactoryError("a note explaining the human decision is required")
    with locked(factory, run_id) as state:
        if state["status"] not in STOPPED or not state["halted_from"]:
            raise FactoryError("only BLOCKED or FAILED runs can be resumed")
        still_open = [d["id"] for d in state.get("decisions", []) if d["status"] == "open"]
        if still_open:
            raise FactoryError(f"decide {', '.join(still_open)} first (`bin/factory decide`)")
        state["status"], state["halted_from"], state["halt_reason"] = state["halted_from"], None, None
        state["agent_attempts"] = {}  # a human decided to retry: agents get fresh attempts
        _event(state, "resumed", to=state["status"], note=note)
        events.emit(factory, run_id, "run.resumed", {"to": state["status"], "note": note}, state=state)
        return state


def activate(factory: Factory, run_id: str, switch: bool = True) -> None:
    """Make RUN the developer's default run for CLI commands. Several runs may
    be in progress at once: each controller and agent process carries its own
    run (FACTORY_RUN_ID), so changing the default never changes their scope."""
    require_owner(factory, run_id, "activate")
    current = factory.active_run()
    if current and current != run_id and not switch:
        raise FactoryError(f"run {current} is the default run; use --switch to change it")
    factory.active_marker.parent.mkdir(parents=True, exist_ok=True)
    factory.active_marker.write_text(run_id + "\n", encoding="utf-8")


def deactivate(factory: Factory) -> None:
    if factory.active_marker.exists():
        factory.active_marker.unlink()


def list_runs(factory: Factory) -> list:
    out = []
    if factory.runs_dir.is_dir():
        for d in sorted(factory.runs_dir.iterdir()):
            if (d / "state.json").is_file():
                s = read_json(d / "state.json")
                out.append({"run_id": s["run_id"], "status": s["status"],
                            "stories": s["work_package"]["order"], "updated_at": s["updated_at"]})
    return out
