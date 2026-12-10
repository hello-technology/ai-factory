"""Human decisions for BLOCKED runs.

An unattended run never waits for a prompt: when it needs a person, the
engine records a decision (state.decisions, a `decision.required` event and
the report) and stops in BLOCKED. A developer later answers it with
`bin/factory decide RUN D<n> <option>` in a terminal (human presence: it types
the confirmation code of the decision's digest) and resumes the run.

Decision kinds and their options:
  plan_review           approve | revise | reject  (human plan approval, bound to the plan digest;
                                                    revise needs --note, the analyst re-plans)
  clarification         answer          (answers become runs/<run>/clarifications.md; analysis re-runs)
  scope_expansion       approve | reject
  restricted_change     approve | reject  (senior-only change categories from the repository AI policy)
  senior_reviewer       set              (--reviewer @handle)
  ai_policy             recheck          (after the registry records the approval)
  governed_change       allow | reject   (build/dependency/CI/migration files the guard refused)
  base_drift            accept | reject
"""
from __future__ import annotations

import hashlib
import os

from . import events, state as st
from .common import Factory, FactoryError, now_iso, os_user
from .ports import Actor
from .registry import load_registry
from . import approvals

OPTIONS = {
    "plan_review": ("approve", "revise", "reject"),
    "clarification": ("answer",),
    "scope_expansion": ("approve", "reject"),
    "restricted_change": ("approve", "reject"),
    "senior_reviewer": ("set",),
    "ai_policy": ("recheck",),
    "governed_change": ("allow", "reject"),
    "base_drift": ("accept", "reject"),
    "repository_selection": ("select",),
}


def option_subject(run_id: str, d: dict, option: str) -> str:
    """Digest a person confirms for one decision option."""
    base = approvals.decision_subject(run_id, d)["sha256"]
    return hashlib.sha256(f"{base}:{option}".encode()).hexdigest()


def resolve(factory: Factory, run_id: str, decision_id: str, option: str, by: str | None = None, note: str = "",
            answers: dict | None = None, reviewer: str | None = None, repositories=None) -> dict:
    actor = Actor("human", os_user(), "cli")
    s = st.require_owner(factory, run_id, "decide")
    d = next((x for x in s.get("decisions", []) if x["id"] == decision_id), None)
    if not d:
        raise FactoryError(f"no decision {decision_id} in run {run_id}")
    if d["status"] != "open":
        raise FactoryError(f"{decision_id} is already {d['status']}")
    if option not in OPTIONS.get(d["kind"], ()):
        raise FactoryError(f"{decision_id} ({d['kind']}) accepts: {', '.join(OPTIONS.get(d['kind'], ()))}")
    routed = d.get("details", {}).get("routing")
    if routed and routed != st.routing_record(s):
        raise FactoryError(f"{decision_id} was opened for a different environment, branch or base revision "
                           "than the run has now; it cannot be decided")
    if d["kind"] == "plan_review" and option == "revise" and not (note or "").strip():
        raise FactoryError("revise needs --note with what the plan must change")
    if d["kind"] == "repository_selection":
        repositories = _check_selection(factory, s, d, repositories)
        note = note or "selected: " + ", ".join(repositories)
    summary = [f"Decision: {decision_id} ({d['kind']}): {d['summary']}", f"Option:   {option}"]
    if d["kind"] == "plan_review":
        summary.append(f"Plan:     {factory.run_dir(run_id) / 'analyst' / 'plan.md'}  "
                       f"(plan digest {d['details'].get('plan_sha256', '')[:16]}...)")
    if note:
        summary.append(f"Note:     {note}")
    evidence = approvals.authority(factory).authorize(run_id, f"decision {decision_id}", actor,
                                                      option_subject(run_id, d, option), summary)
    evidence = {**evidence, "decision_subject": approvals.decision_subject(run_id, d)["sha256"], "option": option}
    display = (by or "").strip() or None
    rd = factory.run_dir(run_id)
    abandon = option == "reject"

    if d["kind"] == "plan_review" and option == "approve":
        _mark(factory, run_id, decision_id, option, actor, note, interim=True)
        st.approve(factory, run_id, "plan", display, note or "plan approved", via="decision", evidence=evidence,
                   expected_sha=d["details"].get("plan_sha256"))
    elif d["kind"] == "plan_review" and option == "revise":
        _send_plan_back(factory, run_id, actor, note)
    elif d["kind"] == "clarification":
        missing = [q["id"] for q in d["details"].get("questions", []) if q["id"] not in (answers or {})]
        if missing:
            raise FactoryError(f"answer every question: missing {', '.join(missing)} (--answer Q1='...')")
        with open(rd / "clarifications.md", "a", encoding="utf-8") as fh:
            fh.write(f"\n## Answers from {actor.id} ({now_iso()})\n")
            for qid, text in answers.items():
                fh.write(f"{qid}: {text}\n")
        with st.locked(factory, run_id) as state:
            st._archive(rd, ["analyst/requirements.md", "analyst/analysis.json"])
            state.get("agent_attempts", {}).pop("analyst:requirements:0", None)
            if "analyst:requirements:0" in state.get("agents_completed", []):
                state["agents_completed"].remove("analyst:requirements:0")
    elif d["kind"] == "scope_expansion" and option == "approve":
        _mark(factory, run_id, decision_id, option, actor, note, interim=True)
        st.approve(factory, run_id, "repo_selection", display, note or "scope expansion approved", via="decision",
                   evidence=evidence)
    elif d["kind"] == "restricted_change" and option == "approve":
        _grant(factory, run_id, {"kind": "restricted_change", "items": d["details"].get("items", [])}, actor)
    elif d["kind"] == "repository_selection":
        cands = d["details"].get("candidates", [])
        deferred = [c["repository"] for c in cands if c["repository"] not in repositories]
        warnings = [f"{c['repository']} needs changes in {n}, which is deferred: the chosen scope may not work "
                    f"on its own until {n} is changed too"
                    for c in cands if c["repository"] in repositories for n in (c.get("needs") or [])
                    if n not in repositories]
        with st.locked(factory, run_id) as state:
            state["selected_repositories"] = list(repositories)
            state["selection"] = {"repositories": list(repositories), "by": actor.as_dict(), "at": now_iso(),
                                  "not_selected": deferred, "deferred": deferred, "warnings": warnings,
                                  "evidence": evidence}
        events.emit(factory, run_id, "repositories.chosen",
                    {"repositories": list(repositories), "deferred": deferred, "warnings": warnings}, actor=actor)
    elif d["kind"] == "senior_reviewer":
        if not reviewer:
            raise FactoryError("--reviewer @handle is required")
        _mark(factory, run_id, decision_id, option, actor, note, interim=True)
        st.set_senior_reviewer(factory, run_id, reviewer)
    elif d["kind"] == "governed_change" and option == "allow":
        _grant(factory, run_id, {"kind": "governed_change", "paths": d["details"].get("paths", [])}, actor)
        _retry_implementer(factory, run_id, d)
    elif d["kind"] == "base_drift" and option == "accept":
        _grant(factory, run_id, {"kind": "base_drift"}, actor)
        prepared = rd / "ship" / "prepared.json"
        if prepared.exists():
            os.replace(prepared, rd / "ship" / "prepared.rejected.json")

    _mark(factory, run_id, decision_id, option, actor, note, evidence=evidence, display=display)
    if abandon:
        with st.locked(factory, run_id) as state:
            state["halt_reason"] = f"{decision_id} rejected by {actor.id}: {note or d['summary']}"
            if state["status"] == "BLOCKED":
                state["status"] = "FAILED"
                events.emit(factory, run_id, "run.failed", {"reason": state["halt_reason"]}, state=state)
    return st.load(factory, run_id)


def _check_selection(factory, s, d, repositories) -> list:
    """The developer's component choice: only discovered repositories, each
    one they may implement now (checked live, not from the opened decision)."""
    names = list(dict.fromkeys(r.strip() for r in (repositories or []) if r and r.strip()))
    if not names:
        raise FactoryError("name at least one repository to implement, e.g. select RUN D2 CODE catalog-service")
    offered = [c["repository"] for c in d["details"].get("candidates", [])]
    unknown = [n for n in names if n not in offered]
    if unknown:
        raise FactoryError(f"not among the discovered repositories ({', '.join(offered)}): {', '.join(unknown)}")
    if getattr(factory, "cloud_mode", False):
        from . import access, cloud
        _ident, entry = cloud.developer(factory)
        denied = access.problems(factory, entry, names, issues=tuple(s["work_package"]["order"]),
                                 environment=s.get("environment"), operation="implement")
        if denied:
            raise FactoryError("not authorized to implement: " + "; ".join(denied))
    registry = load_registry(factory)
    env = s.get("environment", "development")
    nobranch = [n for n in names if not registry.get(n).environments.get(env)]
    if nobranch:
        raise FactoryError(f"no {env} branch: {', '.join(nobranch)}")
    return names


def _mark(factory, run_id, decision_id, option, actor, note, interim=False, evidence=None, display=None):
    with st.locked(factory, run_id) as state:
        d = next(x for x in state["decisions"] if x["id"] == decision_id)
        if interim:
            return
        d.update(status="resolved", resolution={"option": option, "by": actor.as_dict(), "note": note or None,
                                                "display_name": display, "presence": evidence,
                                                "at": now_iso()})
        events.emit(factory, run_id, "decision.resolved", {"id": decision_id, "kind": d["kind"], "option": option},
                    actor=actor, state=state)


def _send_plan_back(factory, run_id, actor, note):
    """The person asked for a revised plan: keep the old plan (archived) and the
    feedback; the run resumes in PLANNING and a new plan gets a new review."""
    rd = factory.run_dir(run_id)
    with open(rd / "plan-feedback.md", "a", encoding="utf-8") as fh:
        fh.write(f"\n## Plan feedback from {actor.id} ({now_iso()})\n{note.strip()}\n")
    with st.locked(factory, run_id) as state:
        if state["status"] != "BLOCKED" or state["halted_from"] != "PLAN_APPROVAL":
            raise FactoryError("the plan can only be sent back while its review is open")
        st._archive(rd, ["analyst/plan.md"])
        state.get("agent_attempts", {}).pop("analyst:plan:0", None)
        if "analyst:plan:0" in state.get("agents_completed", []):
            state["agents_completed"].remove("analyst:plan:0")
        state["gates"]["plan"] = {"approved": False, "by": None, "at": None, "note": None}
        state["halted_from"] = "PLANNING"


def _grant(factory, run_id, grant: dict, actor: Actor):
    with st.locked(factory, run_id) as state:
        state.setdefault("policy_grants", []).append({**grant, "by": actor.id, "at": now_iso()})


def _retry_implementer(factory, run_id, d):
    """Let the implementer redo the iteration, now allowed to change the granted files."""
    n = d["iteration"] + (1 if d["stage"] == "FIXING" else 0)
    report = factory.run_dir(run_id) / "implementer" / f"iter-{n}.md"
    if report.exists():
        os.replace(report, report.with_name(report.name + ".blocked"))
    with st.locked(factory, run_id) as state:
        mode = "implement" if n == 0 else "fix"
        state.get("agent_attempts", {}).pop(f"implementer:{mode}:{n}", None)
        if f"implementer:{mode}:{n}" in state.get("agents_completed", []):
            state["agents_completed"].remove(f"implementer:{mode}:{n}")


def granted_paths(state: dict) -> set:
    return {f"{p['repository']}:{p['path']}" for g in state.get("policy_grants", [])
            if g["kind"] == "governed_change" for p in g.get("paths", [])}
