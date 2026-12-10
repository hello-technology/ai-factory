"""Jira-first repository discovery: the analyst's result, checked against the
registry, the developer's scope and (in cloud sessions) the repositories
attached to this session.

The analyst reads the Jira issue, its linked issues and remote links, and
proposes repositories with evidence and a confidence level
(analyst/analysis.json). This module never guesses: it only reports what the
analysis says, what the registry and policy allow, and what the developer has
to do next. `build` is read-only; `snapshot` stores the result in the run
folder (runs/<id>/discovery.json) so a later session, possibly another cloud
session of the same developer with the right repositories attached, reuses
it instead of analysing again.
"""
from __future__ import annotations

import re

from . import state as st
from .common import Factory, FactoryError, now_iso, read_json, write_json_atomic
from .registry import load_registry


def _github(remote: str) -> str:
    path = re.sub(r"^[a-z+]+://[^/]+/", "", remote.strip())
    path = re.sub(r"^[^@/]+@[^:/]+:", "", path)
    return "/".join(p for p in path.removesuffix(".git").strip("/").split("/") if p)


def _attached(factory: Factory, registry, repo) -> bool | None:
    """True/False in cloud sessions (is the checkout in this session?); None locally."""
    if not getattr(factory, "cloud_mode", False):
        return None
    try:
        registry.local_path(repo)
        return True
    except FactoryError:
        return False


def _scope(factory: Factory):
    if not getattr(factory, "cloud_mode", False):
        return None
    from . import cloud
    return cloud.developer(factory)[1]


def build(factory: Factory, run_id: str) -> dict:
    s = st.load(factory, run_id)
    rd = factory.run_dir(run_id)
    env = s.get("environment", "development")
    base = {"run_id": run_id, "stage": s["status"], "environment": env, "work_type": s.get("work_type"),
            "stories": s["work_package"]["order"]}
    path = rd / "analyst" / "analysis.json"
    if not path.is_file():
        return {**base, "ready": False, "next": "the analyst has not finished reading Jira yet; continue the run"}
    doc = read_json(path)
    registry = load_registry(factory)
    entry = _scope(factory)
    issues = tuple(s["work_package"]["order"])
    actx = None
    if entry is not None:
        from . import access
        actx = access.context(factory)

    def describe(item: dict, confirmed: bool) -> dict:
        repo = registry.repos.get(item["name"])
        out = {"repository": item["name"], "confidence": item.get("confidence") if confirmed else "unconfirmed",
               "reason": item["reason"], "evidence": item.get("evidence", "")}
        if repo is None:
            return {**out, "problems": ["not in the factory registry"]}
        branch = repo.environments.get(env)
        acc = {"allowed": True, "source": "local factory"}
        if entry is not None:
            from . import access
            acc = access.evaluate(factory, entry, [repo.name], issues=issues, environment=env,
                                  operation="implement", ctx=actx)[repo.name]
        out.update({"github": _github(repo.remote), "area": repo.area, "branch": branch,
                    "can_modify": acc["allowed"], "access": acc.get("source") or acc.get("reason"),
                    "selected": (repo.name in (s.get("selected_repositories") or [])) if s.get(
                        "selected_repositories") is not None else None,
                    "ai_policy_approved": repo.ai_approved, "attached": _attached(factory, registry, repo)})
        problems = []
        if not acc["allowed"]:
            problems.append(f"unavailable to you: {acc['reason']}")
        if not branch:
            problems.append(f"no {env} branch: the run stops (no fallback to another environment)")
        if not repo.ai_approved:
            problems.append("AI use not yet approved by the repository owners: the run stops at that gate")
        out["problems"] = problems
        return out

    recommended = [describe(r, True) for r in doc.get("repositories", [])]
    unconfirmed = [describe(r, False) for r in doc.get("unconfirmed_repositories", [])]
    questions = [{k: q.get(k) for k in ("id", "question", "resolves", "options")}
                 for q in doc.get("questions", []) if q.get("blocking")]
    result = {**base, "ready": True,
              "issues": [{"key": x["key"], "title": x["title"], "acceptance_criteria": len(x["acceptance_criteria"]),
                          "depends_on": x.get("depends_on", [])} for x in doc["stories"]],
              "recommended": recommended, "unconfirmed": unconfirmed, "blocking_questions": questions,
              "notes": doc.get("notes", "")}
    result["next"] = _next(factory, s, result)
    return result


def _next(factory: Factory, s: dict, r: dict) -> str:
    key = s["work_package"]["order"][0]
    if r["blocking_questions"] or r["unconfirmed"]:
        return ("answer the blocking questions first (they confirm or exclude the unconfirmed repositories); "
                "the factory does not guess repositories")
    selectable = [x["repository"] for x in r["recommended"] if x.get("can_modify") and x.get("branch")]
    if s.get("selected_repositories") is None and getattr(factory, "cloud_mode", False):
        if not selectable:
            return ("you may not modify any of the discovered repositories: an administrator can grant access "
                    "(per repository, optionally limited to this issue and an expiry)")
        return (f"choose which components to implement (any of: {', '.join(selectable)}): reply in plain words, "
                "e.g. \"Backend + Frontend\" or \"Backend only\" (`factory cloud choices` lists them). Nothing you "
                "do not choose is included; it is deferred")
    chosen = [x for x in r["recommended"] if x.get("selected") in (True, None)]
    nobranch = [x["repository"] for x in chosen if x.get("branch") is None]
    if nobranch:
        return f"{', '.join(nobranch)} have no {r['environment']} branch: the run cannot target {r['environment']}"
    missing = [x for x in chosen if x.get("attached") is False]
    unapproved = [x["repository"] for x in chosen if not x.get("ai_policy_approved", True)]
    hint = ""
    if unapproved:
        hint = (f" Note: AI use is not yet approved for {', '.join(unapproved)}; the run will stop at that gate "
                "until the repository owners approve.")
    if missing:
        names = ", ".join(x["github"] for x in chosen)
        return (f"the factory attaches {', '.join(x['github'] for x in missing)} to this session (add_repo, read "
                f"access) once the components are chosen, and continues; no new session is needed." + hint)
    return f"all chosen repositories are available: say Continue {key}." + hint


def snapshot(factory: Factory, run_id: str, session: str | None = None) -> dict:
    """Store the discovery result with the run (reused by later sessions)."""
    r = build(factory, run_id)
    if r.get("ready"):
        write_json_atomic(factory.run_dir(run_id) / "discovery.json",
                          {**r, "recorded_at": now_iso(), "session": session})
    return r


def text(r: dict) -> str:
    """A short, chat-friendly rendering."""
    if not r.get("ready"):
        return f"Discovery for {', '.join(r['stories'])}: {r['next']}."
    lines = [f"Discovery for {', '.join(r['stories'])} ({r['environment']}):"]
    for i in r["issues"]:
        lines.append(f"- {i['key']}: {i['title']} ({i['acceptance_criteria']} acceptance criteria)")
    lines.append("")
    lines.append("| Repository | Area | Confidence | Why | You can modify | Selected | Branch | Attached |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for x in r["recommended"] + r["unconfirmed"]:
        yn = lambda v: "-" if v is None else ("yes" if v else "no")     # noqa: E731
        lines.append(f"| {x['repository']} | {x.get('area', '-')} | {x['confidence'] or 'not stated'} | "
                     f"{x['reason']} | {yn(x.get('can_modify'))} ({x.get('access') or '-'}) | "
                     f"{yn(x.get('selected'))} | {x.get('branch') or 'none'} | {yn(x.get('attached'))} |")
    for x in r["recommended"] + r["unconfirmed"]:
        for p in x.get("problems", []):
            lines.append(f"- {x['repository']}: {p}")
    for q in r["blocking_questions"]:
        lines.append(f"- question {q['id']} ({q.get('resolves') or 'developer'}): {q['question']}")
    lines += ["", f"Next: {r['next']}"]
    return "\n".join(lines)
