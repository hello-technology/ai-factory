"""Run preview: the server-side validation of a task before it starts.

Chat clients (guided `/factory:start`, natural-language requests) collect
stories, work type and target environment; this module validates them against
the factory's own configuration and returns a structured preview. `submit`
re-validates everything and accepts a run only if the preview digest the
developer confirmed matches the values submitted. Nothing in a chat response
is trusted: the preview is computed here, from the registry and policy.
"""
from __future__ import annotations

import hashlib
import json

from . import state as st
from .common import Factory, FactoryError
from .registry import ENVIRONMENTS, SCOPE_AREAS, load_registry


def digest(stories, scope: str, environment: str, work_type: str, story_deps=(), mock_jira=None) -> str:
    body = json.dumps({"stories": list(stories), "scope": scope, "environment": environment,
                       "work_type": work_type, "story_deps": sorted(story_deps or []),
                       "mock_jira": bool(mock_jira)}, sort_keys=True)
    return hashlib.sha256(body.encode()).hexdigest()[:16]


def build(factory: Factory, stories, scope: str = "auto", environment: str = "development",
          work_type: str = "regular", story_deps=(), mock_jira: str | None = None) -> dict:
    stories = list(dict.fromkeys(stories or []))
    problems = []
    if not stories:
        problems.append("at least one Jira story is required")
    for key in stories:
        if not st.STORY_KEY_RE.match(key):
            problems.append(f"invalid Jira key: {key!r}")
    if scope not in st.SCOPES:
        problems.append(f"scope must be one of {', '.join(st.SCOPES)}")
    try:
        st.check_environment(factory, environment, work_type)
    except FactoryError as exc:
        problems.append(str(exc))
    entry = None
    if getattr(factory, "cloud_mode", False):
        from . import cloud   # the administrator-defined scope of the verified session creator
        try:
            _ident, entry = cloud.developer(factory)
            problems += cloud.scope_problems(entry, environment, work_type)
        except FactoryError as exc:
            problems.append(str(exc))
    registry = load_registry(factory)
    areas = SCOPE_AREAS.get(scope) if scope in SCOPE_AREAS else None
    sandbox_only = bool(mock_jira)
    candidates = []
    for repo in registry.repos.values():
        if sandbox_only != repo.sandbox:
            continue                       # mock-Jira runs use only synthetic repositories, live runs none
        if areas is not None and repo.area not in areas:
            continue
        if entry is not None and repo.name not in entry["repositories"] and not repo.sandbox:
            continue                       # outside this developer's repository scope
        branch = repo.environments.get(environment) if environment in ENVIRONMENTS else None
        candidates.append({"repository": repo.name, "area": repo.area,
                           "source_branch": branch, "pr_target": branch,
                           "available": bool(branch), "ai_policy_approved": repo.ai_approved,
                           "note": None if branch else f"no {environment} branch: refused if selected"})
    warnings = []
    if not problems and not any(c["available"] for c in candidates):
        problems.append(f"no repository in scope maps the {environment} environment")
    elif not problems and not any(c["available"] and c["ai_policy_approved"] for c in candidates):
        # Discovery (Jira + registry only, no repository code) may run; the run
        # stops at the AI-policy gate before any repository is checked out.
        warnings.append("no repository in scope is AI-policy approved yet: discovery runs, but the run stops "
                        "at the AI-policy gate before any repository is used")
    policy = factory.environment_policy.get(environment, {}) if environment in ENVIRONMENTS else {}
    working = st.working_branch("<run-id>", work_type) if work_type in ("regular", "hotfix") else None
    restrictions = [
        "Plan: stops for your review and approval before any code is written.",
        "Publishing: draft PRs only after your explicit authorization; never merged or deployed.",
        "Branches: worktrees from the exact fetched base revision; your checkouts are not touched.",
        f"Network: {len(factory.isolation.get('blocked_hosts') or [])} production host rule(s) blocked for "
        "agents and checks.",
        "Repositories are proposed by the analyst after reading the stories; any repository without a "
        f"{environment} branch stops the run (no fallback to another environment).",
    ]
    if policy.get("approvers"):
        restrictions.append(f"{environment}: plan and publish approvals also limited to "
                            f"{', '.join(policy['approvers'])}.")
    if environment in ("staging", "production"):
        restrictions.append(f"{environment} hotfix: the PR targets the {environment} branch; nothing is "
                            "promoted or back-ported to other environments.")
    return {"ok": not problems, "problems": problems, "warnings": warnings,
            "stories": stories, "work_type": work_type, "environment": environment, "scope": scope,
            "jira_source": "mock" if mock_jira else "jira",
            "working_branch": working, "candidate_repositories": candidates,
            "environment_policy": policy, "security": restrictions,
            "preview_digest": digest(stories, scope, environment, work_type, story_deps, mock_jira)}
