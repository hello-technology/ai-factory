"""Per-developer repository permissions for the cloud factory.

Effective access to a repository for one operation (`implement`: work on it
in a run; `publish`: push and open its draft PR) comes from, in order:

1. a personal exclusion in the developer policy (denies team access);
2. the developer's team default: the registry areas of their team
   (`[teams]` in developers.toml, defaults below);
3. explicit permanent repositories of that developer (`repositories = [...]`);
4. administrator grants (`grants.json` next to developers.toml): permanent or
   limited to Jira issues, environments, operations and an expiry, revocable.

Team membership never overrides an exclusion; only an explicit developer
entry or a grant does. Everything is evaluated again at every significant
step (repository selection, every engine step that works on code,
publishing), so an expired or revoked grant stops the run at its next step.
Grants are written only by `factory access grant|revoke` on the factory
host: a named administrator at a real terminal (not Claude, not an agent),
who types a confirmation code; each change is appended to a hash-chained
audit log. Sessions see the policy folder read-only.

Repository-owner AI-use approval (registry `ai_policy.approved`) is a
separate gate and is never implied by developer access. GitHub permissions
and branch protection still apply on top (the git proxy acts with the
developer's own GitHub authorization).
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import re
import secrets
from pathlib import Path

from .common import FactoryError, now_iso, write_json_atomic

OPERATIONS = ("implement", "publish")
DEFAULT_TEAMS = {
    "backend": ["backend", "shared"],
    "frontend": ["frontend", "shared"],
    "mobile": ["mobile", "shared"],
    "fullstack": ["backend", "frontend", "shared"],
    "all": ["backend", "frontend", "mobile", "shared", "ops"],
}
AREAS = {"backend", "frontend", "mobile", "shared", "ops"}
_KEY_RE = re.compile(r"^[A-Z][A-Z0-9]{1,9}-[1-9][0-9]{0,6}$")
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


def teams(raw: dict) -> dict:
    """[teams] from developers.toml over the defaults (team -> registry areas)."""
    out = {k: list(v) for k, v in DEFAULT_TEAMS.items()}
    for name, areas in (raw.get("teams") or {}).items():
        if not re.match(r"^[a-z][a-z0-9-]{1,30}$", name) or not isinstance(areas, list) \
                or not set(areas) <= AREAS:
            raise FactoryError(f"developer policy: team {name!r} must list registry areas from {sorted(AREAS)}")
        out[name] = list(areas)
    return out


def _parse_time(value: str | None):
    if not value:
        return None
    try:
        t = _dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise FactoryError(f"invalid time {value!r} (ISO 8601, e.g. 2026-12-31T18:00:00Z)") from None
    return t if t.tzinfo else t.replace(tzinfo=_dt.timezone.utc)


def _now(now=None):
    return now or _dt.datetime.now(_dt.timezone.utc)


def validate_grant(g: dict) -> dict:
    need = ("id", "developer", "repositories", "granted_by", "granted_at", "reason")
    missing = [k for k in need if not g.get(k)]
    if missing:
        raise FactoryError(f"grant {g.get('id', '?')}: missing {', '.join(missing)}")
    if not re.match(r"^G[0-9a-f]{8}$", g["id"]):
        raise FactoryError(f"grant id {g['id']!r} is invalid")
    if not str(g["developer"]).startswith("user:"):
        raise FactoryError(f"grant {g['id']}: developer must be a user:<id> sub")
    for key, rx in (("repositories", _NAME_RE), ("issues", _KEY_RE)):
        vals = g.get(key) or []
        if not isinstance(vals, list) or not all(isinstance(v, str) and rx.match(v) for v in vals):
            raise FactoryError(f"grant {g['id']}: {key} must be a list of valid names")
    if not g["repositories"]:
        raise FactoryError(f"grant {g['id']}: at least one repository")
    if not set(g.get("operations") or OPERATIONS) <= set(OPERATIONS):
        raise FactoryError(f"grant {g['id']}: operations must be a subset of {list(OPERATIONS)}")
    _parse_time(g.get("expires"))
    _parse_time(g.get("revoked_at"))
    return g


def load_grants(path: Path) -> list:
    if not path.is_file():
        return []
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise FactoryError(f"grants file {path} is invalid: {exc}") from None
    grants = [validate_grant(g) for g in doc.get("grants", [])]
    if len({g["id"] for g in grants}) != len(grants):
        raise FactoryError(f"grants file {path}: duplicate grant id")
    return grants


def grant_state(g: dict, now=None) -> str:
    if g.get("revoked_at"):
        return "revoked"
    exp = _parse_time(g.get("expires"))
    if exp and exp <= _now(now):
        return "expired"
    return "active"


def _grant_applies(g, sub, repo, issues, environment, operation, now) -> str | None:
    """None if the grant gives this access, else why not (for explanations)."""
    if g["developer"] != sub or repo not in g["repositories"]:
        return "not for this developer/repository"
    state = grant_state(g, now)
    if state != "active":
        return f"grant {g['id']} is {state}"
    if operation not in (g.get("operations") or OPERATIONS):
        return f"grant {g['id']} does not cover {operation}"
    if g.get("environments") and environment and environment not in g["environments"]:
        return f"grant {g['id']} is limited to {', '.join(g['environments'])}"
    if g.get("issues") and not (set(issues or ()) & set(g["issues"])):
        return f"grant {g['id']} is limited to {', '.join(g['issues'])}"
    return None


def decide(entry: dict, repo_name: str, repo_area: str, *, sandbox=False, team_areas: dict, grants: list,
           issues=(), environment=None, operation="implement", now=None) -> dict:
    """Effective access of one developer to one repository for one operation."""
    if operation not in OPERATIONS:
        raise FactoryError(f"unknown operation {operation!r}")
    if operation == "publish" and not entry.get("publish"):
        return {"allowed": False, "reason": f"{entry['handle']} may not publish draft PRs"}
    team = entry.get("team")
    reasons = []
    excluded = repo_name in entry.get("exclude", [])
    for g in grants:
        why = _grant_applies(g, entry["sub"], repo_name, issues, environment, operation, now)
        if why is None:
            limits = [x for x in (("issues " + ",".join(g["issues"])) if g.get("issues") else "",
                                  ("until " + g["expires"]) if g.get("expires") else "") if x]
            return {"allowed": True, "source": f"grant {g['id']}" + (f" ({'; '.join(limits)})" if limits else ""),
                    "grant": g["id"]}
        if why != "not for this developer/repository":
            reasons.append(why)
    if repo_name in entry.get("repositories", []):
        return {"allowed": True, "source": "developer policy (permanent)"}
    if excluded:
        return {"allowed": False, "reason": f"{repo_name} is excluded for {entry['handle']} by the administrator"
                + (f"; {'; '.join(reasons)}" if reasons else "")}
    if team and repo_area in team_areas.get(team, []):
        return {"allowed": True, "source": f"team {team} ({repo_area})"}
    base = (f"{repo_name} ({repo_area}) is outside team {team}" if team else
            f"{repo_name} is not in {entry['handle']}'s repositories")
    return {"allowed": False, "reason": base + (f"; {'; '.join(reasons)}" if reasons else
                                                "; an administrator can grant access")}


# ------------------------------------------------------------------ factory-facing helpers

def policy_paths(factory) -> tuple:
    from . import cloud
    c = cloud.config(factory)
    dev = Path(c.get("developers_file", "/etc/ai-factory/developers.toml"))
    return dev, Path(c.get("grants_file") or dev.with_name("grants.json"))


def context(factory) -> dict:
    """Team areas and grants as the administrator configured them now."""
    import tomllib
    dev, grants = policy_paths(factory)
    try:
        with open(dev, "rb") as fh:
            raw = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise FactoryError(f"developer policy unavailable ({exc})") from None
    return {"team_areas": teams(raw), "grants": load_grants(grants)}


def evaluate(factory, entry: dict, names, *, issues=(), environment=None, operation="implement",
             now=None, ctx=None) -> dict:
    from .registry import load_registry
    ctx = ctx or context(factory)
    reg = load_registry(factory)
    out = {}
    for name in names:
        repo = reg.repos.get(name)
        if repo is None:
            out[name] = {"allowed": False, "reason": f"{name} is not in the factory registry"}
            continue
        out[name] = decide(entry, name, repo.area, sandbox=repo.sandbox, team_areas=ctx["team_areas"],
                           grants=ctx["grants"], issues=issues, environment=environment, operation=operation,
                           now=now)
    return out


def problems(factory, entry, names, **kw) -> list:
    return [f"{n}: {r['reason']}" for n, r in evaluate(factory, entry, names, **kw).items() if not r["allowed"]]


def attachable(entry, repo_name, repo_area, *, sandbox=False, team_areas, grants, now=None) -> bool:
    """May this repository be attached to a session (checked out read-only)? Yes
    if any operation in any environment/issue is currently allowed."""
    if decide(entry, repo_name, repo_area, sandbox=sandbox, team_areas=team_areas, grants=grants,
              operation="implement", now=now)["allowed"]:
        return True
    return any(g["developer"] == entry["sub"] and repo_name in g["repositories"] and grant_state(g, now) == "active"
               for g in grants)


# ------------------------------------------------------------------ administration (factory host only)

def _audit(policy_dir: Path, record: dict) -> dict:
    log = policy_dir / "access-audit.jsonl"
    prev = "0" * 64
    if log.is_file():
        lines = [x for x in log.read_text(encoding="utf-8").splitlines() if x.strip()]
        if lines:
            prev = json.loads(lines[-1])["sha256"]
    body = {**record, "prev_sha256": prev}
    body["sha256"] = hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    with open(log, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(body, sort_keys=True, ensure_ascii=False) + "\n")
    os.chmod(log, 0o644)
    return body


def verify_audit(policy_dir: Path) -> dict:
    log = policy_dir / "access-audit.jsonl"
    prev, n = "0" * 64, 0
    if log.is_file():
        for line in log.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            want = rec.pop("sha256")
            if rec["prev_sha256"] != prev or hashlib.sha256(
                    json.dumps(rec, sort_keys=True, ensure_ascii=False).encode()).hexdigest() != want:
                return {"ok": False, "entries": n, "broken_at": n + 1}
            prev, n = want, n + 1
    return {"ok": True, "entries": n}


def _admin(policy, by: str) -> dict:
    admin = next((d for d in policy.values() if d["handle"] == by), None)
    if not admin or not admin.get("administrator") or not admin.get("enabled"):
        raise FactoryError(f"{by!r} is not a factory administrator in the developer policy")
    return admin


def _presence(summary: list, payload: dict) -> dict:
    from . import approvals
    code = approvals.confirmation_code(hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest())
    return approvals.PRESENCE.verify(summary, code)


def grant(policy_dir: Path, *, by: str, developer: str, repositories, reason: str, issues=(), environments=(),
          operations=(), expires: str | None = None) -> dict:
    from . import cloud
    from .common import os_user
    policy = cloud.load_policy(policy_dir / "developers.toml")
    admin = _admin(policy, by)
    dev = next((d for d in policy.values() if developer in (d["handle"], d["sub"])), None)
    if dev is None:
        raise FactoryError(f"no developer {developer!r} in the developer policy")
    if not (reason or "").strip():
        raise FactoryError("a reason is required")
    exp = _parse_time(expires)
    if exp and exp <= _now():
        raise FactoryError("the expiry is in the past")
    g = validate_grant({
        "id": "G" + secrets.token_hex(4), "developer": dev["sub"], "developer_handle": dev["handle"],
        "repositories": sorted(set(repositories)), "issues": sorted(set(issues)),
        "environments": sorted(set(environments)), "operations": sorted(set(operations)) or list(OPERATIONS),
        "expires": exp.isoformat().replace("+00:00", "Z") if exp else None,
        "reason": reason.strip(), "granted_by": admin["handle"], "granted_by_os_user": os_user(),
        "granted_at": now_iso()})
    from .registry import load_registry
    from .common import Factory
    unknown = [r for r in g["repositories"] if r not in load_registry(Factory()).repos]
    if unknown:
        raise FactoryError(f"not in the factory registry: {', '.join(unknown)}")
    summary = [f"Grant {g['id']} to {dev['handle']} ({dev['sub']})",
               f"Repositories: {', '.join(g['repositories'])}",
               f"Issues:       {', '.join(g['issues']) or 'any'}",
               f"Environments: {', '.join(g['environments']) or 'any in their scope'}",
               f"Operations:   {', '.join(g['operations'])}",
               f"Expires:      {g['expires'] or 'never (permanent until revoked)'}",
               f"Reason:       {g['reason']}", f"By:           {admin['handle']}"]
    presence = _presence(summary, {k: v for k, v in g.items() if k not in ("granted_at",)})
    path = policy_dir / "grants.json"
    grants = load_grants(path)
    write_json_atomic(path, {"grants": grants + [g]})
    os.chmod(path, 0o644)
    _audit(policy_dir, {"at": now_iso(), "action": "grant", "grant": g, "presence": presence})
    return g


def revoke(policy_dir: Path, grant_id: str, *, by: str, reason: str) -> dict:
    from . import cloud
    from .common import os_user
    policy = cloud.load_policy(policy_dir / "developers.toml")
    admin = _admin(policy, by)
    if not (reason or "").strip():
        raise FactoryError("a reason is required")
    path = policy_dir / "grants.json"
    grants = load_grants(path)
    g = next((x for x in grants if x["id"] == grant_id), None)
    if g is None:
        raise FactoryError(f"no grant {grant_id}")
    if g.get("revoked_at"):
        raise FactoryError(f"{grant_id} is already revoked")
    summary = [f"Revoke {grant_id} ({g.get('developer_handle')}: {', '.join(g['repositories'])})",
               f"Reason: {reason}", f"By:     {admin['handle']}"]
    presence = _presence(summary, {"revoke": grant_id, "reason": reason, "by": admin["handle"]})
    g.update(revoked_at=now_iso(), revoked_by=admin["handle"], revoked_by_os_user=os_user(),
             revoke_reason=reason.strip())
    write_json_atomic(path, {"grants": grants})
    os.chmod(path, 0o644)
    _audit(policy_dir, {"at": now_iso(), "action": "revoke", "grant_id": grant_id, "by": admin["handle"],
                        "reason": reason.strip(), "presence": presence})
    return g


def report(policy_dir: Path, developer: str | None = None, now=None) -> dict:
    """Effective permissions per developer and repository (implement / publish)."""
    import tomllib
    from . import cloud
    from .common import Factory
    from .registry import load_registry
    policy = cloud.load_policy(policy_dir / "developers.toml")
    with open(policy_dir / "developers.toml", "rb") as fh:
        team_areas = teams(tomllib.load(fh))
    grants = load_grants(policy_dir / "grants.json")
    reg = load_registry(Factory())
    out = {}
    for d in policy.values():
        if developer and developer not in (d["handle"], d["sub"]):
            continue
        rows = {}
        for r in reg.repos.values():
            if r.sandbox:
                continue
            rows[r.name] = {op: decide(d, r.name, r.area, team_areas=team_areas, grants=grants, operation=op,
                                       now=now) for op in OPERATIONS}
            rows[r.name]["area"] = r.area
            rows[r.name]["ai_policy_approved"] = r.ai_approved
        out[d["handle"]] = {"team": d.get("team"), "administrator": d.get("administrator", False),
                            "environments": d["environments"], "repositories": rows,
                            "grants": [{**g, "state": grant_state(g, now)} for g in grants
                                       if g["developer"] == d["sub"]]}
    return out
