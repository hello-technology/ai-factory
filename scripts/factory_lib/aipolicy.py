"""Repository-owner AI-use approval (registry ai_policy.approved).

Recorded only here, on the factory host: a person at a real terminal (not
Claude, not an agent: approvals.PRESENCE, with a typed confirmation code)
states who they are (factory handle and GitHub login), the basis of their
authority over the repositories (e.g. GitHub Admin through the organization's
admins team) and the environments AI-assisted work is approved for. The
registry entry gets approved / approved_by / approved_on / approval_basis /
environments, and the approval is appended to registry/ai-approvals.jsonl
(hash-chained). Both are committed by that person, so git history carries
their identity too.

AI-use approval is the repository owners' gate only. It never grants a
developer access (developer policy and grants, access.py), never enables
production by itself, and never changes GitHub permissions or branch rules.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import re
from pathlib import Path

from .common import Factory, FactoryError, now_iso, os_user
from .registry import ENVIRONMENTS, load_registry

LOG = "ai-approvals.jsonl"
_SAFE = re.compile(r'^[^"\\\n]{1,300}$')


def _block_span(lines: list, name: str) -> tuple:
    start = next((i for i, l in enumerate(lines) if l.strip() == f'name = "{name}"'), None)
    if start is None:
        raise FactoryError(f"{name} is not in the registry file")
    end = next((i for i in range(start + 1, len(lines)) if lines[i].strip() == "[[repository]]"), len(lines))
    return start, end


def _edit(text: str, name: str, fields: dict, environments: list) -> str:
    lines = text.split("\n")
    start, end = _block_span(lines, name)
    pol = next((i for i in range(start, end) if lines[i].strip() == "[repository.ai_policy]"), None)
    if pol is None:
        raise FactoryError(f"{name} has no [repository.ai_policy] table")
    sect_end = next((i for i in range(pol + 1, end) if lines[i].startswith("[")), end)
    body = lines[pol + 1:sect_end]
    drop = ("approved =", "approved_by =", "approved_on =", "approval_basis =", "environments =")
    body = [l for l in body if not l.strip().startswith(drop)]
    new = ["approved = true"] + [f'{k} = "{v}"' for k, v in fields.items()] + \
          ["environments = [" + ", ".join(f'"{e}"' for e in environments) + "]"]
    lines[pol + 1:sect_end] = new + body
    return "\n".join(lines)


def _append_log(path: Path, record: dict) -> dict:
    prev = "0" * 64
    if path.is_file():
        rows = [x for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]
        if rows:
            prev = json.loads(rows[-1])["sha256"]
    body = {**record, "prev_sha256": prev}
    body["sha256"] = hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(body, sort_keys=True, ensure_ascii=False) + "\n")
    return body


def verify_log(factory: Factory) -> dict:
    path = factory.root / "registry" / LOG
    prev, n = "0" * 64, 0
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            want = rec.pop("sha256")
            if rec["prev_sha256"] != prev or hashlib.sha256(
                    json.dumps(rec, sort_keys=True, ensure_ascii=False).encode()).hexdigest() != want:
                return {"ok": False, "entries": n, "broken_at": n + 1}
            prev, n = want, n + 1
    return {"ok": True, "entries": n}


def approve(factory: Factory, names, *, by: str, github: str, basis: str, environments=("development",)) -> dict:
    from . import approvals
    if getattr(factory, "cloud_mode", False):
        raise FactoryError("AI-use approval is recorded on the factory host, never inside a cloud session")
    names = list(dict.fromkeys(names or []))
    envs = list(dict.fromkeys(environments or ["development"]))
    if not names:
        raise FactoryError("name the repositories to approve")
    if not set(envs) <= set(ENVIRONMENTS) or "production" in envs:
        raise FactoryError("environments must be from development, test, staging (production needs a separate "
                           "decision of the repository owners and is not recorded here)")
    for label, value in (("by", by), ("github", github), ("basis", basis)):
        if not value or not _SAFE.match(value):
            raise FactoryError(f"--{label} is required (plain text, no quotes or backslashes)")
    reg = load_registry(factory)
    for n in names:
        r = reg.repos.get(n)
        if r is None or r.sandbox:
            raise FactoryError(f"{n} is not a registered application repository")
    today = _dt.date.today().isoformat()
    payload = {"repositories": names, "environments": envs, "by": by, "github": github, "basis": basis,
               "date": today}
    code = approvals.confirmation_code(hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest())
    summary = ["Repository-owner approval of AI-assisted development (AI Software Factory)",
               f"Repositories:  {', '.join(names)}",
               f"Environments:  {', '.join(envs)} (production stays disabled; no automatic merge or deployment)",
               f"Approved by:   {by} (GitHub: {github}), OS account {os_user()}",
               f"Authority:     {basis}",
               f"Date:          {today}",
               "This does not give any developer access to these repositories."]
    presence = approvals.PRESENCE.verify(summary, code)
    path = factory.root / "registry" / "repositories.toml"
    text = path.read_text(encoding="utf-8")
    for n in names:
        text = _edit(text, n, {"approved_by": f"{by} (GitHub: {github})", "approved_on": today,
                               "approval_basis": basis}, envs)
    tmp = path.with_suffix(".toml.new")
    tmp.write_text(text, encoding="utf-8")
    try:
        import tomllib
        with open(tmp, "rb") as fh:
            tomllib.load(fh)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)
    load_registry(factory)                         # the result must still validate
    rec = _append_log(factory.root / "registry" / LOG,
                      {"at": now_iso(), "action": "approve", **payload, "os_user": os_user(), "presence": presence})
    return {"approved": names, "environments": envs, "record": rec["sha256"],
            "next": "review `git diff registry/` and commit it; then rebuild the cloud images"}
