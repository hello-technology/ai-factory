"""Human approval records: who approved what, and proof that a person did.

Enforcement lives in the controller, not only in interactive prompts:
- an ApprovalAuthority decides whether the actor may approve;
- the actor is the OS account running the command, and it must own the run;
- because agents run under the same OS account, an OS identity alone is not
  proof of a human. Every human approval (plan review, other decisions,
  publishing) also needs human presence: a real terminal outside Claude Code
  and outside any agent process, where the person types the confirmation code
  derived from the subject digest of exactly what is approved;
- every approval records that subject digest and the presence evidence, and
  the controller refuses to proceed when the subject changed after approval.

Structural backstop: agent processes run in an OS sandbox that cannot write
runs/ at all, so they cannot record an approval even by bypassing this module.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess

from .common import Factory, FactoryError, now_iso, os_user, read_json
from .ports import Actor

# Actor ids that look like automation are never accepted as a human approver.
_AUTOMATION_RE = re.compile(r"(?i)(^factory-|claude|anthropic|assistant|\bagent\b|\bbot\b|\[bot\]|controller|engine)")
AGENT_ENV = "FACTORY_AGENT_ROLE"   # set by programmatic executors for every agent process
# Set by Claude Code in every process it starts (Bash tool, hooks, subagents).
CLAUDE_ENV = ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_PID", "CLAUDE_CODE_SESSION_ID")
_CLAUDE_ARGV_RE = re.compile(r"(^|/)claude(\s|$)|@anthropic-ai/claude-code|claude-code/")
CODE_LEN = 8


def confirmation_code(digest: str) -> str:
    return digest[:CODE_LEN]


def automation_context() -> list:
    """Reasons this process is (or runs under) an AI agent or Claude Code."""
    reasons = []
    if os.environ.get(AGENT_ENV):
        reasons.append(f"inside a factory agent process ({AGENT_ENV})")
    found = [k for k in CLAUDE_ENV if os.environ.get(k)]
    if found:
        reasons.append(f"inside a Claude Code session ({found[0]})")
    pid = os.getppid()
    for _ in range(40):
        if pid <= 1:
            break
        try:
            out = subprocess.run(["ps", "-o", "ppid=,args=", "-p", str(pid)], capture_output=True, text=True,
                                 timeout=5).stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            reasons.append("process ancestry could not be checked")
            break
        if not out:
            break
        ppid, _, args = out.partition(" ")
        argv0 = args.strip().split(" -")[0]
        if _CLAUDE_ARGV_RE.search(argv0):
            reasons.append(f"started by a Claude Code process (pid {pid})")
            break
        try:
            pid = int(ppid)
        except ValueError:
            break
    return reasons


class TerminalPresence:
    """Proof of a person at a terminal: no AI/automation context, a controlling
    terminal, and the confirmation code typed there. Over SSH or locally."""

    def verify(self, summary: list, code: str) -> dict:
        reasons = automation_context()
        if reasons:
            raise FactoryError("approvals are human-only: run this command yourself in a terminal (local or "
                               "SSH), not through Claude Code or an agent (" + "; ".join(reasons) + ")")
        if not (os.isatty(0) and os.isatty(1)):
            raise FactoryError("approvals need an interactive terminal (local or SSH); nothing was approved")
        import sys
        sys.stdout.write("\n".join(summary) + f"\n\nType the confirmation code {code} to approve as {os_user()}: ")
        sys.stdout.flush()
        answer = sys.stdin.readline().strip()
        ttyname = os.ttyname(0)
        if answer != code:
            raise FactoryError("the confirmation code did not match; nothing was approved")
        return {"channel": "ssh" if os.environ.get("SSH_CONNECTION") else "terminal", "tty": ttyname,
                "pid": os.getpid(), "confirmed_code": code, "at": now_iso()}


# Replaced only by in-process tests; there is no flag or variable that skips it.
PRESENCE = TerminalPresence()


class LocalApprovalAuthority:
    """Local rules: the run owner's OS account, not automation, not from inside
    an agent or Claude Code process, on the approvers list (if configured), and
    confirmed by a person at a terminal for the exact subject digest."""

    def __init__(self, factory: Factory):
        self.factory = factory

    def authorize(self, run_id: str, gate: str, actor: Actor, subject_sha: str | None = None,
                  summary: list | None = None) -> dict:
        if actor.kind != "human":
            raise FactoryError(f"gate approvals must come from a human, not {actor.kind}")
        if not actor.id.strip() or _AUTOMATION_RE.search(actor.id):
            raise FactoryError(f"{actor.id!r} is not a valid human approver name")
        if os.environ.get(AGENT_ENV):
            raise FactoryError("approvals cannot be recorded from inside an agent process")
        allowed = self.factory.approvers
        if allowed and actor.id not in allowed:
            raise FactoryError(f"{actor.id} is not on the approvers list in config/factory.toml")
        if not subject_sha:
            raise FactoryError("an approval needs the digest of what is approved")
        from . import state as st
        st.require_owner(self.factory, run_id, "approve")
        lines = [f"Run:      {run_id}", f"Approve:  {gate}", *(summary or []), f"Subject:  sha256 {subject_sha}"]
        return PRESENCE.verify(lines, confirmation_code(subject_sha))


class CloudChatOnly:
    """In a cloud session approvals come only from a prompt the developer
    types (cloud.act_on_prompt via the UserPromptSubmit hook)."""

    def authorize(self, *args, **kwargs):
        raise FactoryError("in a cloud session, decisions and publishing are confirmed only by the developer's own "
                           "reply in chat (ask with `factory cloud ask KEY OPTION`); commands run by Claude cannot "
                           "approve")


def authority(factory: Factory):
    explicit = getattr(factory, "approval_authority", None)
    if explicit:
        return explicit
    if getattr(factory, "cloud_mode", False):
        return CloudChatOnly()
    return LocalApprovalAuthority(factory)


def _sha(parts) -> str:
    h = hashlib.sha256()
    for p in parts:
        h.update(p if isinstance(p, bytes) else str(p).encode())
        h.update(b"\0")
    return h.hexdigest()


def subject(factory: Factory, state: dict, gate: str) -> dict:
    """Digest of what a gate approval covers. Contains no paths or content."""
    rd = factory.run_dir(state["run_id"])
    if gate == "repo_selection":
        return {"kind": "repository_selection", "repositories": list(state["repository_order"]),
                "sha256": _sha([state["scope"], *state["repository_order"]])}
    if gate == "plan":
        files = ["analyst/plan.md", "analyst/requirements.md"]
        missing = [f for f in files if not (rd / f).is_file()]
        if missing:
            raise FactoryError(f"cannot approve the plan: missing {', '.join(missing)}")
        return {"kind": "plan", "files": files,
                "sha256": _sha([(rd / f).read_bytes() for f in files] + state["repository_order"])}
    if gate == "ship":
        from . import workspace  # local import: workspace depends on state
        prepared = rd / "ship" / "prepared.json"
        if not prepared.exists():
            raise FactoryError("prepare the ship step (`ship prepare`) before approving it")
        current = workspace.changes(factory, state["run_id"], "base", "current")
        trees = {n: d["to"] for n, d in current["repositories"].items()}
        return {"kind": "ship_revision", "trees": trees,
                "sha256": _sha([prepared.read_bytes(), json.dumps(trees, sort_keys=True)])}
    raise FactoryError(f"unknown gate {gate}")


def verify(factory: Factory, state: dict, gate: str) -> None:
    """Refuse to proceed if what was approved has changed since."""
    record = state["gates"][gate]
    if not record.get("approved"):
        raise FactoryError(f"the {gate} gate has not been approved")
    approved = (record.get("subject") or {}).get("sha256")
    if not approved:
        raise FactoryError(f"the {gate} approval has no recorded subject; approve it again")
    if subject(factory, state, gate)["sha256"] != approved:
        raise FactoryError(f"the {gate} subject changed after it was approved; it must be approved again")


def decision_subject(run_id: str, decision: dict) -> dict:
    """Digest of exactly what a decision asks (id, kind, details as opened)."""
    body = json.dumps({"run": run_id, "id": decision["id"], "kind": decision["kind"],
                       "details": decision.get("details", {}), "opened_at": decision.get("opened_at")},
                      sort_keys=True, ensure_ascii=False)
    return {"kind": "decision", "id": decision["id"], "sha256": hashlib.sha256(body.encode()).hexdigest()}


def approved_trees(factory: Factory, run_id: str) -> dict:
    state = read_json(factory.run_dir(run_id) / "state.json")
    return (state["gates"]["ship"].get("subject") or {}).get("trees", {})
