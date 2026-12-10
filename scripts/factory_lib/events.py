"""Structured execution events (factory.event/v1).

Every event: schema, id, seq (per run, gapless), run_id, ts, type, stage,
iteration, actor, data. Data is sanitized: strings are redacted and truncated,
and nothing here ever carries prompts, source code or credentials; callers
pass identifiers, counts, digests and outcomes only.

Types:
  run.created  run.halted  run.resumed  run.completed
  stage.transitioned  repositories.selected  scenarios.frozen
  workspace.fetched  workspace.fetch_failed  workspace.created
  agent.started  agent.completed  agent.failed
  audit.completed  checks.completed  findings.gated
  approval.recorded  ship.prepared  ship.recorded
"""
from __future__ import annotations

import fcntl
import json
import uuid

from .common import Factory, FactoryError, now_iso
from .ports import CONTROLLER, EVENT_SCHEMA, Actor
from .redact import redact

EVENT_TYPES = {
    "run.created", "run.halted", "run.resumed", "run.completed", "stage.transitioned",
    "run.blocked", "run.failed", "run.published", "decision.required", "decision.resolved", "policy.denied",
    "controller.started", "controller.stopped", "env.started", "env.stopped",
    "repositories.selected", "scenarios.frozen", "workspace.fetched", "workspace.fetch_failed",
    "workspace.created", "agent.started", "agent.completed", "agent.failed", "audit.completed",
    "checks.completed", "findings.gated", "approval.recorded", "ship.prepared", "ship.recorded", "ship.pr_failed", "ship.worktree_reattached", "ship.commit_redone", "ship.push_adopted", "workspace.worktree_reattached", "ship.push_access_needed", "workspace.attached", "cloud.prompt_decision", "repositories.chosen",
    "slot.waiting", "slot.acquired", "run.interrupted", "run.recovered", "run.recovery_refused",
    "fault.injected",
}
MAX_STR = 300
MAX_ITEMS = 50


def sanitize(value, depth=0):
    if depth > 4:
        return "…"
    if isinstance(value, str):
        value = redact(value)
        return value if len(value) <= MAX_STR else value[:MAX_STR - 1] + "…"
    if isinstance(value, dict):
        return {str(k): sanitize(v, depth + 1) for k, v in list(value.items())[:MAX_ITEMS]}
    if isinstance(value, (list, tuple)):
        return [sanitize(v, depth + 1) for v in list(value)[:MAX_ITEMS]]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return sanitize(str(value), depth + 1)


class LocalEventSink:
    """Append-only JSONL at runs/<run>/events.jsonl, serialized with a file lock."""

    def __init__(self, factory: Factory):
        self.factory = factory

    def _path(self, run_id):
        return self.factory.run_dir(run_id) / "events.jsonl"

    def emit(self, run_id, type, data=None, *, actor: Actor = CONTROLLER, stage=None, iteration=None) -> dict:
        if type not in EVENT_TYPES:
            raise FactoryError(f"unknown event type {type!r}")
        path = self._path(run_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a+", encoding="utf-8") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            try:
                fh.seek(0)
                seq = sum(1 for line in fh if line.strip()) + 1
                event = {"schema": EVENT_SCHEMA, "id": uuid.uuid4().hex, "seq": seq, "run_id": run_id,
                         "ts": now_iso(), "type": type, "stage": stage, "iteration": iteration,
                         "actor": actor.as_dict(), "data": sanitize(data or {})}
                fh.seek(0, 2)
                fh.write(json.dumps(event, ensure_ascii=False) + "\n")
                fh.flush()
            finally:
                fcntl.flock(fh, fcntl.LOCK_UN)
        return event

    def read(self, run_id) -> list:
        path = self._path(run_id)
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def sink(factory: Factory):
    return getattr(factory, "event_sink", None) or LocalEventSink(factory)


def emit(factory: Factory, run_id: str, type: str, data=None, *, actor: Actor = CONTROLLER,
         state: dict | None = None) -> dict:
    stage = state.get("status") if state else None
    iteration = state.get("iteration") if state else None
    return sink(factory).emit(run_id, type, data, actor=actor, stage=stage, iteration=iteration)
