"""Execution ports: the contract between the workflow controller and the
infrastructure that executes it.

The controller (engine.py, state.py, findings.py, report.py) decides stages,
dependencies, retries, gates and approvals. Everything that depends on where
the work runs goes through these ports:

  AgentExecutor      runs one agent handoff (interactive session, CLI, cloud)
  WorkspaceProvider  resolves repositories and worktrees; fetch, create, snapshot, audit
  RunStore           persists run state with exclusive transactions
  ArtifactStore      stores run artifacts under run-relative keys
  EventSink          appends structured execution events
  ApprovalAuthority  decides whether an actor may record a human gate approval

Local adapters live in local.py. A cloud runner implements the same ports.
Persisted data (state, artifacts, events) never contains executor-specific
absolute paths: repositories are names, worktrees are `<run-id>/<repo>`
references, artifacts are run-relative keys.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, ContextManager, Protocol, runtime_checkable

RUN_SPEC_VERSION = "factory.run/v1"
EVENT_SCHEMA = "factory.event/v1"


@dataclass(frozen=True)
class Actor:
    """Who caused something: a human, the controller, an agent or an executor."""
    kind: str          # "human" | "controller" | "agent" | "executor"
    id: str
    via: str = "cli"   # how the actor reached the controller (cli, interactive, runner, ...)

    def as_dict(self) -> dict:
        return {"kind": self.kind, "id": self.id, "via": self.via}


CONTROLLER = Actor("controller", "factory-engine", "local")


@dataclass(frozen=True)
class AgentTask:
    """One agent handoff, in executor-neutral terms."""
    run_id: str
    role: str                 # analyst | implementer | qa | reviewer
    mode: str
    iteration: int
    subagent_type: str        # Claude Code agent name, e.g. factory-qa
    attempt: int
    handoff_key: str          # run-relative key of the handoff record
    expects: tuple = ()       # run-relative keys the agent must write


@dataclass
class AgentOutcome:
    status: str               # "completed" | "failed" | "deferred" (an outer session runs it)
    detail: str = ""          # short, redacted; never prompts or code
    usage: dict = field(default_factory=dict)   # duration_s, turns, cost_usd


@runtime_checkable
class AgentExecutor(Protocol):
    name: str
    interactive: bool

    def run(self, task: AgentTask, prompt: str) -> AgentOutcome: ...


@runtime_checkable
class WorkspaceProvider(Protocol):
    def checkout_path(self, repo: str) -> Path: ...
    def worktree_path(self, ref: str) -> Path: ...
    def fetch(self, run_id: str, names=None) -> dict: ...
    def create(self, run_id: str, names=None) -> dict: ...
    def snapshot(self, run_id: str, label: str) -> dict: ...
    def audit(self, run_id: str, frm: str, to: str, role: str) -> dict: ...
    def drift(self, run_id: str) -> dict: ...
    def run_checks(self, run_id: str, iteration: int) -> dict: ...
    def build_env(self) -> dict: ...


@runtime_checkable
class RunStore(Protocol):
    def load(self, run_id: str) -> dict: ...
    def transaction(self, run_id: str) -> ContextManager[dict]: ...
    def list_runs(self) -> list: ...
    def active_run(self) -> str | None: ...


@runtime_checkable
class ArtifactStore(Protocol):
    def path(self, run_id: str, key: str) -> Path: ...
    def exists(self, run_id: str, key: str) -> bool: ...
    def read_text(self, run_id: str, key: str) -> str: ...
    def write_text(self, run_id: str, key: str, text: str) -> None: ...
    def keys(self, run_id: str, prefix: str = "") -> list: ...


@runtime_checkable
class EventSink(Protocol):
    def emit(self, run_id: str, type: str, data: dict | None = None, *, actor: Actor = CONTROLLER,
             stage: str | None = None, iteration: int | None = None) -> dict: ...
    def read(self, run_id: str) -> list: ...


@runtime_checkable
class ApprovalAuthority(Protocol):
    def authorize(self, run_id: str, gate: str, actor: Actor, subject_sha: str | None = None,
                  summary: list | None = None) -> dict:
        """Accept or refuse a human approval of the subject digest; returns presence evidence."""


@dataclass
class Runtime:
    """The ports one controller instance runs with."""
    store: RunStore
    artifacts: ArtifactStore
    events: EventSink
    workspace: WorkspaceProvider
    approvals: ApprovalAuthority
    executor: AgentExecutor
    on_action: Callable[[dict], None] | None = None   # optional observer (tests, UIs)
