"""Local adapters for the execution ports (ports.py).

They wrap the existing Phase B/C modules; nothing here changes workflow
rules. A cloud runner provides its own adapters with the same methods.
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

from . import approvals, checks, events, guardcheck, osbox, state as st, workspace
from .common import Factory, FactoryError, write_json_atomic
from .ports import AgentOutcome, AgentTask, Runtime
from .redact import redact
from .registry import load_registry


class LocalRunStore:
    def __init__(self, factory: Factory):
        self.factory = factory

    def load(self, run_id):
        return st.load(self.factory, run_id)

    def transaction(self, run_id):
        return st.locked(self.factory, run_id)

    def list_runs(self):
        return st.list_runs(self.factory)

    def active_run(self):
        return self.factory.active_run()


class LocalArtifactStore:
    """Run artifacts under runs/<run>/, addressed by run-relative keys."""

    def __init__(self, factory: Factory):
        self.factory = factory

    def path(self, run_id, key) -> Path:
        parts = key.split("/")
        if not key or key.startswith("/") or any(p in ("", ".", "..") for p in parts):
            raise FactoryError(f"invalid artifact key {key!r}")
        return self.factory.run_dir(run_id) / key

    def exists(self, run_id, key):
        return self.path(run_id, key).exists()

    def read_text(self, run_id, key):
        return self.path(run_id, key).read_text(encoding="utf-8")

    def write_text(self, run_id, key, text):
        p = self.path(run_id, key)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    def keys(self, run_id, prefix=""):
        root = self.factory.run_dir(run_id)
        return sorted(p.relative_to(root).as_posix() for p in root.rglob("*")
                      if p.is_file() and p.relative_to(root).as_posix().startswith(prefix))


class LocalWorkspaceProvider:
    """Developer checkouts from the registry + config; worktrees under worktrees_root."""

    def __init__(self, factory: Factory):
        self.factory = factory

    def checkout_path(self, repo):
        registry = load_registry(self.factory)
        return registry.local_path(registry.get(repo))

    def worktree_path(self, ref):
        return workspace.wt_path(self.factory, ref)

    def fetch(self, run_id, names=None):
        return workspace.fetch(self.factory, run_id, names)

    def create(self, run_id, names=None):
        return workspace.create(self.factory, run_id, names)

    def snapshot(self, run_id, label):
        return workspace.snapshot(self.factory, run_id, label)

    def audit(self, run_id, frm, to, role):
        return workspace.audit(self.factory, run_id, frm, to, role)

    def drift(self, run_id):
        return workspace.drift(self.factory, run_id)

    def run_checks(self, run_id, iteration):
        return checks.run_checks(self.factory, run_id, iteration)

    def build_env(self):
        return checks.build_env(self.factory)


class InteractiveExecutor:
    """The developer's Claude Code session runs the agent with the Agent tool
    (/factory:start). The engine returns the handoff and waits."""
    name = "interactive"
    interactive = True

    def run(self, task: AgentTask, prompt: str) -> AgentOutcome:
        return AgentOutcome("deferred", "run by the interactive Claude Code session")


# Run files hidden from QA and the reviewer at the OS level too (their Bash
# cannot read them; the guard covers the file tools). Mirrors
# policy.ISOLATED_ROLE_HIDDEN.
HIDDEN_FROM = {
    "qa": ("analyst/plan.md", "analyst/analysis.json", "analyst/archive", "implementer", "reviewer", "handoffs",
           "agents", "plan-feedback.md", "interrupted"),
    "reviewer": ("analyst/plan.md", "analyst/analysis.json", "analyst/archive", "implementer", "qa", "handoffs",
                 "agents", "plan-feedback.md", "interrupted"),
}
# The environment broker entry point (bin/factory-env, first on the agents' PATH).
ENV_BROKER = "factory-env"


class ClaudeCliExecutor:
    """Unattended runner: one `claude -p --agent factory-<role>` process per handoff.

    Never prompts and never waits:
      --permission-mode dontAsk      anything not pre-approved is denied
      --permission-prompts none      anything that would prompt is denied
      denyInsteadOfPrompting         (settings) refusals instead of questions
    Policy, not bypass:
      --setting-sources project      only the factory's project settings (guard hook,
                                     deny rules); user/local settings such as
                                     disableAllHooks cannot weaken a run
      --settings <generated>         file-tool allow rules scoped to this run, and the
                                     OS sandbox for Bash (Seatbelt on macOS): every
                                     command is allowed and confined; writes only to the
                                     run's worktrees and build caches, no credential
                                     reads, no Docker socket, network through the
                                     factory egress proxy (open except blocked hosts)
    The environment broker (`factory-env ...`, bin/ first on PATH) is the one
    command excluded from the sandbox, so it can reach Docker; the guard only
    lets the implementer and QA run it as a standalone command.
    The process carries FACTORY_AGENT_ROLE/FACTORY_RUN_ID; the guard uses them
    as the role and to log denials into the run. Its environment carries no
    secret-looking variables, and git ignores system/global configuration
    (credential helpers).
    """
    name = "claude-cli"
    interactive = False
    guard_sources = ("project",)   # the agent process loads only project settings

    def __init__(self, factory: Factory, claude_bin: str | None = None):
        cfg = factory.executor_config.get("claude_cli", {})
        self.factory = factory
        self.bin = claude_bin or cfg.get("bin", "claude")
        self.timeout_s = int(cfg.get("timeout_s", 1800))
        self.max_budget_usd = cfg.get("max_budget_usd")
        self.model = cfg.get("model")
        self.extra_tools = cfg.get("extra_tools", {})          # role -> extra allow rules (e.g. Jira MCP reads)
        sb = factory.executor_config.get("sandbox", {})
        self.extra_write = list(sb.get("extra_write", []))
        self._egress = None
        self._run_id = None

    # -- network -------------------------------------------------------------

    def egress_port(self) -> int:
        if self._egress is None:
            from .egress import EgressProxy
            self._egress = EgressProxy(self.factory.isolation.get("blocked_hosts", []),
                                       on_connect=self._log_egress).start()
        return self._egress.port

    def _log_egress(self, host: str, port: int, allowed: bool) -> None:
        if not self._run_id:
            return
        folder = self.factory.run_dir(self._run_id) / "policy"
        folder.mkdir(parents=True, exist_ok=True)
        record = {"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "host": host, "port": port,
                  "allowed": allowed}
        with open(folder / "egress.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
        if not allowed:
            denial = {"at": record["at"], "role": "agent", "tool": "network", "category": "production",
                      "reason": f"network access to {host}:{port} blocked by [isolation].blocked_hosts",
                      "decision_required": False, "repository": None, "path": None}
            with open(folder / "denials.jsonl", "a", encoding="utf-8") as fh:
                fh.write(json.dumps(denial) + "\n")

    def close(self) -> None:
        if self._egress is not None:
            self._egress.stop()
            self._egress = None

    # -- settings ------------------------------------------------------------

    def agent_settings(self, task: AgentTask, egress_port: int | None = None) -> dict:
        wt_run = str(self.factory.worktrees_root / task.run_id)
        run_dir = self.factory.run_dir(task.run_id)
        run_rel = f"runs/{task.run_id}/{task.role}"
        run_abs = str(run_dir / task.role)
        # Bash: every command is allowed because every command runs inside the
        # OS sandbox (allowUnsandboxedCommands is off). Without this, Claude
        # Code refuses sandboxed commands it cannot analyse statically (loops,
        # variables) in dontAsk mode. File tools run outside the sandbox and
        # stay path-scoped.
        # Edit(path) rules cover every file-editing tool (Write included).
        allow = ["Bash", "Read", "Grep", "Glob", f"Edit({run_rel}/**)", f"Edit(/{run_abs}/**)"]
        excluded = []
        if task.role in ("implementer", "qa"):
            allow += [f"Edit(/{wt_run}/**)"]
            excluded = [f"{ENV_BROKER}:*"]
        allow += self.role_extra_tools(task)
        writable = [wt_run] if task.role in ("implementer", "qa") else []
        hidden = [str(run_dir / h) for h in HIDDEN_FROM.get(task.role, ())]
        hidden += [str(run_dir / f"iter-{n}" / name) for n in range(self.factory.max_fix_iterations + 2)
                   for name in ("fix-request.json", "fault.json")] if task.role in HIDDEN_FROM else []
        network = {"allowLocalBinding": True}
        if egress_port:
            network.update({"httpProxyPort": egress_port, "socksProxyPort": egress_port})
        return {
            "permissions": {"defaultMode": "dontAsk", "denyInsteadOfPrompting": True,
                            "disableBypassPermissionsMode": "disable", "allow": allow,
                            "deny": ["WebFetch", "WebSearch", "Agent"]},
            "sandbox": {"enabled": True, "failIfUnavailable": True, "autoAllowBashIfSandboxed": True,
                        "allowUnsandboxedCommands": False, "excludedCommands": excluded,
                        # TLS verification needs the macOS trust service (pip, Go tools, npm);
                        # the network is open through the egress proxy anyway.
                        "enableWeakerNetworkIsolation": True,
                        # Bash never writes the factory folder (run state, approvals,
                        # settings, scripts), even though it is the working directory;
                        # the role's own run folder is written with the file tools.
                        "filesystem": {"allowWrite": writable + osbox.home_paths(osbox.CACHES) + self.extra_write,
                                       "denyWrite": [str(self.factory.root)]
                                       + osbox.home_paths(osbox.SHARED_DAEMONS),
                                       "denyRead": osbox.denied_reads(self.factory.isolation) + hidden},
                        "network": network},
            "disableAllHooks": False,
        }

    def role_extra_tools(self, task: AgentTask) -> list:
        """`[executor.claude_cli.extra_tools]` for this role. Integration (MCP)
        tools are only granted when the run reads a live source: a mock-Jira run
        gets none, so synthetic runs never touch Jira."""
        extra = list(self.extra_tools.get(task.role, []))
        if any(x.startswith("mcp__") for x in extra):
            try:
                from . import state as st
                live_source = st.load(self.factory, task.run_id).get("jira_source") == "jira"
            except FactoryError:
                live_source = False
            if not live_source:
                extra = [x for x in extra if not x.startswith("mcp__")]
        return extra

    def command(self, task: AgentTask, settings_path: str = "<settings>") -> list:
        cmd = [self.bin, "-p", "--agent", task.subagent_type, "--output-format", "json",
               "--setting-sources", "project", "--settings", settings_path,
               "--permission-mode", "dontAsk", "--permission-prompts", "none",
               "--add-dir", str(self.factory.worktrees_root / task.run_id)]
        if self.max_budget_usd:
            cmd += ["--max-budget-usd", str(self.max_budget_usd)]
        if self.model:
            cmd += ["--model", str(self.model)]
        return cmd

    def env(self, task: AgentTask) -> dict:
        # A fresh, independent Claude Code process: drop the parent session's
        # Claude Code variables (session ids, sockets) so it is not treated as
        # nested, and every secret-looking variable so agents never see one.
        env = {k: v for k, v in os.environ.items() if not (k.startswith("CLAUDE_CODE_") or k in ("CLAUDECODE",))}
        env = osbox.safe_env(env, keep=osbox.AGENT_AUTH_ENV)
        env.update({k: str(v) for k, v in self.factory.executor_config.get("env", {}).items()})
        env["PATH"] = f"{self.factory.root / 'bin'}{os.pathsep}{env.get('PATH', '')}"   # factory-env first
        osbox.no_shared_daemons(env, self.factory.worktrees_root / task.run_id / ".gradle-daemon")
        if self._egress is not None:     # the sandbox sends all traffic to the egress proxy
            osbox.jvm_proxy_env(env, self._egress.port)
        env.update({approvals.AGENT_ENV: task.role, "FACTORY_RUN_ID": task.run_id,
                    # git ignores system/global config (credential helpers) and never prompts.
                    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
                    "GCM_INTERACTIVE": "never"})
        return env

    def run(self, task: AgentTask, prompt: str) -> AgentOutcome:
        guardcheck.require(self.factory, sources=("project",))
        (self.factory.worktrees_root / task.run_id).mkdir(parents=True, exist_ok=True)
        self._run_id = task.run_id
        t0 = time.monotonic()
        fd, settings_path = tempfile.mkstemp(prefix="factory-agent-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self.agent_settings(task, self.egress_port()), fh)
            proc = subprocess.run(self.command(task, settings_path), input=prompt, capture_output=True, text=True,
                                  cwd=self.factory.root, env=self.env(task), timeout=self.timeout_s)
        except FileNotFoundError:
            return AgentOutcome("failed", f"{self.bin} not found")
        except subprocess.TimeoutExpired:
            return AgentOutcome("failed", f"agent timed out after {self.timeout_s}s")
        finally:
            os.unlink(settings_path)
        meta = {}
        for line in reversed(proc.stdout.strip().splitlines()):
            try:
                meta = json.loads(line)
                break
            except json.JSONDecodeError:
                continue
        keep = {k: meta.get(k) for k in ("subtype", "is_error", "num_turns", "duration_ms", "total_cost_usd",
                                         "session_id") if k in meta}
        summary = redact(str(meta.get("result", "")))[:2000]
        stem = Path(task.handoff_key).stem
        write_json_atomic(self.factory.run_dir(task.run_id) / "agents" / f"{stem}.result.json",
                          {**keep, "exit_code": proc.returncode, "summary": summary,
                           "stderr_tail": redact(proc.stderr)[-500:]})
        usage = {"duration_s": round(time.monotonic() - t0, 1), "turns": keep.get("num_turns"),
                 "cost_usd": keep.get("total_cost_usd")}
        if proc.returncode != 0 or keep.get("is_error"):
            return AgentOutcome("failed", f"exit {proc.returncode} {keep.get('subtype') or ''}".strip(), usage)
        return AgentOutcome("completed", keep.get("subtype") or "success", usage)


EXECUTORS = {"interactive": InteractiveExecutor}


def make_executor(factory: Factory, name: str):
    if name == "interactive":
        return InteractiveExecutor()
    if name == "claude-cli":
        return ClaudeCliExecutor(factory)
    if name == "simulated":
        from .sandbox import SimulatedExecutor  # sandbox-only, synthetic repositories
        return SimulatedExecutor(factory)
    raise FactoryError(f"unknown executor {name!r} (interactive, claude-cli, simulated)")


def local_runtime(factory: Factory, executor=None) -> Runtime:
    return Runtime(store=LocalRunStore(factory), artifacts=LocalArtifactStore(factory),
                   events=events.sink(factory), workspace=LocalWorkspaceProvider(factory),
                   approvals=approvals.authority(factory), executor=executor or InteractiveExecutor())
