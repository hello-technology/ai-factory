"""Shared paths, configuration, JSON I/O and the git runner."""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
import subprocess
import tempfile
import tomllib
from pathlib import Path

from .redact import redact

# Code assets (schemas, hook policy) always come from this checkout; data
# (config, registry, runs) comes from the factory root, which tests override.
CODE_ROOT = Path(__file__).resolve().parents[2]

RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
STORY_KEY_RE = re.compile(r"^[A-Z][A-Z0-9]{1,9}-[1-9][0-9]{0,6}$")
REPO_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


LOCAL_OVERRIDABLE = {"workspace", "approvals", "host"}
# Inside a self-hosted cloud session (FACTORY_MODE=cloud) the version-controlled
# profile config/factory.cloud.toml replaces the per-developer overlay.
CLOUD_OVERRIDABLE = {"workspace", "approvals", "host", "cloud", "executor"}
WORK_TYPES = ("regular", "hotfix")
ENV_DEFAULTS = {
    "development": {"work_types": ["regular", "hotfix"]},
    "test": {"work_types": ["regular", "hotfix"]},
    "staging": {"work_types": ["hotfix"]},
    "production": {"work_types": ["hotfix"]},
}


class FactoryError(Exception):
    """Expected, user-facing failure."""


def now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


def read_json(path: Path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        raise FactoryError(f"missing file: {path}")
    except json.JSONDecodeError as exc:
        raise FactoryError(f"invalid JSON in {path}: {exc}")


def write_json_atomic(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def expand_path(value: str, what: str) -> Path:
    if not isinstance(value, str) or not value:
        raise FactoryError(f"{what} must be a non-empty string")
    if value == "~" or value.startswith("~/"):
        value = os.environ["HOME"] + value[1:]
    if not os.path.isabs(value):
        raise FactoryError(f"{what} must be absolute or start with ~/")
    return Path(os.path.normpath(value))


def is_within(path: Path, root: Path) -> bool:
    path, root = Path(os.path.realpath(path)), Path(os.path.realpath(root))
    return path == root or root in path.parents


class Factory:
    """Locations of factory data. The root is the factory checkout unless FACTORY_ROOT is set."""

    def __init__(self, root: str | os.PathLike | None = None):
        self.root = Path(os.path.realpath(root or os.environ.get("FACTORY_ROOT") or CODE_ROOT))
        cfg_path = self.root / "config" / "factory.toml"
        try:
            with open(cfg_path, "rb") as fh:
                cfg = tomllib.load(fh)
        except FileNotFoundError:
            raise FactoryError(f"missing {cfg_path}")
        except tomllib.TOMLDecodeError as exc:
            raise FactoryError(f"invalid {cfg_path}: {exc}")
        # Per-developer overlay (gitignored): this account's folders and approval
        # service port/origin. Only these tables may be overridden; policy
        # (workflow, environments, isolation, executor) stays shared.
        cloud_mode = os.environ.get("FACTORY_MODE", "") == "cloud"
        local = self.root / "config" / ("factory.cloud.toml" if cloud_mode else "factory.local.toml")
        allowed_tables = CLOUD_OVERRIDABLE if cloud_mode else LOCAL_OVERRIDABLE
        if cloud_mode and not local.is_file():
            raise FactoryError(f"FACTORY_MODE=cloud needs {local}")
        if local.is_file():
            try:
                with open(local, "rb") as fh:
                    over = tomllib.load(fh)
            except tomllib.TOMLDecodeError as exc:
                raise FactoryError(f"invalid {local}: {exc}")
            bad = set(over) - allowed_tables
            if bad:
                raise FactoryError(f"{local} may only set {sorted(allowed_tables)}, not {sorted(bad)}")
            for table, values in over.items():
                if isinstance(values, dict) and isinstance(cfg.get(table), dict):
                    cfg[table].update(values)
                else:
                    cfg[table] = values
        self.cloud_mode = cloud_mode
        self.cloud_config = dict(cfg.get("cloud", {}))
        ws = cfg.get("workspace", {})
        self.worktrees_root = expand_path(ws.get("worktrees_root", ""), "workspace.worktrees_root")
        self.repos_root = expand_path(ws.get("repos_root", ""), "workspace.repos_root")
        runs = ws.get("runs_dir")
        self._runs_dir = expand_path(runs, "workspace.runs_dir") if runs else None
        self.max_fix_iterations = int(cfg.get("workflow", {}).get("max_fix_iterations", 2))
        sbx_reg = ws.get("sandbox_registry")
        self._sandbox_registry = expand_path(sbx_reg, "workspace.sandbox_registry") if sbx_reg else None
        sandbox = ws.get("sandbox_root")
        self.sandbox_root = expand_path(sandbox, "workspace.sandbox_root") if sandbox else None
        approvals = cfg.get("approvals", {})
        self.approvers = [str(a) for a in approvals.get("approvers", [])]
        # Executor-specific settings (local executor today): build environment
        # overrides and the programmatic agent runner.
        self.executor_config = cfg.get("executor", {})
        # OS isolation and egress: blocked_hosts, hide_build_credentials (osbox.py, egress.py).
        self.isolation = cfg.get("isolation", {})
        # Shared execution host: concurrency slots (slots.py) and the plan gate.
        host = cfg.get("host", {})
        self.cfg_host = dict(host)
        self.max_concurrent_runs = int(host.get("max_concurrent_runs", 2))
        if self.max_concurrent_runs < 1:
            raise FactoryError("[host].max_concurrent_runs must be at least 1")
        slots = host.get("slots_dir")
        self.slots_dir = expand_path(slots, "host.slots_dir") if slots else self.runs_dir / ".slots"
        self.slot_poll_s = float(host.get("slot_poll_s", 5))
        self.plan_approval = str(cfg.get("workflow", {}).get("plan_approval", "human"))
        if self.plan_approval not in ("human", "auto"):
            raise FactoryError('[workflow].plan_approval must be "human" or "auto"')
        if is_within(self.worktrees_root, self.root):
            raise FactoryError("worktrees_root must not be inside the factory folder")
        # Target environments: which work types each accepts and who may approve
        # its plan and publishing (in addition to the run owner). Stricter for
        # staging and production by default: hotfixes only.
        envs = cfg.get("environments", {})
        self.environment_policy = {}
        for env, default in ENV_DEFAULTS.items():
            conf = {**default, **(envs.get(env) or {})}
            types = conf.get("work_types", [])
            if not isinstance(types, list) or not set(types) <= set(WORK_TYPES):
                raise FactoryError(f"[environments.{env}].work_types must be a subset of {list(WORK_TYPES)}")
            self.environment_policy[env] = {"work_types": list(types),
                                            "approvers": list(conf.get("approvers", []))}
        unknown = set(envs) - set(ENV_DEFAULTS)
        if unknown:
            raise FactoryError(f"[environments] unknown environment(s): {', '.join(sorted(unknown))}")

    @property
    def registry_path(self) -> Path:
        return self.root / "registry" / "repositories.toml"

    @property
    def sandbox_registry_path(self) -> Path:
        """Local, gitignored registry of synthetic sandbox repositories."""
        return getattr(self, "_sandbox_registry", None) or self.root / "registry" / "sandbox.toml"

    @property
    def runs_dir(self) -> Path:
        # Default: <factory>/runs. The cloud profile keeps runs on the
        # developer's state volume because the factory code is read-only there.
        return getattr(self, "_runs_dir", None) or self.root / "runs"

    @property
    def active_marker(self) -> Path:
        """runs/.active; in a cloud session runs/.active.d/<session>: each
        conversation has its own default run, so a developer's second chat
        (sharing the state volume) never redirects or blocks the first."""
        key = cloud_session_key()
        return self.runs_dir / ".active.d" / key if key else self.runs_dir / ".active"

    def run_dir(self, run_id: str) -> Path:
        if not RUN_ID_RE.match(run_id) or ".." in run_id:
            raise FactoryError(f"invalid run id: {run_id!r}")
        return self.runs_dir / run_id

    def active_run(self):
        """The developer's default run for CLI commands (runs/.active). It is
        only a convenience pointer: it never decides an agent's scope."""
        marker = self.active_marker
        if not marker.exists() and marker.parent.name == ".active.d":
            marker = self.runs_dir / ".active"     # a conversation from before per-conversation pointers
        if not marker.exists():
            return None
        value = marker.read_text(encoding="utf-8").strip()
        return value or None

    def current_run(self):
        """The run this process works for: FACTORY_RUN_ID (set by the controller
        for every agent process and the controller itself), else the default run."""
        value = os.environ.get("FACTORY_RUN_ID", "").strip()
        if value:
            self.run_dir(value)  # validates the id
            return value
        return self.active_run()


_SESSION_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{1,100}$")


def cloud_session_key():
    """The cloud session id (claim ccr:session_id of the session token) in a
    cloud session, else None. It only selects the conversation's default-run
    pointer, never an identity or a permission (those verify the token), and
    it stays the same when a released session resumes in a new container.
    Keep in step with .claude/hooks/guard.py (_session_key)."""
    if os.environ.get("FACTORY_MODE") != "cloud":
        return None
    return session_key_from_token(os.environ.get("CLAUDE_CODE_SESSION_ACCESS_TOKEN", ""))


def session_key_from_token(token: str):
    import base64
    parts = token.removeprefix("sk-ant-cc-").split(".")
    if len(parts) != 3:
        return None
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, UnicodeDecodeError):
        return None
    sid = str(claims.get("ccr:session_id", "")) if isinstance(claims, dict) else ""
    return sid if _SESSION_KEY_RE.match(sid) else None


def os_user() -> str:
    """The OS account running this process (the identity of every actor).
    In a self-hosted cloud session every session shares the runner's OS
    account, so the actor is the session creator, verified from the
    Anthropic-signed session token and mapped by the developer policy."""
    if os.environ.get("FACTORY_MODE", "") == "cloud":
        from . import cloud
        return cloud.developer(Factory())[1]["handle"]
    import pwd
    return pwd.getpwuid(os.getuid()).pw_name


def owner_label(user: str) -> str:
    """OS user name as it appears in run ids, branches and compose projects."""
    label = re.sub(r"[^a-z0-9]", "", user.lower())[:16]
    return label or f"u{os.getuid()}"


GIT_ENV = {
    "GIT_TERMINAL_PROMPT": "0",            # never wait for credentials
    "GIT_SSH_COMMAND": "ssh -o BatchMode=yes -o ConnectTimeout=20",
    "LC_ALL": "C",
}


def git(args, cwd, *, check=True, timeout=120, env=None, hooks=False) -> subprocess.CompletedProcess:
    """Run git without repository hooks (unless hooks=True) and without prompts.

    Error messages are redacted; stdout is returned to the caller and must not
    be printed when it can contain remote URLs.
    """
    cmd = ["git"]
    if not hooks:
        cmd += ["-c", "core.hooksPath=/dev/null"]
    cmd += list(args)
    full_env = os.environ.copy()
    full_env.update(GIT_ENV)
    if env:
        full_env.update(env)
    try:
        proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=full_env)
    except subprocess.TimeoutExpired:
        raise FactoryError(f"git {args[0]} timed out after {timeout}s in {cwd}")
    except FileNotFoundError:
        raise FactoryError("git is not installed")
    if check and proc.returncode != 0:
        detail = redact(proc.stderr.strip())[-600:]
        raise FactoryError(f"git {args[0]} failed in {cwd}: {detail}")
    return proc
