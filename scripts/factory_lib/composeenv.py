"""Environment broker: isolated Docker Compose test environments for a run.

Agents never touch Docker directly (the daemon socket is outside their OS
sandbox). They run `factory-env up|ps|logs|down <repo>` (bin/factory-env),
which Claude Code executes outside the sandbox, and the controller does the
same for checks that need services. The broker:

1. resolves the repository's compose file inside the run's worktree
   (registry `compose_file`, or `--file`);
2. renders it with `docker compose config` under the OS sandbox (credential
   reads denied, no secret environment variables), so env_file or variable
   tricks cannot pull credentials into the configuration;
3. validates the rendered configuration (validate()): no privileged or
   host-namespace containers, no extra capabilities or devices, bind mounts
   and build contexts only inside the worktree, no Docker socket, no external
   networks, volumes or containers, no SSH-agent forwarding, no plugin
   providers;
4. normalizes it: published ports bound to 127.0.0.1, fixed container names
   removed, labels `factory.run` / `factory.repo` added;
5. runs exactly that file as compose project `factory-<run>-<repo>`, so
   developer containers and other runs are never addressed.

Environments are torn down (`down -v`) when the run stops (engine.drive) and
by `bin/factory env down RUN`. Refusals are logged as policy denials.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path

from . import osbox, workspace
from .common import Factory, FactoryError, is_within, now_iso, read_json, write_json_atomic
from .redact import redact

COMPOSE_CANDIDATES = (
    "/Applications/Docker.app/Contents/Resources/cli-plugins/docker-compose",
    "/usr/local/lib/docker/cli-plugins/docker-compose",
    "/opt/homebrew/lib/docker/cli-plugins/docker-compose",
    "/usr/libexec/docker/cli-plugins/docker-compose",
    "/usr/lib/docker/cli-plugins/docker-compose",
)
NAMESPACE_KEYS = ("pid", "ipc", "uts", "userns_mode", "cgroup")
FORBIDDEN_SERVICE_KEYS = {
    "privileged": "privileged containers control the host",
    "cap_add": "extra Linux capabilities are not allowed",
    "devices": "host devices are not allowed",
    "device_cgroup_rules": "host devices are not allowed",
    "cgroup_parent": "custom cgroup parents are not allowed",
    "external_links": "links to containers outside the project are not allowed",
    "provider": "provider services run plugins on the host",
    "gpus": "GPU access is not allowed",
}


def project_name(run_id: str, repo: str) -> str:
    return re.sub(r"[^a-z0-9_-]", "-", f"factory-{run_id}-{repo}".lower())


def compose_bin(factory: Factory) -> str:
    configured = factory.isolation.get("compose_bin")
    for cand in ([configured] if configured else []) + [shutil.which("docker-compose") or ""] + list(COMPOSE_CANDIDATES):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    raise FactoryError("Docker Compose not found; set [isolation].compose_bin in config/factory.toml")


# --------------------------------------------------------------------------
# Validation (pure)
# --------------------------------------------------------------------------

def _inside(path: str, roots) -> bool:
    real = Path(os.path.realpath(path))
    return any(is_within(real, Path(os.path.realpath(r))) for r in roots)


def _local_context(value: str) -> bool:
    return bool(value) and "://" not in value and not value.startswith(("git@", "github.com/"))


def validate(config: dict, roots, project: str) -> list:
    """Problems that make a rendered compose configuration unsafe to run."""
    problems = []
    prefix = project + "_"
    for name, svc in (config.get("services") or {}).items():
        where = f"service `{name}`"
        for key, why in FORBIDDEN_SERVICE_KEYS.items():
            if svc.get(key):
                problems.append(f"{where}: `{key}` — {why}")
        for opt in svc.get("security_opt") or []:
            if "unconfined" in str(opt) or "disable" in str(opt):
                problems.append(f"{where}: security_opt `{opt}` disables container confinement")
        for key in NAMESPACE_KEYS:
            value = str(svc.get(key) or "")
            if value == "host" or value.startswith("container:"):
                problems.append(f"{where}: `{key}: {value}` shares a namespace with the host or another container")
        mode = str(svc.get("network_mode") or "")
        if mode == "host" or mode.startswith("container:"):
            problems.append(f"{where}: `network_mode: {mode}` leaves the project's network")
        for vf in svc.get("volumes_from") or []:
            if str(vf).startswith("container:"):
                problems.append(f"{where}: volumes_from `{vf}` reaches a container outside the project")
        for vol in svc.get("volumes") or []:
            if not isinstance(vol, dict):
                problems.append(f"{where}: unrecognized volume entry")
                continue
            vtype, src = vol.get("type"), str(vol.get("source") or "")
            if vtype == "bind":
                if not src or not _inside(src, roots):
                    problems.append(f"{where}: bind mount `{src or '(none)'}` is outside the run's worktree")
            elif vtype not in ("volume", "tmpfs", "image"):
                problems.append(f"{where}: volume type `{vtype}` is not allowed")
        build = svc.get("build")
        if isinstance(build, dict):
            ctx = str(build.get("context") or "")
            if _local_context(ctx) and not _inside(ctx, roots):
                problems.append(f"{where}: build context `{ctx}` is outside the run's worktree")
            for label, extra in (build.get("additional_contexts") or {}).items():
                extra = str(extra)
                if _local_context(extra) and not extra.startswith(("docker-image://", "service:", "target:")) \
                        and not _inside(extra, roots):
                    problems.append(f"{where}: additional build context `{label}` is outside the run's worktree")
            if build.get("ssh"):
                problems.append(f"{where}: build `ssh` would forward the developer's SSH agent")
            if str(build.get("network") or "") == "host":
                problems.append(f"{where}: build `network: host` is not allowed")
            if build.get("privileged") or any("insecure" in str(e) or "network.host" in str(e)
                                              for e in build.get("entitlements") or []):
                problems.append(f"{where}: privileged build entitlements are not allowed")
        for ef in svc.get("env_file") or []:
            path = ef.get("path") if isinstance(ef, dict) else ef
            if path and not _inside(str(path), roots):
                problems.append(f"{where}: env_file `{path}` is outside the run's worktree")
    for kind in ("volumes", "networks"):
        for key, spec in (config.get(kind) or {}).items():
            spec = spec or {}
            if spec.get("external"):
                problems.append(f"{kind[:-1]} `{key}` is external: only this run's own {kind} may be used")
            name = str(spec.get("name") or "")
            if name and not name.startswith(prefix):
                problems.append(f"{kind[:-1]} `{key}` is named `{name}`, outside project `{project}`")
            if kind == "networks" and str(spec.get("driver") or "") in ("host", "none"):
                problems.append(f"network `{key}` uses the `{spec.get('driver')}` driver")
            device = str((spec.get("driver_opts") or {}).get("device") or "")
            if device and not _inside(device, roots):
                problems.append(f"volume `{key}` binds host path `{device}` outside the run's worktree")
    for kind in ("secrets", "configs"):
        for key, spec in (config.get(kind) or {}).items():
            spec = spec or {}
            if spec.get("external"):
                problems.append(f"{kind[:-1]} `{key}` is external")
            if spec.get("file") and not _inside(str(spec["file"]), roots):
                problems.append(f"{kind[:-1]} `{key}` reads `{spec['file']}` outside the run's worktree")
    return problems


def normalize(config: dict, run_id: str, repo: str, project: str) -> dict:
    cfg = json.loads(json.dumps(config))
    cfg["name"] = project
    for svc in (cfg.get("services") or {}).values():
        svc.pop("container_name", None)
        labels = svc.get("labels") or {}
        if isinstance(labels, list):
            labels = dict(item.split("=", 1) if "=" in item else (item, "") for item in labels)
        labels.update({"factory.run": run_id, "factory.repo": repo})
        svc["labels"] = labels
        for port in svc.get("ports") or []:
            if isinstance(port, dict) and port.get("host_ip") in (None, "", "0.0.0.0", "::"):
                port["host_ip"] = "127.0.0.1"
    return cfg


# --------------------------------------------------------------------------
# Docker operations
# --------------------------------------------------------------------------

def _paths(factory: Factory, run_id: str, repo: str):
    state = read_json(factory.run_dir(run_id) / "state.json")
    info = (state.get("repositories") or {}).get(repo)
    if not info or not info.get("worktree"):
        raise FactoryError(f"{repo} has no worktree in run {run_id}")
    wt = workspace.wt_path(factory, info["worktree"])
    if not wt.is_dir():
        raise FactoryError(f"{repo}: worktree missing")
    return state, wt, factory.run_dir(run_id) / "env" / repo


def _compose_file(factory: Factory, repo: str, wt: Path, file: str | None) -> Path:
    if not file:
        from .registry import load_registry
        file = load_registry(factory).get(repo).compose_file
    if not file:
        raise FactoryError(f"{repo} has no compose_file in the registry; pass --file <path in the repository>")
    path = (wt / file)
    if os.path.isabs(file) or not is_within(Path(os.path.realpath(path)), Path(os.path.realpath(wt))):
        raise FactoryError(f"compose file {file!r} must be a path inside the {repo} worktree")
    if not path.is_file():
        raise FactoryError(f"compose file {file} not found in the {repo} worktree")
    return path


def _deny(factory: Factory, run_id: str, repo: str, reason: str) -> None:
    """Log a refusal like a guard denial; the engine ingests it into state and events."""
    record = {"at": now_iso(), "role": os.environ.get("FACTORY_AGENT_ROLE") or "controller", "tool": "env",
              "category": "container", "reason": reason[:500], "decision_required": False,
              "repository": repo, "path": None}
    folder = factory.run_dir(run_id) / "policy"
    folder.mkdir(parents=True, exist_ok=True)
    with open(folder / "denials.jsonl", "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")


# The broker is controller code: it runs with a minimal environment, never the
# caller's (an agent's sandbox proxy settings or variables must not leak into
# Docker or its credential helper).
DOCKER_ENV_KEEP = ("PATH", "HOME", "USER", "LOGNAME", "SHELL", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE",
                   "__CF_USER_TEXT_ENCODING", "DOCKER_HOST", "DOCKER_CONTEXT")


def _docker_env(factory: Factory) -> dict:
    return {k: os.environ[k] for k in DOCKER_ENV_KEEP if k in os.environ}


def render(factory: Factory, run_id: str, repo: str, file: str | None = None) -> Path:
    state, wt, folder = _paths(factory, run_id, repo)
    source = _compose_file(factory, repo, wt, file)
    project = project_name(run_id, repo)
    with tempfile.TemporaryDirectory(prefix="factory-compose-") as tmp:
        env = {**_docker_env(factory), "DOCKER_CONFIG": tmp, "COMPOSE_PROJECT_NAME": project}
        env.pop("DOCKER_CONTEXT", None)
        argv = [compose_bin(factory), "-p", project, "-f", str(source), "--project-directory", str(wt),
                "config", "--format", "json"]
        proc = subprocess.run(osbox.wrap(argv, [tmp], home=env.get("HOME"), isolation=factory.isolation),
                              capture_output=True, text=True, env=env, cwd=wt, timeout=120)
    if proc.returncode != 0:
        msg = redact(proc.stderr.strip())[-800:]
        _deny(factory, run_id, repo, f"compose file could not be rendered: {msg}")
        raise FactoryError(f"{repo}: compose configuration invalid: {msg}")
    config = json.loads(proc.stdout)
    problems = validate(config, [wt], project)
    if problems:
        _deny(factory, run_id, repo, "compose environment refused: " + "; ".join(problems[:8]))
        raise FactoryError(f"{repo}: compose environment refused by factory policy:\n  - " + "\n  - ".join(problems))
    folder.mkdir(parents=True, exist_ok=True)
    out = folder / "compose.json"
    write_json_atomic(out, normalize(config, run_id, repo, project))
    return out


def _compose(factory: Factory, run_id: str, repo: str, args, timeout: int = 900, file: Path | None = None):
    """Run compose for this run's project. On timeout the whole process group
    (compose, credential helpers) is killed and None is returned as the code."""
    _, wt, _ = _paths(factory, run_id, repo)
    argv = [compose_bin(factory), "-p", project_name(run_id, repo)]
    if file:
        argv += ["-f", str(file), "--project-directory", str(wt)]
    proc = subprocess.Popen(argv + list(args), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL, text=True, env=_docker_env(factory), cwd=wt,
                            start_new_session=True)
    try:
        out, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        out, _ = proc.communicate()
        return None, redact((out or "").strip())
    return proc.returncode, redact((out or "").strip())


def _record(factory: Factory, run_id: str, repo: str, data: dict | None):
    folder = factory.run_dir(run_id) / "env" / repo
    path = folder / "state.json"
    if data is None:
        if path.exists():
            path.unlink()
        return
    folder.mkdir(parents=True, exist_ok=True)
    write_json_atomic(path, data)


def up(factory: Factory, run_id: str, repo: str, file: str | None = None, services=(), timeout: int = 600) -> dict:
    from .events import emit
    rendered = render(factory, run_id, repo, file)
    t0 = time.monotonic()
    pull_timeout = int(factory.isolation.get("pull_timeout_s", 300))
    code, out = _compose(factory, run_id, repo, ["pull", "--policy", "missing", "--ignore-buildable", "--quiet",
                                                 *services], timeout=pull_timeout, file=rendered)
    if code is None:
        raise FactoryError(f"{repo}: image pull did not finish within {pull_timeout}s. Check that Docker Desktop is "
                           "running and signed in (its credential helper can wait for a keychain prompt) and that "
                           f"the registry is reachable.\n{out[-1000:]}")
    if code != 0:
        raise FactoryError(f"{repo}: image pull failed:\n{out[-2000:]}")
    code, out = _compose(factory, run_id, repo, ["up", "-d", "--wait", "--wait-timeout", str(timeout),
                                                 "--remove-orphans", "--pull", "never", *services],
                         timeout=timeout + 120, file=rendered)
    ok = code == 0
    _record(factory, run_id, repo, {"project": project_name(run_id, repo), "started_at": now_iso(),
                                    "compose": str(rendered.relative_to(factory.run_dir(run_id))), "ok": ok})
    emit(factory, run_id, "env.started", {"repository": repo, "ok": ok, "duration_s": round(time.monotonic() - t0, 1)})
    if not ok:
        raise FactoryError(f"{repo}: environment did not start:\n{out[-2000:]}")
    return {"repository": repo, "project": project_name(run_id, repo), "ports": ports(factory, run_id, repo)}


def ports(factory: Factory, run_id: str, repo: str) -> list:
    code, out = _compose(factory, run_id, repo, ["ps", "--format", "json"], timeout=60)
    if code != 0:
        return []
    rows = []
    for line in out.splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        for item in (item if isinstance(item, list) else [item]):
            for p in item.get("Publishers") or []:
                if p.get("PublishedPort"):
                    rows.append({"service": item.get("Service"), "host": p.get("URL") or "127.0.0.1",
                                 "port": p.get("PublishedPort"), "target": p.get("TargetPort")})
    return rows


def ps(factory: Factory, run_id: str, repo: str) -> str:
    return _compose(factory, run_id, repo, ["ps", "--all"], timeout=60)[1]


def logs(factory: Factory, run_id: str, repo: str, service: str | None = None, tail: int = 200) -> str:
    return _compose(factory, run_id, repo, ["logs", "--no-color", "--tail", str(int(tail))]
                    + ([service] if service else []), timeout=120)[1]


def down(factory: Factory, run_id: str, repo: str) -> str:
    from .events import emit
    code, out = _compose(factory, run_id, repo, ["down", "-v", "--remove-orphans", "--timeout", "10"], timeout=300)
    _record(factory, run_id, repo, None)
    emit(factory, run_id, "env.stopped", {"repository": repo, "ok": code == 0})
    return out


def running(factory: Factory, run_id: str) -> list:
    folder = factory.run_dir(run_id) / "env"
    return sorted(p.parent.name for p in folder.glob("*/state.json")) if folder.is_dir() else []


def teardown(factory: Factory, run_id: str) -> list:
    """Stop every environment the run started. Never raises."""
    stopped = []
    for repo in running(factory, run_id):
        try:
            down(factory, run_id, repo)
            stopped.append(repo)
        except Exception:
            pass
    return stopped
