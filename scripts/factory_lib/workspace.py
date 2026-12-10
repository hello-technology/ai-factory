"""Git workspace management for factory runs.

The only path by which the factory fetches remotes or creates worktrees. It
never pulls into, checks out, resets or otherwise modifies a developer's
checkout: every operation on a developer repository is bracketed by a
fingerprint of its HEAD, branch, working-tree status and stash list, and fails
loudly if any of them changed.

What it does write in a developer repository's .git directory:
- the single remote-tracking ref refs/remotes/origin/<base> (fetch);
- worktree metadata and the run branch factory/<run-id> (worktree add);
- objects (fetch, snapshots).
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import os
import shlex
import tempfile
from pathlib import Path

from . import events, pathpolicy
from .common import LABEL_RE, Factory, FactoryError, git, is_within, now_iso, read_json, write_json_atomic
from .redact import redact
from .registry import Registry, load_registry, normalize_remote
from .state import locked, load

FETCH_TIMEOUT = 300


def worktree_ref(run_id: str, name: str) -> str:
    """Executor-neutral worktree reference stored in run state."""
    return f"{run_id}/{name}"


def wt_path(factory: Factory, ref: str) -> Path:
    """Resolve a worktree reference against this executor's worktrees_root."""
    parts = (ref or "").split("/")
    if len(parts) != 2 or any(p in ("", ".", "..") for p in parts) or ref.startswith("/"):
        raise FactoryError(f"invalid worktree reference {ref!r}")
    return factory.worktrees_root / ref


# ---------------------------------------------------------------- helpers

def fingerprint(repo_path: Path) -> dict:
    """Read-only fingerprint of a developer checkout (no index refresh)."""
    def out(args):
        p = git(["--no-optional-locks", *args], repo_path, check=False)
        return p.stdout if p.returncode == 0 else f"<rc={p.returncode}>"
    status = out(["status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=none"])
    return {
        "head": out(["rev-parse", "HEAD"]).strip(),
        "branch": out(["symbolic-ref", "-q", "HEAD"]).strip(),
        "status": hashlib.sha256(status.encode()).hexdigest(),
        "stash": hashlib.sha256(out(["stash", "list"]).encode()).hexdigest(),
    }


def _assert_unchanged(name: str, before: dict, after: dict, action: str) -> None:
    changed = [k for k in before if before[k] != after[k]]
    if changed:
        raise FactoryError(f"STOP: {action} changed the developer checkout of {name} ({', '.join(changed)}). "
                           "Inspect it manually; the factory made no further changes.")


def _require_git_repo(name: str, path: Path) -> None:
    if not path.is_dir():
        raise FactoryError(f"{name}: local repository not found at {path}")
    top = git(["rev-parse", "--show-toplevel"], path, check=False)
    if top.returncode != 0 or os.path.realpath(top.stdout.strip()) != os.path.realpath(path):
        raise FactoryError(f"{name}: {path} is not the top level of a git repository")


def verify_origin(registry: Registry, name: str, path: Path) -> None:
    """The checkout's origin must be the registry's authorized remote. URLs are never printed."""
    repo = registry.get(name)
    proc = git(["remote", "get-url", "origin"], path, check=False)
    if proc.returncode != 0:
        raise FactoryError(f"{name}: repository has no 'origin' remote")
    if getattr(registry.factory, "cloud_mode", False) and not repo.sandbox:
        # Cloud sessions clone through the Anthropic git proxy, whose URL is
        # not the registry's; the repository (owner/name) must still match.
        from . import cloud
        if not cloud.same_repository(proc.stdout.strip(), repo.remote):
            raise FactoryError(f"{name}: origin does not match the registry's authorized repository")
        return
    if normalize_remote(proc.stdout.strip()) != normalize_remote(repo.remote):
        raise FactoryError(f"{name}: origin does not match the registry's authorized remote")


def _authorized(factory: Factory, state: dict, names, registry: Registry) -> list:
    selected = state["repository_order"]
    if not selected:
        raise FactoryError("the run has no selected repositories")
    names = list(names) if names else selected
    for n in names:
        if n not in state["repositories"]:
            raise FactoryError(f"{n} is not selected for run {state['run_id']}")
        if not registry.get(n).ai_approved:
            raise FactoryError(f"{n}: repository AI-policy approval is not recorded in the registry; "
                               "live runs are blocked")
    if not state["gates"]["repo_selection"]["approved"]:
        raise FactoryError("repository selection has not been approved")
    return [n for n in selected if n in names]


def _fetch_base(registry: Registry, name: str, branch: str) -> tuple:
    """Fetch exactly origin/<branch> (the run's environment branch for this
    repository) for one authorized repository; return (path, sha)."""
    repo = registry.get(name)
    if branch not in repo.environments.values():
        raise FactoryError(f"{name}: {branch} is not one of its environment branches")
    path = registry.local_path(repo)
    _require_git_repo(name, path)
    verify_origin(registry, name, path)
    before = fingerprint(path)
    refspec = f"+refs/heads/{branch}:refs/remotes/origin/{branch}"
    try:
        git(["fetch", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head", "--quiet",
             "origin", refspec], path, timeout=FETCH_TIMEOUT)
    except FactoryError as exc:
        raise FactoryError(f"{name}: the remote has no usable branch {branch} ({exc})") from None
    sha = git(["rev-parse", "--verify", "--quiet", f"refs/remotes/origin/{branch}^{{commit}}"],
              path).stdout.strip()
    _assert_unchanged(name, before, fingerprint(path), "fetch")
    return path, sha


def _check_worktrees_root(factory: Factory, registry: Registry) -> None:
    root = factory.worktrees_root
    for repo in registry.repos.values():
        try:
            local = registry.local_path(repo)
        except FactoryError:
            if getattr(factory, "cloud_mode", False):
                continue    # cloud sessions hold only their attached repositories
            raise
        if is_within(root, local):
            raise FactoryError(f"worktrees_root is inside the {repo.name} checkout")


# ---------------------------------------------------------------- commands

@contextlib.contextmanager
def repo_lock(factory: Factory, name: str):
    """Serialize operations on one developer checkout (fetch, worktree add/remove,
    drift) across this developer's concurrent runs: git refuses concurrent ref
    and worktree updates, and the before/after fingerprints must not interleave."""
    folder = factory.runs_dir / ".locks"
    folder.mkdir(parents=True, exist_ok=True)
    fd = os.open(folder / f"repo-{name}.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def fetch(factory: Factory, run_id: str, names=None) -> dict:
    """Fetch the base branch of each selected repository and record its exact SHA."""
    registry = load_registry(factory)
    results, failure = {}, None
    with locked(factory, run_id) as state:
        for name in _authorized(factory, state, names, registry):
            info = state["repositories"][name]
            if info.get("worktree"):
                raise FactoryError(f"{name}: worktree already exists; use `ws drift` to check the base")
            try:
                with repo_lock(factory, name):
                    _, sha = _fetch_base(registry, name, info["base_branch"])
            except FactoryError as exc:
                # Record the failure (state is saved when the block exits), then stop.
                info.update(fetch="failed", fetch_error=redact(str(exc))[-400:], base_sha=None, fetched_at=None)
                state["history"].append({"at": now_iso(), "event": "fetch_failed", "repository": name})
                events.emit(factory, run_id, "workspace.fetch_failed", {"repository": name,
                                                                        "error": str(exc)}, state=state)
                failure = exc
                break
            info.update(base_sha=sha, fetched_at=now_iso(), fetch="ok", fetch_error=None)
            state["history"].append({"at": now_iso(), "event": "fetched", "repository": name, "base_sha": sha})
            events.emit(factory, run_id, "workspace.fetched",
                        {"repository": name, "base_branch": info["base_branch"], "base_sha": sha}, state=state)
            results[name] = {"fetch": "ok", "base_branch": info["base_branch"], "base_sha": sha}
    if failure:
        raise failure
    return results


def _adoptable(target: Path, branch: str, base_sha: str) -> bool:
    """A worktree left by an interrupted `create`: exactly our branch at our base, unmodified."""
    try:
        top = git(["rev-parse", "--show-toplevel"], target).stdout.strip()
        head = git(["rev-parse", "HEAD"], target).stdout.strip()
        ref = git(["symbolic-ref", "-q", "HEAD"], target).stdout.strip()
        dirty = git(["--no-optional-locks", "status", "--porcelain"], target).stdout.strip()
    except FactoryError:
        return False
    return (os.path.realpath(top) == os.path.realpath(target) and head == base_sha
            and ref == f"refs/heads/{branch}" and not dirty)


def create(factory: Factory, run_id: str, names=None) -> dict:
    """Create one worktree per repository on factory/<run-id>, at the recorded base SHA.

    Idempotent and crash-safe: each repository is saved to state as soon as its
    worktree exists, recorded worktrees are skipped, and a worktree left by an
    interrupted run is adopted only if it is exactly our branch at our base.
    """
    registry = load_registry(factory)
    _check_worktrees_root(factory, registry)
    order = _authorized(factory, load(factory, run_id), names, registry)
    results = {}
    for name in order:
        with locked(factory, run_id) as state:
            branch, info = state["branch"], state["repositories"][name]
            if not info.get("base_sha") or info.get("fetch") != "ok":
                raise FactoryError(f"{name}: fetch the base branch first; no freshness can be claimed")
            if info.get("worktree"):
                if not wt_path(factory, info["worktree"]).is_dir():
                    raise FactoryError(f"{name}: recorded worktree {info['worktree']} is missing")
                results[name] = {"worktree": str(wt_path(factory, info["worktree"])), "branch": branch,
                                 "base_sha": info["base_sha"], "existing": True}
                continue
            dev = registry.local_path(registry.get(name))
            _require_git_repo(name, dev)
            target = factory.worktrees_root / run_id / name
            if target.exists():
                if not _adoptable(target, branch, info["base_sha"]):
                    raise FactoryError(f"{name}: {target} exists and is not this run's clean worktree")
                event = "worktree_adopted"
            else:
                if git(["show-ref", "--verify", "--quiet", f"refs/heads/{branch}"], dev,
                       check=False).returncode == 0:
                    raise FactoryError(f"{name}: branch {branch} already exists")
                target.parent.mkdir(parents=True, exist_ok=True)
                with repo_lock(factory, name):
                    before = fingerprint(dev)
                    git(["worktree", "add", "--quiet", "--no-track", "-b", branch, str(target), info["base_sha"]],
                        dev, timeout=FETCH_TIMEOUT)
                    _assert_unchanged(name, before, fingerprint(dev), "worktree creation")
                event = "worktree_created"
            head = git(["rev-parse", "HEAD"], target).stdout.strip()
            if head != info["base_sha"]:
                raise FactoryError(f"{name}: worktree HEAD {head[:12]} does not match base {info['base_sha'][:12]}")
            ref = worktree_ref(run_id, name)
            info.update(worktree=ref, branch=branch, created_at=now_iso())
            state["history"].append({"at": now_iso(), "event": event, "repository": name,
                                     "worktree": ref, "base_sha": head})
            events.emit(factory, run_id, "workspace.created",
                        {"repository": name, "branch": branch, "base_sha": head, "worktree": ref,
                         "adopted": event == "worktree_adopted"}, state=state)
            results[name] = {"worktree": str(target), "branch": branch, "base_sha": head}
    return results


def _worktrees(factory: Factory, state: dict) -> dict:
    out = {n: wt_path(factory, i["worktree"]) for n, i in state["repositories"].items() if i.get("worktree")}
    if not out:
        raise FactoryError("the run has no worktrees")
    return out


def _tree_of_working_state(wt: Path) -> str:
    """Tree hash of the working state, including untracked files, without touching the index."""
    with tempfile.TemporaryDirectory() as td:
        env = {"GIT_INDEX_FILE": os.path.join(td, "index")}
        git(["read-tree", "HEAD"], wt, env=env)
        git(["add", "-A", "--", "."], wt, env=env, timeout=600)
        return git(["write-tree"], wt, env=env).stdout.strip()


def snapshot(factory: Factory, run_id: str, label: str) -> dict:
    """Record a stable revision (HEAD + working-tree hash) of every worktree."""
    if not LABEL_RE.match(label):
        raise FactoryError("snapshot label must be lowercase letters, digits, '.', '_' or '-'")
    state = load(factory, run_id)
    snap = {"label": label, "at": now_iso(), "repositories": {}}
    for name, wt in _worktrees(factory, state).items():
        snap["repositories"][name] = {"head": git(["rev-parse", "HEAD"], wt).stdout.strip(),
                                      "tree": _tree_of_working_state(wt)}
    path = factory.run_dir(run_id) / "snapshots" / f"{label}.json"
    if path.exists():
        raise FactoryError(f"snapshot {label!r} already exists")
    write_json_atomic(path, snap)
    return snap


def _load_snapshot(factory: Factory, run_id: str, label: str, state: dict) -> dict:
    if label == "current":
        return {"label": "current", "repositories": {
            n: {"tree": _tree_of_working_state(wt)} for n, wt in _worktrees(factory, state).items()}}
    if label == "base":
        return {"label": "base", "repositories": {
            n: {"tree": git(["rev-parse", f"{i['base_sha']}^{{tree}}"], wt_path(factory, i["worktree"])).stdout.strip()}
            for n, i in state["repositories"].items() if i.get("worktree")}}
    if not LABEL_RE.match(label):
        raise FactoryError(f"invalid snapshot label {label!r}")
    return read_json(factory.run_dir(run_id) / "snapshots" / f"{label}.json")


def changes(factory: Factory, run_id: str, frm: str, to: str = "current") -> dict:
    """Files changed between two snapshots ('base' and 'current' are built in), classified."""
    state = load(factory, run_id)
    a, b = _load_snapshot(factory, run_id, frm, state), _load_snapshot(factory, run_id, to, state)
    out = {}
    for name, wt in _worktrees(factory, state).items():
        ta, tb = a["repositories"].get(name, {}).get("tree"), b["repositories"].get(name, {}).get("tree")
        if not ta or not tb:
            raise FactoryError(f"{name} is missing from snapshot {frm if not ta else to}")
        raw = git(["diff-tree", "-r", "-z", "--no-renames", "--name-status", ta, tb], wt).stdout
        fields = [f for f in raw.split("\0") if f]
        files = [{"status": fields[i], "path": fields[i + 1], "class": pathpolicy.classify(fields[i + 1])}
                 for i in range(0, len(fields) - 1, 2)]
        out[name] = {"from": ta, "to": tb, "files": files}
    return {"from": frm, "to": to, "repositories": out}


AUDIT_ROLES = ("implementer", "qa", "frozen", "ship")


def audit(factory: Factory, run_id: str, frm: str, to: str, role: str) -> dict:
    """Check that the changes between two snapshots respect a role's write rules.

    implementer: no acceptance tests, secrets or agent config.
    qa: only acceptance tests.
    frozen: nothing may change (stable revision for review or checks).
    ship: no secrets or agent config anywhere in the run's total change.
    """
    if role not in AUDIT_ROLES:
        raise FactoryError(f"audit role must be one of {', '.join(AUDIT_ROLES)}")
    diff = changes(factory, run_id, frm, to)
    violations = []
    for name, data in diff["repositories"].items():
        for f in data["files"]:
            cls, why = f["class"], None
            if role == "frozen":
                why = "revision must not change"
            elif cls in ("secret", "agent-config"):
                why = f"{cls} files may not change"
            elif role == "qa" and cls != "acceptance-test":
                why = "QA may only change acceptance tests"
            elif role == "implementer" and cls == "acceptance-test":
                why = "acceptance tests are owned by QA"
            if why:
                violations.append({"repository": name, "path": f["path"], "status": f["status"],
                                   "class": cls, "reason": why})
    governed = [{"repository": n, "path": f["path"]} for n, d in diff["repositories"].items()
                for f in d["files"] if f["class"] == "governed"]
    return {"from": frm, "to": to, "role": role, "ok": not violations, "violations": violations,
            "governed_changes": governed}


def drift(factory: Factory, run_id: str) -> dict:
    """Re-fetch each base branch and report whether it moved since the recorded base SHA."""
    registry = load_registry(factory)
    out = {}
    with locked(factory, run_id) as state:
        for name in _authorized(factory, state, None, registry):
            info = state["repositories"][name]
            if not info.get("base_sha"):
                raise FactoryError(f"{name}: no recorded base SHA")
            with repo_lock(factory, name):
                _, remote_sha = _fetch_base(registry, name, info["base_branch"])
            info["drift"] = {"checked_at": now_iso(), "remote_sha": remote_sha,
                             "drifted": remote_sha != info["base_sha"]}
            out[name] = {"base_sha": info["base_sha"], **info["drift"]}
        state["history"].append({"at": now_iso(), "event": "drift_checked",
                                 "drifted": [n for n, d in out.items() if d["drifted"]]})
    return out


def status(factory: Factory, run_id: str) -> dict:
    state = load(factory, run_id)
    out = {}
    for name, info in state["repositories"].items():
        entry = {k: info.get(k) for k in ("base_branch", "base_sha", "fetch", "fetched_at", "branch", "worktree")}
        wt = str(wt_path(factory, info["worktree"])) if info.get("worktree") else None
        if wt and os.path.isdir(wt):
            p = git(["--no-optional-locks", "status", "--porcelain=v1", "--untracked-files=all"], wt, check=False)
            entry["dirty_files"] = len([l for l in p.stdout.splitlines() if l.strip()])
            entry["head"] = git(["rev-parse", "HEAD"], wt).stdout.strip()
        out[name] = entry
    return out


def remove(factory: Factory, run_id: str, names=None, force: bool = False) -> dict:
    """Remove run worktrees. Branches are kept. Dirty worktrees need force.
    The run's compose environments for those repositories are stopped first."""
    from .composeenv import down, running
    for name in running(factory, run_id):
        if not names or name in names:
            down(factory, run_id, name)
    registry = load_registry(factory)
    out = {}
    with locked(factory, run_id) as state:
        for name in (names or list(state["repositories"])):
            info = state["repositories"].get(name)
            if not info or not info.get("worktree"):
                continue
            wt, dev = wt_path(factory, info["worktree"]), registry.local_path(registry.get(name))
            if not is_within(wt, factory.worktrees_root / run_id):
                raise FactoryError(f"{name}: recorded worktree is outside this run's worktree root")
            before = fingerprint(dev)
            args = ["worktree", "remove"] + (["--force"] if force else []) + [str(wt)]
            git(args, dev)
            _assert_unchanged(name, before, fingerprint(dev), "worktree removal")
            info.update(worktree=None, removed_at=now_iso())
            state["history"].append({"at": now_iso(), "event": "worktree_removed", "repository": name})
            out[name] = {"removed": str(wt), "branch_kept": info.get("branch")}
    return out


def reproduction_command(wt: str, argv) -> str:
    return f"cd {shlex.quote(wt)} && {shlex.join(argv)}"
