"""Unattended run lifecycle: launch, liveness, concurrency and crash recovery.

`launch` starts `factory.py drive RUN --executor claude-cli` in its own process
session (it survives the terminal, SSH or Claude Code session closing),
logging to runs/<run>/controller.log, with FACTORY_RUN_ID set so every process
it starts knows its run. `drive_locked` holds the run's driver lock and one
host concurrency slot (slots.py) while it drives.

Liveness never trusts a PID alone: a controller is alive exactly while it
holds the driver lock (an flock the kernel releases when the process dies),
so PID reuse cannot make a dead controller look alive. `recover` restarts an
interrupted run after validating its state, approvals, frozen scenarios and
worktrees; the engine then continues from the last completed step.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import signal
import socket
import subprocess
import sys
import time

from . import engine, events, slots, state as st
from .common import CODE_ROOT, Factory, FactoryError, git, now_iso, read_json, write_json_atomic

WORKING = set(st.TRANSITIONS) - st.OUTCOMES


# -- identity of a controller process ------------------------------------------

def boot_id() -> str:
    """Changes on every host restart."""
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        pass
    try:
        return subprocess.run(["sysctl", "-n", "kern.boottime"], capture_output=True, text=True,
                              timeout=5).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def pid_started(pid) -> str:
    try:
        return subprocess.run(["ps", "-o", "lstart=", "-p", str(int(pid))], capture_output=True, text=True,
                              timeout=5).stdout.strip()
    except (OSError, ValueError, TypeError, subprocess.TimeoutExpired):
        return ""


def _lock_path(factory: Factory, run_id: str):
    return factory.run_dir(run_id) / ".driver.lock"


def driver_lock_held(factory: Factory, run_id: str) -> bool:
    """True while some live process holds the run's driver lock."""
    path = _lock_path(factory, run_id)
    if not path.exists():
        return False
    fd = os.open(path, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    except BlockingIOError:
        return True
    finally:
        os.close(fd)


def controller_state(factory: Factory, run_id: str):
    """The recorded controller, whether it is alive, and whether the run was interrupted."""
    ctl = factory.run_dir(run_id) / "controller.json"
    if not ctl.exists():
        return None
    info = read_json(ctl)
    alive = driver_lock_held(factory, run_id)
    status = st.load(factory, run_id)["status"]
    info["alive"] = alive
    # informational only: the lock decides
    info["same_process"] = bool(alive and info.get("pid_started") and pid_started(info.get("pid")) == info["pid_started"])
    info["interrupted"] = (not alive) and status in WORKING and info.get("state") in ("running", "waiting")
    if info["interrupted"] and info.get("boot_id") and info["boot_id"] != boot_id():
        info["interrupted_by"] = "host restart"
    elif info["interrupted"]:
        info["interrupted_by"] = "controller process ended unexpectedly"
    return info


# -- launch and drive ------------------------------------------------------------

def launch(factory: Factory, run_id: str, executor: str = "claude-cli") -> dict:
    st.require_owner(factory, run_id, "launch")
    if driver_lock_held(factory, run_id):
        raise FactoryError(f"a controller is already driving {run_id}")
    rd = factory.run_dir(run_id)
    cmd = [sys.executable, str(CODE_ROOT / "scripts" / "factory.py"), "drive", run_id, "--executor", executor]
    env = dict(os.environ)
    env["FACTORY_RUN_ID"] = run_id          # this process and everything it starts work for this run only
    env["FACTORY_ROOT"] = str(factory.root)
    with open(rd / "controller.log", "a", encoding="utf-8") as log:   # the child keeps its own descriptor
        proc = subprocess.Popen(cmd, cwd=factory.root, stdout=log, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, start_new_session=True, env=env)
    return {"run_id": run_id, "pid": proc.pid, "log": f"runs/{run_id}/controller.log", "executor": executor}


@contextlib.contextmanager
def _driver_lock(factory: Factory, run_id: str):
    fd = os.open(_lock_path(factory, run_id), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise FactoryError(f"another controller is driving {run_id}")
    try:
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def drive_locked(factory: Factory, run_id: str, runtime, slot_poll_s: float | None = None) -> dict:
    st.require_owner(factory, run_id, "drive")
    ctl = factory.run_dir(run_id) / "controller.json"
    with _driver_lock(factory, run_id):
        info = {"pid": os.getpid(), "pgid": os.getpgrp(), "pid_started": pid_started(os.getpid()), "boot_id": boot_id(),
                "host": socket.gethostname(), "executor": runtime.executor.name, "started_at": now_iso(),
                "state": "waiting", "slot": None}
        write_json_atomic(ctl, info)

        def waiting():
            events.emit(factory, run_id, "slot.waiting", {"slots": factory.max_concurrent_runs},
                        state=st.load(factory, run_id))

        outcome = None
        try:
            with slots.hold(factory, on_wait=waiting, poll_s=slot_poll_s or factory.slot_poll_s) as slot:
                info.update(state="running", slot=slot["slot"], running_at=now_iso())
                write_json_atomic(ctl, info)
                events.emit(factory, run_id, "slot.acquired", {"slot": slot["slot"], "waited_s": slot["waited_s"]},
                            state=st.load(factory, run_id))
                outcome = engine.drive(factory, run_id, runtime)
                return outcome
        except Exception as exc:  # never leave a run silently stuck in a working state
            s = st.load(factory, run_id)
            if s["status"] not in st.OUTCOMES:
                st.advance(factory, run_id, "FAILED", f"controller crashed: {type(exc).__name__}: {exc}")
            raise
        finally:
            info = read_json(ctl)
            info.update(state="stopped", stopped_at=now_iso(), outcome=st.load(factory, run_id)["status"])
            write_json_atomic(ctl, info)


# -- crash recovery --------------------------------------------------------------

def _events_problems(factory: Factory, run_id: str) -> list:
    path = factory.run_dir(run_id) / "events.jsonl"
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    bad = []
    for i, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            json.loads(line)
        except json.JSONDecodeError:
            bad.append(i)
    # a write cut off by the crash can only be the last line; anything else is corruption
    return [f"events.jsonl line {i} is not valid JSON" for i in bad if i != len(lines)]


def integrity_problems(factory: Factory, state: dict) -> list:
    """Everything that must hold before an interrupted run may continue."""
    from . import approvals, workspace
    problems = _events_problems(factory, state["run_id"])
    stage_order = list(st.TRANSITIONS)
    reached = stage_order.index(state["status"]) if state["status"] in stage_order else 0
    for gate, stage in (("repo_selection", "WORKSPACE"), ("plan", "QA_SCENARIOS")):
        if state["gates"][gate]["approved"]:
            try:
                approvals.verify(factory, state, gate)
            except FactoryError as exc:
                problems.append(str(exc))
        elif reached >= stage_order.index(stage):
            problems.append(f"the run is past {stage} without a recorded {gate} approval")
    if state.get("scenarios_sha256"):
        try:
            st.verify_scenarios(factory, state)
        except FactoryError as exc:
            problems.append(str(exc))
    for name, repo in state.get("repositories", {}).items():
        if not repo.get("worktree"):
            continue
        wt = workspace.wt_path(factory, repo["worktree"])
        if not wt.is_dir():
            problems.append(f"{name}: worktree {wt} is missing")
            continue
        branch = git(["symbolic-ref", "-q", "--short", "HEAD"], wt, check=False).stdout.strip()
        head = git(["rev-parse", "HEAD"], wt, check=False).stdout.strip()
        if branch != state["branch"]:
            problems.append(f"{name}: worktree is on {branch or 'a detached HEAD'}, expected {state['branch']}")
        if repo.get("base_sha") and head != repo["base_sha"]:
            problems.append(f"{name}: worktree HEAD moved from the recorded base (commits are only made by publish)")
    if (factory.run_dir(state["run_id"]) / "ship" / "record.json").exists():
        problems.append("the run has a ship record; it is never recovered automatically")
    return problems


def _in_flight_agent(factory: Factory, state: dict):
    """The agent handoff that was dispatched but never accepted, if any."""
    started = [h for h in state.get("history", []) if h.get("event") == "handoff"]
    if not started:
        return None
    last = started[-1]
    role = next((r for r, a in (("analyst", "factory-analyst"), ("implementer", "factory-implementer"),
                                ("qa", "factory-qa"), ("reviewer", "factory-reviewer")) if a == last["agent"]), None)
    key = f"{role}:{last['mode']}:{last['iteration']}"
    if role is None or key in state.get("agents_completed", []):
        return None
    return key


def recover(factory: Factory, run_id: str, launch_controller: bool = True, executor: str = "claude-cli") -> dict:
    """Continue a run whose controller died (crash, kill, host restart).

    Refuses unless the run is in a working state, no live controller holds its
    driver lock, and every integrity check passes. Never repeats approvals
    (they are recorded in state and re-verified against their digests), never
    commits, pushes or opens PRs (only `publish` does, after COMPLETED), only
    stops this run's own compose environments, and keeps every finding, log,
    handoff and iteration folder.
    """
    from . import composeenv
    s = st.require_owner(factory, run_id, "recover")
    if s["status"] in st.OUTCOMES:
        hint = {"BLOCKED": "answer its decisions (`bin/factory decide`) and `bin/factory resume`",
                "FAILED": "fix the cause and `bin/factory resume`",
                "COMPLETED": "review it and publish it (`bin/factory publish`)",
                "SHIPPED": "nothing to do"}[s["status"]]
        raise FactoryError(f"run {run_id} is {s['status']}, not interrupted: {hint}")
    ctl = controller_state(factory, run_id)
    if ctl is None:
        raise FactoryError(f"run {run_id} never had an unattended controller; use `bin/factory resume` or `step`")
    if ctl["alive"]:
        raise FactoryError(f"run {run_id} is still being driven (pid {ctl.get('pid')}); nothing to recover")
    problems = integrity_problems(factory, s)
    if problems:
        events.emit(factory, run_id, "run.recovery_refused", {"problems": problems[:20]}, state=s)
        raise FactoryError("recovery refused; a person must look at the run first:\n  - " + "\n  - ".join(problems))

    rd = factory.run_dir(run_id)
    # The dead controller's agent or check may still be running (kill -9 / OOM
    # kill the controller alone). Stop it first: writers never run concurrently.
    orphans = stop_orphans(ctl)
    in_flight = _in_flight_agent(factory, s)
    archived = []
    if in_flight:
        # Outputs an interrupted agent may have half-written are set aside (kept,
        # renamed) so the engine re-dispatches that agent; the attempt is not counted.
        outputs = _handoff_outputs(rd, s, in_flight)
        present = [o for o in outputs if (rd / o).exists()]
        archived = _set_aside(rd, present)
    stopped_envs = composeenv.teardown(factory, run_id)   # this run's recorded environments only
    with st.locked(factory, run_id) as state:
        if in_flight and state.get("agent_attempts", {}).get(in_flight):
            state["agent_attempts"][in_flight] -= 1
        state.setdefault("interruptions", []).append(
            {"at": now_iso(), "stage": state["status"], "iteration": state["iteration"],
             "cause": ctl.get("interrupted_by"), "last_pid": ctl.get("pid"),
             "controller_started_at": ctl.get("started_at"), "in_flight_agent": in_flight,
             "archived_outputs": archived, "stopped_environments": stopped_envs,
             "stopped_orphans": orphans})
        events.emit(factory, run_id, "run.interrupted",
                    {"cause": ctl.get("interrupted_by"), "stage": state["status"], "last_pid": ctl.get("pid"),
                     "in_flight_agent": in_flight, "stopped_orphans": orphans}, state=state)
    with open(rd / "controller-history.jsonl", "a", encoding="utf-8") as fh:
        fh.write(json.dumps({k: v for k, v in ctl.items()}) + "\n")
    (rd / "controller.json").unlink()
    events.emit(factory, run_id, "run.recovered", {"stage": s["status"], "relaunch": launch_controller},
                state=st.load(factory, run_id))
    out = {"run_id": run_id, "recovered_from": s["status"], "cause": ctl.get("interrupted_by"),
           "in_flight_agent": in_flight, "archived_outputs": archived, "stopped_environments": stopped_envs,
           "stopped_orphans": orphans}
    if launch_controller:
        out["controller"] = launch(factory, run_id, executor or ctl.get("executor") or "claude-cli")
    return out


def _group_members(pgid: int) -> list:
    out = subprocess.run(["ps", "-ax", "-o", "pid=,pgid=,command="], capture_output=True, text=True,
                         check=False).stdout
    members = []
    for line in out.splitlines():
        parts = line.split(None, 2)
        if len(parts) >= 2 and parts[1] == str(pgid) and int(parts[0]) != os.getpid():
            members.append({"pid": int(parts[0]), "command": (parts[2] if len(parts) > 2 else "")[:120]})
    return members


def stop_orphans(ctl: dict, grace_s: float = 10.0) -> list:
    """Stop processes the dead controller left behind (its agent, check or build).

    Only for a controller that led its own process group (`launch` starts it with
    a new session) on this boot: a PID is never reused while it is still in use
    as a process-group id, so every remaining member of that group was started
    by this run's controller. SIGTERM, then SIGKILL after `grace_s`."""
    pid, pgid = ctl.get("pid"), ctl.get("pgid")
    if not pid or pgid != pid or (ctl.get("boot_id") and ctl["boot_id"] != boot_id()):
        return []
    if pgid in (os.getpgrp(), os.getpid()):
        return []
    members = _group_members(pgid)
    if not members:
        return []
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pgid, signal.SIGTERM)
    deadline = time.monotonic() + grace_s
    while _group_members(pgid) and time.monotonic() < deadline:
        time.sleep(0.2)
    if _group_members(pgid):
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(pgid, signal.SIGKILL)
    return members


def _set_aside(rd, rels) -> list:
    """Move possibly half-written outputs to runs/<run>/interrupted/<n>/ (kept, hidden from QA/review)."""
    if not rels:
        return []
    n = 1
    while (rd / "interrupted" / str(n)).exists():
        n += 1
    out = []
    for rel in rels:
        dest = rd / "interrupted" / str(n) / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        os.replace(rd / rel, dest)
        out.append(f"interrupted/{n}/{rel}")
    return out


def _handoff_outputs(rd, state: dict, key: str) -> list:
    role, mode, n = key.split(":")
    hdir = rd / "handoffs"
    for path in sorted(hdir.glob("*.json"), reverse=True) if hdir.is_dir() else ():
        try:
            rec = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if rec.get("role") == role and rec.get("mode") == mode and str(rec.get("iteration")) == n:
            return [o for o in rec.get("outputs", []) if isinstance(o, str) and not o.startswith("/")]
    return []


def interrupted_runs(factory: Factory) -> list:
    out = []
    for item in st.list_runs(factory):
        rid = item["run_id"] if isinstance(item, dict) else item
        try:
            st.require_owner(factory, rid)
            c = controller_state(factory, rid)
        except FactoryError:
            continue
        if c and c.get("interrupted"):
            out.append(rid)
    return out
