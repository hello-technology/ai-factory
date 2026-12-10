"""Deterministic build/test execution from registry commands.

The controller, not an agent, runs these checks. Results (exit code, duration,
redacted log, exact revision) are the only accepted evidence that a build or
test passed. Failed checks become blocking findings.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from pathlib import Path

from . import composeenv, events, osbox, pathpolicy, workspace
from .common import Factory, FactoryError, git, is_within, now_iso, write_json_atomic
from .redact import redact
from .registry import CHECK_TOOLS, load_registry
from .state import load

TAIL_LINES = 25


def neutralize_paths(factory: Factory, text: str, repo: str, wt: Path) -> str:
    """Replace executor-specific absolute paths in tool output with placeholders,
    so persisted logs and findings stay portable."""
    pairs = []
    for path, label in ((wt, f"<worktree:{repo}>"), (factory.worktrees_root, "<worktrees>"),
                        (factory.root, "<factory>")):
        for variant in {str(path), os.path.realpath(path)}:
            pairs.append((variant, label))
    for variant, label in sorted(pairs, key=lambda p: -len(p[0])):
        text = text.replace(variant, label)
    return text


def build_env(factory: Factory) -> dict:
    """Executor-specific build environment: the session environment without
    secret-looking variables, plus [executor.env] overrides from
    config/factory.toml (e.g. JAVA_HOME)."""
    env = osbox.safe_env(os.environ.copy())
    env.pop("FACTORY_AGENT_ROLE", None)
    env.update({str(k): str(v) for k, v in factory.executor_config.get("env", {}).items()})
    env.update({"CI": "true", "TERM": "dumb", "NO_COLOR": "1"})
    return osbox.no_shared_daemons(env)


def _resolve_argv(argv, wt: Path) -> list:
    argv = list(argv)
    if argv[0].startswith("./"):
        exe = wt / argv[0][2:]
        if not exe.is_file() or not is_within(exe, wt):
            raise FactoryError(f"wrapper {argv[0]} not found inside {wt}")
    elif argv[0] not in CHECK_TOOLS:
        raise FactoryError(f"check executable {argv[0]!r} is not allowed")
    return argv


def run_checks(factory: Factory, run_id: str, iteration: int, names=None, only=None) -> dict:
    state = load(factory, run_id)
    if iteration != state["iteration"]:
        raise FactoryError(f"run is at iteration {state['iteration']}, not {iteration}")
    registry = load_registry(factory)
    selected = [n for n in state["repository_order"] if not names or n in names]
    if not selected:
        raise FactoryError("no repositories to check")
    out_dir = factory.run_dir(run_id) / f"iter-{iteration}" / "checks"
    if (out_dir / "results.json").exists():
        raise FactoryError(f"checks for iteration {iteration} already ran; results are immutable")
    out_dir.mkdir(parents=True, exist_ok=True)

    label = f"iter-{iteration}-checks"
    stale = factory.run_dir(run_id) / "snapshots" / f"{label}.json"
    if stale.exists():  # an interrupted earlier attempt; results were never written
        stale.unlink()
    before = workspace.snapshot(factory, run_id, label)
    env = osbox.no_shared_daemons(build_env(factory), factory.worktrees_root / run_id / ".gradle-daemon")
    proxy = _egress_proxy(factory, run_id)
    if proxy:
        env = osbox.egress_env(env, proxy.port)
    try:
        return _run(factory, run_id, iteration, state, registry, selected, out_dir, label, before, env, proxy,
                    only)
    finally:
        if proxy:
            proxy.stop()


def _egress_proxy(factory: Factory, run_id: str):
    """With [isolation].blocked_hosts set, checks (agent-written code) reach the
    network only through the factory egress proxy: the OS profile allows
    loopback only, and every connection is logged like the agents' own."""
    blocked = factory.isolation.get("blocked_hosts") or []
    if not blocked or not factory.executor_config.get("isolate_checks", True) or not osbox.available():
        return None
    from .egress import EgressProxy
    folder = factory.run_dir(run_id) / "policy"
    folder.mkdir(parents=True, exist_ok=True)

    def log(host, port, allowed):
        record = {"at": now_iso(), "host": host, "port": port, "allowed": allowed, "source": "checks"}
        with open(folder / "egress.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
    return EgressProxy(blocked, on_connect=log).start()


def _run(factory, run_id, iteration, state, registry, selected, out_dir, label, before, env, proxy, only):
    results, findings = [], []
    for name in selected:
        ref = state["repositories"][name]["worktree"]
        wt = workspace.wt_path(factory, ref) if ref else Path("/nonexistent")
        if not wt.is_dir():
            raise FactoryError(f"{name}: worktree missing")
        repo = registry.get(name)
        if repo.checks_env and name not in composeenv.running(factory, run_id):
            try:
                composeenv.up(factory, run_id, name)  # the run's own isolated compose project
            except FactoryError as exc:
                text = neutralize_paths(factory, redact(str(exc)), name, wt)
                results.append({"repository": name, "check": "environment", "argv": ["env", "up", name],
                                "exit_code": None, "timed_out": False, "passed": False, "started_at": now_iso(),
                                "duration_s": 0, "log": None})
                findings.append({"id": f"CHK-{name}-environment", "severity": "blocking", "category": "build",
                                 "title": f"compose environment for {name} did not start", "repository": name,
                                 "evidence": text[-1500:],
                                 "reproduction": f"factory-env up {name}"})
                continue
        for chk in repo.checks:
            if only and chk.name not in only:
                continue
            argv = _resolve_argv(chk.argv, wt)
            log = out_dir / f"{name}--{chk.name}.log"
            started, t0 = now_iso(), time.monotonic()
            timed_out, code = False, None
            try:
                run_argv = argv
                if factory.executor_config.get("isolate_checks", True):
                    # OS-level isolation: checks execute agent-written code.
                    run_argv = osbox.wrap(argv, [factory.worktrees_root / run_id], home=env.get("HOME"),
                                          docker=repo.checks_docker, isolation=factory.isolation,
                                          egress_only=proxy is not None)
                proc = subprocess.run(run_argv, cwd=wt, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                      stdin=subprocess.DEVNULL, timeout=chk.timeout_s, env=env)
                code, output = proc.returncode, proc.stdout
            except subprocess.TimeoutExpired as exc:
                timed_out, output = True, exc.stdout or b""
            except OSError as exc:
                code, output = 127, f"could not start {argv[0]}: {exc}".encode()
            text = neutralize_paths(factory, redact(output.decode("utf-8", errors="replace")), name, wt)
            log.write_text(text, encoding="utf-8")
            passed = code == 0 and not timed_out
            results.append({"repository": name, "check": chk.name, "argv": argv, "exit_code": code,
                            "timed_out": timed_out, "passed": passed, "started_at": started,
                            "duration_s": round(time.monotonic() - t0, 2),
                            "log": str(log.relative_to(factory.run_dir(run_id)))})
            if not passed:
                tail = "\n".join(text.splitlines()[-TAIL_LINES:])
                findings.append({
                    "id": f"CHK-{name}-{chk.name}",
                    "severity": "blocking",
                    "category": "build",
                    "title": f"{chk.name} failed in {name}",
                    "repository": name,
                    "evidence": (f"{'timed out' if timed_out else f'exit code {code}'}; "
                                 f"log {results[-1]['log']}\n{tail}"),
                    # Executor-neutral: no local paths in persisted findings.
                    "reproduction": f"in the {name} worktree: " + " ".join(argv),
                })
            events.emit(factory, run_id, "checks.completed",
                        {"repository": name, "check": chk.name, "passed": passed, "exit_code": code,
                         "timed_out": timed_out, "duration_s": results[-1]["duration_s"]}, state=state)
    if not only:
        for name in selected:
            findings += jira_reference_findings(workspace.wt_path(factory, state["repositories"][name]["worktree"]),
                                                state["repositories"][name]["base_sha"],
                                                state["work_package"]["order"], name)
    after = workspace.changes(factory, run_id, label, "current")
    tracked_changes = [f"{n}:{f['path']}" for n, d in after["repositories"].items() for f in d["files"]]
    summary = {"run_id": run_id, "iteration": iteration, "revision": before["repositories"],
               "isolation": osbox.describe() if factory.executor_config.get("isolate_checks", True) else "none",
               "network": "egress proxy (blocked_hosts)" if proxy else "open",
               "passed": all(r["passed"] for r in results), "results": results,
               "changed_during_checks": tracked_changes}
    write_json_atomic(out_dir / "results.json", summary)
    write_json_atomic(out_dir / "findings.json", {
        "schema_version": 1, "source": "checks", "run_id": run_id, "iteration": iteration,
        "verdict": "pass" if not findings else "fail", "findings": findings, "resolved_findings": []})
    return summary


# Source files where a run's own Jira key or acceptance-criterion id is a code
# comment, a test name or a docstring; data files (JSON, YAML, SQL, fixtures)
# are not scanned, so application data and test fixtures stay untouched.
JIRA_SCAN_SUFFIXES = (".java", ".kt", ".kts", ".groovy", ".scala", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
                      ".dart", ".py", ".go", ".swift", ".cs", ".rb", ".php")


def jira_reference_findings(wt: Path, base_sha: str, keys, repo: str) -> list:
    """Lines this run added to source files that name one of the run's own
    stories (e.g. "HMP-14256", "HMP-14256-AC1-S1"). Ticket ids belong in the
    PR and the run's evidence, not in code; other keys are never flagged."""
    if not keys:
        return []
    pattern = re.compile(r"(?<![A-Za-z0-9])(?:" + "|".join(re.escape(k) for k in keys) + r")(?![0-9])")
    hits = {}
    diff = git(["diff", "--no-color", "--no-ext-diff", "-U0", base_sha, "--"], wt, check=False).stdout
    path = line_no = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else None
        elif line.startswith("@@"):
            m = re.search(r"\+(\d+)", line)
            line_no = int(m.group(1)) if m else None
        elif line.startswith("+") and path and line_no is not None:
            if pattern.search(line):
                hits.setdefault(path, []).append((line_no, line[1:].strip()))
            line_no += 1
    untracked = git(["ls-files", "--others", "--exclude-standard", "-z"], wt, check=False).stdout
    for rel in filter(None, untracked.split("\0")):
        try:
            text = (wt / rel).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for n, line in enumerate(text.splitlines(), start=1):
            if pattern.search(line):
                hits.setdefault(rel, []).append((n, line.strip()))
    findings = []
    for rel, lines in sorted(hits.items()):
        if not rel.lower().endswith(JIRA_SCAN_SUFFIXES):
            continue
        qa_owned = pathpolicy.is_acceptance_test(rel)
        findings.append({
            "id": f"CHK-{repo}-jira-ref-{hashlib.sha256(rel.encode()).hexdigest()[:8]}",
            "severity": "major", "category": "quality",
            "title": f"Jira reference in {'an acceptance test' if qa_owned else 'code'}: {rel}",
            "repository": repo, "file": rel, "line": lines[0][0],
            "evidence": "\n".join(f"{rel}:{n}: {text[:160]}" for n, text in lines[:10]),
            "suggested_fix": ("QA owns this acceptance test: describe the behaviour in the test name and "
                              "comments instead of the ticket or scenario id" if qa_owned else
                              "remove the ticket id; describe the behaviour or the reason instead"),
        })
    return findings
