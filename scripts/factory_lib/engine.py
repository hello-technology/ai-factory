"""Deterministic workflow engine behind `factory.py step RUN`.

Each call performs every scripted action that is due (state transitions,
fetch/worktrees, snapshots, audits, checks, findings gate, report, ship
preparation) and stops at the first point that needs an agent or a human:

  {"kind": "agent", ...}   run the named subagent with `prompt`, verbatim
  {"kind": "gate", ...}    ask the developer; record approval with `run approve`
  {"kind": "ship", ...}    run the listed commit/push/PR commands, then `ship record`
  {"kind": "error", ...}   a scripted action failed (e.g. network); fix and step again
  {"kind": "halted"|"done"}

Progress is derived from files and state on disk, so calling `step` again
after any interruption continues safely from where the run stopped.
"""
from __future__ import annotations

import json

import os
import re
import unicodedata

from . import approvals, findings, guardcheck, handoff, report, ship, state as st
from .common import CODE_ROOT, Factory, FactoryError, now_iso, read_json, write_json_atomic
from .ports import AgentTask
from .registry import load_registry

MAX_AGENT_ATTEMPTS = 2
ANALYSIS_SCHEMA = CODE_ROOT / "schemas" / "analysis.schema.json"


# ------------------------------------------------------------ validation

def validate_analysis_doc(doc) -> list:
    import json
    with open(ANALYSIS_SCHEMA, encoding="utf-8") as fh:
        schema = json.load(fh)
    errors: list = []
    findings._validate(doc, schema, "$", errors)
    return errors


def analysis_errors(factory: Factory, s: dict) -> list:
    rd = factory.run_dir(s["run_id"])
    req, path = rd / "analyst" / "requirements.md", rd / "analyst" / "analysis.json"
    try:
        doc = read_json(path)
    except FactoryError as exc:
        return [str(exc)]
    errors = validate_analysis_doc(doc)
    if errors:
        return errors
    if doc["run_id"] != s["run_id"]:
        errors.append(f"run_id must be {s['run_id']}")
    keys = {x["key"] for x in doc["stories"]}
    wanted = set(s["work_package"]["order"])
    if keys != wanted:
        errors.append(f"stories must be exactly {sorted(wanted)} (got {sorted(keys)})")
    blocking_stories = {q.get("story") for q in doc["questions"] if q["blocking"]}
    # An answered question is never asked again, and a new question never hides
    # behind an answered id: a re-asked question keeps its id and text (it is
    # treated as answered); a different question needs a new id.
    answered = answered_questions(factory, s)
    for q in doc["questions"]:
        a = answered.get(q["id"])
        if a and q["blocking"] and a["question"] and not _same_question(a["question"], q["question"]):
            errors.append(f"{q['id']} was already answered in clarifications.md; give a new question a new id "
                          "(with follows_up naming the answer it follows from) and keep answered ones non-blocking")
        if q.get("follows_up") and q["follows_up"] not in answered:
            errors.append(f"{q['id']} follows_up {q['follows_up']}, which has no answer in clarifications.md")
    req_text = req.read_text(encoding="utf-8") if req.is_file() else ""
    if not req_text.strip():
        errors.append("analyst/requirements.md is missing or empty")
    for story in doc["stories"]:
        if not story["acceptance_criteria"] and story["key"] not in blocking_stories:
            errors.append(f"{story['key']} has no acceptance criteria and no blocking question about it")
        for ac in story["acceptance_criteria"]:
            if not ac["id"].startswith(story["key"] + "-AC"):
                errors.append(f"{ac['id']} does not belong to {story['key']}")
            if ac["id"] not in req_text:
                errors.append(f"{ac['id']} is missing from requirements.md")
    registry = load_registry(factory)
    for repo in doc["repositories"]:
        if repo["name"] not in registry.repos:
            errors.append(f"repository {repo['name']} is not in the registry")
    if not doc["repositories"]:
        errors.append("propose at least one affected repository")
    # Discovery never guesses: a possibly affected repository without evidence is
    # listed as unconfirmed, and a blocking question must confirm or exclude it.
    proposed = {r["name"] for r in doc["repositories"]}
    for repo in doc["repositories"]:
        for need in repo.get("needs", []):
            if need not in registry.repos:
                errors.append(f"{repo['name']}.needs names {need}, which is not in the registry")
    unconfirmed = doc.get("unconfirmed_repositories", [])
    for repo in unconfirmed:
        if repo["name"] not in registry.repos:
            errors.append(f"unconfirmed repository {repo['name']} is not in the registry")
        if repo["name"] in proposed:
            errors.append(f"{repo['name']} is both proposed and unconfirmed")
    by_question = [r for r in unconfirmed if r.get("resolve_by", "question") == "question"]
    if by_question and not any(q["blocking"] for q in doc["questions"]):
        errors.append("unconfirmed_repositories with resolve_by question need a blocking product or scope "
                      "question; technical uncertainty uses resolve_by plan")
    # The developer is asked only product, design or scope questions; technical
    # questions are investigated or settled by the plan stage from the code.
    for q in doc["questions"]:
        if q["blocking"] and q.get("resolves") in ("backend", "developer"):
            errors.append(f"{q['id']} is a technical question: investigate it, or move it to technical_questions "
                          "(the plan stage answers it from the code); only product, design or scope questions "
                          "may block")
    return errors


def _ac_ids(factory: Factory, s: dict) -> list:
    return [ac["id"] for ac in report.acceptance_criteria(factory, s["run_id"])]


def scenario_errors(factory: Factory, s: dict) -> list:
    path = factory.run_dir(s["run_id"]) / "qa" / "scenarios.md"
    text = path.read_text(encoding="utf-8") if path.is_file() else ""
    if not text.strip():
        return ["qa/scenarios.md is missing or empty"]
    return [f"no scenario for {ac} (expected an id like {ac}-S1)" for ac in _ac_ids(factory, s)
            if not re.search(re.escape(ac) + r"-S\d+", text)]


def answered_questions(factory: Factory, s: dict) -> dict:
    """Questions a person answered: id -> {"question": text asked, "answer": text}.

    Only the answer lines `decide` writes (`Q1: ...` under "## Answers") count;
    a question id merely mentioned somewhere (e.g. inside an answer) does not."""
    path = factory.run_dir(s["run_id"]) / "clarifications.md"
    answers = {}
    if path.is_file():
        section = False
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("## "):
                section = line.startswith("## Answers")
                continue
            m = re.match(r"^(Q[1-9][0-9]{0,2}): (.*)$", line)
            if section and m:
                answers[m.group(1)] = m.group(2)
    asked = {}
    for d in s.get("decisions", []):
        if d["kind"] == "clarification" and d["status"] == "resolved":
            for q in d.get("details", {}).get("questions", []):
                asked[q["id"]] = q.get("question") or ""
    return {qid: {"question": asked.get(qid, ""), "answer": text} for qid, text in answers.items()}


def _same_question(a: str, b: str) -> bool:
    norm = lambda x: re.sub(r"\W+", " ", (x or "").lower()).strip()      # noqa: E731
    return norm(a) == norm(b)


def _open_blocking(factory: Factory, s: dict) -> list:
    doc = read_json(factory.run_dir(s["run_id"]) / "analyst" / "analysis.json")
    answered = answered_questions(factory, s)
    return [q for q in doc["questions"] if q["blocking"] and q["id"] not in answered]


def _nonempty(path) -> bool:
    return path.is_file() and path.stat().st_size > 0


def _reject(path) -> None:
    """Move an invalid agent output aside so the agent rewrites it."""
    n = 1
    while path.with_name(f"{path.name}.rejected-{n}").exists():
        n += 1
    path.rename(path.with_name(f"{path.name}.rejected-{n}"))


# ------------------------------------------------------------ actions

def _script(label, fn):
    return {"kind": "script", "action": label, "do": fn}


def _halt(factory, rid, reason):
    """The run cannot complete automatically: FAILED, with the reason recorded."""
    return _script(f"fail: {reason}", lambda: st.advance(factory, rid, "FAILED", reason))


# Stages that work on (or prepare work on) the selected repositories: the
# developer's access is checked again before every step in them.
ACCESS_CHECKED_STAGES = {"WORKSPACE", "PLANNING", "PLAN_APPROVAL", "QA_SCENARIOS", "IMPLEMENTING", "VERIFYING",
                         "FIXING", "FINAL_REPORT"}


def _access_problems(factory, s, names) -> list:
    from . import access, cloud
    try:
        _ident, entry = cloud.developer(factory)
    except FactoryError as exc:
        return [str(exc)]
    return access.problems(factory, entry, list(names), issues=tuple(s["work_package"]["order"]),
                           environment=s.get("environment"), operation="implement")


def _await_access(factory, rid, lost):
    summary = ("repository access is missing for this run: " + "; ".join(lost) +
               ". An administrator can grant it (factory access grant); the run continues when access is valid")

    def do():
        with st.locked(factory, rid) as state:
            state["awaiting_access"] = list(lost)
        st.advance(factory, rid, "BLOCKED", summary)
    return _script(f"block: {summary}", do)


def _access_restored(factory, rid):
    with st.locked(factory, rid) as state:
        state.pop("awaiting_access", None)
    st.resume(factory, rid, "repository access is valid again")


def _select_components(factory, rid):
    """Open the developer's component selection: every discovered repository,
    with whether they may implement it and why not."""
    from . import discovery
    r = discovery.build(factory, rid)
    doc = read_json(factory.run_dir(rid) / "analyst" / "analysis.json")
    needs = {x["name"]: list(x.get("needs", [])) for x in doc.get("repositories", [])}
    candidates = []
    for x in r.get("recommended", []):
        selectable = bool(x.get("can_modify") and x.get("branch"))
        candidates.append({k: x.get(k) for k in ("repository", "area", "confidence", "reason", "branch",
                                                 "can_modify", "access", "ai_policy_approved")}
                          | {"selectable": selectable, "default": selectable,
                             "needs": needs.get(x["repository"], []),
                             "unavailable": "; ".join(p for p in (x.get("problems") or [])
                                                      if not p.startswith("AI use")) or None})
    later = [{"repository": x["repository"], "reason": x["reason"]} for x in r.get("unconfirmed", [])]
    return _block(factory, rid, "repository_selection",
                  "choose which discovered components to implement",
                  {"candidates": candidates, "environment": r.get("environment"), "checked_in_planning": later})


_QUOTES = dict.fromkeys(map(ord, "\"'`\u00b4\u2018\u2019\u201a\u201b\u201c\u201d\u201e\u201f\u00ab\u00bb"))
_DASHES = re.compile("\\s*[-\u2010\u2011\u2012\u2013\u2014\u2015\u2212]\\s*")


def question_key(text) -> str:
    """The identity of a technical question (they carry no id): the same words
    in the same order. Only quote style, dash style, spacing, case and trailing
    punctuation are ignored, which is what an agent changes when it re-types a
    question; any other difference is a different question."""
    t = unicodedata.normalize("NFKC", str(text or "")).translate(_QUOTES)
    t = " ".join(_DASHES.sub("-", t).split())
    return t.rstrip(" .?!:;").casefold()


def _scope_check_errors(factory, s) -> list:
    """With a developer selection, the plan must state whether the chosen scope
    works without the deferred components and answer the technical questions."""
    if not s.get("selection"):
        return []
    path = factory.run_dir(s["run_id"]) / "analyst" / "scope-check.json"
    if not path.is_file():
        return ["write analyst/scope-check.json (technical answers, deferred, works_without_deferred, missing)"]
    try:
        doc = read_json(path)
    except FactoryError as exc:
        return [str(exc)]
    errors = []
    if not isinstance(doc.get("works_without_deferred"), bool):
        errors.append("scope-check.json: works_without_deferred must be true or false")
    asked = read_json(factory.run_dir(s["run_id"]) / "analyst" / "analysis.json").get("technical_questions", [])
    answered = {question_key(a.get("question")) for a in doc.get("technical_answers", [])
                if isinstance(a, dict) and isinstance(a.get("answer"), str) and a["answer"].strip()}
    for q in asked:
        if question_key(q) not in answered:
            errors.append(f"scope-check.json: answer the technical question from the code: {q}")
    if doc.get("works_without_deferred") is False and not doc.get("missing"):
        errors.append("scope-check.json: list what is missing when the scope does not work without the deferred parts")
    return errors


def _discovery_snapshot(factory, rid):
    """Keep the discovery result with the run; a failure here never stops the run."""
    from . import discovery
    try:
        discovery.snapshot(factory, rid, st.load(factory, rid).get("origin_session"))
    except (FactoryError, OSError, KeyError):
        pass


def _unattached(factory, s) -> list:
    """Selected repositories that still need a checkout but are not attached to this cloud session."""
    from . import cloud
    registry = load_registry(factory)
    missing = []
    for name in s.get("repository_order") or []:
        info = s["repositories"].get(name) or {}
        if info.get("worktree"):
            continue
        try:
            registry.local_path(registry.get(name))
        except FactoryError:
            # Added to this session with the native add_repo tool: clone it through the session's git proxy.
            if not (factory.cloud_mode and name in (s.get("awaiting_repositories") or [])
                    and cloud.clone_attached(factory, registry.get(name), info.get("base_branch"), s["run_id"])):
                missing.append(name)
    return missing


def _detached_worktrees(factory, s) -> list:
    """Cloud: run worktrees live on the state volume, but their git metadata
    lives in the session container's checkout under /workspace. When the
    session continues in a new container (idle release, restart), that
    checkout is created afresh and the worktrees no longer resolve."""
    from .common import git
    from .workspace import wt_path
    out = []
    for name in s.get("repository_order") or []:
        ref = (s["repositories"].get(name) or {}).get("worktree")
        if not ref:
            continue
        wt = wt_path(factory, ref)
        if not (wt / ".git").is_file():
            continue                      # a missing worktree is reported by the step that needs it
        top = git(["rev-parse", "--show-toplevel"], wt, check=False)
        if top.returncode != 0 or os.path.realpath(top.stdout.strip()) != os.path.realpath(wt):
            out.append(name)
    return out


def _reattach_worktrees(factory, rid, names):
    """Register the same worktree folders with this container's checkouts, on
    the run branch at the recorded base SHA (cloud.reattach_worktree, as used
    for a publish typed in a later session). Working files, the approved plan,
    frozen scenarios and recorded bases are not touched; nothing is fetched
    except the recorded base commit."""
    from . import cloud, events
    from .workspace import wt_path

    def do():
        s = st.load(factory, rid)
        registry = load_registry(factory)
        for name in names:
            info, repo = s["repositories"][name], registry.get(name)
            try:
                checkout = registry.local_path(repo)
            except FactoryError:
                checkout = None if repo.sandbox else cloud.clone_attached(factory, repo, info.get("base_branch"), rid)
                if checkout is None:
                    raise FactoryError(f"{name}: its run worktree needs this session's checkout of "
                                       f"{cloud._repo_key(repo.remote)}, which is not attached; nothing was changed")
            branch = info.get("branch") or s["branch"]
            if cloud.reattach_worktree(checkout, wt_path(factory, info["worktree"]), branch, info["base_sha"]):
                events.emit(factory, rid, "workspace.worktree_reattached",
                            {"repository": name, "base_sha": info["base_sha"], "branch": branch}, state=s)
    return _script(f"reattach run worktrees to this session's checkouts: {', '.join(names)}", do)


def _await_repositories(factory, rid, missing):
    """Cloud: the session lacks repositories the developer selected (scope was
    checked for this stage). Stop in BLOCKED listing them; the factory session
    attaches them to this same session with the native `add_repo` tool (read
    access; the guard allows exactly these) and steps again, which clones them
    through the session's git proxy and continues. No new session is needed."""
    from . import cloud
    registry = load_registry(factory)
    keys = [cloud._repo_key(registry.get(n).remote) for n in missing]
    summary = f"attach to this session with add_repo (read access): {', '.join(keys)}"

    def do():
        with st.locked(factory, rid) as state:
            state["awaiting_repositories"] = list(missing)
        _discovery_snapshot(factory, rid)
        st.advance(factory, rid, "BLOCKED", summary)
    return _script(f"block: {summary}", do)


def _repositories_attached(factory, rid):
    with st.locked(factory, rid) as state:
        waited = state.pop("awaiting_repositories", None)
    st.resume(factory, rid, f"repositories attached in this session: {', '.join(waited or [])}")


def _block(factory, rid, kind, summary, details=None):
    """A human must decide: record the decision and stop in BLOCKED (never prompt)."""
    from .decisions import OPTIONS

    def do():
        st.open_decision(factory, rid, kind, summary, details, OPTIONS[kind])
        st.advance(factory, rid, "BLOCKED", summary)
    return _script(f"block: {summary}", do)


def ingest_denials(rt, factory: Factory, run_id: str) -> int:
    """Pull guard denials logged during agent work into state and events."""
    path = factory.run_dir(run_id) / "policy" / "denials.jsonl"
    if not path.exists():
        return 0
    import json
    lines = [l for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    with st.locked(factory, run_id) as state:
        seen = state.get("denials_ingested", 0)
        new = []
        for line in lines[seen:]:
            try:
                new.append(json.loads(line))
            except json.JSONDecodeError:
                new.append({"category": "unparseable", "reason": "malformed denial record"})
        from .decisions import granted_paths
        granted = granted_paths(state)
        for d in new:
            rt.events.emit(run_id, "policy.denied", {k: d.get(k) for k in ("role", "tool", "category", "reason",
                                                                         "decision_required", "repository", "path")},
                           stage=state["status"], iteration=state["iteration"])
            state.setdefault("policy_denials", []).append({k: d.get(k) for k in ("at", "role", "tool", "category",
                                                                                 "decision_required", "repository",
                                                                                 "path", "reason")})
            key = f"{d.get('repository')}:{d.get('path')}"
            if d.get("decision_required") and key not in granted:
                pending = state.setdefault("pending_governed", [])
                if {"repository": d.get("repository"), "path": d.get("path")} not in pending:
                    pending.append({"repository": d.get("repository"), "path": d.get("path")})
        state["policy_denials"] = state["policy_denials"][-200:]
        state["denials_ingested"] = len(lines)
    return len(new)


def _agent(rt, factory: Factory, s: dict, role: str, mode: str, n: int, dry: bool, errors=None) -> dict:
    key = f"{role}:{mode}:{n}"
    attempts = s.get("agent_attempts", {}).get(key, 0)
    if attempts >= MAX_AGENT_ATTEMPTS:
        detail = f"; last problems: {'; '.join(errors[:5])}" if errors else ""
        reason = f"{handoff.AGENTS[role]} ({mode}, iteration {n}) produced no valid output after {attempts} attempts"

        def give_up():
            rt.events.emit(s["run_id"], "agent.failed", {"role": role, "mode": mode, "attempts": attempts,
                                                         "reason": "attempts exhausted"},
                           stage=s["status"], iteration=s["iteration"])
            st.advance(factory, s["run_id"], "FAILED", reason + detail)
        return _script(f"fail: {reason}", give_up)
    base = {"kind": "agent", "role": role, "mode": mode, "iteration": n,
            "subagent_type": handoff.AGENTS[role], "attempt": attempts + 1}
    if dry:
        return base
    # Never hand work to an agent while the guard is off in the settings layers
    # that agent's process will load.
    guardcheck.require(factory, sources=getattr(rt.executor, "guard_sources", ("project", "local", "user")))
    with st.locked(factory, s["run_id"]) as state:
        state.setdefault("agent_attempts", {})[key] = attempts + 1
        state["history"].append({"at": st.now_iso(), "event": "handoff", "agent": handoff.AGENTS[role],
                                 "mode": mode, "iteration": n, "attempt": attempts + 1})
    rec = handoff.build(factory, st.load(factory, s["run_id"]), role, mode, n, errors)
    rt.events.emit(s["run_id"], "agent.started",
                   {"agent": handoff.AGENTS[role], "role": role, "mode": mode, "attempt": attempts + 1,
                    "handoff": rec["handoff_key"], "prompt_sha256": rec["prompt_sha256"],
                    "inputs": [i["key"] for i in rec["inputs"]], "executor": rt.executor.name},
                   stage=s["status"], iteration=s["iteration"])
    return {**base, "handoff_file": rec["handoff_file"], "handoff_key": rec["handoff_key"],
            "expects": rec["outputs"], "prompt": rec["prompt"]}


def _accept(rt, factory: Factory, s: dict, role: str, mode: str, n: int, dry: bool) -> None:
    """Record, once, that an agent's output was accepted by the controller."""
    key = f"{role}:{mode}:{n}"
    if dry or key in s.get("agents_completed", []):
        return
    with st.locked(factory, s["run_id"]) as state:
        if key in state.setdefault("agents_completed", []):
            return
        state["agents_completed"].append(key)
        usage = state.get("agent_usage", {}).get(key, {})
        rt.events.emit(s["run_id"], "agent.completed",
                       {"agent": handoff.AGENTS[role], "role": role, "mode": mode,
                        "attempts": state.get("agent_attempts", {}).get(key), "usage": usage},
                       stage=state["status"], iteration=state["iteration"])


def _rejected(rt, s: dict, role: str, mode: str, errors: list) -> None:
    rt.events.emit(s["run_id"], "agent.failed", {"role": role, "mode": mode, "reason": "output rejected",
                                                 "problems": len(errors), "first_problem": errors[0] if errors else None},
                   stage=s["status"], iteration=s["iteration"])


def _snap_exists(factory, rid, label) -> bool:
    return (factory.run_dir(rid) / "snapshots" / f"{label}.json").exists()


def _audit_step(rt, factory, rid, n, name, frm, to, role, snapshot_label=None):
    def do():
        if snapshot_label and not _snap_exists(factory, rid, snapshot_label):
            rt.workspace.snapshot(rid, snapshot_label)
        result = rt.workspace.audit(rid, frm, to, role)
        write_json_atomic(factory.run_dir(rid) / f"iter-{n}" / f"audit-{name}.json", result)
        rt.events.emit(rid, "audit.completed", {"audit": name, "ok": result["ok"],
                                                "violations": len(result["violations"]),
                                                "governed_changes": len(result["governed_changes"])},
                       stage="VERIFYING", iteration=n)
        if not result["ok"]:
            bad = "; ".join(f"{v['repository']}:{v['path']} ({v['reason']})" for v in result["violations"][:5])
            st.advance(factory, rid, "FAILED", f"{name} audit failed in iteration {n}: {bad}")
    return _script(f"audit {name} (iteration {n})", do)


def _fault_step(rt, factory, s, n):
    """Synthetic correction-loop tests only (sandbox.fault_for): after the
    implementer and before QA's start snapshot, while no agent runs, append a
    known defect to the run's own worktree. Recorded in iter-<n>/fault.json
    (hidden from QA and the reviewer), the events and the report."""
    from . import sandbox, workspace
    it = factory.run_dir(s["run_id"]) / f"iter-{n}"
    if (it / "fault.json").exists():
        return None
    spec = sandbox.fault_for(factory, s, load_registry(factory))
    if not spec or n not in spec["iterations"]:
        return None

    def inject():
        path = workspace.wt_path(factory, s["repositories"][spec["repository"]]["worktree"]) / spec["file"]
        text = path.read_text(encoding="utf-8") if path.is_file() else ""
        present = spec["marker"] in text
        if not present:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text + spec["code"], encoding="utf-8")
        record = {"iteration": n, "repository": spec["repository"], "file": spec["file"],
                  "appended": not present, "already_present": present, "code": spec["code"], "at": now_iso()}
        it.mkdir(parents=True, exist_ok=True)
        write_json_atomic(it / "fault.json", record)
        rt.events.emit(s["run_id"], "fault.injected", {k: record[k] for k in ("repository", "file", "appended")},
                       stage="VERIFYING", iteration=n)
    return _script(f"inject the synthetic test fault (iteration {n})", inject)


def _findings_file(factory, rid, folder, n):
    return factory.run_dir(rid) / folder / f"iter-{n}.json"


def plan_next(factory: Factory, s: dict, dry: bool = False, rt=None) -> dict:
    """Decide the next action from state and artifacts. Infrastructure work goes
    through the runtime's ports; the rules here are executor-independent."""
    if rt is None:
        from .local import local_runtime
        rt = local_runtime(factory)
    rid, status, n = s["run_id"], s["status"], s["iteration"]
    rd = factory.run_dir(rid)
    adv = lambda to, note="": _script(f"advance to {to}", lambda: st.advance(factory, rid, to, note))  # noqa: E731

    if status == "SHIPPED":
        return {"kind": "done", "outcome": "SHIPPED", "report": str(rd / "report.md")}
    if status == "COMPLETED":
        return {"kind": "completed", "outcome": "COMPLETED", "report": str(rd / "report.md"),
                "publish": f"bin/factory publish {rid} --by \"<your name>\"  (explicit authorization; run it yourself)"}
    if status == "BLOCKED" and s.get("awaiting_access") and factory.cloud_mode \
            and not any(d["status"] == "open" for d in s.get("decisions", [])) \
            and not _access_problems(factory, s, s.get("repository_order") or s.get("selected_repositories") or []):
        return _script("repository access is valid again: continue", lambda: _access_restored(factory, rid))
    if factory.cloud_mode and status in ACCESS_CHECKED_STAGES and s.get("repository_order"):
        lost = _access_problems(factory, s, s["repository_order"])
        if lost:      # a grant expired or was revoked, or the policy changed: stop before the next step
            return _await_access(factory, rid, lost)
    if factory.cloud_mode and status in ACCESS_CHECKED_STAGES:
        detached = _detached_worktrees(factory, s)
        if detached:  # the session continued in a new container: register the worktrees with its checkouts
            return _reattach_worktrees(factory, rid, detached)
    if status == "BLOCKED" and s.get("awaiting_repositories") and factory.cloud_mode \
            and not any(d["status"] == "open" for d in s.get("decisions", [])) and not _unattached(factory, s):
        return _script("repositories attached in this session: continue",
                       lambda: _repositories_attached(factory, rid))
    if status == "BLOCKED":
        out = {"kind": "blocked", "outcome": "BLOCKED", "reason": s.get("halt_reason"),
               "decisions": [d for d in s.get("decisions", []) if d["status"] == "open"],
               "decide": f"bin/factory decide {rid} <decision-id> <option> --by \"<your name>\"",
               "resume": f"bin/factory resume {rid}"}
        waiting = s.get("awaiting_repositories") or []
        if factory.cloud_mode and waiting and not out["decisions"] and not _access_problems(factory, s, waiting):
            from . import cloud
            registry = load_registry(factory)
            out["attach"] = [dict(zip(("owner", "repo"), cloud._repo_key(registry.get(n).remote).split("/")),
                                  access="read") for n in waiting]
        return out
    if status == "FAILED":
        return {"kind": "failed", "outcome": "FAILED", "reason": s.get("halt_reason"),
                "halted_from": s.get("halted_from"),
                "resume": f"bin/factory resume {rid} --note \"<what you fixed>\""}
    if status == "INIT":
        return adv("ANALYSIS")

    if status == "ANALYSIS":
        an = rd / "analyst" / "analysis.json"
        if not an.exists():
            return _agent(rt, factory,s, "analyst", "requirements", 0, dry)
        errors = analysis_errors(factory, s)
        if errors:
            if dry:
                return {"kind": "agent", "role": "analyst", "mode": "requirements", "errors": errors}
            _reject(an)
            _rejected(rt, s, "analyst", "requirements", errors)
            return _agent(rt, factory, st.load(factory, rid), "analyst", "requirements", 0, dry, errors)
        _accept(rt, factory, s, "analyst", "requirements", 0, dry)
        if not dry:
            _discovery_snapshot(factory, rid)
        pending = _open_blocking(factory, s)
        if pending:
            answered = answered_questions(factory, s)
            details = {"questions": [{k: q.get(k) for k in ("id", "question", "story", "resolves", "options",
                                                            "follows_up")} for q in pending]}
            if answered:     # a follow-up is answered in the context of what was already decided
                details["previous_answers"] = answered
            return _block(factory, rid, "clarification",
                          f"{len(pending)} blocking question(s) about the requirements need an answer", details)
        return adv("REPO_SELECTION")

    if status == "CLARIFICATION":  # legacy runs
        return adv("ANALYSIS", "clarifications answered")

    if status == "REPO_SELECTION":
        if not s["repository_order"]:
            names = [r["name"] for r in read_json(rd / "analyst" / "analysis.json")["repositories"]]
            if factory.cloud_mode:
                # The developer chooses which discovered components to implement;
                # nothing they did not select is ever included.
                if s.get("selected_repositories") is None:
                    if not any(d["kind"] == "repository_selection" for d in s.get("decisions", [])):
                        return _select_components(factory, rid)
                    return _halt(factory, rid, "repository selection was closed without a selection")
                names = list(s["selected_repositories"])
            try:
                ordered = load_registry(factory).order(names)
                st.routing(factory, s, ordered)
            except FactoryError as exc:     # never a fallback to another environment
                return _halt(factory, rid, str(exc))
            if factory.cloud_mode:          # effective access of the developer (team, grants), now
                lost = _access_problems(factory, s, ordered)
                if lost:
                    return _await_access(factory, rid, lost)
            return _script("select proposed repositories", lambda: st.set_repositories(factory, rid, names))
        if not s["gates"]["repo_selection"]["approved"]:
            registry = load_registry(factory)
            env = s.get("environment", "development")
            unapproved = [n for n in s["repository_order"] if not registry.get(n).ai_approved_for(env)]
            if unapproved:
                limited = [n for n in unapproved if registry.get(n).ai_approved]
                why = (f"repository AI-policy approval is missing for {', '.join(unapproved)}" if not limited else
                       f"AI use is not approved for the {env} environment in {', '.join(unapproved)}")
                return _block(factory, rid, "ai_policy", why, {"repositories": unapproved, "environment": env})
            outside = st.scope_expansion(factory, s)
            if outside:
                return _block(factory, rid, "scope_expansion",
                              f"{', '.join(outside)} lie outside the submitted scope '{s['scope']}'",
                              {"repositories": outside, "scope": s["scope"],
                               "reasons": {r["name"]: r["reason"] for r in
                                           read_json(rd / "analyst" / "analysis.json")["repositories"]}})
            return _script("authorize repositories by task submission (within scope)",
                           lambda: st.authorize_by_submission(factory, rid, "repo_selection"))
        return adv("WORKSPACE")

    if status == "WORKSPACE":
        repos = s["repositories"]
        if factory.cloud_mode:      # repositories are attached when a cloud session starts
            missing = _unattached(factory, s)
            if missing:
                return _await_repositories(factory, rid, missing)
        if any(r.get("fetch") != "ok" and not r.get("worktree") for r in repos.values()):
            return _script("fetch base branches", lambda: rt.workspace.fetch(
                rid, [k for k, r in repos.items() if r.get("fetch") != "ok" and not r.get("worktree")]))
        if any(not r.get("worktree") for r in repos.values()):
            return _script("create worktrees", lambda: rt.workspace.create(rid))
        return adv("PLANNING")

    if status == "PLANNING":
        plan = rd / "analyst" / "plan.md"
        if not _nonempty(plan):
            return _agent(rt, factory,s, "analyst", "plan", 0, dry)
        missing = [r for r in s["repository_order"] if r not in plan.read_text(encoding="utf-8")]
        errors = [f"plan.md does not cover repository {r}" for r in missing] + _scope_check_errors(factory, s)
        if errors:
            if dry:
                return {"kind": "agent", "role": "analyst", "mode": "plan", "errors": errors}
            _reject(plan)
            _rejected(rt, s, "analyst", "plan", errors)
            return _agent(rt, factory, st.load(factory, rid), "analyst", "plan", 0, dry, errors)
        _accept(rt, factory, s, "analyst", "plan", 0, dry)
        return adv("PLAN_APPROVAL")

    if status == "PLAN_APPROVAL":
        if s["gates"]["plan"]["approved"]:
            return adv("QA_SCENARIOS")
        restricted = read_json(rd / "analyst" / "analysis.json").get("restricted_changes", [])
        # Deterministic: only repositories whose registry policy lists senior-only
        # categories can make a restricted change blocking. Elsewhere the analyst's
        # notes are informational (kept in the analysis and report).
        registry = load_registry(factory)
        # Infrastructure repositories always need the separate authorization,
        # whatever the analysis says.
        restricted = list(restricted) + [
            f"infrastructure change in {n}: editing only (no apply, deployment, production change, secret change or "
            "credential access through the factory)" for n in s["repository_order"] if registry.get(n).infrastructure]
        reserving = [n for n in s["repository_order"] if registry.get(n).ai_policy.get("senior_only")]
        if restricted and reserving and not any(g["kind"] == "restricted_change"
                                                for g in s.get("policy_grants", [])):
            return _block(factory, rid, "restricted_change",
                          "the plan touches change categories the repository reserves for senior developers",
                          {"items": restricted, "repositories": reserving,
                           "reserved_categories": {n: registry.get(n).ai_policy.get("senior_only")
                                                   for n in reserving},
                           "plan": "analyst/plan.md"})
        if st._needs_senior_reviewer(factory, s) and not s.get("senior_reviewer"):
            return _block(factory, rid, "senior_reviewer",
                          "the repository AI policy requires a named senior reviewer for AI-generated code", {})
        if s.get("plan_approval", "human") == "auto":   # synthetic runs only (state.new_run)
            return _script("authorize plan by task submission (synthetic run, plan_approval = auto)",
                           lambda: st.authorize_by_submission(factory, rid, "plan"))
        subj = approvals.subject(factory, s, "plan")
        details = {"plan": "analyst/plan.md", "requirements": "analyst/requirements.md",
                   "repositories": s["repository_order"], "plan_sha256": subj["sha256"],
                   # What the approval covers besides the plan: where the change goes.
                   "routing": st.routing_record(s)}
        if s.get("selection"):     # the chosen scope is part of what the developer approves
            check_path = rd / "analyst" / "scope-check.json"
            check = read_json(check_path) if check_path.is_file() else {}
            details["scope"] = {"implement": s["selection"]["repositories"],
                                "deferred": s["selection"].get("deferred", []),
                                "warnings": s["selection"].get("warnings", []),
                                "works_without_deferred": check.get("works_without_deferred"),
                                "missing": check.get("missing", []),
                                "technical_answers": check.get("technical_answers", [])}
        return _block(factory, rid, "plan_review", "the implementation plan needs a human review and approval",
                      details)

    if status == "QA_SCENARIOS":
        scen = rd / "qa" / "scenarios.md"
        if not scen.exists():
            return _agent(rt, factory,s, "qa", "scenarios", 0, dry)
        errors = scenario_errors(factory, s)
        if errors:
            if dry:
                return {"kind": "agent", "role": "qa", "mode": "scenarios", "errors": errors}
            _reject(scen)
            _rejected(rt, s, "qa", "scenarios", errors)
            return _agent(rt, factory, st.load(factory, rid), "qa", "scenarios", 0, dry, errors)
        _accept(rt, factory, s, "qa", "scenarios", 0, dry)
        return _script("freeze QA scenarios", lambda: (st.freeze_scenarios(factory, rid),
                                                       st.advance(factory, rid, "IMPLEMENTING")))

    if status in ("IMPLEMENTING", "FIXING"):
        target = 0 if status == "IMPLEMENTING" else n + 1
        try:
            st.verify_scenarios(factory, s)
        except FactoryError as exc:
            return _halt(factory, rid, str(exc))
        label = f"impl-{target}-start"
        if not _snap_exists(factory, rid, label):
            return _script(f"snapshot {label}", lambda: rt.workspace.snapshot(rid, label))
        mode = "implement" if target == 0 else "fix"
        if not _nonempty(rd / "implementer" / f"iter-{target}.md"):
            return _agent(rt, factory, s, "implementer", mode, target, dry)
        _accept(rt, factory, s, "implementer", mode, target, dry)
        pending = list(s.get("pending_governed", []))
        # Backstop independent of the guard: governed files changed by any
        # means (e.g. a Bash command) need the same decision.
        from .decisions import granted_paths
        granted = granted_paths(s)
        for g in rt.workspace.audit(rid, label, "current", "implementer")["governed_changes"]:
            if f"{g['repository']}:{g['path']}" not in granted and g not in pending:
                pending.append(g)
        if pending:
            def block_governed():
                with st.locked(factory, rid) as state:
                    state["pending_governed"] = []
                st.open_decision(factory, rid, "governed_change",
                                 f"the implementer needs to change {len(pending)} build/dependency/CI/migration "
                                 "file(s), which policy refuses without a human decision",
                                 {"paths": pending, "report": f"implementer/iter-{target}.md"},
                                 ("allow", "reject"))
                st.advance(factory, rid, "BLOCKED", "governed file changes need a decision")
            return _script("block: governed file changes need a decision", block_governed)
        return adv("VERIFYING")

    if status == "VERIFYING":
        it = rd / f"iter-{n}"
        try:
            st.verify_scenarios(factory, s)
        except FactoryError as exc:
            return _halt(factory, rid, str(exc))
        if not (it / "audit-implementer.json").exists():
            fault = _fault_step(rt, factory, s, n)
            if fault:
                return fault
            return _audit_step(rt, factory,rid, n, "implementer", f"impl-{n}-start", f"qa-{n}-start", "implementer",
                               snapshot_label=f"qa-{n}-start")
        qa_file = _findings_file(factory, rid, "qa", n)
        if not qa_file.exists():
            return _agent(rt, factory,s, "qa", "verify", n, dry)
        errors = findings.validate_file(qa_file)
        if errors:
            if dry:
                return {"kind": "agent", "role": "qa", "mode": "verify", "errors": errors}
            _reject(qa_file)
            _rejected(rt, s, "qa", "verify", errors)
            return _agent(rt, factory, st.load(factory, rid), "qa", "verify", n, dry, errors)
        _accept(rt, factory, s, "qa", "verify", n, dry)
        if not (it / "audit-qa.json").exists():
            return _audit_step(rt, factory, rid, n, "qa", f"qa-{n}-start", "current", "qa")
        if not (it / "checks" / "results.json").exists():
            return _script(f"run checks (iteration {n})", lambda: rt.workspace.run_checks(rid, n))
        if not _snap_exists(factory, rid, f"review-{n}"):
            return _script(f"snapshot review-{n}", lambda: rt.workspace.snapshot(rid, f"review-{n}"))
        rev_file = _findings_file(factory, rid, "reviewer", n)
        if not rev_file.exists():
            return _agent(rt, factory,s, "reviewer", "review", n, dry)
        errors = findings.validate_file(rev_file)
        if errors:
            if dry:
                return {"kind": "agent", "role": "reviewer", "mode": "review", "errors": errors}
            _reject(rev_file)
            _rejected(rt, s, "reviewer", "review", errors)
            return _agent(rt, factory, st.load(factory, rid), "reviewer", "review", n, dry, errors)
        _accept(rt, factory, s, "reviewer", "review", n, dry)
        if not (it / "audit-frozen.json").exists():
            return _audit_step(rt, factory, rid, n, "frozen", f"review-{n}", "current", "frozen")
        if not (it / "gate.json").exists():
            def gate():
                g = findings.gate(factory, rid, n)
                rt.events.emit(rid, "findings.gated", {"decision": g["decision"], "counts": g["counts"],
                                                       "open": [f["id"] for f in g["open"]],
                                                       "resolved": [f["id"] for f in g["resolved"]],
                                                       "minor": [f["id"] for f in g["minor"]]},
                               stage="VERIFYING", iteration=n)
            return _script(f"findings gate (iteration {n})", gate)
        decision = read_json(it / "gate.json")["decision"]
        if decision == "pass":
            return adv("FINAL_REPORT")
        if decision == "fix":
            return adv("FIXING", f"{read_json(it / 'gate.json')['counts']['open']} actionable findings")
        return _halt(factory, rid, f"correction limit reached with open findings (see iter-{n}/gate.json)")

    if status == "FINAL_REPORT":
        if not (rd / "ship" / "prepared.json").exists():
            def prep():
                try:
                    ship.prepare(factory, rid)
                except ship.BaseDrift as exc:
                    st.open_decision(factory, rid, "base_drift", str(exc), {"repositories": exc.repos},
                                     ("accept", "reject"))
                    st.advance(factory, rid, "BLOCKED", str(exc))
                except FactoryError as exc:
                    st.advance(factory, rid, "FAILED", f"ship preparation failed: {exc}")
            return _script("prepare ship (drift + audit + commit messages + PR bodies)", prep)
        return _script("complete run (verified and prepared; publishing needs explicit authorization)",
                       lambda: (st.advance(factory, rid, "COMPLETED"), report.build(factory, rid)))

    raise FactoryError(f"no engine rule for state {status}")


def step(factory: Factory, run_id: str, dry_run: bool = False, max_actions: int = 120, runtime=None) -> dict:
    """Advance the run until it needs something the controller cannot do itself.

    With an interactive executor, agent handoffs are returned to the caller (the
    developer's Claude Code session runs them). With a programmatic executor
    (claude-cli, simulated, a future cloud runner) the engine runs them through
    the AgentExecutor port and continues; it still stops at every human gate.
    """
    if runtime is None:
        from .local import local_runtime
        runtime = local_runtime(factory)
    rt = runtime
    performed = []
    for _ in range(max_actions):
        if not dry_run:
            ingest_denials(rt, factory, run_id)
        s = st.load(factory, run_id)
        try:
            action = plan_next(factory, s, dry=dry_run, rt=rt)
        except FactoryError as exc:
            return {"kind": "error", "action": "plan next step", "message": str(exc), "performed": performed,
                    "status": s["status"]}
        if rt.on_action:
            rt.on_action({k: v for k, v in action.items() if k not in ("do", "prompt")})
        if action["kind"] == "script":
            if dry_run:
                return {"kind": "script", "action": action["action"], "status": s["status"]}
            try:
                action["do"]()
            except FactoryError as exc:
                return {"kind": "error", "action": action["action"], "message": str(exc), "performed": performed,
                        "status": st.load(factory, run_id)["status"]}
            performed.append(action["action"])
            continue
        if action["kind"] == "agent" and not dry_run and not rt.executor.interactive:
            task = AgentTask(run_id=run_id, role=action["role"], mode=action["mode"], iteration=action["iteration"],
                             subagent_type=action["subagent_type"], attempt=action["attempt"],
                             handoff_key=action["handoff_key"], expects=tuple(action["expects"]))
            outcome = rt.executor.run(task, action["prompt"])
            key = f"{task.role}:{task.mode}:{task.iteration}"
            with st.locked(factory, run_id) as state:
                state.setdefault("agent_usage", {})[key] = outcome.usage
            if outcome.status == "failed":
                rt.events.emit(run_id, "agent.failed", {"role": task.role, "mode": task.mode, "attempt": task.attempt,
                                                        "reason": "executor failure", "detail": outcome.detail},
                               stage=s["status"], iteration=s["iteration"])
            performed.append(f"agent {task.subagent_type} ({task.mode}, iteration {task.iteration}) via "
                             f"{rt.executor.name}: {outcome.status}")
            continue  # the engine validates the outputs (or re-dispatches) on the next pass
        action["performed"] = performed
        action["status"] = st.load(factory, run_id)["status"]
        return action
    raise FactoryError("step did not converge; inspect the run")


def decide_commands(run_id: str, d: dict) -> list:
    """The exact terminal command for each option of an open decision."""
    base = f"bin/factory decide {run_id} {d['id']}"
    if d["kind"] == "clarification":
        qs = [q["id"] for q in d.get("details", {}).get("questions", [])]
        return [f"{base} answer " + " ".join(f'--answer {q}="..."' for q in qs)
                + "   (or run it without --answer to be asked each question)"]
    extra = {"revise": ' --note "what the plan must change"', "set": " --reviewer @handle"}
    return [f"{base} {o}{extra.get(o, '')}" for o in d["options"]]


def resume(factory: Factory, run_id: str, note: str) -> dict:
    """Resume a halted run. A failed audit is discarded so it runs again against
    the current state (after the human fixed the cause); a failed review audit
    also discards that review so it is repeated on a new frozen revision."""
    s = st.load(factory, run_id)
    m = re.search(r"(implementer|qa|frozen) audit failed in iteration (\d+)", s.get("halt_reason") or "")
    if s["status"] in st.STOPPED and m:
        name, n = m.group(1), int(m.group(2))
        rd = factory.run_dir(run_id)
        stale = [rd / f"iter-{n}" / f"audit-{name}.json"]
        if name == "implementer":
            stale.append(rd / "snapshots" / f"qa-{n}-start.json")
        if name == "frozen":
            stale += [rd / "snapshots" / f"review-{n}.json"]
            review = rd / "reviewer" / f"iter-{n}.json"
            if review.exists():
                _reject(review)
        for p in stale:
            if p.exists():
                p.unlink()
    return st.resume(factory, run_id, note)


def drive(factory: Factory, run_id: str, runtime, max_rounds: int = 200) -> dict:
    """Unattended controller loop: run until the run reaches a durable outcome.

    Never waits for a person. Gates are authorized by policy or become BLOCKED
    decisions; a scripted error that `step` cannot handle ends the run FAILED.
    """
    from .events import emit
    emit(factory, run_id, "controller.started", {"executor": runtime.executor.name}, state=st.load(factory, run_id))
    try:
        for _ in range(max_rounds):
            a = step(factory, run_id, runtime=runtime)
            if a["kind"] in ("completed", "done", "blocked", "failed"):
                return a
            if a["kind"] == "error":
                st.advance(factory, run_id, "FAILED", f"{a['action']}: {a['message']}")
                continue
            # agent (interactive executor) or anything unexpected: never wait for input
            st.advance(factory, run_id, "FAILED",
                       f"unattended run cannot continue: unexpected '{a['kind']}' action with executor "
                       f"{runtime.executor.name}")
        st.advance(factory, run_id, "FAILED", "controller did not converge")
        return step(factory, run_id, runtime=runtime)
    finally:
        # The run stopped (COMPLETED, BLOCKED or FAILED): its compose
        # environments and the agents' egress proxy go away with it.
        from .composeenv import teardown
        teardown(factory, run_id)
        if hasattr(runtime.executor, "close"):
            runtime.executor.close()
        ingest_denials(runtime, factory, run_id)
        final = st.load(factory, run_id)
        if final["status"] in st.OUTCOMES:
            # Every outcome gets a report (BLOCKED and FAILED too), so the person
            # reads why the run stopped and what it needs, not only success.
            try:
                report.build(factory, run_id)
            except Exception as exc:    # the report never changes the outcome
                emit(factory, run_id, "run.halted", {"reason": f"report not written: {exc}"}, state=final)
        emit(factory, run_id, "controller.stopped", {"status": final["status"]}, state=final)


def status(factory: Factory, run_id: str) -> dict:
    from . import runner
    from .decisions import option_subject
    s = st.require_owner(factory, run_id, "see")
    nxt = step(factory, run_id, dry_run=True)
    gate = report._last_gate(factory, s)
    controller = runner.controller_state(factory, run_id)
    decisions = []
    for d in s.get("decisions", []):
        if d["status"] != "open":
            continue
        item = {k: d[k] for k in ("id", "kind", "summary", "options")}
        item["confirmation_codes"] = {o: approvals.confirmation_code(option_subject(run_id, d, o))
                                      for o in d["options"]}
        if factory.cloud_mode:
            item["where"] = ("human-only: ask the run owner with `factory cloud ask KEY OPTION` (/factory:approve); "
                             "their own plain reply confirms it")
        else:
            item["where"] = "human-only: the run owner runs the terminal command in `decide`"
            item["decide"] = decide_commands(run_id, d)
        decisions.append(item)
    outcome = s["status"] if s["status"] in st.OUTCOMES else "RUNNING"
    if outcome == "RUNNING" and controller and controller.get("interrupted"):
        outcome = "INTERRUPTED"
    return {"run_id": run_id, "status": s["status"], "outcome": outcome, "owner": s.get("owner"),
            "iteration": s["iteration"], "scope": s["scope"], "submitted_by": s.get("submitted_by"),
            "plan_approval": s.get("plan_approval", "human"),
            "stories": s["work_package"]["order"], "repositories": s["repository_order"],
            "gates": {g: v["approved"] for g, v in s["gates"].items()},
            "open_decisions": decisions,
            "policy_denials": len(s.get("policy_denials", [])),
            "open_findings": gate["counts"] if gate else None, "halt_reason": s.get("halt_reason"),
            "controller": controller, "default_run": factory.active_run() == run_id, "next": nxt,
            "routing": st.routing_record(s), "agents": _agent_progress(factory, run_id),
            **({"recover": f"bin/factory recover {run_id}"} if outcome == "INTERRUPTED" else {})}


def _agent_progress(factory: Factory, run_id: str) -> dict:
    """Agents completed and the one running, from the run's events."""
    path = factory.run_dir(run_id) / "events.jsonl"
    done, running = [], None
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            label = f"{e.get('data', {}).get('role')}:{e.get('data', {}).get('mode')}:{e.get('iteration')}"
            if e["type"] == "agent.started":
                running = label
            elif e["type"] in ("agent.completed", "agent.failed"):
                done.append(label + ("" if e["type"] == "agent.completed" else " (failed)"))
                running = None if running == label else running
    return {"completed": done, "running": running}
