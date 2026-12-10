"""Final run report with acceptance-criteria traceability."""
from __future__ import annotations

import re
from pathlib import Path

from .common import Factory, read_json
from .state import load


def acceptance_criteria(factory: Factory, run_id: str) -> list:
    path = factory.run_dir(run_id) / "analyst" / "analysis.json"
    if not path.exists():
        return []
    return [dict(ac, story=s["key"]) for s in read_json(path)["stories"] for ac in s["acceptance_criteria"]]


def _last_gate(factory: Factory, state: dict):
    for n in range(state["iteration"], -1, -1):
        p = factory.run_dir(state["run_id"]) / f"iter-{n}" / "gate.json"
        if p.exists():
            return read_json(p)
    return None


def traceability(factory: Factory, state: dict) -> list:
    rd = factory.run_dir(state["run_id"])
    scen = (rd / "qa" / "scenarios.md").read_text(encoding="utf-8") if (rd / "qa" / "scenarios.md").exists() else ""
    gate = _last_gate(factory, state) or {"open": []}
    rows = []
    for ac in acceptance_criteria(factory, state["run_id"]):
        ids = sorted(set(re.findall(re.escape(ac["id"]) + r"-S\d+", scen)))
        open_ids = [f["id"] for f in gate["open"] if f.get("acceptance_criterion") == ac["id"]]
        status = "open findings" if open_ids else ("verified" if ids and gate.get("decision") == "pass" else
                                                   "scenarios only" if ids else "not covered")
        rows.append({"id": ac["id"], "story": ac["story"], "text": ac["text"], "scenarios": ids,
                     "open_findings": open_ids, "status": status})
    return rows


def _cell(text: str, n: int = 90) -> str:
    text = " ".join(str(text).split()).replace("|", "\\|")
    return text if len(text) <= n else text[: n - 1] + "…"


def ac_table(rows) -> list:
    lines = ["| AC | Criterion | Scenarios | Status |", "|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['id']} | {_cell(r['text'])} | {', '.join(r['scenarios']) or '-'} | "
                     f"{r['status']}{' (' + ', '.join(r['open_findings']) + ')' if r['open_findings'] else ''} |")
    return lines


def build(factory: Factory, run_id: str) -> Path:
    s = load(factory, run_id)
    rd = factory.run_dir(run_id)
    out = [f"# Factory run report: {run_id}", "",
           f"- Status: {s['status']}" + (f" (halted: {s['halt_reason']})" if s.get("halt_reason") else ""),
           f"- Stories: {', '.join(s['work_package']['order'])} (source: {s['jira_source']})",
           f"- Scope: {s['scope']}; senior reviewer: {s.get('senior_reviewer') or '-'}",
           f"- Environment: {s.get('environment', 'development')} ({s.get('work_type', 'regular')}); "
           f"working branch: {s['branch']}",
           f"- Correction iterations used: {s['iteration']} of {s['max_fix_iterations']}", "",
           "## Repositories", "", "| Repository | Base | Base SHA | Branch | PR target | Drift |",
           "|---|---|---|---|---|---|"]
    for name in s["repository_order"]:
        i = s["repositories"][name]
        drift = i.get("drift", {})
        out.append(f"| {name} | {i['base_branch']} | {(i.get('base_sha') or '-')[:12]} | {i.get('branch') or '-'} | "
                   f"{i.get('pr_target', i['base_branch'])} | "
                   f"{'moved' if drift.get('drifted') else 'none' if drift else 'not checked'} |")
    out += ["", "## Human gates", "", "| Gate | Approved | By | Proof | Subject | At | Note |",
            "|---|---|---|---|---|---|---|"]
    for g, v in s["gates"].items():
        by = v["by"] or "-"
        if v.get("display_name"):
            by = f"{by} ({v['display_name']})"
        via = (v.get("actor") or {}).get("via")
        proof = (v.get("presence") or {}).get("channel") or (via if via == "task-submission" else "-")
        subject = ((v.get("subject") or {}).get("sha256") or "-")[:12]
        out.append(f"| {g} | {'yes' if v['approved'] else 'no'} | {_cell(by, 40)} | {proof} | {subject} | "
                   f"{v['at'] or '-'} | {_cell(v['note'] or '-', 60)} |")
    out += ["", "## Acceptance criteria", "", *ac_table(traceability(factory, s))]
    out += ["", "## Iterations", "", "| Iteration | Checks | Implementer audit | QA audit | Review revision | Gate |",
            "|---|---|---|---|---|---|"]
    for n in range(s["iteration"] + 1):
        it = rd / f"iter-{n}"
        if not it.exists():
            continue
        res = read_json(it / "checks" / "results.json") if (it / "checks" / "results.json").exists() else None

        def audit(name):
            p = it / f"audit-{name}.json"
            return ("ok" if read_json(p)["ok"] else "VIOLATION") if p.exists() else "-"
        gate = read_json(it / "gate.json") if (it / "gate.json").exists() else None
        out.append(f"| {n} | {('passed' if res['passed'] else 'failed') if res else '-'} | {audit('implementer')} | "
                   f"{audit('qa')} | {audit('frozen')} | "
                   f"{gate['decision'] + ' ' + str(gate['counts']) if gate else '-'} |")
    open_d = [d for d in s.get("decisions", []) if d["status"] == "open"]
    if open_d:
        from .engine import decide_commands
        out += ["", "## Open decisions (human-only, in a terminal)", ""]
        for d in open_d:
            out.append(f"- **{d['id']} {d['kind']}**: {_cell(d['summary'], 200)}")
            for q in d.get("details", {}).get("questions", []):
                out.append(f"  - {q['id']}: {_cell(q.get('question') or '', 400)}")
            out += [f"  - `{c}`" for c in decide_commands(run_id, d)]
    gate = _last_gate(factory, s)
    if gate:
        out += ["", "## Findings (latest gate)", ""]
        for title, items in (("Open", gate["open"]), ("Minor (not looped)", gate["minor"]),
                             ("Resolved", gate["resolved"])):
            out.append(f"**{title}:** " + ("; ".join(f"{f['id']} {_cell(f['title'], 80)}" for f in items) or "none"))
            out.append("")
    if (rd / "ship" / "record.json").exists():
        rec = read_json(rd / "ship" / "record.json")
        out += ["## Shipped", "", "| Repository | Commit | Pushed | PR |", "|---|---|---|---|"]
        out += [f"| {n} | {r['commit'][:12]} | {'yes' if r['pushed'] else 'no'} | {r.get('pr') or '-'} |"
                for n, r in rec["repos"].items()] + [""]
    faults = sorted(rd.glob("iter-*/fault.json"))
    if faults:
        out += ["## Fault injection (synthetic correction-loop test)", "",
                "The controller added a known defect after the implementer, before QA; QA and the reviewer "
                "were not told.", "", "| Iteration | Repository | File | Defect added |", "|---|---|---|---|"]
        for fp in faults:
            fj = read_json(fp)
            out.append(f"| {fj['iteration']} | {fj['repository']} | {fj['file']} | "
                       f"{'yes' if fj['appended'] else 'no, still present from the previous iteration'} |")
        out.append("")
    hand = sorted((rd / "handoffs").glob("*.json")) if (rd / "handoffs").exists() else []
    out += ["## Agent handoffs", ""] + [f"- {p.stem}" for p in hand] + [""]
    events = [h for h in s["history"] if h["event"] in ("gate_approved", "resumed", "senior_reviewer_set")
              or h["event"] == "decision_required"
              or (h["event"] == "transition" and h.get("to") in ("PLANNING", "BLOCKED", "FAILED", "COMPLETED",
                                                                   "SHIPPED"))]
    out += ["## Human interventions and notable transitions", ""]
    out += [f"- {h['at']} {h['event']} " + ", ".join(f"{k}={v}" for k, v in h.items() if k not in ("at", "event") and v)
            for h in events] or ["- none"]
    path = rd / "report.md"
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    return path
