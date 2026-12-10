"""Findings validation, de-duplication, triage and the per-iteration gate.

Fails closed: a missing or invalid findings file stops the gate instead of
being treated as "no findings".
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .common import CODE_ROOT, Factory, FactoryError, read_json, write_json_atomic
from .state import load

SCHEMA_PATH = CODE_ROOT / "schemas" / "findings.schema.json"
SEVERITY_RANK = {"minor": 1, "major": 2, "blocking": 3}
ACTIONABLE = {"blocking", "major"}
_TYPES = {"object": dict, "array": list, "string": str, "integer": int, "boolean": bool, "null": type(None)}


def _schema() -> dict:
    with open(SCHEMA_PATH, encoding="utf-8") as fh:
        return json.load(fh)


def _validate(value, schema: dict, path: str, errors: list) -> None:
    """Validator for the JSON Schema subset used by schemas/findings.schema.json."""
    types = schema.get("type")
    if types:
        types = [types] if isinstance(types, str) else types
        ok = any(isinstance(value, _TYPES[t]) and not (t == "integer" and isinstance(value, bool)) for t in types)
        if not ok:
            errors.append(f"{path}: expected {' or '.join(types)}")
            return
    if value is None:
        return
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: must be one of {schema['enum']}")
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            errors.append(f"{path}: too short")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{path}: longer than {schema['maxLength']} characters")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(f"{path}: does not match {schema['pattern']}")
    if isinstance(value, int) and not isinstance(value, bool) and value < schema.get("minimum", value):
        errors.append(f"{path}: below minimum {schema['minimum']}")
    if isinstance(value, list):
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(f"{path}: more than {schema['maxItems']} items")
        for i, item in enumerate(value):
            _validate(item, schema.get("items", {}), f"{path}[{i}]", errors)
    if isinstance(value, dict):
        props = schema.get("properties", {})
        for key in schema.get("required", []):
            if key not in value:
                errors.append(f"{path}: missing required field {key!r}")
        for key, item in value.items():
            if key in props:
                _validate(item, props[key], f"{path}.{key}", errors)
            elif schema.get("additionalProperties") is False:
                errors.append(f"{path}: unexpected field {key!r}")


def validate_document(doc) -> list:
    errors: list = []
    _validate(doc, _schema(), "$", errors)
    if not errors:
        ids = [f["id"] for f in doc["findings"]]
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        if dupes:
            errors.append(f"$.findings: duplicate ids {dupes}")
        if doc["verdict"] == "pass" and any(f["severity"] in ACTIONABLE for f in doc["findings"]):
            errors.append("$.verdict: 'pass' is inconsistent with blocking or major findings")
    return errors


def validate_file(path: Path) -> list:
    try:
        doc = read_json(Path(path))
    except FactoryError as exc:
        return [str(exc)]
    return validate_document(doc)


def _key(f: dict) -> tuple:
    title = re.sub(r"[^a-z0-9]+", " ", f["title"].lower()).strip()
    return (f.get("repository") or "", f.get("file") or "", f.get("line") or 0, title)


def _merge(findings) -> list:
    merged: dict = {}
    for f in findings:
        k = _key(f)
        if k not in merged:
            merged[k] = dict(f, sources=[f["source"]], duplicates=[])
            continue
        m = merged[k]
        m["sources"] = sorted(set(m["sources"]) | {f["source"]})
        m["duplicates"].append(f["id"])
        if SEVERITY_RANK[f["severity"]] > SEVERITY_RANK[m["severity"]]:
            m["severity"] = f["severity"]
    return list(merged.values())


def finding_paths(factory: Factory, run_id: str, iteration: int) -> dict:
    run = factory.run_dir(run_id)
    return {"checks": run / f"iter-{iteration}" / "checks" / "findings.json",
            "qa": run / "qa" / f"iter-{iteration}.json",
            "review": run / "reviewer" / f"iter-{iteration}.json"}


def gate(factory: Factory, run_id: str, iteration: int) -> dict:
    state = load(factory, run_id)
    if iteration != state["iteration"]:
        raise FactoryError(f"run is at iteration {state['iteration']}, not {iteration}")
    out_path = factory.run_dir(run_id) / f"iter-{iteration}" / "gate.json"
    if out_path.exists():
        raise FactoryError(f"the gate for iteration {iteration} already ran")
    docs, current, resolved_ids = {}, [], set()
    for source, path in finding_paths(factory, run_id, iteration).items():
        if not path.exists():
            raise FactoryError(f"missing {source} findings: {path}")
        errors = validate_file(path)
        if errors:
            raise FactoryError(f"invalid {source} findings ({path}): " + "; ".join(errors[:10]))
        doc = read_json(path)
        if doc["source"] != source or doc["run_id"] != run_id or doc["iteration"] != iteration:
            raise FactoryError(f"{path}: source/run_id/iteration do not match the gate")
        docs[source] = doc
        current += [dict(f, source=source) for f in doc["findings"]]
        resolved_ids |= {r["id"] for r in doc.get("resolved_findings", [])}

    merged = _merge(current)
    present = {f["id"] for f in merged} | {d for f in merged for d in f["duplicates"]}
    present_keys = {_key(f) for f in merged}
    check_ids_now = {f["id"] for f in docs["checks"]["findings"]}

    carried, resolved = [], []
    if iteration > 0:
        prev = read_json(factory.run_dir(run_id) / f"iter-{iteration - 1}" / "gate.json")
        for p in prev["open"]:
            pid = p["id"]
            if pid in present or _key(p) in present_keys:
                continue  # reported again this iteration
            if pid in resolved_ids or (p["source"] == "checks" and pid not in check_ids_now):
                resolved.append({"id": pid, "title": p["title"]})
            else:
                carried.append(dict(p, carried_over=True))
    open_actionable = [f for f in merged + carried if f["severity"] in ACTIONABLE]
    minor = [f for f in merged + carried if f["severity"] not in ACTIONABLE]
    open_actionable.sort(key=lambda f: (-SEVERITY_RANK[f["severity"]], f["id"]))

    if not open_actionable:
        decision = "pass"
    elif iteration < state["max_fix_iterations"]:
        decision = "fix"
    else:
        decision = "halt"
    result = {"run_id": run_id, "iteration": iteration, "decision": decision,
              "max_fix_iterations": state["max_fix_iterations"],
              "counts": {"open": len(open_actionable), "minor": len(minor), "resolved": len(resolved),
                         "carried_over": len(carried)},
              "open": open_actionable, "minor": minor, "resolved": resolved}
    write_json_atomic(out_path, result)
    if decision == "fix":
        keep = ("id", "severity", "category", "title", "story", "acceptance_criterion", "repository", "file",
                "line", "evidence", "reproduction", "expected", "actual", "suggested_fix", "sources")
        write_json_atomic(out_path.parent / "fix-request.json", {
            "run_id": run_id, "iteration": iteration,
            "findings": [{k: f[k] for k in keep if f.get(k) is not None} for f in open_actionable]})
    return result
