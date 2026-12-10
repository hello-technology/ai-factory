"""Deterministic checks, findings validation, triage and the correction loop."""
from __future__ import annotations

import copy
import json
import unittest

from .fixtures import FAKE_TOKEN, World

from factory_lib import checks, findings, state
from factory_lib.common import FactoryError


def doc(source, rid, iteration, items=(), resolved=(), verdict=None):
    items = list(items)
    if verdict is None:
        verdict = "fail" if any(i["severity"] in ("blocking", "major") for i in items) else "pass"
    return {"schema_version": 1, "source": source, "run_id": rid, "iteration": iteration, "verdict": verdict,
            "findings": items, "resolved_findings": list(resolved)}


def finding(fid, severity="major", title="Missing validation for empty rating", **extra):
    return {"id": fid, "severity": severity, "category": "functional", "title": title,
            "evidence": "POST /ratings with empty body returns 500", **extra}


class ChecksTests(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.f, self.rid = self.w.run_verifying()

    def tearDown(self):
        self.w.close()

    def test_checks_record_results_revision_and_redacted_logs(self):
        summary = checks.run_checks(self.f, self.rid, 0)
        self.assertTrue(summary["passed"])
        self.assertEqual([(r["repository"], r["check"]) for r in summary["results"]],
                         [("common", "check"), ("svc", "check")])
        self.assertIn("svc", summary["revision"])
        log = (self.f.run_dir(self.rid) / summary["results"][1]["log"]).read_text()
        self.assertIn("all checks passed", log)
        self.assertNotIn(FAKE_TOKEN, log)
        self.assertIn("[REDACTED]", log)
        fd = json.loads((self.f.run_dir(self.rid) / "iter-0" / "checks" / "findings.json").read_text())
        self.assertEqual(findings.validate_document(fd), [])
        self.assertEqual(fd["verdict"], "pass")
        with self.assertRaisesRegex(FactoryError, "immutable"):
            checks.run_checks(self.f, self.rid, 0)

    def test_failed_check_becomes_blocking_finding(self):
        (self.w.worktree(self.f, self.rid, "svc") / "FAIL").write_text("")
        summary = checks.run_checks(self.f, self.rid, 0)
        self.assertFalse(summary["passed"])
        fd = json.loads((self.f.run_dir(self.rid) / "iter-0" / "checks" / "findings.json").read_text())
        self.assertEqual([x["id"] for x in fd["findings"]], ["CHK-svc-check"])
        self.assertEqual(fd["findings"][0]["severity"], "blocking")
        self.assertIn("simulated test failure", fd["findings"][0]["evidence"])
        self.assertNotIn(FAKE_TOKEN, json.dumps(fd))

    def test_iteration_must_match_state(self):
        with self.assertRaisesRegex(FactoryError, "iteration 0"):
            checks.run_checks(self.f, self.rid, 1)


class ValidationTests(unittest.TestCase):
    def test_schema_violations_are_reported(self):
        good = doc("qa", "RUN-1", 0, [finding("QA-1")])
        self.assertEqual(findings.validate_document(good), [])
        bad_cases = {
            "missing evidence": lambda d: d["findings"][0].pop("evidence"),
            "unknown field": lambda d: d["findings"][0].update(note="x"),
            "bad severity": lambda d: d["findings"][0].update(severity="critical"),
            "bad story key": lambda d: d["findings"][0].update(story="ha-1"),
            "pass with blocking": lambda d: d.update(verdict="pass"),
            "duplicate ids": lambda d: d["findings"].append(copy.deepcopy(d["findings"][0])),
            "bad source": lambda d: d.update(source="implementer"),
            "line zero": lambda d: d["findings"][0].update(line=0),
            "bool iteration": lambda d: d.update(iteration=True),
        }
        for label, mutate in bad_cases.items():
            d = copy.deepcopy(good)
            mutate(d)
            with self.subTest(label):
                self.assertNotEqual(findings.validate_document(d), [])


class GateLoopTests(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.f, self.rid = self.w.run_verifying()
        self.svc = self.w.worktree(self.f, self.rid, "svc")

    def tearDown(self):
        self.w.close()

    def put(self, source, iteration, items=(), resolved=()):
        folder = {"qa": "qa", "review": "reviewer"}[source]
        path = self.f.run_dir(self.rid) / folder / f"iter-{iteration}.json"
        path.write_text(json.dumps(doc(source, self.rid, iteration, items, resolved)))

    def test_gate_fails_closed_on_missing_or_invalid_findings(self):
        checks.run_checks(self.f, self.rid, 0)
        with self.assertRaisesRegex(FactoryError, "missing qa findings"):
            findings.gate(self.f, self.rid, 0)
        self.put("qa", 0)
        (self.f.run_dir(self.rid) / "reviewer" / "iter-0.json").write_text('{"findings": "none"}')
        with self.assertRaisesRegex(FactoryError, "invalid review findings"):
            findings.gate(self.f, self.rid, 0)

    def test_gate_rejects_findings_for_another_iteration(self):
        checks.run_checks(self.f, self.rid, 0)
        self.put("qa", 0)
        path = self.f.run_dir(self.rid) / "reviewer" / "iter-0.json"
        path.write_text(json.dumps(doc("review", self.rid, 1)))
        with self.assertRaisesRegex(FactoryError, "do not match"):
            findings.gate(self.f, self.rid, 0)

    def test_full_correction_loop_with_dedupe_carry_over_and_halt(self):
        # Iteration 0: a failing check, a QA defect also found by review, and a minor review note.
        (self.svc / "FAIL").write_text("")
        checks.run_checks(self.f, self.rid, 0)
        self.put("qa", 0, [finding("QA-1", "major", file="src/App.java", line=10, repository="svc")])
        self.put("review", 0, [
            finding("REV-1", "blocking", file="src/App.java", line=10, repository="svc"),
            finding("REV-2", "major", title="Service bypasses repository layer"),
            finding("REV-3", "minor", title="Rename variable for clarity")])
        g0 = findings.gate(self.f, self.rid, 0)
        self.assertEqual(g0["decision"], "fix")
        open_ids = {f["id"]: f for f in g0["open"]}
        self.assertEqual(set(open_ids), {"CHK-svc-check", "QA-1", "REV-2"})
        self.assertEqual(open_ids["QA-1"]["severity"], "blocking", "duplicate keeps the highest severity")
        self.assertEqual(open_ids["QA-1"]["sources"], ["qa", "review"])
        self.assertEqual([m["id"] for m in g0["minor"]], ["REV-3"])
        fix = json.loads((self.f.run_dir(self.rid) / "iter-0" / "fix-request.json").read_text())
        self.assertEqual({x["id"] for x in fix["findings"]}, {"CHK-svc-check", "QA-1", "REV-2"})
        with self.assertRaisesRegex(FactoryError, "cannot move to FINAL_REPORT"):
            state.advance(self.f, self.rid, "FINAL_REPORT")
        state.advance(self.f, self.rid, "FIXING")
        state.advance(self.f, self.rid, "VERIFYING")
        self.assertEqual(state.load(self.f, self.rid)["iteration"], 1)

        # Iteration 1: check fixed, QA confirms QA-1 resolved, review silent on REV-2 -> carried over.
        (self.svc / "FAIL").unlink()
        checks.run_checks(self.f, self.rid, 1)
        self.put("qa", 1, resolved=[{"id": "QA-1", "evidence": "acceptance test passes"}])
        self.put("review", 1)
        g1 = findings.gate(self.f, self.rid, 1)
        self.assertEqual({r["id"] for r in g1["resolved"]}, {"CHK-svc-check", "QA-1"})
        self.assertEqual([f["id"] for f in g1["open"]], ["REV-2"])
        self.assertTrue(g1["open"][0]["carried_over"])
        self.assertEqual(g1["decision"], "fix")
        state.advance(self.f, self.rid, "FIXING")
        state.advance(self.f, self.rid, "VERIFYING")

        # Iteration 2: still unresolved -> correction limit reached -> halt.
        checks.run_checks(self.f, self.rid, 2)
        self.put("qa", 2)
        self.put("review", 2, [finding("REV-2b", "major", title="Service bypasses repository layer")])
        g2 = findings.gate(self.f, self.rid, 2)
        self.assertEqual(g2["decision"], "halt")
        with self.assertRaises(FactoryError):
            state.advance(self.f, self.rid, "FIXING")
        self.assertEqual(state.advance(self.f, self.rid, "FAILED", "correction limit")["status"], "FAILED")

    def test_clean_iteration_passes_to_final_report(self):
        checks.run_checks(self.f, self.rid, 0)
        self.put("qa", 0)
        self.put("review", 0, [finding("REV-9", "minor", title="Consider a clearer log message")])
        g = findings.gate(self.f, self.rid, 0)
        self.assertEqual(g["decision"], "pass")
        self.assertEqual(state.advance(self.f, self.rid, "FINAL_REPORT")["status"], "FINAL_REPORT")
        with self.assertRaisesRegex(FactoryError, "prepare the ship step"):
            state.advance(self.f, self.rid, "COMPLETED")
        with self.assertRaisesRegex(FactoryError, "not allowed"):
            state.advance(self.f, self.rid, "SHIPPED")


if __name__ == "__main__":
    unittest.main()
