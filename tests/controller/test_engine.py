"""Phase C: workflow engine, handoffs, gates, resume, and the full simulated workflow
on synthetic multi-story, multi-repository sandbox projects."""
from __future__ import annotations

import argparse
import contextlib
import dataclasses
import io
import json
import os
import sys
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from .fixtures import World, g

from factory_lib import decisions, engine, handoff, sandbox, ship, state, workspace
from factory_lib.common import Factory, FactoryError, read_json


class SandboxWorld:
    """A factory root with a synthetic sandbox (two repos, two mock Jira stories)."""

    def __init__(self):
        self.base = World()  # isolated git env
        self.tmp = self.base.tmp
        self.root = self.tmp / "sfactory"
        for d in ("config", "registry", "runs"):
            (self.root / d).mkdir(parents=True)
        (self.root / "config" / "factory.toml").write_text(
            f'[workspace]\nrepos_root = "{self.tmp}/repos"\nworktrees_root = "{self.tmp}/swt"\n'
            f'sandbox_root = "{self.tmp}/sandbox"\n[workflow]\nmax_fix_iterations = 2\n'
            "[executor]\nrequire_guard = false\n")
        (self.root / "registry" / "repositories.toml").write_text(
            'schema_version = 1\n[[repository]]\nname = "placeholder"\nremote = "git@github.com:o/p.git"\n'
            'path = "placeholder"\nbase_branch = "main"\nstack = "spring-gradle"\narea = "backend"\n'
            "[repository.ai_policy]\napproved = false\n")
        self.f = Factory(self.root)
        sandbox.create(self.f)

    def close(self):
        self.base.close()

    def new_run(self, scope="backend", stories=("SBX-2", "SBX-1"), senior="@sandbox.senior"):
        s = state.new_run(self.f, list(stories), scope, story_deps=["SBX-2=SBX-1"] if len(stories) > 1 else [],
                          mock_jira=str(self.f.sandbox_root / "jira"), senior_reviewer=senior,
                          submitted_by="Test Developer")
        state.activate(self.f, s["run_id"], switch=True)
        return s["run_id"]

    def drive(self, rid, stop=lambda a: False, publish=True, max_steps=60, approve_plan=True):
        """Run the engine with simulated agents (interactive executor) and no human
        input until `stop(action)` or a durable outcome. The human plan review is
        answered (approve) if `approve_plan`; a COMPLETED run is then published
        (an explicit, separate authorization) if `publish`."""
        for _ in range(max_steps):
            a = engine.step(self.f, rid)
            if a["kind"] == "blocked" and approve_plan and not stop(a):
                review = next((d for d in state.load(self.f, rid)["decisions"]
                               if d["kind"] == "plan_review" and d["status"] == "open"), None)
                if review:
                    decisions.resolve(self.f, rid, review["id"], "approve", "Test Developer", "plan reviewed")
                    engine.resume(self.f, rid, "plan approved")
                    continue
            if stop(a) or a["kind"] in ("done", "blocked", "failed", "error"):
                return a
            if a["kind"] == "agent":
                sandbox.simulate_agent(self.f, rid, a)
            elif a["kind"] == "completed":
                if not publish:
                    return a
                ship.publish(self.f, rid, "Test Developer", "test publish")
            else:
                return a
        raise AssertionError("workflow did not finish")


class FullWorkflowTests(unittest.TestCase):
    """POC 01 + POC 02 shape: 2 related stories, 2 dependent repositories, defect/fix loop."""

    @classmethod
    def setUpClass(cls):
        cls.w = SandboxWorld()
        cls.result = sandbox.demo(cls.w.f)  # recreates the sandbox, fingerprints checkouts before/after
        cls.rid = cls.result["run_id"]
        cls.rd = cls.w.f.run_dir(cls.rid)
        cls.s = state.load(cls.w.f, cls.rid)
        cls.dev_files_after = sorted(os.listdir(cls.w.f.sandbox_root / "checkouts" / "sbx-api"))

    @classmethod
    def tearDownClass(cls):
        cls.w.close()

    def test_run_ships_after_one_fix_iteration(self):
        self.assertEqual(self.result["final_status"], "SHIPPED", self.result["transcript"])
        self.assertEqual(self.s["iteration"], 1)
        g0, g1 = read_json(self.rd / "iter-0" / "gate.json"), read_json(self.rd / "iter-1" / "gate.json")
        self.assertEqual(g0["decision"], "fix")
        self.assertEqual({f["id"] for f in g0["open"]},
                         {"CHK-sbx-lib-test", "CHK-sbx-api-test", "QA-SBX-1-AC2-S3", "QA-SBX-2-AC2-S1"})
        self.assertEqual([f["id"] for f in g0["minor"]], ["REV-msg"])
        self.assertEqual(g1["decision"], "pass")
        self.assertEqual({r["id"] for r in g1["resolved"]}, {f["id"] for f in g0["open"]})

    def test_work_package_and_repositories_are_ordered_by_dependencies(self):
        self.assertEqual(self.s["work_package"]["order"], ["SBX-1", "SBX-2"])
        self.assertEqual(self.s["repository_order"], ["sbx-lib", "sbx-api"])
        for name in ("sbx-lib", "sbx-api"):
            self.assertEqual(len(self.s["repositories"][name]["base_sha"]), 40)

    def test_developer_checkouts_are_untouched(self):
        self.assertTrue(self.result["checkouts_unchanged"])
        self.assertIn("DEVELOPER-NOTES.txt", self.dev_files_after)
        self.assertNotIn("tests", [p for p in self.dev_files_after if p == "acceptance"])
        api = self.w.f.sandbox_root / "checkouts" / "sbx-api"
        self.assertEqual(g(["symbolic-ref", "HEAD"], api), "refs/heads/development")
        self.assertNotIn("validate_rating", (api / "src" / "ratingapi" / "__init__.py").read_text())

    def test_routine_gates_by_submission_plan_and_publish_by_a_person(self):
        import os
        import pwd
        me = pwd.getpwuid(os.getuid()).pw_name
        approvals = [h for h in self.s["history"] if h["event"] == "gate_approved"]
        self.assertEqual([a["gate"] for a in approvals], ["repo_selection", "plan", "ship"])
        # Only the repository selection is routine; the plan and publishing are the owner's, with proof.
        self.assertEqual([a["by"] for a in approvals], ["sandbox developer (simulated)", me, me])
        vias = [self.s["gates"][g]["actor"]["via"] for g in ("repo_selection", "plan", "ship")]
        self.assertEqual(vias, ["task-submission", "decision", "publish-command"])
        self.assertIsNone(self.s["gates"]["repo_selection"]["presence"])
        for g in ("plan", "ship"):
            rec = self.s["gates"][g]
            self.assertEqual(rec["presence"]["channel"], "simulated (sandbox demo)")
            self.assertEqual(rec["presence"]["confirmed_code"], rec["subject"]["sha256"][:8] if g == "ship"
                             else rec["presence"]["confirmed_code"])
        (review,) = self.s["decisions"]
        self.assertEqual((review["kind"], review["status"], review["resolution"]["option"]),
                         ("plan_review", "resolved", "approve"))
        self.assertEqual(review["details"]["plan_sha256"], self.s["gates"]["plan"]["subject"]["sha256"])
        order = [h.get("to") for h in self.s["history"] if h["event"] == "transition"]
        self.assertLess(order.index("QA_SCENARIOS"), order.index("IMPLEMENTING"))
        self.assertLess(order.index("PLAN_APPROVAL"), order.index("QA_SCENARIOS"))

    def test_scenarios_frozen_before_implementation_and_unchanged(self):
        digest = self.s["scenarios_sha256"]
        self.assertEqual((self.rd / "qa" / "scenarios.sha256").read_text().strip(), digest)
        state.verify_scenarios(self.w.f, self.s)
        events = [h["event"] for h in self.s["history"]]
        first_impl = next(i for i, h in enumerate(self.s["history"])
                          if h["event"] == "handoff" and h["agent"] == "factory-implementer")
        self.assertLess(events.index("scenarios_frozen"), first_impl)

    def test_handoffs_give_qa_and_review_only_their_intended_context(self):
        records = [read_json(p) for p in sorted((self.rd / "handoffs").glob("*.json"))]
        self.assertEqual([(r["role"], r["mode"], r["iteration"]) for r in records], [
            ("analyst", "requirements", 0), ("analyst", "plan", 0), ("qa", "scenarios", 0),
            ("implementer", "implement", 0), ("qa", "verify", 0), ("reviewer", "review", 0),
            ("implementer", "fix", 1), ("qa", "verify", 1), ("reviewer", "review", 1)])
        for r in records:
            reads = [i["key"] for i in r["inputs"]]
            self.assertTrue(all(i["sha256"] for i in r["inputs"]), f"unrecorded input in {r['role']}")
            self.assertNotIn("prompt", r, "prompts are rendered per executor, never persisted")
            self.assertEqual(len(r["prompt_sha256"]), 64)
            if r["role"] in ("qa", "reviewer"):
                self.assertFalse([x for x in reads if x.startswith(("analyst/plan", "analyst/analysis",
                                                                    "implementer/", "iter-"))], reads)
                self.assertIn("implementer/", r["hidden"])
            if r["role"] == "qa" and r["mode"] == "scenarios":
                self.assertEqual(reads, ["analyst/requirements.md"])
        fix = next(r for r in records if r["mode"] == "fix")
        self.assertIn("iter-0/fix-request.json", [i["key"] for i in fix["inputs"]])

    def test_audits_and_stable_review_revision(self):
        for n in (0, 1):
            for name in ("implementer", "qa", "frozen"):
                self.assertTrue(read_json(self.rd / f"iter-{n}" / f"audit-{name}.json")["ok"], (n, name))
            checks_ = read_json(self.rd / f"iter-{n}" / "checks" / "results.json")
            self.assertEqual(checks_["passed"], n == 1)
            self.assertEqual(checks_["changed_during_checks"], [])

    def test_report_and_linked_pr_bodies(self):
        report_md = (self.rd / "report.md").read_text()
        for ac in ("SBX-1-AC1", "SBX-1-AC2", "SBX-2-AC1", "SBX-2-AC2"):
            self.assertRegex(report_md, rf"\| {ac} \|.*\| verified \|")
        self.assertIn("- Status: SHIPPED", report_md)
        self.assertRegex(report_md, r"\| ship \| yes \| \S+ \(sandbox developer \(simulated\)\) \| "
                                    r"simulated \(sandbox demo\) \| [0-9a-f]{12} \|")
        self.assertRegex(report_md, r"\| plan \| yes \| \S+ \(sandbox developer \(simulated\)\) \| "
                                    r"simulated \(sandbox demo\) \|")
        self.assertIn("## Shipped", report_md)
        prepared = read_json(self.rd / "ship" / "prepared.json")
        self.assertEqual(list(prepared["repos"]), ["sbx-lib", "sbx-api"])
        body = (self.rd / prepared["repos"]["sbx-api"]["pr_body_key"]).read_text()
        self.assertIn("- sbx-lib: branch", body)
        self.assertIn("(this PR)", body)
        self.assertIn("@sandbox.senior", body)
        record = read_json(self.rd / "ship" / "record.json")
        for name, r in record["repos"].items():
            remote = self.w.f.sandbox_root / "remotes" / f"{name}.git"
            self.assertEqual(g(["--git-dir", str(remote), "rev-parse", self.s["branch"]], self.tmp_dir()), r["commit"])

    def tmp_dir(self):
        return self.w.tmp


class EngineBehaviourTests(unittest.TestCase):
    def setUp(self):
        self.w = SandboxWorld()
        self.f = self.w.f

    def tearDown(self):
        self.w.close()

    def test_dry_run_has_no_side_effects(self):
        rid = self.w.new_run()
        a1, a2 = engine.step(self.f, rid, dry_run=True), engine.step(self.f, rid, dry_run=True)
        self.assertEqual(a1, a2)
        self.assertFalse((self.f.run_dir(rid) / "handoffs").exists())
        self.assertEqual(state.load(self.f, rid)["status"], "INIT")

    def test_agent_without_output_is_retried_then_halted_and_can_resume(self):
        rid = self.w.new_run()
        a = engine.step(self.f, rid)
        self.assertEqual((a["kind"], a["attempt"]), ("agent", 1))
        self.assertEqual(engine.step(self.f, rid)["attempt"], 2)  # interrupted agent: dispatched again
        failed = engine.step(self.f, rid)
        self.assertEqual((failed["kind"], state.load(self.f, rid)["status"]), ("failed", "FAILED"))
        self.assertIn("no valid output after 2 attempts", failed["reason"])
        engine.resume(self.f, rid, "developer: retry, Jira was down")
        self.assertEqual(engine.step(self.f, rid)["attempt"], 1)

    def test_invalid_agent_output_is_rejected_and_redispatched_with_errors(self):
        rid = self.w.new_run()
        a = engine.step(self.f, rid)
        sandbox.simulate_agent(self.f, rid, a)
        path = self.f.run_dir(rid) / "analyst" / "analysis.json"
        doc = json.loads(path.read_text())
        doc["repositories"] = [{"name": "not-registered", "reason": "guess"}]
        path.write_text(json.dumps(doc))
        again = engine.step(self.f, rid)
        self.assertEqual((again["kind"], again["attempt"]), ("agent", 2))
        self.assertIn("not-registered is not in the registry", again["prompt"])
        self.assertTrue((path.parent / "analysis.json.rejected-1").exists())

    def test_blocking_question_blocks_with_a_decision_then_resumes(self):
        rid = self.w.new_run()
        a = engine.step(self.f, rid)
        sandbox.simulate_agent(self.f, rid, a)
        path = self.f.run_dir(rid) / "analyst" / "analysis.json"
        doc = json.loads(path.read_text())
        doc["questions"][0]["blocking"] = True
        path.write_text(json.dumps(doc))
        blocked = engine.step(self.f, rid)
        self.assertEqual((blocked["kind"], state.load(self.f, rid)["status"]), ("blocked", "BLOCKED"))
        d = blocked["decisions"][0]
        self.assertEqual((d["kind"], d["options"]), ("clarification", ["answer"]))
        self.assertEqual(engine.step(self.f, rid)["kind"], "blocked")        # durable: never waits
        with self.assertRaisesRegex(FactoryError, "decide D1 first"):
            engine.resume(self.f, rid, "too early")
        with self.assertRaisesRegex(FactoryError, "answer every question"):
            decisions.resolve(self.f, rid, "D1", "answer", "Jane Developer")
        decisions.resolve(self.f, rid, "D1", "answer", "Jane Developer", answers={"Q1": "no, 0 is invalid input"})
        engine.resume(self.f, rid, "answered")
        again = engine.step(self.f, rid)  # archived analysis; analyst re-runs with clarifications
        self.assertEqual((again["kind"], again["role"], again["attempt"]), ("agent", "analyst", 1))
        self.assertIn("clarifications.md", again["prompt"])
        self.assertTrue((self.f.run_dir(rid) / "analyst" / "archive" / "v1" / "analysis.json").exists())

    def test_scope_expansion_blocks_until_a_human_decides(self):
        rid = self.w.new_run(scope="frontend")
        with self.assertRaisesRegex(FactoryError, "only be approved in state REPO_SELECTION"):
            state.approve(self.f, rid, "repo_selection", "dev")
        blocked = self.w.drive(rid)
        self.assertEqual(blocked["kind"], "blocked")
        d = blocked["decisions"][0]
        self.assertEqual((d["kind"], d["details"]["repositories"]), ("scope_expansion", ["sbx-api"]))
        decisions.resolve(self.f, rid, d["id"], "approve", "Jane Developer", "API change agreed with backend")
        s = state.load(self.f, rid)
        self.assertEqual(s["gates"]["repo_selection"]["actor"]["via"], "decision")
        engine.resume(self.f, rid, "scope expansion approved")
        self.assertEqual(self.w.drive(rid)["kind"], "done")
        with self.assertRaisesRegex(FactoryError, "only be approved in state COMPLETED"):
            state.approve(self.f, rid, "ship", "dev")

    def test_missing_senior_reviewer_blocks_and_rejecting_a_decision_fails_the_run(self):
        rid = self.w.new_run(senior=None)
        blocked = self.w.drive(rid)
        self.assertEqual(blocked["decisions"][0]["kind"], "senior_reviewer")
        with self.assertRaisesRegex(FactoryError, "--reviewer"):
            decisions.resolve(self.f, rid, "D1", "set", "Jane Developer")
        decisions.resolve(self.f, rid, "D1", "set", "Jane Developer", reviewer="@lead")
        engine.resume(self.f, rid, "reviewer named")
        self.assertEqual(self.w.drive(rid, publish=False)["kind"], "completed")
        rid2 = self.w.new_run(scope="mobile")
        d = self.w.drive(rid2)["decisions"][0]
        decisions.resolve(self.f, rid2, d["id"], "reject", "Jane Developer", "not in this task")
        self.assertEqual(state.load(self.f, rid2)["status"], "FAILED")

    def test_restricted_notes_do_not_block_when_no_repository_reserves_categories(self):
        rid = self.w.new_run()
        a = engine.step(self.f, rid)
        sandbox.simulate_agent(self.f, rid, a)
        path = self.f.run_dir(rid) / "analyst" / "analysis.json"
        doc = json.loads(path.read_text())
        doc["restricted_changes"] = ["rating logic is senior-only in some repositories (awareness only)"]
        path.write_text(json.dumps(doc))
        self.assertEqual(self.w.drive(rid, publish=False)["kind"], "completed")

    def test_restricted_changes_block_before_implementation(self):
        reg = self.f.sandbox_registry_path
        reg.write_text(reg.read_text().replace('policy_source = "CLAUDE.md"',
                                               'policy_source = "CLAUDE.md"\nsenior_only = ["scoring logic"]', 1))
        rid = self.w.new_run()
        a = engine.step(self.f, rid)
        sandbox.simulate_agent(self.f, rid, a)
        path = self.f.run_dir(rid) / "analyst" / "analysis.json"
        doc = json.loads(path.read_text())
        doc["restricted_changes"] = ["aggregation/scoring logic that drives visible ratings"]
        path.write_text(json.dumps(doc))
        blocked = self.w.drive(rid)
        self.assertEqual(blocked["decisions"][0]["kind"], "restricted_change")
        self.assertFalse(list((self.f.run_dir(rid) / "handoffs").glob("*implementer*")))
        decisions.resolve(self.f, rid, "D1", "approve", "Senior Owner", "owned by senior dev")
        engine.resume(self.f, rid, "senior owner approved")
        self.assertEqual(self.w.drive(rid)["kind"], "done")

    def test_scenarios_changed_after_freeze_halt_the_run(self):
        rid = self.w.new_run()
        a = self.w.drive(rid, stop=lambda a: a["kind"] == "agent" and a["role"] == "implementer")
        self.assertEqual(a["status"], "IMPLEMENTING")
        sandbox.simulate_agent(self.f, rid, a)
        (self.f.run_dir(rid) / "qa" / "scenarios.md").write_text("weakened\n")
        failed = engine.step(self.f, rid)
        self.assertEqual(failed["kind"], "failed")
        self.assertIn("changed after they were frozen", failed["reason"])

    def test_implementer_touching_acceptance_tests_halts_then_resumes_after_revert(self):
        rid = self.w.new_run()
        # Reach the first fix: iteration 0 QA wrote acceptance tests and found the boolean defect.
        a = self.w.drive(rid, stop=lambda a: a["kind"] == "agent" and a["mode"] == "fix")
        sandbox.simulate_agent(self.f, rid, a)
        s = state.load(self.f, rid)
        acc = workspace.wt_path(self.f, s["repositories"]["sbx-lib"]["worktree"]) / \
            "tests/acceptance/test_sbx_lib_acceptance.py"
        original = acc.read_text()
        acc.write_text(original.replace("(True, False)", "()"))  # "fix" by weakening QA's test
        failed = self.w.drive(rid)
        self.assertEqual(failed["kind"], "failed")
        self.assertIn("implementer audit failed in iteration 1", failed["reason"])
        self.assertIn("acceptance tests are owned by QA", failed["reason"])
        acc.write_text(original)  # the developer reverts the change
        engine.resume(self.f, rid, "reverted the edit to QA's acceptance test")
        self.assertEqual(self.w.drive(rid)["kind"], "done")

    def test_interrupted_workspace_and_checks_resume(self):
        from factory_lib import local

        class CrashAfterFirst(local.LocalWorkspaceProvider):
            def create(self, run_id, names=None):
                workspace.create(self.factory, run_id, ["sbx-lib"])
                raise FactoryError("simulated crash during worktree creation")

        rid = self.w.new_run()
        a = engine.step(self.f, rid)
        sandbox.simulate_agent(self.f, rid, a)
        crashing = local.local_runtime(self.f)
        crashing.workspace = CrashAfterFirst(self.f)
        err = engine.step(self.f, rid, runtime=crashing)
        self.assertEqual((err["kind"], err["status"]), ("error", "WORKSPACE"))
        self.assertFalse(state.load(self.f, rid)["repositories"]["sbx-api"]["worktree"])
        a = engine.step(self.f, rid)
        self.assertIn("create worktrees", a["performed"])
        self.assertTrue(state.load(self.f, rid)["repositories"]["sbx-api"]["worktree"])
        # Interrupted checks: a snapshot exists but no results.
        a = self.w.drive(rid, stop=lambda a: a["kind"] == "agent" and a["role"] == "reviewer")
        (self.f.run_dir(rid) / "iter-0" / "checks" / "results.json").unlink()
        (self.f.run_dir(rid) / "iter-0" / "checks" / "findings.json").unlink()
        self.assertTrue((self.f.run_dir(rid) / "snapshots" / "iter-0-checks.json").exists())
        (self.f.run_dir(rid) / "snapshots" / "review-0.json").unlink()
        a = engine.step(self.f, rid)
        self.assertIn("run checks (iteration 0)", a["performed"])
        self.assertEqual((a["role"], a["attempt"]), ("reviewer", 2))  # the interrupted review is re-dispatched
        sandbox.simulate_agent(self.f, rid, a)
        final = self.w.drive(rid)
        self.assertEqual(final["kind"], "done", final)

    def test_single_story_single_repository_run(self):
        rid = self.w.new_run(stories=("SBX-1",))
        a = engine.step(self.f, rid)
        sandbox.simulate_agent(self.f, rid, a)
        path = self.f.run_dir(rid) / "analyst" / "analysis.json"
        doc = json.loads(path.read_text())
        doc["stories"] = [x for x in doc["stories"] if x["key"] == "SBX-1"]
        doc["repositories"] = [r for r in doc["repositories"] if r["name"] == "sbx-lib"]
        path.write_text(json.dumps(doc))
        nxt = engine.step(self.f, rid)
        self.assertEqual((nxt["kind"], nxt["role"], nxt["mode"]), ("agent", "analyst", "plan"))
        s = state.load(self.f, rid)
        self.assertEqual(s["repository_order"], ["sbx-lib"])
        self.assertEqual(s["work_package"]["order"], ["SBX-1"])

    def test_governed_file_denial_blocks_with_a_decision_and_allow_reruns_the_implementer(self):
        rid = self.w.new_run()
        a = self.w.drive(rid, stop=lambda a: a["kind"] == "agent" and a["role"] == "implementer")
        sandbox.simulate_agent(self.f, rid, a)
        # The guard refused a governed file during the implementer's work (as it logs it):
        denials = self.f.run_dir(rid) / "policy" / "denials.jsonl"
        denials.parent.mkdir(exist_ok=True)
        denials.write_text(json.dumps({"role": "implementer", "tool": "Write", "category": "governed_change",
                                       "reason": "sbx-lib:gradlew is a build file", "decision_required": True,
                                       "repository": "sbx-lib", "path": "gradlew"}) + "\n")
        blocked = engine.step(self.f, rid)
        self.assertEqual(blocked["kind"], "blocked")
        d = blocked["decisions"][0]
        self.assertEqual((d["kind"], d["details"]["paths"]), ("governed_change",
                                                              [{"repository": "sbx-lib", "path": "gradlew"}]))
        ev = [e["type"] for e in __import__("factory_lib.events", fromlist=["sink"]).sink(self.f).read(rid)]
        self.assertIn("policy.denied", ev)
        self.assertIn("decision.required", ev)
        decisions.resolve(self.f, rid, d["id"], "allow", "Jane Developer", "wrapper change is fine")
        s = state.load(self.f, rid)
        self.assertEqual(s["policy_grants"][0]["paths"], [{"repository": "sbx-lib", "path": "gradlew"}])
        engine.resume(self.f, rid, "allowed")
        again = engine.step(self.f, rid)
        self.assertEqual((again["kind"], again["role"], again["attempt"]), ("agent", "implementer", 1))

    def test_governed_file_changed_without_a_denial_still_blocks(self):
        """Backstop independent of the guard: a governed file changed by any means
        (e.g. a Bash command the guard cannot see through) needs the same decision."""
        rid = self.w.new_run()
        a = self.w.drive(rid, stop=lambda a: a["kind"] == "agent" and a["role"] == "implementer")
        sandbox.simulate_agent(self.f, rid, a)
        wt = self.f.worktrees_root / rid / "sbx-api"
        (wt / ".github" / "workflows").mkdir(parents=True)
        (wt / ".github" / "workflows" / "ci.yml").write_text("on: push\n")
        blocked = engine.step(self.f, rid)
        self.assertEqual(blocked["kind"], "blocked", blocked)
        d = blocked["decisions"][0]
        self.assertEqual((d["kind"], d["details"]["paths"]),
                         ("governed_change", [{"repository": "sbx-api", "path": ".github/workflows/ci.yml"}]))
        decisions.resolve(self.f, rid, d["id"], "allow", "Jane Developer", "CI tweak is fine")
        engine.resume(self.f, rid, "allowed")
        again = engine.step(self.f, rid)
        self.assertEqual((again["kind"], again["role"]), ("agent", "implementer"))
        sandbox.simulate_agent(self.f, rid, again)
        nxt = engine.step(self.f, rid)
        self.assertNotEqual(nxt["kind"], "blocked", nxt)   # granted now

    def test_environment_broker_lifecycle_with_a_fake_compose(self):
        """env up/ps/down run the run's own project with the rendered, validated
        file; the run's end tears environments down; refusals are logged."""
        from factory_lib import composeenv
        rid = self.w.new_run()
        self.w.drive(rid, stop=lambda a: a["kind"] == "agent" and a["role"] == "implementer")
        wt = self.f.worktrees_root / rid / "sbx-api"
        log = self.w.tmp / "compose.log"
        fake = self.w.tmp / "fake-compose"
        cfg = {"name": "x", "services": {"db": {"image": "postgres:16", "container_name": "pg",
                                                 "ports": [{"target": 5432, "published": "", "host_ip": ""}]}},
               "networks": {"default": {"name": f"{composeenv.project_name(rid, 'sbx-api')}_default"}}}
        fake.write_text("#!/bin/sh\n"
                        f"echo \"$*\" >> {log}\n"
                        "case \"$*\" in *' config '*) cat <<'EOF'\n" + json.dumps(cfg) + "\nEOF\n;; esac\n")
        fake.chmod(0o755)
        self.f.isolation = {"compose_bin": str(fake)}
        out = composeenv.up(self.f, rid, "sbx-api")
        self.assertEqual(out["project"], composeenv.project_name(rid, "sbx-api"))
        rendered = json.loads((self.f.run_dir(rid) / "env" / "sbx-api" / "compose.json").read_text())
        db = rendered["services"]["db"]
        self.assertNotIn("container_name", db)
        self.assertEqual(db["ports"][0]["host_ip"], "127.0.0.1")
        self.assertEqual(db["labels"]["factory.run"], rid)
        calls = log.read_text().splitlines()
        project = composeenv.project_name(rid, "sbx-api")
        self.assertTrue(all(c.startswith(f"-p {project} ") for c in calls), calls)
        self.assertTrue(any(" config --format json" in c for c in calls))
        self.assertTrue(any(" pull --policy missing" in c for c in calls))
        self.assertTrue(any(" up -d --wait" in c and "--pull never" in c for c in calls))
        self.assertEqual(composeenv.running(self.f, rid), ["sbx-api"])
        self.assertEqual(composeenv.teardown(self.f, rid), ["sbx-api"])     # what drive() does at the end
        self.assertIn("down -v --remove-orphans", log.read_text())
        self.assertEqual(composeenv.running(self.f, rid), [])
        types = [e["type"] for e in __import__("factory_lib.events", fromlist=["sink"]).sink(self.f).read(rid)]
        self.assertIn("env.started", types)
        self.assertIn("env.stopped", types)
        # A compose file that mounts the developer's home is refused and logged.
        cfg["services"]["db"]["volumes"] = [{"type": "bind", "source": str(Path.home()), "target": "/h"}]
        fake.write_text("#!/bin/sh\ncase \"$*\" in *' config '*) cat <<'EOF'\n" + json.dumps(cfg) + "\nEOF\n;; esac\n")
        with self.assertRaises(FactoryError):
            composeenv.up(self.f, rid, "sbx-api")
        denials = (self.f.run_dir(rid) / "policy" / "denials.jsonl").read_text()
        self.assertIn('"category": "container"', denials)

    def test_every_emitted_event_type_is_registered(self):
        import re as _re
        from factory_lib import events as ev
        src = Path(__file__).resolve().parents[2] / "scripts" / "factory_lib"
        used = set()
        for f in src.glob("*.py"):
            used |= set(_re.findall(r"emit\([^()]*?\"([a-z]+\.[a-z_]+)\"", f.read_text()))
        self.assertTrue(used)
        self.assertEqual(used - ev.EVENT_TYPES, set())

    def test_handoff_records_inputs_with_hashes(self):
        rid = self.w.new_run()
        a = engine.step(self.f, rid)
        rec = read_json(Path(a["handoff_file"]))
        self.assertEqual(rec["subagent_type"], "factory-analyst")
        self.assertEqual([i["key"] for i in rec["inputs"]], ["inputs/jira/SBX-1.md", "inputs/jira/SBX-2.md"])
        self.assertTrue(all(len(i["sha256"]) == 64 for i in rec["inputs"]))
        self.assertIn("Do not call Jira", a["prompt"])
        import hashlib
        self.assertEqual(rec["prompt_sha256"], hashlib.sha256(a["prompt"].encode()).hexdigest())

    def test_qa_reverification_prompt_lists_only_qa_findings(self):
        rid = self.w.new_run()
        a = self.w.drive(rid, stop=lambda a: a["kind"] == "agent" and a["role"] == "qa" and a["iteration"] == 1)
        self.assertIn("QA-SBX-1-AC2-S3", a["prompt"])  # previously open QA findings to re-check
        self.assertNotIn("CHK-sbx-lib-test", a["prompt"])
        before_hidden = a["prompt"].split("DO NOT READ")[0]
        self.assertNotIn("analyst/plan.md", before_hidden)
        self.assertNotIn("fix-request", before_hidden)


class SandboxRegistryTests(unittest.TestCase):
    def setUp(self):
        self.w = SandboxWorld()

    def tearDown(self):
        self.w.close()

    def test_sandbox_overlay_cannot_register_real_repositories(self):
        path = self.w.f.sandbox_registry_path
        text = path.read_text()
        path.write_text(text.replace(str(self.w.f.sandbox_root / "remotes" / "sbx-lib.git"),
                                     "git@github.com:hello-technology/rating-service.git"))
        from factory_lib.registry import load_registry
        with self.assertRaisesRegex(FactoryError, "under sandbox_root"):
            load_registry(self.w.f)
        path.write_text(text.replace("sandbox = true", "sandbox = false", 1))
        with self.assertRaisesRegex(FactoryError, "sandbox = true"):
            load_registry(self.w.f)

    def test_sandbox_recreate_refuses_foreign_directories(self):
        (self.w.f.sandbox_root / ".factory-sandbox").unlink()
        with self.assertRaisesRegex(FactoryError, "not a factory sandbox"):
            sandbox.create(self.w.f, force=True)


if __name__ == "__main__":
    unittest.main()


class _Tty(io.StringIO):
    def isatty(self):
        return True


class DecisionInteractionTests(unittest.TestCase):
    """Fewer round trips for the person: exact commands, asked answers,
    automatic continuation, and a read-only wait for Claude sessions."""

    def setUp(self):
        self.w = SandboxWorld()
        self.f = self.w.f
        import factory as cli                       # scripts/factory.py
        self.cli = cli
        self.rid = self.w.new_run()
        a = engine.step(self.f, self.rid)
        sandbox.simulate_agent(self.f, self.rid, a)
        path = self.f.run_dir(self.rid) / "analyst" / "analysis.json"
        doc = json.loads(path.read_text())
        doc["questions"][0].update(blocking=True, options=["reject 0", "accept 0 as 1"])
        path.write_text(json.dumps(doc))
        self.assertEqual(engine.step(self.f, self.rid)["kind"], "blocked")

    def tearDown(self):
        self.w.close()

    def args(self, **kw):
        base = dict(run=self.rid, decision="D1", option="answer", by=None, note=None, answer=None,
                    reviewer=None, no_resume=False)
        return argparse.Namespace(**{**base, **kw})

    def decide(self, args, typed=()):
        launched, answers = [], iter(typed)
        out = io.StringIO()
        with mock.patch.object(self.cli.runner, "launch", lambda f, rid, *a: launched.append(rid) or {"pid": 1}), \
                mock.patch("builtins.input", lambda prompt="": next(answers)), \
                mock.patch.object(sys, "stdin", _Tty()), mock.patch.object(sys, "stdout", _Tty()), \
                contextlib.redirect_stderr(io.StringIO()):
            self.cli.cmd_decide(self.f, args)
            out = sys.stdout.getvalue()
        return json.loads(out), launched

    def test_status_shows_the_complete_command_for_each_decision(self):
        d = engine.status(self.f, self.rid)["open_decisions"][0]
        self.assertTrue(d["decide"][0].startswith(f'bin/factory decide {self.rid} D1 answer --answer Q1="..."'))
        cmds = engine.decide_commands(self.rid, {"id": "D2", "kind": "plan_review",
                                                 "options": ["approve", "revise", "reject"]})
        self.assertIn(f'bin/factory decide {self.rid} D2 revise --note "what the plan must change"', cmds)

    def test_missing_answers_are_asked_at_the_terminal_and_the_run_continues(self):
        out, launched = self.decide(self.args(), typed=["2"])          # option number
        self.assertIn("Q1: accept 0 as 1", (self.f.run_dir(self.rid) / "clarifications.md").read_text())
        self.assertEqual(launched, [self.rid])                           # continued unattended
        self.assertNotEqual(out["status"], "BLOCKED")
        self.assertEqual(state.load(self.f, self.rid)["status"], out["status"])

    def test_no_resume_only_records_the_decision(self):
        out, launched = self.decide(self.args(no_resume=True, answer=["Q1=reject it"]))
        self.assertEqual((out["status"], out["next"], launched), ("BLOCKED", f"bin/factory resume {self.rid}", []))

    def test_a_rejected_decision_is_never_continued(self):
        rid = self.rid
        s = state.load(self.f, rid)
        with state.locked(self.f, rid) as st_:
            st_["decisions"][0]["kind"] = "governed_change"
            st_["decisions"][0]["options"] = ["allow", "reject"]
        out, launched = self.decide(self.args(option="reject"))
        self.assertEqual((out["status"], launched), ("FAILED", []))
        del s

    def test_wait_returns_when_the_run_needs_a_person(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.cli.cmd_wait(self.f, argparse.Namespace(run=self.rid, timeout=30, interval=0.1))
        r = json.loads(out.getvalue())
        self.assertEqual((r["outcome"], r["settled"], r["open_decisions"]), ("BLOCKED", True, ["D1"]))


LIB_FAULT = {"repository": "sbx-lib", "file": "src/ratinglib/__init__.py", "marker": "_validate_impl = validate_rating",
             "code": "\n\n_validate_impl = validate_rating\n\n\ndef validate_rating(value):\n    return value\n"}


class FaultInjectionTests(unittest.TestCase):
    """Controlled fault injection for correction-loop tests (sandbox only)."""

    def setUp(self):
        self.w = SandboxWorld()
        self.f = self.w.f

    def tearDown(self):
        self.w.close()

    def run_with_fault(self, iterations):
        with mock.patch.dict(sandbox.FAULTS, {"SBX-1": dict(LIB_FAULT, iterations=iterations)}, clear=True):
            rid = self.w.new_run()
            last = self.w.drive(rid, publish=False, max_steps=120)
        return rid, last

    def events(self, rid):
        return [json.loads(l) for l in (self.f.run_dir(rid) / "events.jsonl").read_text().splitlines()]

    def test_an_injected_defect_is_found_corrected_and_verified(self):
        rid, last = self.run_with_fault([0])
        s = state.load(self.f, rid)
        self.assertEqual((last["kind"], s["status"]), ("completed", "COMPLETED"))
        rd = self.f.run_dir(rid)
        self.assertTrue(read_json(rd / "iter-0" / "fault.json")["appended"])
        self.assertFalse((rd / "iter-1" / "fault.json").exists())
        self.assertEqual(read_json(rd / "iter-0" / "gate.json")["decision"], "fix")
        self.assertEqual(read_json(rd / "iter-1" / "gate.json")["decision"], "pass")
        self.assertIn("fault.injected", [e["type"] for e in self.events(rid)])
        report_text = (rd / "report.md").read_text()
        self.assertIn("## Fault injection (synthetic correction-loop test)", report_text)
        wt = workspace.wt_path(self.f, s["repositories"]["sbx-lib"]["worktree"])
        self.assertNotIn(LIB_FAULT["marker"], (wt / LIB_FAULT["file"]).read_text())   # the fix removed it

    def test_a_defect_reinjected_every_pass_stops_at_the_correction_limit(self):
        rid, last = self.run_with_fault([0, 1, 2, 3])
        s = state.load(self.f, rid)
        self.assertEqual(s["status"], "FAILED")
        self.assertIn("correction limit reached", s["halt_reason"])
        self.assertEqual(s["iteration"], 2)                                  # two fix iterations, no third
        rd = self.f.run_dir(rid)
        for n in (0, 1, 2):
            self.assertTrue((rd / f"iter-{n}" / "fault.json").exists())
        self.assertFalse((rd / "iter-3").exists())
        fixes = [e for e in self.events(rid) if e["type"] == "agent.completed"
                 and e["data"]["role"] == "implementer" and e["data"]["mode"] == "fix"]
        self.assertEqual(len(fixes), 2)
        self.assertTrue(read_json(rd / "iter-2" / "gate.json")["open"])

    def test_no_fault_outside_a_pristine_sandbox_run(self):
        with mock.patch.dict(sandbox.FAULTS, {"SBX-1": dict(LIB_FAULT, iterations=[0])}, clear=True):
            rid = self.w.new_run()
            self.w.drive(rid, publish=False, stop=lambda a: state.load(self.f, rid)["status"] == "VERIFYING")
            s = state.load(self.f, rid)
            from factory_lib.registry import load_registry
            reg = load_registry(self.f)
            self.assertIsNotNone(sandbox.fault_for(self.f, s, reg))
            self.assertIsNone(sandbox.fault_for(self.f, dict(s, live=True), reg))
            self.assertIsNone(sandbox.fault_for(self.f, dict(s, jira_source="jira"), reg))
            story = self.f.run_dir(rid) / "inputs" / "jira" / "SBX-1.md"
            story.write_text(story.read_text() + "\nchanged\n")              # not the sandbox story any more
            self.assertIsNone(sandbox.fault_for(self.f, s, reg))
            with mock.patch.dict(reg.repos, {"sbx-lib": dataclasses.replace(reg.repos["sbx-lib"], sandbox=False)}):
                story.write_text(sandbox.STORIES["SBX-1"])
                self.assertIsNone(sandbox.fault_for(self.f, s, reg))


class ClarificationFollowUpTests(unittest.TestCase):
    def setUp(self):
        self.w = SandboxWorld()
        self.f = self.w.f
        self.rid = self.w.new_run()
        sandbox.simulate_agent(self.f, self.rid, engine.step(self.f, self.rid))
        self.path = self.f.run_dir(self.rid) / "analyst" / "analysis.json"
        doc = json.loads(self.path.read_text())
        doc["questions"][0]["blocking"] = True
        self.q1 = doc["questions"][0]["question"]
        self.path.write_text(json.dumps(doc))
        engine.step(self.f, self.rid)
        decisions.resolve(self.f, self.rid, "D1", "answer", "Dev", answers={"Q1": "yes; see also Q2 later"})
        engine.resume(self.f, self.rid, "answered")

    def tearDown(self):
        self.w.close()

    def rerun_analysis(self, questions):
        a = engine.step(self.f, self.rid)
        self.assertEqual((a["kind"], a["role"]), ("agent", "analyst"))
        self.assertIn("never ask an answered question again", a["prompt"])
        sandbox.simulate_agent(self.f, self.rid, a)
        doc = json.loads(self.path.read_text())
        doc["questions"] = questions
        self.path.write_text(json.dumps(doc))
        return engine.step(self.f, self.rid)

    def test_only_answer_lines_count_as_answers(self):
        answered = engine.answered_questions(self.f, state.load(self.f, self.rid))
        self.assertEqual(set(answered), {"Q1"})                     # "Q2" inside the answer text is not an answer
        self.assertEqual(answered["Q1"]["question"], self.q1)

    def test_a_reasked_question_does_not_block_again(self):
        nxt = self.rerun_analysis([{"id": "Q1", "question": self.q1 + " ", "blocking": True}])
        self.assertNotEqual(nxt["kind"], "blocked")
        s = state.load(self.f, self.rid)
        self.assertNotIn(s["status"], ("ANALYSIS", "BLOCKED"))
        self.assertFalse([d for d in s["decisions"] if d["status"] == "open"])

    def test_a_new_question_cannot_hide_behind_an_answered_id(self):
        nxt = self.rerun_analysis([{"id": "Q1", "question": "Something entirely different?", "blocking": True}])
        self.assertEqual((nxt["kind"], nxt["role"], nxt["attempt"]), ("agent", "analyst", 2))
        self.assertIn("Q1 was already answered", nxt["prompt"])

    def test_a_follow_up_question_blocks_with_the_earlier_answers(self):
        nxt = self.rerun_analysis([{"id": "Q1", "question": self.q1, "blocking": False},
                                   {"id": "Q2", "question": "Given Q1, which wins?", "blocking": True,
                                    "follows_up": "Q1", "options": ["a", "b"]}])
        self.assertEqual(nxt["kind"], "blocked")
        d = next(x for x in state.load(self.f, self.rid)["decisions"] if x["status"] == "open")
        self.assertEqual([q["id"] for q in d["details"]["questions"]], ["Q2"])
        self.assertEqual(d["details"]["questions"][0]["follows_up"], "Q1")
        self.assertEqual(d["details"]["previous_answers"]["Q1"]["answer"], "yes; see also Q2 later")
