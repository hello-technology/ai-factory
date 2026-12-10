"""Run state machine, work packages and registry validation."""
from __future__ import annotations

import json
import os
import unittest

from .fixtures import CODE_ROOT, World

from factory_lib import state
from factory_lib.common import Factory, FactoryError
from factory_lib.registry import load_registry, normalize_remote


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.w = World()

    def tearDown(self):
        self.w.close()

    def set_registry(self, body: str):
        (self.w.root / "registry" / "repositories.toml").write_text("schema_version = 1\n" + body)
        return load_registry(self.w.factory())

    def repo(self, name="a", remote="git@github.com:o/a.git", extra="", checks='["./gradlew", "test"]'):
        return (f'[[repository]]\nname = "{name}"\nremote = "{remote}"\npath = "{name}"\n'
                f'base_branch = "development"\nstack = "spring-gradle"\narea = "backend"\n{extra}\n'
                f'checks = [{{ name = "test", argv = {checks} }}]\n')

    def test_project_registry_is_valid_and_blocks_live_runs(self):
        reg = load_registry(Factory(CODE_ROOT))
        self.assertIn("rating-service", reg.repos)
        self.assertEqual(reg.order(["rating-service", "common"]), ["common", "rating-service"])
        real = [r for r in reg.repos.values() if not r.sandbox]
        self.assertTrue(real)
        # A real repository is AI-policy approved only with the owner's recorded approval:
        # who, when, on what authority, which environments (never production), and an
        # entry in the hash-chained approval log.
        from factory_lib import aipolicy
        logged = set()
        log = CODE_ROOT / "registry" / aipolicy.LOG
        if log.is_file():
            import json
            for line in log.read_text().splitlines():
                rec = json.loads(line)
                if rec.get("action") == "approve":
                    logged.update(rec["repositories"])
        self.assertTrue(aipolicy.verify_log(Factory(CODE_ROOT))["ok"])
        for r in real:
            if r.ai_approved:
                p = r.ai_policy
                self.assertTrue(p.get("approved_by") and p.get("approved_on") and p.get("approval_basis"), r.name)
                self.assertTrue(p.get("environments") and "production" not in p["environments"], r.name)
                self.assertIn(r.name, logged, f"{r.name} is approved without an approval-log entry")
        text = (CODE_ROOT / "registry" / "repositories.toml").read_text()
        self.assertNotRegex(text, r"(?i)(ghp_|github_pat_|password|token\s*=)")

    def test_different_base_branches_and_dependency_order(self):
        reg = load_registry(self.w.factory())
        self.assertEqual(reg.get("common").base_branch, "main")
        self.assertEqual(reg.get("svc").base_branch, "development")
        self.assertEqual(reg.order(["svc", "common"]), ["common", "svc"])
        self.assertEqual(reg.missing_dependencies(["svc"]), {"svc": ["common"]})

    def test_invalid_registries_are_rejected(self):
        cases = {
            "duplicate": self.repo() + self.repo(),
            "credentials": self.repo(remote="https://user:secret@github.com/o/a.git"),
            "token user": self.repo(remote="https://ghp_abcdefghijklmnopqrst@github.com/o/a.git"),
            "shell": self.repo(checks='["./gradlew", "test; curl x"]'),
            "interpreter": self.repo(checks='["bash", "-c", "id"]'),
            "publish": self.repo(checks='["./gradlew", "publish"]'),
            "unknown dep": self.repo(extra='depends_on = ["ghost"]'),
            "cycle": self.repo("a", extra='depends_on = ["b"]') + self.repo("b", extra='depends_on = ["a"]'),
        }
        for label, body in cases.items():
            with self.subTest(label), self.assertRaises(FactoryError):
                self.set_registry(body)
        with self.assertRaises(FactoryError):
            self.set_registry(self.repo().replace('"development"', '"../main"'))

    def test_remote_normalization(self):
        same = {"git@github.com:Org/repo.git", "https://github.com/Org/repo", "ssh://git@github.com/Org/repo.git",
                "https://x-access-token:abc@github.com/Org/repo.git"}
        self.assertEqual({normalize_remote(u) for u in same}, {"github.com/Org/repo"})
        self.assertNotEqual(normalize_remote("git@github.com:Org/repo.git"),
                            normalize_remote("git@github.com:Other/repo.git"))


class StateTests(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.f = self.w.factory()

    def tearDown(self):
        self.w.close()

    def test_multi_story_work_package_is_ordered_by_dependencies(self):
        s = state.new_run(self.f, ["HA-3", "HA-1", "HA-2"], "full", story_deps=["HA-3=HA-2", "HA-2=HA-1"])
        self.assertEqual(s["work_package"]["order"], ["HA-1", "HA-2", "HA-3"])
        self.assertEqual([x["key"] for x in s["work_package"]["stories"]], ["HA-1", "HA-2", "HA-3"])
        for role in ("analyst", "qa", "implementer", "reviewer"):
            self.assertTrue((self.f.run_dir(s["run_id"]) / role).is_dir())

    def test_invalid_work_packages_are_rejected(self):
        for args in ((["ha-1"], "backend", ()), (["HA-1"], "everything", ()),
                     (["HA-1", "HA-2"], "full", ["HA-1=HA-2", "HA-2=HA-1"]), (["HA-1"], "full", ["HA-1=HA-9"]),
                     ([], "full", ())):
            with self.subTest(args), self.assertRaises(FactoryError):
                state.new_run(self.f, args[0], args[1], story_deps=args[2])

    def test_illegal_transitions_and_gates(self):
        rid = state.new_run(self.f, ["HA-1"], "backend")["run_id"]
        with self.assertRaisesRegex(FactoryError, "not allowed"):
            state.advance(self.f, rid, "IMPLEMENTING")
        state.advance(self.f, rid, "ANALYSIS")
        state.advance(self.f, rid, "REPO_SELECTION")
        with self.assertRaisesRegex(FactoryError, "no repositories"):
            state.advance(self.f, rid, "WORKSPACE")
        state.set_repositories(self.f, rid, ["svc"])
        with self.assertRaisesRegex(FactoryError, "not been approved"):
            state.advance(self.f, rid, "WORKSPACE")
        state.approve(self.f, rid, "repo_selection", "dev")
        state.advance(self.f, rid, "WORKSPACE")
        with self.assertRaisesRegex(FactoryError, "base SHA and worktree"):
            state.advance(self.f, rid, "PLANNING")
        with self.assertRaisesRegex(FactoryError, "cannot change"):
            state.set_repositories(self.f, rid, ["common"])

    def test_plan_gate_scenario_freeze_and_tamper_detection(self):
        f, rid = self.w.run_with_worktrees(repos=("svc",))
        self.w.write_plan(f, rid)
        state.advance(f, rid, "PLAN_APPROVAL")
        with self.assertRaisesRegex(FactoryError, "plan has not been approved"):
            state.advance(f, rid, "QA_SCENARIOS")
        state.approve(f, rid, "plan", "dev")
        state.advance(f, rid, "QA_SCENARIOS")
        with self.assertRaisesRegex(FactoryError, "not been frozen"):
            state.advance(f, rid, "IMPLEMENTING")
        scen = f.run_dir(rid) / "qa" / "scenarios.md"
        scen.write_text("# AC1 scenarios\n")
        frozen = state.freeze_scenarios(f, rid)
        self.assertEqual((scen.parent / "scenarios.sha256").read_text().strip(), frozen["scenarios_sha256"])
        with self.assertRaisesRegex(FactoryError, "already frozen"):
            state.freeze_scenarios(f, rid)
        scen.write_text("# AC1 scenarios, quietly weakened\n")
        with self.assertRaisesRegex(FactoryError, "changed after they were frozen"):
            state.advance(f, rid, "IMPLEMENTING")

    def test_halt_and_resume_need_a_note(self):
        rid = state.new_run(self.f, ["HA-1"], "backend")["run_id"]
        state.advance(self.f, rid, "ANALYSIS")
        state.advance(self.f, rid, "FAILED", "blocked on product")
        with self.assertRaises(FactoryError):
            state.resume(self.f, rid, "")
        self.assertEqual(state.resume(self.f, rid, "product answered")["status"], "ANALYSIS")

    def test_state_survives_reload_and_history_is_kept(self):
        rid = state.new_run(self.f, ["HA-1", "HA-2"], "auto")["run_id"]
        state.advance(self.f, rid, "ANALYSIS", "start")
        reloaded = json.loads((self.f.run_dir(rid) / "state.json").read_text())
        self.assertEqual(reloaded["status"], "ANALYSIS")
        self.assertEqual([h["event"] for h in reloaded["history"]], ["created", "transition"])

    def test_default_run_is_only_a_pointer(self):
        a = state.new_run(self.f, ["HA-1"], "backend")["run_id"]
        b = state.new_run(self.f, ["HA-2"], "backend")["run_id"]
        state.activate(self.f, a)
        with self.assertRaisesRegex(FactoryError, "use --switch"):
            state.activate(self.f, b, switch=False)
        state.activate(self.f, b)          # starting or resuming another run just moves the pointer
        self.assertEqual(self.f.active_run(), b)
        os.environ["FACTORY_RUN_ID"] = a   # a process started for run a keeps working for run a
        try:
            self.assertEqual(self.f.current_run(), a)
        finally:
            os.environ.pop("FACTORY_RUN_ID")
        self.assertEqual(self.f.current_run(), b)

    def test_run_ids_are_validated(self):
        for bad in ("../x", "a/b", "", ".hidden"):
            with self.subTest(bad), self.assertRaises(FactoryError):
                self.f.run_dir(bad)


if __name__ == "__main__":
    unittest.main()
