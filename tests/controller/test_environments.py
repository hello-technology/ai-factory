"""Environment routing (development / staging hotfix / per-repository branches),
on synthetic repositories."""
from __future__ import annotations

import json
import unittest

from .fixtures import g  # noqa: F401  (puts scripts/ on sys.path)
from .test_engine import SandboxWorld

from factory_lib import decisions, preview, sandbox, state, workspace
from factory_lib.common import FactoryError


class EnvWorld(SandboxWorld):
    def run(self, environment="development", work_type="regular", stories=("SBX-2", "SBX-1")):
        s = state.new_run(self.f, list(stories), "backend",
                          story_deps=["SBX-2=SBX-1"] if len(stories) > 1 else [],
                          mock_jira=str(self.f.sandbox_root / "jira"), senior_reviewer="@sandbox.senior",
                          submitted_by="Test Developer", environment=environment, work_type=work_type)
        state.activate(self.f, s["run_id"], switch=True)
        return s["run_id"]

    def to_plan_review(self, rid):
        a = self.drive(rid, approve_plan=False, publish=False)
        assert a["kind"] == "blocked", a
        return state.load(self.f, rid)

    def remote_head(self, repo, branch):
        return g(["rev-parse", f"refs/heads/{branch}"], self.f.sandbox_root / "remotes" / f"{repo}.git").strip()


class EnvironmentRoutingTests(unittest.TestCase):
    def setUp(self):
        self.w = EnvWorld()
        self.f = self.w.f

    def tearDown(self):
        self.w.close()

    def test_development_run_bases_and_targets_development(self):
        rid = self.w.run()
        s = self.w.to_plan_review(rid)
        self.assertEqual(s["branch"], f"factory/{rid}")
        self.assertEqual({n: i["base_branch"] for n, i in s["repositories"].items()},
                         {"sbx-lib": "main", "sbx-api": "development"})
        self.assertEqual(s["repositories"]["sbx-api"]["base_sha"], self.w.remote_head("sbx-api", "development"))
        d = next(x for x in s["decisions"] if x["kind"] == "plan_review")
        self.assertEqual(d["details"]["routing"]["environment"], "development")

    def test_staging_hotfix_uses_each_repositorys_own_staging_branch_and_sha(self):
        rid = self.w.run("staging", "hotfix")
        s = self.w.to_plan_review(rid)
        self.assertEqual(s["branch"], f"factory/hotfix/{rid}")
        bases = {n: (i["base_branch"], i["pr_target"], i["base_sha"]) for n, i in s["repositories"].items()}
        self.assertEqual(bases["sbx-lib"], ("release/staging", "release/staging",
                                            self.w.remote_head("sbx-lib", "release/staging")))
        self.assertEqual(bases["sbx-api"], ("staging", "staging", self.w.remote_head("sbx-api", "staging")))
        self.assertNotEqual(bases["sbx-api"][2], self.w.remote_head("sbx-api", "development"))
        wt = workspace.wt_path(self.f, s["repositories"]["sbx-api"]["worktree"])
        self.assertEqual((wt / "ENVIRONMENT").read_text(), "staging\n")          # really the staging tree
        self.assertEqual(g(["symbolic-ref", "--short", "HEAD"], wt).strip(), f"factory/hotfix/{rid}")
        evs = [json.loads(l) for l in (self.f.run_dir(rid) / "events.jsonl").read_text().splitlines()]
        sel = next(e for e in evs if e["type"] == "repositories.selected")
        self.assertEqual(sel["data"]["environment"], "staging")
        self.assertEqual(sel["data"]["bases"], {"sbx-lib": "release/staging", "sbx-api": "staging"})

    def test_a_repository_without_the_environment_stops_the_run(self):
        rid = self.w.run("test", "regular")        # sbx-lib has no test branch
        a = self.w.drive(rid, publish=False)
        s = state.load(self.f, rid)
        self.assertEqual(s["status"], "FAILED")
        self.assertIn("sbx-lib has no branch for the test environment", s["halt_reason"])
        self.assertEqual(s["repository_order"], [])                            # nothing fetched or created
        del a

    def test_unsupported_values_and_policy_are_refused(self):
        with self.assertRaisesRegex(FactoryError, "environment must be one of"):
            self.w.run("qa")
        with self.assertRaisesRegex(FactoryError, "production accepts only hotfix"):
            self.w.run("production", "regular")
        with self.assertRaisesRegex(FactoryError, "work type must be one of"):
            self.w.run("development", "feature")

    def test_preview_validates_server_side_and_submit_must_match_it(self):
        jira = str(self.f.sandbox_root / "jira")
        p = preview.build(self.f, ["SBX-1"], "auto", "staging", "hotfix", mock_jira=jira)
        self.assertTrue(p["ok"], p)
        self.assertEqual({c["repository"]: c["source_branch"] for c in p["candidate_repositories"]},
                         {"sbx-lib": "release/staging", "sbx-api": "staging"})
        self.assertEqual(p["working_branch"], "factory/hotfix/<run-id>")
        bad = preview.build(self.f, ["SBX-1"], "auto", "test", "regular", mock_jira=jira)
        self.assertEqual({c["repository"]: c["available"] for c in bad["candidate_repositories"]},
                         {"sbx-lib": False, "sbx-api": True})
        self.assertNotEqual(p["preview_digest"],
                            preview.build(self.f, ["SBX-1"], "auto", "development", "hotfix",
                                          mock_jira=jira)["preview_digest"])

    def test_environment_cannot_change_after_the_plan_review_opened(self):
        rid = self.w.run()
        self.w.to_plan_review(rid)
        with state.locked(self.f, rid) as s:
            s["environment"] = "staging"
        with self.assertRaisesRegex(FactoryError, "different environment, branch or base revision"):
            decisions.resolve(self.f, rid, "D1", "approve", "Test Developer")
