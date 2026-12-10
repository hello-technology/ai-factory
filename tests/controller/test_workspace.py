"""Workspace tests: controlled fetch, worktrees, developer-checkout safety, drift, audits."""
from __future__ import annotations

import os
import unittest

from .fixtures import World, g

from factory_lib import state, workspace
from factory_lib.common import FactoryError


class FetchAndWorktreeTests(unittest.TestCase):
    def setUp(self):
        self.w = World()

    def tearDown(self):
        self.w.close()

    def test_fetch_records_exact_base_sha_per_repository_branch(self):
        f, rid = self.w.selected_run()
        new_sha = self.w.push_commit("svc", "development", "src/New.java", "class New {}\n")
        result = workspace.fetch(f, rid)
        self.assertEqual(list(result), ["common", "svc"], "dependency order: common before svc")
        self.assertEqual(result["common"]["base_sha"], self.w.remote_sha("common", "main"))
        self.assertEqual(result["svc"]["base_sha"], new_sha)
        self.assertEqual(result["svc"]["base_branch"], "development")
        s = state.load(f, rid)
        self.assertEqual(s["repositories"]["svc"]["fetch"], "ok")
        self.assertTrue(s["repositories"]["svc"]["fetched_at"])

    def test_developer_checkouts_are_untouched_by_fetch_and_worktree_creation(self):
        before = {n: self.w.dev_state(n) for n in ("common-dev", "svc-dev")}
        f, rid = self.w.selected_run()
        workspace.fetch(f, rid)
        workspace.create(f, rid)
        after = {n: self.w.dev_state(n) for n in ("common-dev", "svc-dev")}
        for name in before:
            for key in ("head", "branch", "status", "stash", "files"):
                self.assertEqual(before[name][key], after[name][key], f"{name}: {key} changed")
        self.assertEqual(after["svc-dev"]["branch"], "refs/heads/feature/local")
        self.assertIn("developer stash", after["common-dev"]["stash"])

    def test_fetch_updates_only_the_base_remote_tracking_ref_and_no_tags(self):
        dev = self.w.repos / "svc-dev"
        old_main = g(["rev-parse", "refs/remotes/origin/main"], dev)
        self.w.push_commit("svc", "main", "README.md", "moved main\n")
        g(["tag", "v9", "main"], self.w.seeds / "svc")
        g(["push", "-q", "origin", "v9"], self.w.seeds / "svc")
        f, rid = self.w.selected_run()
        workspace.fetch(f, rid)
        self.assertEqual(g(["rev-parse", "refs/remotes/origin/main"], dev), old_main)
        self.assertEqual(g(["tag", "--list"], dev), "")

    def test_worktree_is_created_on_run_branch_at_recorded_sha(self):
        f, rid = self.w.selected_run()
        fetched = workspace.fetch(f, rid)
        created = workspace.create(f, rid)
        wt = self.w.worktree(f, rid, "svc")
        self.assertEqual(wt, self.w.worktrees / rid / "svc")
        self.assertEqual(g(["rev-parse", "HEAD"], wt), fetched["svc"]["base_sha"])
        self.assertEqual(g(["symbolic-ref", "HEAD"], wt), f"refs/heads/factory/{rid}")
        self.assertEqual(created["svc"]["branch"], f"factory/{rid}")
        again = workspace.create(f, rid)  # idempotent: recorded worktrees are reused, not recreated
        self.assertTrue(again["svc"]["existing"])

    def test_interrupted_create_adopts_only_a_clean_matching_worktree(self):
        f, rid = self.w.selected_run()
        fetched = workspace.fetch(f, rid)
        target = self.w.worktrees / rid / "svc"
        target.parent.mkdir(parents=True)
        # Crash simulation: the worktree exists but was never recorded in state.
        g(["worktree", "add", "-q", "--no-track", "-b", f"factory/{rid}", str(target), fetched["svc"]["base_sha"]],
          self.w.repos / "svc-dev")
        self.assertEqual(workspace.create(f, rid)["svc"]["worktree"], str(target))
        self.assertIn("worktree_adopted", [h["event"] for h in state.load(f, rid)["history"]])

    def test_foreign_or_dirty_directory_is_never_adopted(self):
        f, rid = self.w.selected_run(repos=("svc",))
        workspace.fetch(f, rid)
        (self.w.worktrees / rid / "svc").mkdir(parents=True)
        (self.w.worktrees / rid / "svc" / "x.txt").write_text("not ours\n")
        with self.assertRaisesRegex(FactoryError, "not this run's clean worktree"):
            workspace.create(f, rid)

    def test_repository_hooks_do_not_run_during_worktree_creation(self):
        f, rid = self.w.selected_run()
        workspace.fetch(f, rid)
        workspace.create(f, rid)
        self.assertFalse((self.w.tmp / "HOOK_RAN").exists())

    def test_existing_branch_is_never_reused(self):
        f, rid = self.w.selected_run(repos=("svc",))
        workspace.fetch(f, rid)
        g(["branch", f"factory/{rid}", "refs/remotes/origin/development"], self.w.repos / "svc-dev")
        with self.assertRaisesRegex(FactoryError, "already exists"):
            workspace.create(f, rid)

    def test_create_requires_successful_fetch(self):
        f, rid = self.w.selected_run()
        with self.assertRaisesRegex(FactoryError, "fetch the base branch first"):
            workspace.create(f, rid)

    def test_fetch_failure_is_recorded_and_no_freshness_claimed(self):
        f, rid = self.w.selected_run(repos=("svc",))
        os.rename(self.w.remotes / "svc.git", self.w.remotes / "svc-gone.git")
        with self.assertRaises(FactoryError):
            workspace.fetch(f, rid)
        info = state.load(f, rid)["repositories"]["svc"]
        self.assertEqual(info["fetch"], "failed")
        self.assertIsNone(info["base_sha"])
        with self.assertRaisesRegex(FactoryError, "fetch the base branch first"):
            workspace.create(f, rid)


class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.w = World()

    def tearDown(self):
        self.w.close()

    def test_repository_without_ai_policy_approval_is_refused(self):
        f, rid = self.w.selected_run(repos=("unapproved",))
        before = self.w.dev_state("unapproved-dev")
        with self.assertRaisesRegex(FactoryError, "AI-policy approval"):
            workspace.fetch(f, rid)
        self.assertEqual(before, self.w.dev_state("unapproved-dev"))

    def test_unapproved_repository_selection_is_refused(self):
        f, rid = self.w.selected_run(approve=False)
        with self.assertRaisesRegex(FactoryError, "selection has not been approved"):
            workspace.fetch(f, rid)

    def test_origin_must_match_registry_and_url_is_not_disclosed(self):
        f, rid = self.w.selected_run(repos=("mismatch",))
        with self.assertRaises(FactoryError) as ctx:
            workspace.fetch(f, rid)
        self.assertIn("does not match the registry", str(ctx.exception))
        self.assertNotIn("common.git", str(ctx.exception))
        self.assertNotIn(str(self.w.remotes), str(ctx.exception))

    def test_missing_checkout_is_refused(self):
        f, rid = self.w.selected_run(repos=("missing",))
        with self.assertRaisesRegex(FactoryError, "not found"):
            workspace.fetch(f, rid)

    def test_only_selected_repositories_can_be_fetched(self):
        f, rid = self.w.selected_run(repos=("svc",))
        with self.assertRaisesRegex(FactoryError, "not selected"):
            workspace.fetch(f, rid, ["common"])

    def test_unregistered_repository_cannot_be_selected(self):
        f = self.w.factory()
        rid = state.new_run(f, ["HA-1"], "backend")["run_id"]
        with self.assertRaisesRegex(FactoryError, "not in the registry"):
            state.set_repositories(f, rid, ["evil"])

    def test_worktree_root_inside_a_checkout_is_refused(self):
        cfg = self.w.root / "config" / "factory.toml"
        cfg.write_text(cfg.read_text().replace(str(self.w.worktrees), str(self.w.repos / "svc-dev" / "wt")))
        f, rid = self.w.selected_run(repos=("svc",))
        workspace.fetch(f, rid)
        with self.assertRaisesRegex(FactoryError, "inside the svc checkout"):
            workspace.create(f, rid)


class SnapshotAuditDriftTests(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.f, self.rid = self.w.run_with_worktrees()
        self.wt = self.w.worktree(self.f, self.rid, "svc")

    def tearDown(self):
        self.w.close()

    def write(self, rel, content="x\n"):
        p = self.wt / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)

    def test_snapshot_is_stable_and_does_not_touch_the_index(self):
        a = workspace.snapshot(self.f, self.rid, "a")
        self.write("src/Untracked.java", "class U {}\n")
        status_before = g(["status", "--porcelain"], self.wt)
        b = workspace.snapshot(self.f, self.rid, "b")
        self.assertEqual(status_before, g(["status", "--porcelain"], self.wt))
        self.assertEqual(g(["diff", "--cached", "--name-only"], self.wt), "")
        self.assertNotEqual(a["repositories"]["svc"]["tree"], b["repositories"]["svc"]["tree"])
        self.assertEqual(a["repositories"]["common"]["tree"], b["repositories"]["common"]["tree"])
        with self.assertRaisesRegex(FactoryError, "already exists"):
            workspace.snapshot(self.f, self.rid, "a")

    def test_qa_audit_allows_only_acceptance_tests(self):
        workspace.snapshot(self.f, self.rid, "pre-qa")
        self.write("src/test/java/x/acceptance/LoginAcceptanceTest.java")
        self.assertTrue(workspace.audit(self.f, self.rid, "pre-qa", "current", "qa")["ok"])
        self.write("src/App.java", "class App { int changed; }\n")
        result = workspace.audit(self.f, self.rid, "pre-qa", "current", "qa")
        self.assertFalse(result["ok"])
        self.assertEqual([v["path"] for v in result["violations"]], ["src/App.java"])

    def test_implementer_audit_rejects_acceptance_tests_and_secrets(self):
        self.write("src/test/java/x/acceptance/LoginAcceptanceTest.java")
        workspace.snapshot(self.f, self.rid, "after-qa")
        self.write("src/App.java", "class App { int fixed; }\n")
        self.assertTrue(workspace.audit(self.f, self.rid, "after-qa", "current", "implementer")["ok"])
        self.write("src/test/java/x/acceptance/LoginAcceptanceTest.java", "weakened\n")
        self.write(".env", "TOKEN=x\n")
        result = workspace.audit(self.f, self.rid, "after-qa", "current", "implementer")
        reasons = {v["path"]: v["class"] for v in result["violations"]}
        self.assertEqual(reasons, {"src/test/java/x/acceptance/LoginAcceptanceTest.java": "acceptance-test",
                                   ".env": "secret"})

    def test_frozen_audit_detects_any_change_during_review(self):
        workspace.snapshot(self.f, self.rid, "review")
        self.assertTrue(workspace.audit(self.f, self.rid, "review", "current", "frozen")["ok"])
        self.write("src/App.java", "class App { int sneaky; }\n")
        self.assertFalse(workspace.audit(self.f, self.rid, "review", "current", "frozen")["ok"])

    def test_governed_changes_are_reported(self):
        self.write("build.gradle", "plugins {}\n")
        result = workspace.audit(self.f, self.rid, "base", "current", "implementer")
        self.assertIn({"repository": "svc", "path": "build.gradle"}, result["governed_changes"])

    def test_drift_detects_moved_base_without_touching_worktree(self):
        base = state.load(self.f, self.rid)["repositories"]["svc"]["base_sha"]
        self.assertFalse(workspace.drift(self.f, self.rid)["svc"]["drifted"])
        moved = self.w.push_commit("svc", "development", "src/Other.java", "class O {}\n")
        result = workspace.drift(self.f, self.rid)
        self.assertTrue(result["svc"]["drifted"])
        self.assertEqual(result["svc"]["remote_sha"], moved)
        self.assertEqual(g(["rev-parse", "HEAD"], self.wt), base)
        self.assertEqual(state.load(self.f, self.rid)["repositories"]["svc"]["base_sha"], base)

    def test_refetch_after_worktree_creation_is_refused(self):
        with self.assertRaisesRegex(FactoryError, "ws drift"):
            workspace.fetch(self.f, self.rid)

    def test_remove_keeps_branch_and_refuses_dirty_without_force(self):
        self.write("src/App.java", "class App { int wip; }\n")
        with self.assertRaises(FactoryError):
            workspace.remove(self.f, self.rid, ["svc"])
        workspace.remove(self.f, self.rid, ["svc"], force=True)
        self.assertFalse(self.wt.exists())
        self.assertEqual(g(["rev-parse", "--verify", f"refs/heads/factory/{self.rid}"], self.w.repos / "svc-dev")
                         != "", True)

    def test_status_reports_dirty_files(self):
        self.write("src/App.java", "class App { int wip; }\n")
        self.assertEqual(workspace.status(self.f, self.rid)["svc"]["dirty_files"], 1)


if __name__ == "__main__":
    unittest.main()
