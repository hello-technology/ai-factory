"""Idle sessions give their runner back.

A Cloud session that waits for its developer is released by the runner after
FACTORY_IDLE_RELEASE_SEC seconds without user input (runner setting
SELF_HOSTED_RUNNER_SESSION_IDLE_MS: only after a finished turn or at an
unanswered permission prompt, never during a turn). The session parks server-side, its runner container exits, and the
developer's next message in the same conversation starts a fresh runner
(orchestrator reason "resumed"). A runner that is stopped or lost instead is
requeued at once, which is why stopping containers does not free capacity.

These tests pin the factory's side: the hook passes the configured idle limit,
a parked session frees the only runner for another developer and gets it back
once that one is free, and a run that waits for plan approval or publishing
continues in the new container with its state, worktrees and approvals.
"""
from __future__ import annotations

import hashlib
import json
from unittest import mock

from . import test_cloud as tc
from factory_lib import cloud, state


class IdleReleaseSpawnTests(tc.SpawnHookTests):
    """Two developers' sessions competing for one runner (fake docker)."""

    def run_line(self, log):
        return next(line for line in log.splitlines() if line.startswith("run "))

    def test_hook_passes_the_configured_idle_release(self):
        code, out, log = self.spawn(FACTORY_IDLE_RELEASE_SEC="60")
        self.assertEqual(code, 0, out)
        self.assertIn("--env SELF_HOSTED_RUNNER_SESSION_IDLE_MS=60000 ", self.run_line(log))
        self.assertNotIn("--release-idle-session-min", self.run_line(log))
        for env, ms in (({"FACTORY_IDLE_RELEASE_MIN": "5"}, 300000), ({}, 7200000)):   # older setting, default
            self.log.unlink()
            (self.tmp / "running").unlink()
            code, out, log = self.spawn(**env)
            self.assertIn(f"--env SELF_HOSTED_RUNNER_SESSION_IDLE_MS={ms} ", self.run_line(log))
        for bad in ("abc", "10", "-5"):
            self.log.unlink()
            code, out, log = self.spawn(FACTORY_IDLE_RELEASE_SEC=bad)
            self.assertEqual(code, 2, out)
            self.assertIn("FACTORY_IDLE_RELEASE_SEC", out)
            self.assertFalse(any(line.startswith("run ") for line in log.splitlines()))

    def test_a_parked_session_frees_the_only_runner_and_resumes_when_it_is_free(self):
        limits = dict(FACTORY_MAX_RUNNERS="1", FACTORY_SPAWN_LOCK=str(self.tmp / "spawn.lock"),
                      FACTORY_IDLE_RELEASE_SEC="60")
        running = self.tmp / "running"
        # A starts a run; it stops for plan approval and A goes quiet.
        code, out, log = self.spawn(CLAUDE_RUNNER_ORDER_ID="a-created", **limits)
        self.assertEqual(code, 0, out)
        # B's new session while A's runner still holds the slot: queued, nothing stopped.
        self.log.unlink()
        code, out, log = self.spawn(account="01BBBBdeveloperB", CLAUDE_RUNNER_ORDER_ID="b-created",
                                    session="session_B", **limits)
        self.assertEqual(code, 0, out)
        self.assertIn("queued", out)
        self.assertFalse(any(line.startswith(("run ", "stop", "kill", "rm")) for line in log.splitlines()))
        # A's runner releases the idle session and exits; B's retry gets the runner.
        running.write_text("")
        self.log.unlink()
        code, out, log = self.spawn(account="01BBBBdeveloperB", CLAUDE_RUNNER_ORDER_ID="b-created",
                                    session="session_B", **limits)
        self.assertEqual(code, 0, out)
        self.assertIn("--lock-to-account 01BBBBdeveloperB", self.run_line(log))
        # A answers in the same conversation while B works: A waits in the queue, B is untouched.
        self.log.unlink()
        code, out, log = self.spawn(CLAUDE_RUNNER_ORDER_ID="a-resumed", **limits)
        self.assertEqual(code, 0, out)
        self.assertIn("queued", out)
        self.assertFalse(any(line.startswith(("run ", "stop", "kill", "rm")) for line in log.splitlines()))
        # B's session parks too; A's retry resumes on a fresh runner with A's own state volume.
        running.write_text("")
        self.log.unlink()
        code, out, log = self.spawn(CLAUDE_RUNNER_ORDER_ID="a-resumed", **limits)
        self.assertEqual(code, 0, out)
        run = self.run_line(log)
        self.assertIn("--lock-to-account 01AAAAdeveloperA", run)
        self.assertIn("source=ai-factory-state-01aaaadevelopera,target=/factory-state", run)
        self.assertIn("SELF_HOSTED_RUNNER_SESSION_IDLE_MS=60000", run)


for _name in [n for n in dir(tc.SpawnHookTests) if n.startswith("test_")]:
    setattr(IdleReleaseSpawnTests, _name, None)


class IdleReleaseRunTests(tc.RecreatedCheckoutTests):
    """The developer's run across released runners: the new container has fresh
    checkouts, the run's worktrees and state are on the developer's volume."""

    def test_run_waiting_for_approval_resumes_after_its_runner_was_released(self):
        rid = self.new_run()
        self.assertEqual(self.drive(rid)["kind"], "blocked")                     # waits for plan approval
        before = state.load(self.f, rid)
        names = list(before["repository_order"])
        d = next(x for x in before["decisions"] if x["kind"] == "plan_review")
        approve = self.phrase(rid, "approve", d["id"])                            # shown before the release

        self.recreate_checkouts(names)                                            # runner released; new container
        self.as_dev(tc.DEV_A)                                                     # same developer, new session token
        cloud.act_on_prompt(self.f, approve)                                      # their reply in the same chat
        self.assertEqual(self.drive(rid)["kind"], "completed")
        s = state.load(self.f, rid)
        self.assertEqual(s["run_id"], rid)
        self.assertEqual({n: s["repositories"][n]["base_sha"] for n in names},
                         {n: before["repositories"][n]["base_sha"] for n in names})
        self.assertTrue(s["gates"]["plan"]["approved"])
        frozen = (self.f.run_dir(rid) / "qa" / "scenarios.sha256").read_text().split()[0]
        self.assertEqual(hashlib.sha256((self.f.run_dir(rid) / "qa" / "scenarios.md").read_bytes()).hexdigest(),
                         frozen)

        publish = self.phrase(rid, "publish")
        plan_gate = s["gates"]["plan"]
        self.recreate_checkouts(names)                                            # released again before publishing
        self.as_dev(tc.DEV_A)
        # Sandbox checkouts live outside repos_root; in a session the new container's
        # native checkouts are where find_checkout looks.
        sandbox_checkout = lambda factory, repo: factory.sandbox_root / "checkouts" / repo.name
        with mock.patch.object(cloud, "find_checkout", sandbox_checkout):
            cloud.act_on_prompt(self.f, publish)
        s = state.load(self.f, rid)
        self.assertEqual(s["status"], "SHIPPED")
        self.assertEqual(s["gates"]["plan"], plan_gate)                           # nothing approved again
        reattached = [json.loads(line)["data"]["repository"]
                      for line in (self.f.run_dir(rid) / "events.jsonl").read_text().splitlines()
                      if json.loads(line)["type"] == "ship.worktree_reattached"]
        self.assertEqual(sorted(reattached), sorted(names))
        record = json.loads((self.f.run_dir(rid) / "ship" / "record.json").read_text())
        for n in names:
            remote = self.f.sandbox_root / "remotes" / f"{n}.git"
            self.assertEqual(record["repos"][n]["commit"], tc.g(["rev-parse", f"refs/heads/{s['branch']}"], remote).strip())


for _name in [n for n in dir(tc.RecreatedCheckoutTests) if n.startswith("test_")]:
    setattr(IdleReleaseRunTests, _name, None)
