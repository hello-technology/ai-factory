"""Concurrent factory sessions on one host.

- Two conversations of one developer share the state volume: each keeps its
  own default run (runs/.active.d/<session>), so starting a run in one chat
  never blocks or redirects the other.
- A session released by its runner at the push-access prompt (after the
  publish commit, before the push) loses its container and with it the commit
  object; the next session asks GitHub and either adopts a push that already
  happened or commits the approved tree again. Nothing is approved twice,
  nothing is pushed twice, a different commit on origin stops for a person.
- The spawn hook queues sessions while every runner is busy and starts the
  next one as soon as a runner frees: the developer with the fewest running
  sessions first, then the longest waiting.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import threading
import time
from unittest import mock

from . import test_cloud as tc
from factory_lib import cloud, common, ship, state
from factory_lib.common import FactoryError

FACTORY = tc.FACTORY
_REAL_SESSION_KEY = common.cloud_session_key


def _factory_cli():
    spec = importlib.util.spec_from_file_location("factory_cli", FACTORY / "scripts" / "factory.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _events(f, rid, kind):
    return [e["data"] for e in map(json.loads, (f.run_dir(rid) / "events.jsonl").read_text().splitlines())
            if e["type"] == kind]


# ------------------------------------------------------------------ two conversations, one developer

class ConversationDefaultRunTests(tc.CloudRunTests):

    def setUp(self):
        super().setUp()
        # As in a cloud session (FACTORY_MODE=cloud), without the rest of cloud mode's process setup.
        p = mock.patch.object(common, "cloud_session_key",
                              lambda: common.session_key_from_token(os.environ.get(tc.sessionid.TOKEN_ENV, "")))
        p.start()
        self.addCleanup(p.stop)

    def other_run(self):
        """A second task (other stories) started in the current chat."""
        s = state.new_run(self.f, ["SBX-3"], "backend", mock_jira=str(self.f.sandbox_root / "jira"),
                          senior_reviewer="@sandbox.senior", environment="development", work_type="regular")
        state.activate(self.f, s["run_id"])
        return s["run_id"]

    def chat(self, session_id, sub=tc.DEV_A):
        os.environ[tc.sessionid.TOKEN_ENV] = self.mint.mint(tc.claims(sub, **{"ccr:session_id": session_id}))
        tc.sessionid._CACHE.clear()

    def test_each_conversation_keeps_its_own_default_run(self):
        self.chat("cse_chatA")
        r1 = self.new_run()
        self.chat("cse_chatB")
        self.assertIsNone(self.f.active_run())                     # a new chat starts with no default run
        r2 = self.other_run()
        self.assertEqual(self.f.active_run(), r2)
        self.chat("cse_chatA")
        self.assertEqual(self.f.active_run(), r1)                  # chat B did not move chat A
        self.assertEqual(self.f.active_marker, self.f.runs_dir / ".active.d" / "cse_chatA")
        self.assertFalse((self.f.runs_dir / ".active").exists())

    def test_steps_of_two_chats_interleave_without_activation_errors(self):
        cli = _factory_cli()
        self.chat("cse_chatA")
        r1 = self.new_run()
        self.chat("cse_chatB")
        r2 = self.other_run()
        ns = dict(dry_run=False, executor="interactive")
        for _ in range(3):                                         # A, B, A, B, ...: no "not active" refusal
            for chat, rid in (("cse_chatA", r1), ("cse_chatB", r2)):
                self.chat(chat)
                with mock.patch.object(cli, "emit"):
                    cli.cmd_step(self.f, argparse.Namespace(run=rid, **ns))
                self.assertEqual(self.f.active_run(), rid)
        self.chat("cse_chatA")
        self.assertEqual(self.f.active_run(), r1)

    def test_a_new_chat_continuing_a_run_by_name_adopts_it_for_itself_only(self):
        cli = _factory_cli()
        self.chat("cse_chatA")
        r1 = self.new_run()
        self.chat("cse_chatC")                                     # e.g. the developer opened a fresh chat
        with mock.patch.object(cli, "emit"):
            cli.cmd_step(self.f, argparse.Namespace(run=r1, dry_run=False, executor="interactive"))
        self.assertEqual(self.f.active_run(), r1)
        self.chat("cse_chatA")
        self.assertEqual(self.f.active_run(), r1)

    def test_a_chat_from_before_the_upgrade_continues_its_run_and_gets_its_own_pointer(self):
        cli = _factory_cli()
        self.chat("cse_chatA")
        r1 = self.new_run()
        (self.f.runs_dir / ".active.d" / "cse_chatA").unlink()
        (self.f.runs_dir / ".active").write_text(r1 + "\n")           # the pre-upgrade shared pointer
        self.assertEqual(self.f.active_run(), r1)                  # CLI default still finds the run
        with mock.patch.object(cli, "emit"):
            cli.cmd_step(self.f, argparse.Namespace(run=None, dry_run=False, executor="interactive"))
        self.assertEqual((self.f.runs_dir / ".active.d" / "cse_chatA").read_text().strip(), r1)
        self.chat("cse_chatB")
        r2 = self.other_run()                                      # a new chat writes only its own pointer
        self.assertEqual((self.f.runs_dir / ".active").read_text().strip(), r1)
        self.chat("cse_chatA")
        self.assertEqual(self.f.active_run(), r1)

    def test_another_developer_cannot_adopt_the_run(self):
        cli = _factory_cli()
        self.chat("cse_chatA")
        r1 = self.new_run()
        self.chat("cse_chatX", sub=tc.DEV_B)
        with self.assertRaises(FactoryError):
            cli.cmd_step(self.f, argparse.Namespace(run=r1, dry_run=False, executor="interactive"))
        self.assertIsNone(self.f.active_run())

    def test_outside_a_cloud_session_the_shared_pointer_is_unchanged(self):
        os.environ.pop("FACTORY_MODE", None)
        self.assertIsNone(_REAL_SESSION_KEY())
        common.cloud_session_key = _REAL_SESSION_KEY               # restored by the patcher's cleanup
        rid = self.new_run()
        self.assertEqual(self.f.active_marker, self.f.runs_dir / ".active")
        self.assertEqual(self.f.active_run(), rid)


for _name in [n for n in dir(tc.CloudRunTests) if n.startswith("test_")]:
    if _name not in ConversationDefaultRunTests.__dict__:
        setattr(ConversationDefaultRunTests, _name, None)


# ------------------------------------------------------------------ released at the push-access prompt

class PublishAcrossReleasedRunnersTests(tc.AttachedPublishTests):

    recreate_checkouts = tc.RecreatedCheckoutTests.recreate_checkouts

    def setUp(self):
        super().setUp()
        p = mock.patch.object(cloud, "find_checkout", lambda factory, repo: factory.sandbox_root / "checkouts" / repo.name)
        p.start()
        self.addCleanup(p.stop)

    def publish_until_push_prompt(self):
        rid = self.completed_run()
        res = cloud.act_on_prompt(self.f, self.phrase(rid, "publish"))["result"]
        self.assertEqual(res["status"], "needs_push_access")      # Claude now asks for push access ...
        progress = json.loads((self.f.run_dir(rid) / "ship" / "progress.json").read_text())
        self.assertTrue(all(progress[n].get("committed") and not progress[n].get("pushed") for n in progress))
        return rid, {n: v["committed"] for n, v in progress.items()}

    def remote(self, name):
        return self.f.sandbox_root / "remotes" / f"{name}.git"

    def assert_shipped_once(self, rid):
        s = state.load(self.f, rid)
        self.assertEqual(s["status"], "SHIPPED")
        record = json.loads((self.f.run_dir(rid) / "ship" / "record.json").read_text())
        trees = json.loads((self.f.run_dir(rid) / "ship" / "prepared.json").read_text())
        for name, rec in record["repos"].items():
            r = self.remote(name)
            self.assertEqual(tc.g(["rev-parse", f"refs/heads/{s['branch']}"], r).strip(), rec["commit"])
            base = trees["repos"][name]["base_sha"]
            self.assertEqual(tc.g(["rev-list", "--count", f"{base}..{s['branch']}"], r).strip(), "1")  # one commit
        from factory_lib import approvals
        approved = approvals.approved_trees(self.f, rid)
        for name, rec in record["repos"].items():
            self.assertEqual(tc.g(["rev-parse", f"{rec['commit']}^{{tree}}"], self.remote(name)).strip(),
                             approved[name])
        again = ship.continue_publish(self.f, rid)
        self.assertEqual((again["status"], again["record"]), ("already_published", record))
        return record

    def test_release_at_the_push_prompt_commits_the_approved_tree_again(self):
        rid, lost = self.publish_until_push_prompt()
        gate = state.load(self.f, rid)["gates"]["ship"]
        for name in lost:
            self.assertEqual(self.remote_branch(rid, name), "")            # nothing left the old container
        self.recreate_checkouts(list(lost))                                # ... and the session is released
        ship.continue_publish(self.f, rid)                                 # the developer answers later
        record = self.assert_shipped_once(rid)
        redone = {e["repository"]: e["lost_commit"] for e in _events(self.f, rid, "ship.commit_redone")}
        self.assertEqual(redone, lost)
        self.assertEqual(state.load(self.f, rid)["gates"]["ship"], gate)  # the approval as given, not repeated
        self.assertEqual(set(record["repos"]), set(lost))

    def test_released_twice_still_publishes_once(self):
        rid, lost = self.publish_until_push_prompt()
        self.recreate_checkouts(list(lost))
        away = {n: self.remote(n).with_name(self.remote(n).name + ".away") for n in lost}
        for n in lost:
            self.remote(n).rename(away[n])                                 # GitHub unreachable this time
        with self.assertRaisesRegex(FactoryError, "could not read origin"):
            ship.continue_publish(self.f, rid)
        progress = json.loads((self.f.run_dir(rid) / "ship" / "progress.json").read_text())
        self.assertEqual({n: v.get("committed") for n, v in progress.items()}, lost)   # nothing decided blind
        for n in lost:
            away[n].rename(self.remote(n))
        self.recreate_checkouts(list(lost))                                # released again
        ship.continue_publish(self.f, rid)
        self.assert_shipped_once(rid)

    def test_a_push_that_happened_but_was_not_recorded_is_adopted(self):
        rid, lost = self.publish_until_push_prompt()
        first = sorted(lost)[0]
        branch = state.load(self.f, rid)["branch"]
        checkout = self.f.sandbox_root / "checkouts" / first
        tc.g(["push", "-q", "origin", f"{lost[first]}:refs/heads/{branch}"], checkout)   # pushed, then lost
        self.recreate_checkouts(list(lost))
        ship.continue_publish(self.f, rid)
        record = self.assert_shipped_once(rid)
        self.assertEqual(record["repos"][first]["commit"], lost[first])     # the very same commit
        self.assertEqual([e["repository"] for e in _events(self.f, rid, "ship.push_adopted")], [first])
        self.assertNotIn(first, {e["repository"] for e in _events(self.f, rid, "ship.commit_redone")})

    def test_a_different_commit_on_origin_stops_for_a_person(self):
        rid, lost = self.publish_until_push_prompt()
        first, second = sorted(lost)
        branch = state.load(self.f, rid)["branch"]
        checkout = self.f.sandbox_root / "checkouts" / first
        tc.g(["commit", "-q", "--allow-empty", "-m", "someone else"], checkout)
        tc.g(["push", "-q", "origin", f"HEAD:refs/heads/{branch}"], checkout)
        self.recreate_checkouts(list(lost))
        with self.assertRaisesRegex(FactoryError, "publish needs a person"):
            ship.continue_publish(self.f, rid)
        self.assertEqual(state.load(self.f, rid)["status"], "COMPLETED")
        self.assertEqual(self.remote_branch(rid, second), "")              # nothing else was pushed


for _name in [n for n in dir(tc.AttachedPublishTests) if n.startswith("test_")]:
    if _name not in PublishAcrossReleasedRunnersTests.__dict__:
        setattr(PublishAcrossReleasedRunnersTests, _name, None)


# ------------------------------------------------------------------ the runner queue

class RunnerQueueTests(tc.SpawnHookTests):

    def started(self):
        p = self.tmp / "running"
        return [line.split()[1] if len(line.split()) > 1 else "" for line in p.read_text().splitlines()
                if line.startswith("started")] if p.exists() else []

    def later(self, delay, fn):
        t = threading.Timer(delay, fn)
        t.start()
        self.addCleanup(t.cancel)

    def background(self, results, key, **kw):
        th = threading.Thread(target=lambda: results.__setitem__(key, (time.monotonic(), self.spawn(**kw))))
        th.start()
        return th

    def test_a_waiting_session_starts_as_soon_as_a_runner_frees(self):
        lock = str(self.tmp / "spawn.lock")
        (self.tmp / "running").write_text("busy ai-factory-state-other\n")
        self.later(3, lambda: (self.tmp / "running").write_text(""))       # that session parks
        t0 = time.monotonic()
        code, out, log = self.spawn(FACTORY_MAX_RUNNERS="1", FACTORY_SPAWN_LOCK=lock, FACTORY_QUEUE_WAIT_SEC="20")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.started(), ["ai-factory-state-01aaaadevelopera"])
        self.assertLess(time.monotonic() - t0, 10)                         # seconds, not a server backoff

    def test_the_longest_waiting_session_goes_first(self):
        lock = str(self.tmp / "spawn.lock")
        (self.tmp / "running").write_text("busy ai-factory-state-other\n")
        common_kw = dict(FACTORY_MAX_RUNNERS="1", FACTORY_SPAWN_LOCK=lock, FACTORY_QUEUE_WAIT_SEC="8")
        results = {}
        t1 = self.background(results, "first", account="01AAAAdeveloperA", session="s_first",
                             CLAUDE_RUNNER_ORDER_ID="o1", **common_kw)
        time.sleep(1.5)
        t2 = self.background(results, "second", account="01BBBBdeveloperB", session="s_second",
                             CLAUDE_RUNNER_ORDER_ID="o2", **common_kw)
        time.sleep(1.5)
        (self.tmp / "running").write_text("")                              # one runner frees
        t1.join(); t2.join()
        self.assertEqual(self.started(), ["ai-factory-state-01aaaadevelopera"])
        self.assertIn("queued", results["second"][1][1])
        self.assertEqual(results["second"][1][0], 0)

    def test_a_developer_with_fewer_running_sessions_goes_first(self):
        lock = str(self.tmp / "spawn.lock")
        (self.tmp / "running").write_text("a1 ai-factory-state-01aaaadevelopera\nz ai-factory-state-other\n")
        common_kw = dict(FACTORY_MAX_RUNNERS="2", FACTORY_SPAWN_LOCK=lock, FACTORY_QUEUE_WAIT_SEC="8")
        results = {}
        t1 = self.background(results, "a2", account="01AAAAdeveloperA", session="s_a2",
                             CLAUDE_RUNNER_ORDER_ID="oa2", **common_kw)          # A's second chat, waiting first
        time.sleep(1.5)
        t2 = self.background(results, "b1", account="01BBBBdeveloperB", session="s_b1",
                             CLAUDE_RUNNER_ORDER_ID="ob1", **common_kw)          # B's first chat, later
        time.sleep(1.5)
        (self.tmp / "running").write_text("a1 ai-factory-state-01aaaadevelopera\n")  # "other" parks
        t1.join(); t2.join()
        self.assertEqual(self.started(), ["ai-factory-state-01bbbbdeveloperb"])
        self.assertIn("queued", results["a2"][1][1])

    def test_a_session_that_stopped_waiting_does_not_hold_a_free_runner(self):
        lock = str(self.tmp / "spawn.lock")
        q = self.tmp / "queue"
        q.mkdir()
        now = time.time()
        (q / "s_gone").write_text(json.dumps({"volume": "ai-factory-state-x", "first": now - 600, "beat": now - 60}))
        code, out, log = self.spawn(FACTORY_MAX_RUNNERS="1", FACTORY_SPAWN_LOCK=lock)
        self.assertEqual(code, 0, out)
        self.assertEqual(self.started(), ["ai-factory-state-01aaaadevelopera"])
        self.assertTrue((q / "s_gone").exists())                           # keeps its place for its next hint
        (q / "s_gone").write_text(json.dumps({"volume": "ai-factory-state-x", "first": now - 2000,
                                              "beat": now - 1000}))
        (self.tmp / "running").write_text("")
        self.spawn(FACTORY_MAX_RUNNERS="1", FACTORY_SPAWN_LOCK=lock, CLAUDE_RUNNER_ORDER_ID="o9")
        self.assertFalse((q / "s_gone").exists())                          # forgotten after 15 minutes

    def test_many_sessions_never_overshoot_the_limit(self):
        lock = str(self.tmp / "spawn.lock")
        results = {}
        threads = [self.background(results, i, account=("01AAAAdeveloperA", "01BBBBdeveloperB")[i % 2],
                                   session=f"s{i}", CLAUDE_RUNNER_ORDER_ID=f"o{i}", FACTORY_MAX_RUNNERS="2",
                                   FACTORY_SPAWN_LOCK=lock, FACTORY_QUEUE_WAIT_SEC="3", FAKE_RUN_DELAY="0.5")
                   for i in range(6)]
        for t in threads:
            t.join()
        self.assertEqual(len(self.started()), 2)
        self.assertTrue(all(r[1][0] == 0 for r in results.values()))
        self.assertEqual(sum("queued" in r[1][1] for r in results.values()), 4)


for _name in [n for n in dir(tc.SpawnHookTests) if n.startswith("test_")]:
    if _name not in RunnerQueueTests.__dict__:
        setattr(RunnerQueueTests, _name, None)


class OrchestratorTimingTests(tc.unittest.TestCase):
    """The queue's timing contract in the deployed compose file: a queued spawn
    fits in the hook timeout, and the lease is at least 40 s above the hook
    timeout (orchestrator 2.1.331 warns otherwise: a slow poll could start a
    second hook for the same session)."""

    def test_queue_wait_hook_timeout_and_lease_fit_together(self):
        import re
        text = (FACTORY / "cloud" / "orchestrator" / "docker-compose.yml").read_text()
        flag = lambda name: int(re.search(rf"- --{name}\n\s+- \"(\d+)\"", text).group(1))
        wait = int(re.search(r"FACTORY_QUEUE_WAIT_SEC: \$\{FACTORY_QUEUE_WAIT_SEC:-(\d+)\}", text).group(1))
        lease, hook = flag("expected-spawn-seconds"), flag("hook-timeout")
        self.assertGreaterEqual(hook, wait + 5)
        self.assertGreaterEqual(lease, hook + 40)
        self.assertGreaterEqual(flag("shutdown-drain-sec"), hook + 10)
