"""Shared execution host: concurrent runs, run ownership, the default-run
(`.active` / --switch) regression, human-only approvals, concurrency slots,
crash recovery and idempotent resume.

Real controller processes (`factory.py drive`, launched detached exactly as
`bin/factory start` does) with the simulated executor on synthetic sandbox
repositories. Nothing here touches real repositories, the network or Docker.
"""
from __future__ import annotations

import json
import os
import pty
import select
import signal
import subprocess
import sys
import textwrap
import time
import unittest
import warnings
from pathlib import Path

from .fixtures import World, g

from factory_lib import (approvals, composeenv, decisions, engine, local, runner, sandbox, ship, slots,
                         state, workspace)
from factory_lib.common import Factory, FactoryError, read_json
from factory_lib.registry import load_registry

CODE = Path(__file__).resolve().parents[2]
# Controllers are launched detached (as `bin/factory start` does) and outlive the Popen object.
warnings.filterwarnings("ignore", message="subprocess .* is still running", category=ResourceWarning)
CLI = CODE / "scripts" / "factory.py"


class HostWorld:
    """One developer's factory clone with the synthetic sandbox."""

    def __init__(self, name="dev", plan_approval="human", max_runs=2, slots_dir=None, delay_s=0.0, base=None):
        self.base = base or World()
        self.own_base = base is None
        self.tmp = self.base.tmp
        self.root = self.tmp / f"factory-{name}"
        for d in ("config", "registry", "runs"):
            (self.root / d).mkdir(parents=True)
        slots_line = f'slots_dir = "{slots_dir}"\n' if slots_dir else ""
        (self.root / "config" / "factory.toml").write_text(
            f'[workspace]\nrepos_root = "{self.tmp}/repos-{name}"\nworktrees_root = "{self.tmp}/wt-{name}"\n'
            f'sandbox_root = "{self.tmp}/sandbox-{name}"\n'
            f'[workflow]\nmax_fix_iterations = 2\nplan_approval = "{plan_approval}"\n'
            f"[host]\nmax_concurrent_runs = {max_runs}\nslot_poll_s = 0.2\n{slots_line}"
            f"[executor]\nrequire_guard = false\n[executor.simulated]\ndelay_s = {delay_s}\n")
        (self.root / "registry" / "repositories.toml").write_text(
            'schema_version = 1\n[[repository]]\nname = "placeholder"\nremote = "git@github.com:o/p.git"\n'
            'path = "placeholder"\nbase_branch = "main"\nstack = "spring-gradle"\narea = "backend"\n'
            "[repository.ai_policy]\napproved = false\n")
        self.f = Factory(self.root)
        sandbox.create(self.f)

    def close(self):
        if self.own_base:
            self.base.close()

    def new_run(self, stories=("SBX-2", "SBX-1"), live=False):
        s = state.new_run(self.f, list(stories), "backend",
                          story_deps=["SBX-2=SBX-1"] if len(stories) > 1 else [],
                          mock_jira=str(self.f.sandbox_root / "jira"), senior_reviewer="@sandbox.senior", live=live)
        return s["run_id"]

    def launch(self, rid):
        return runner.launch(self.f, rid, "simulated")

    def wait(self, rid, until=lambda s: s["status"] in state.OUTCOMES, timeout=120):
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            s = state.load(self.f, rid)
            if until(s) and not runner.driver_lock_held(self.f, rid):
                return s
            time.sleep(0.2)
        raise AssertionError(f"run {rid} did not reach the expected state (now {state.load(self.f, rid)['status']})")

    def wait_event(self, rid, pred, timeout=120, after=0):
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            for e in self.events(rid)[after:]:
                if pred(e):
                    return e
            time.sleep(0.1)
        raise AssertionError(f"event not seen in {rid}")

    def events(self, rid):
        path = self.f.run_dir(rid) / "events.jsonl"
        if not path.exists():
            return []
        out = []
        for line in path.read_text().splitlines():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
        return out

    def approve_plan(self, rid):
        review = next(d for d in state.load(self.f, rid)["decisions"]
                      if d["kind"] == "plan_review" and d["status"] == "open")
        decisions.resolve(self.f, rid, review["id"], "approve", None, "plan reviewed")
        engine.resume(self.f, rid, "plan approved")


def cli(world, *args, env=None):
    e = dict(os.environ, FACTORY_ROOT=str(world.root), **(env or {}))
    return subprocess.run([sys.executable, str(CLI), *args], capture_output=True, text=True, env=e, timeout=120)


def assert_events_valid(test, world, rid):
    lines = (world.f.run_dir(rid) / "events.jsonl").read_text().splitlines()
    for line in lines:
        e = json.loads(line)
        test.assertEqual(e["run_id"], rid)


# --------------------------------------------------------------------------------------------------

class ConcurrentRunTests(unittest.TestCase):
    def test_two_developers_run_concurrently_without_sharing_anything(self):
        base = World()
        a = HostWorld("alice", base=base)
        b = HostWorld("bob", base=base)
        try:
            ra, rb = a.new_run(), b.new_run()
            a.launch(ra), b.launch(rb)
            for w, r in ((a, ra), (b, rb)):
                s = w.wait(r)
                self.assertEqual((s["status"], s["halted_from"]), ("BLOCKED", "PLAN_APPROVAL"))
                w.approve_plan(r)
            a.launch(ra), b.launch(rb)
            sa, sb = a.wait(ra), b.wait(rb)
            self.assertEqual((sa["status"], sb["status"]), ("COMPLETED", "COMPLETED"))
            # unique ids, branches and compose projects
            self.assertNotEqual(ra, rb)
            self.assertNotEqual(sa["branch"], sb["branch"])
            self.assertNotEqual(composeenv.project_name(ra, "sbx-api"), composeenv.project_name(rb, "sbx-api"))
            # no shared writable execution data: each factory holds only its own run
            self.assertEqual([r["run_id"] for r in state.list_runs(a.f)], [ra])
            self.assertEqual([r["run_id"] for r in state.list_runs(b.f)], [rb])
            for w, r in ((a, ra), (b, rb)):
                assert_events_valid(self, w, r)
                for repo in w.f.worktrees_root.iterdir():
                    self.assertEqual(repo.name, r)
        finally:
            a.close(), b.close(), base.close()

    def test_one_developer_two_concurrent_runs_on_the_same_checkouts(self):
        w = HostWorld("dev", delay_s=0.2)
        try:
            checkouts = {n: w.f.sandbox_root / "checkouts" / n for n in ("sbx-lib", "sbx-api")}
            before = {n: workspace.fingerprint(c) for n, c in checkouts.items()}
            r1, r2 = w.new_run(), w.new_run(stories=("SBX-1",))
            w.launch(r1), w.launch(r2)           # fetch + worktree creation race on the same checkouts
            for r in (r1, r2):
                self.assertEqual(w.wait(r)["halted_from"], "PLAN_APPROVAL")
                w.approve_plan(r)
            w.launch(r1), w.launch(r2)
            for r in (r1, r2):
                self.assertEqual(w.wait(r)["status"], "COMPLETED")
                assert_events_valid(self, w, r)
                self.assertEqual(state.load(w.f, r)["policy_denials"], [])
            self.assertEqual(before, {n: workspace.fingerprint(c) for n, c in checkouts.items()})
        finally:
            w.close()


class OwnershipTests(unittest.TestCase):
    def setUp(self):
        self.w = HostWorld()
        self.rid = self.w.new_run()

    def tearDown(self):
        self.w.close()

    def test_run_records_its_owner_in_id_state_and_branch(self):
        import pwd
        me = pwd.getpwuid(os.getuid()).pw_name
        s = state.load(self.w.f, self.rid)
        self.assertEqual((s["owner"], s["owner_uid"]), (me, os.getuid()))
        label = "".join(c for c in me.lower() if c.isalnum())[:16]
        self.assertIn(f"-{label}-", self.rid)
        self.assertEqual(s["branch"], f"factory/{self.rid}")

    def test_another_account_can_neither_see_nor_act_on_the_run(self):
        path = self.w.f.run_dir(self.rid) / "state.json"
        s = json.loads(path.read_text())
        s["owner"], s["owner_uid"] = "someone-else", os.getuid() + 4242
        path.write_text(json.dumps(s))
        f, rid = self.w.f, self.rid
        attempts = {
            "status": lambda: engine.status(f, rid),
            "decide": lambda: decisions.resolve(f, rid, "D1", "approve"),
            "approve": lambda: state.approve(f, rid, "repo_selection"),
            "resume": lambda: state.require_owner(f, rid, "resume"),
            "recover": lambda: runner.recover(f, rid, False),
            "launch": lambda: runner.launch(f, rid, "simulated"),
            "publish": lambda: ship.publish(f, rid),
            "activate": lambda: state.activate(f, rid),
        }
        for name, call in attempts.items():
            with self.subTest(name), self.assertRaisesRegex(FactoryError, "belongs to someone-else"):
                call()
        for args in (["status", rid], ["events", rid], ["logs", rid],
                     ["recover", rid, "--no-launch"], ["ws", "status", rid]):
            with self.subTest(args):
                p = cli(self.w, *args)
                self.assertEqual(p.returncode, 1, p.stderr)
                self.assertIn("belongs to someone-else", p.stderr)
        self.assertFalse((self.w.f.run_dir(rid) / "controller.json").exists())

    def test_runs_without_recorded_owner_belong_to_the_folder_owner(self):
        path = self.w.f.run_dir(self.rid) / "state.json"
        s = json.loads(path.read_text())
        del s["owner"], s["owner_uid"]
        path.write_text(json.dumps(s))
        self.assertEqual(engine.status(self.w.f, self.rid)["run_id"], self.rid)


class DefaultRunRegressionTests(unittest.TestCase):
    """`.active` is only a pointer: switching it never changes a running run."""

    def test_switching_the_default_run_while_another_run_is_driven(self):
        w = HostWorld(delay_s=0.3)
        try:
            a = w.new_run()
            state.activate(w.f, a)
            w.launch(a)
            w.wait_event(a, lambda e: e["type"] == "agent.started")
            b = w.new_run(stories=("SBX-1",))
            state.activate(w.f, b)                       # what `bin/factory resume B --switch` / `start` do
            self.assertEqual(w.f.active_run(), b)
            s = w.wait(a)
            self.assertEqual((s["status"], s["halted_from"]), ("BLOCKED", "PLAN_APPROVAL"))
            self.assertEqual(s["policy_denials"], [])
        finally:
            w.close()

    def test_launch_gives_the_controller_its_run(self):
        w = HostWorld()
        try:
            rid = w.new_run()
            env_seen = {}
            real = subprocess.Popen

            def spy(cmd, **kw):
                env_seen.update(kw.get("env") or {})
                return real(["true"], **{k: v for k, v in kw.items() if k != "env"})
            runner.subprocess.Popen = spy
            try:
                runner.launch(w.f, rid, "simulated")
            finally:
                runner.subprocess.Popen = real
            self.assertEqual(env_seen["FACTORY_RUN_ID"], rid)
            self.assertEqual(env_seen["FACTORY_ROOT"], str(w.f.root))
        finally:
            w.close()


class HumanApprovalTests(unittest.TestCase):
    def setUp(self):
        self.w = HostWorld()
        self.rid = self.w.new_run()
        self.w.launch(self.rid)
        self.s = self.w.wait(self.rid)

    def tearDown(self):
        os.environ.pop("FACTORY_AGENT_ROLE", None)
        self.w.close()

    def review(self):
        return next(d for d in state.load(self.w.f, self.rid)["decisions"] if d["kind"] == "plan_review")

    def test_the_plan_waits_for_a_human_review_bound_to_its_digest(self):
        self.assertEqual((self.s["status"], self.s["halted_from"]), ("BLOCKED", "PLAN_APPROVAL"))
        d = self.review()
        self.assertEqual(d["options"], ["approve", "revise", "reject"])
        self.assertEqual(d["details"]["plan_sha256"], approvals.subject(self.w.f, self.s, "plan")["sha256"])
        st = engine.status(self.w.f, self.rid)
        codes = st["open_decisions"][0]["confirmation_codes"]
        self.assertEqual(set(codes), {"approve", "revise", "reject"})
        self.assertEqual(len(set(codes.values())), 3)             # the typed code names the option
        approvals.PRESENCE.calls.clear()   # the in-process stand-in (tests/controller/__init__.py)
        self.w.approve_plan(self.rid)
        (call,) = approvals.PRESENCE.calls
        self.assertEqual(call["code"], codes["approve"])
        gate = state.load(self.w.f, self.rid)["gates"]["plan"]
        self.assertEqual(gate["subject"]["sha256"], d["details"]["plan_sha256"])
        self.assertEqual(gate["actor"]["via"], "decision")
        self.assertEqual(gate["presence"]["option"], "approve")

    def test_a_plan_changed_after_it_was_presented_cannot_be_approved(self):
        plan = self.w.f.run_dir(self.rid) / "analyst" / "plan.md"
        plan.write_text(plan.read_text() + "\n- also drop a table\n")
        with self.assertRaisesRegex(FactoryError, "changed since it was presented"):
            decisions.resolve(self.w.f, self.rid, self.review()["id"], "approve")
        self.assertFalse(state.load(self.w.f, self.rid)["gates"]["plan"]["approved"])

    def test_revise_sends_the_plan_back_and_the_new_plan_gets_a_new_review(self):
        d = self.review()
        with self.assertRaisesRegex(FactoryError, "needs --note"):
            decisions.resolve(self.w.f, self.rid, d["id"], "revise")
        decisions.resolve(self.w.f, self.rid, d["id"], "revise", None, "split the validation into its own step")
        self.assertIn("split the validation", (self.w.f.run_dir(self.rid) / "plan-feedback.md").read_text())
        engine.resume(self.w.f, self.rid, "plan feedback given")
        self.assertEqual(state.load(self.w.f, self.rid)["status"], "PLANNING")
        self.w.launch(self.rid)
        s = self.w.wait(self.rid)
        reviews = [x for x in s["decisions"] if x["kind"] == "plan_review"]
        self.assertEqual([x["status"] for x in reviews], ["resolved", "open"])

    def test_agents_and_claude_sessions_cannot_approve(self):
        os.environ["FACTORY_AGENT_ROLE"] = "implementer"
        with self.assertRaisesRegex(FactoryError, "inside an agent process"):
            decisions.resolve(self.w.f, self.rid, self.review()["id"], "approve")
        os.environ.pop("FACTORY_AGENT_ROLE")
        # through the CLI (a subprocess of this test: no person, no terminal)
        for args in (["decide", self.rid, "D1", "approve"],):
            with self.subTest(args):
                p = cli(self.w, *args, env={"CLAUDECODE": "1"})
                self.assertEqual(p.returncode, 1, p.stdout)
                self.assertRegex(p.stderr, "human-only|terminal")
        self.assertEqual(self.review()["status"], "open")

    def test_live_runs_always_need_a_human_plan_review(self):
        w = HostWorld("auto", plan_approval="auto", base=self.w.base)
        try:
            self.assertEqual(state.load(w.f, w.new_run())["plan_approval"], "auto")      # synthetic only
            self.assertEqual(state.load(w.f, w.new_run(live=True))["plan_approval"], "human")
        finally:
            w.close()
        with self.assertRaisesRegex(FactoryError, "needs a human plan review"):
            state.authorize_by_submission(self.w.f, self.rid, "plan")


PTY_CHILD = textwrap.dedent("""
    import json, sys
    sys.path.insert(0, sys.argv[1])
    from factory_lib import approvals
    approvals.automation_context = lambda: []     # this test isolates the terminal + code check
    try:
        ev = approvals.TerminalPresence().verify(["Run: R", "Approve: plan"], "abcd1234")
        print("EVIDENCE " + json.dumps(ev))
    except Exception as exc:
        print("REFUSED " + str(exc))
""")


def run_in_pty(script, answer, extra_env=None):
    pid, fd = pty.fork()
    if pid == 0:
        env = {k: v for k, v in os.environ.items() if k not in approvals.CLAUDE_ENV}
        env.update(extra_env or {})
        os.execve(sys.executable, [sys.executable, "-c", script, str(CODE / "scripts")], env)
    out, sent, t0 = b"", False, time.monotonic()
    while time.monotonic() - t0 < 20:
        r, _, _ = select.select([fd], [], [], 0.2)
        if r:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
            if not sent and b"Type the confirmation code" in out:
                os.write(fd, answer.encode() + b"\n")
                sent = True
    os.waitpid(pid, 0)
    return out.decode(errors="replace")


class TerminalPresenceTests(unittest.TestCase):
    def test_correct_code_at_a_terminal_is_accepted_with_evidence(self):
        out = run_in_pty(PTY_CHILD, "abcd1234")
        self.assertIn("EVIDENCE", out, out)
        ev = json.loads(out.split("EVIDENCE ", 1)[1].splitlines()[0])
        self.assertEqual((ev["channel"], ev["confirmed_code"]), ("terminal", "abcd1234"))
        self.assertTrue(ev["tty"].startswith("/dev/"))

    def test_wrong_code_is_refused(self):
        out = run_in_pty(PTY_CHILD, "abcd0000")
        self.assertIn("REFUSED the confirmation code did not match", out)

    def test_ssh_sessions_are_recorded_as_such(self):
        out = run_in_pty(PTY_CHILD, "abcd1234", {"SSH_CONNECTION": "10.0.0.2 50000 10.0.0.1 22"})
        self.assertIn('"channel": "ssh"', out)

    def test_no_terminal_is_refused(self):
        p = subprocess.run([sys.executable, "-c", PTY_CHILD, str(CODE / "scripts")], capture_output=True,
                           text=True, stdin=subprocess.DEVNULL, timeout=30)
        self.assertIn("REFUSED approvals need an interactive terminal", p.stdout)

    def test_claude_code_environment_and_ancestry_are_detected(self):
        probe = textwrap.dedent("""
            import json, os, sys
            sys.path.insert(0, sys.argv[1])
            from factory_lib import approvals
            print(json.dumps({"ppid": os.getppid(), "reasons": approvals.automation_context()}))
        """)
        clean = {k: v for k, v in os.environ.items() if k not in approvals.CLAUDE_ENV and k != "FACTORY_AGENT_ROLE"}
        p = subprocess.run([sys.executable, "-c", probe, str(CODE / "scripts")], capture_output=True, text=True,
                           env=dict(clean, CLAUDECODE="1"), timeout=30)
        self.assertIn("inside a Claude Code session (CLAUDECODE)", json.loads(p.stdout)["reasons"])
        # a process started by something named `claude` (env scrubbed): found through the ancestry
        fake_dir = Path(os.environ.get("TMPDIR", "/tmp")) / f"fake-claude-{os.getpid()}"
        fake_dir.mkdir(exist_ok=True)
        fake = fake_dir / "claude"
        fake.write_text(f'#!/bin/sh\n"{sys.executable}" -c "$1" "$2"\n')
        fake.chmod(0o755)
        try:
            p = subprocess.run([str(fake), probe, str(CODE / "scripts")], capture_output=True, text=True,
                               env=clean, timeout=30)
            out = json.loads(p.stdout)
            self.assertIn(f"started by a Claude Code process (pid {out['ppid']})", out["reasons"])
        finally:
            fake.unlink()
            fake_dir.rmdir()


class AgentSandboxTests(unittest.TestCase):
    def test_agent_sandbox_never_writes_the_factory_folder(self):
        from factory_lib.ports import AgentTask
        w = HostWorld()
        try:
            rid = w.new_run()
            ex = local.ClaudeCliExecutor(w.f)
            for role in ("analyst", "implementer", "qa", "reviewer"):
                task = AgentTask(rid, role, "x", 0, f"factory-{role}", 1, "handoffs/001.json", ())
                fs = ex.agent_settings(task)["sandbox"]["filesystem"]
                self.assertEqual(fs["denyWrite"][0], str(w.f.root))
                self.assertEqual(fs["denyWrite"][1:], [str(Path(os.environ["HOME"]) / ".gradle" / "daemon")])
                self.assertFalse(any(str(w.f.root) in p for p in fs["allowWrite"]))
        finally:
            w.close()

class ConcurrencyLimitTests(unittest.TestCase):
    def test_a_run_waits_for_a_free_slot(self):
        w = HostWorld(max_runs=1)
        try:
            held = slots.try_acquire(w.f)                # another run (anyone on the host) holds the only slot
            self.assertIsNotNone(held)
            self.assertIsNone(slots.try_acquire(w.f))
            rid = w.new_run()
            w.launch(rid)
            w.wait_event(rid, lambda e: e["type"] == "slot.waiting")
            c = runner.controller_state(w.f, rid)
            self.assertEqual((c["state"], c["alive"], c["interrupted"]), ("waiting", True, False))
            self.assertEqual(json.loads(cli(w, "runs").stdout)[0]["outcome"], "WAITING_FOR_SLOT")
            self.assertEqual(state.load(w.f, rid)["status"], "INIT")      # nothing ran
            self.assertEqual(slots.usage(w.f)["busy"], 1)
            os.close(held[1])                            # the other run ends
            s = w.wait(rid)
            self.assertEqual(s["halted_from"], "PLAN_APPROVAL")
            acquired = [e for e in w.events(rid) if e["type"] == "slot.acquired"]
            self.assertEqual(len(acquired), 1)
            self.assertGreater(acquired[0]["data"]["waited_s"], 0)
        finally:
            w.close()

    def test_slots_are_released_when_a_controller_dies(self):
        w = HostWorld(max_runs=1)
        try:
            holder = subprocess.Popen([sys.executable, "-c", textwrap.dedent(f"""
                import sys, time
                sys.path.insert(0, {str(CODE / 'scripts')!r})
                from factory_lib.common import Factory
                from factory_lib import slots
                assert slots.try_acquire(Factory({str(w.root)!r}))
                print("held", flush=True)
                time.sleep(60)
            """)], stdout=subprocess.PIPE, text=True)
            self.assertEqual(holder.stdout.readline().strip(), "held")
            self.assertIsNone(slots.try_acquire(w.f))
            holder.send_signal(signal.SIGKILL)
            holder.wait()
            got = slots.try_acquire(w.f)
            self.assertIsNotNone(got)
            os.close(got[1])
        finally:
            w.close()

    def test_two_runs_with_one_slot_never_drive_at_the_same_time(self):
        w = HostWorld(max_runs=1, delay_s=0.1)
        try:
            r1, r2 = w.new_run(), w.new_run(stories=("SBX-1",))
            w.launch(r1), w.launch(r2)
            for r in (r1, r2):
                w.wait(r)
            spans = []
            for r in (r1, r2):
                evs = w.events(r)
                start = next(e["ts"] for e in evs if e["type"] == "slot.acquired")
                stop = [e["ts"] for e in evs if e["type"] == "controller.stopped"][-1]
                spans.append((start, stop))
            spans.sort()
            self.assertLessEqual(spans[0][1], spans[1][0])
        finally:
            w.close()


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.w = HostWorld(delay_s=0.5)
        self.rid = self.w.new_run()
        self.w.launch(self.rid)
        self.w.wait(self.rid)
        self.w.approve_plan(self.rid)

    def tearDown(self):
        self.w.close()

    def crash_during(self, pred):
        seen = len(self.w.events(self.rid))
        pid = self.w.launch(self.rid)["pid"]
        self.w.wait_event(self.rid, pred, after=seen)
        os.killpg(pid, signal.SIGKILL)                  # kill -9 the whole controller process group
        t0 = time.monotonic()
        while runner.driver_lock_held(self.w.f, self.rid) and time.monotonic() - t0 < 10:
            time.sleep(0.1)

    def test_interrupted_run_is_detected_validated_and_completed_without_repeats(self):
        self.crash_during(lambda e: e["type"] == "agent.started" and e["data"]["role"] == "implementer")
        st = engine.status(self.w.f, self.rid)
        self.assertEqual(st["outcome"], "INTERRUPTED")
        self.assertEqual(st["controller"]["interrupted_by"], "controller process ended unexpectedly")
        self.assertIn("recover", st)
        plan_approvals = len([e for e in self.w.events(self.rid) if e["type"] == "approval.recorded"])

        out = runner.recover(self.w.f, self.rid, launch_controller=False)
        self.assertEqual(out["in_flight_agent"], "implementer:implement:0")
        self.assertEqual(out["stopped_environments"], [])
        types = [e["type"] for e in self.w.events(self.rid)]
        self.assertIn("run.interrupted", types)
        self.assertIn("run.recovered", types)
        s = state.load(self.w.f, self.rid)
        self.assertEqual(s["interruptions"][0]["in_flight_agent"], "implementer:implement:0")
        self.assertTrue((self.w.f.run_dir(self.rid) / "controller-history.jsonl").exists())
        self.assertIsNone(runner.controller_state(self.w.f, self.rid))

        runner.launch(self.w.f, self.rid, "simulated")
        s = self.w.wait(self.rid)
        self.assertEqual(s["status"], "COMPLETED")
        evs = self.w.events(self.rid)
        # approvals are never repeated; every agent is accepted exactly once
        self.assertEqual(len([e for e in evs if e["type"] == "approval.recorded"]), plan_approvals)
        completed = [(e["data"]["role"], e["data"]["mode"], e["iteration"]) for e in evs
                     if e["type"] == "agent.completed"]
        self.assertEqual(len(completed), len(set(completed)))
        self.assertEqual(len(s["agents_completed"]), len(set(s["agents_completed"])))
        # history is kept: both iterations' evidence, findings and the scenario freeze
        rd = self.w.f.run_dir(self.rid)
        for rel in ("iter-0/gate.json", "iter-1/gate.json", "qa/scenarios.sha256", "qa/iter-0.json"):
            self.assertTrue((rd / rel).exists(), rel)
        with self.assertRaisesRegex(FactoryError, "is COMPLETED, not interrupted"):
            runner.recover(self.w.f, self.rid)

    def test_recovery_stops_an_agent_the_dead_controller_left_running(self):
        # kill -9 of the controller alone (OOM killer): its agent keeps running in
        # the controller's process group and must be stopped before a new one starts.
        self.crash_during(lambda e: e["type"] == "agent.started" and e["data"]["role"] == "implementer")
        ctl_path = self.w.f.run_dir(self.rid) / "controller.json"
        info = read_json(ctl_path)
        self.assertEqual(info["pgid"], info["pid"])          # launch makes the controller a group leader
        # stand-in for the dead controller and the agent it left behind
        leader = subprocess.Popen(["sh", "-c", "sleep 300 & echo $!; wait"], stdout=subprocess.PIPE,
                                  text=True, start_new_session=True)
        orphan_pid = int(leader.stdout.readline())
        leader.stdout.close()
        os.kill(leader.pid, signal.SIGKILL)
        leader.wait()
        info.update(pid=leader.pid, pgid=leader.pid)
        ctl_path.write_text(json.dumps(info))
        out = runner.recover(self.w.f, self.rid, launch_controller=False)
        self.assertEqual([m["pid"] for m in out["stopped_orphans"]], [orphan_pid])
        t0 = time.monotonic()
        while runner._group_members(leader.pid) and time.monotonic() - t0 < 15:
            time.sleep(0.1)
        self.assertEqual(runner._group_members(leader.pid), [])
        s = state.load(self.w.f, self.rid)
        self.assertEqual(s["interruptions"][-1]["stopped_orphans"], out["stopped_orphans"])

    def test_orphans_are_only_stopped_for_a_group_leading_controller_on_this_boot(self):
        me = os.getpid()
        self.assertEqual(runner.stop_orphans({"pid": me, "pgid": os.getpgrp() + 1}), [])
        self.assertEqual(runner.stop_orphans({"pid": me, "pgid": me, "boot_id": "another boot"}), [])
        self.assertEqual(runner.stop_orphans({"pid": os.getpgrp(), "pgid": os.getpgrp(),
                                              "boot_id": runner.boot_id()}), [])   # never our own group

    def test_every_outcome_gets_a_report_with_what_the_run_needs(self):
        rid = self.w.new_run()
        self.w.launch(rid)
        s = self.w.wait(rid)
        self.assertEqual(s["status"], "BLOCKED")                     # plan review
        text = (self.w.f.run_dir(rid) / "report.md").read_text()
        self.assertIn("- Status: BLOCKED", text)
        self.assertIn("## Open decisions (human-only, in a terminal)", text)
        self.assertIn(f"bin/factory decide {rid} D1 approve", text)

    def test_a_live_pid_without_the_driver_lock_is_still_a_dead_controller(self):
        self.crash_during(lambda e: e["type"] == "agent.started")
        ctl = self.w.f.run_dir(self.rid) / "controller.json"
        info = read_json(ctl)
        info["pid"] = os.getpid()                       # PID reuse: some other live process has that pid now
        ctl.write_text(json.dumps(info))
        c = runner.controller_state(self.w.f, self.rid)
        self.assertEqual((c["alive"], c["interrupted"]), (False, True))

    def test_a_live_controller_is_never_recovered(self):
        self.crash_during(lambda e: e["type"] == "agent.started")
        with runner._driver_lock(self.w.f, self.rid):
            with self.assertRaisesRegex(FactoryError, "still being driven"):
                runner.recover(self.w.f, self.rid)

    def test_recovery_refuses_a_changed_worktree_or_scenarios(self):
        self.crash_during(lambda e: e["type"] == "agent.started" and e["data"]["role"] == "implementer")
        s = state.load(self.w.f, self.rid)
        wt = workspace.wt_path(self.w.f, s["repositories"]["sbx-lib"]["worktree"])
        (wt / "x.txt").write_text("x\n")
        g(["add", "-A"], wt)
        g(["-c", "commit.gpgsign=false", "commit", "-q", "-m", "unexpected"], wt)
        scen = self.w.f.run_dir(self.rid) / "qa" / "scenarios.md"
        scen.write_text(scen.read_text() + "\n- edited after freeze\n")
        with self.assertRaises(FactoryError) as cm:
            runner.recover(self.w.f, self.rid, launch_controller=False)
        self.assertIn("HEAD moved from the recorded base", str(cm.exception))
        self.assertIn("scenarios changed after they were frozen", str(cm.exception))
        self.assertEqual(self.w.events(self.rid)[-1]["type"], "run.recovery_refused")
        self.assertTrue((self.w.f.run_dir(self.rid) / "controller.json").exists())    # untouched

    def test_recover_all_finds_only_interrupted_runs(self):
        self.crash_during(lambda e: e["type"] == "agent.started")
        other = self.w.new_run(stories=("SBX-1",))     # never launched
        self.assertEqual(runner.interrupted_runs(self.w.f), [self.rid])
        p = cli(self.w, "recover", "--all", "--no-launch")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["interrupted"], [self.rid])
        self.assertEqual(state.load(self.w.f, other)["status"], "INIT")


class IdempotentResumeTests(unittest.TestCase):
    def setUp(self):
        self.w = HostWorld()
        self.rid = self.w.new_run()
        self.w.launch(self.rid)
        self.w.wait(self.rid)
        self.w.approve_plan(self.rid)
        self.w.launch(self.rid)
        self.assertEqual(self.w.wait(self.rid)["status"], "COMPLETED")

    def tearDown(self):
        self.w.close()

    def test_driving_a_finished_run_again_changes_nothing(self):
        before = (self.w.f.run_dir(self.rid) / "state.json").read_text()
        n = len(self.w.events(self.rid))
        a = engine.step(self.w.f, self.rid)
        self.assertEqual(a["kind"], "completed")
        self.assertEqual(len(self.w.events(self.rid)), n)
        self.assertEqual((self.w.f.run_dir(self.rid) / "state.json").read_text(), before)
        with self.assertRaisesRegex(FactoryError, "only BLOCKED or FAILED"):
            engine.resume(self.w.f, self.rid, "again")

    def test_interrupted_publish_resumes_without_repeating_commits_or_pushes(self):
        reg = load_registry(self.w.f)
        remote = Path(reg.get("sbx-api").remote)
        hidden = remote.with_name(remote.name + ".offline")
        remote.rename(hidden)                            # the push of the second repository fails
        try:
            with self.assertRaises(FactoryError):
                ship.publish(self.w.f, self.rid)
        finally:
            hidden.rename(remote)
        progress = read_json(self.w.f.run_dir(self.rid) / "ship" / "progress.json")
        self.assertTrue(progress["sbx-lib"]["pushed"])
        self.assertTrue(progress["sbx-api"]["committed"])
        self.assertNotIn("pushed", progress["sbx-api"])
        self.assertEqual(state.load(self.w.f, self.rid)["status"], "COMPLETED")
        ship.publish(self.w.f, self.rid)                 # again: continues where it stopped
        s = state.load(self.w.f, self.rid)
        self.assertEqual(s["status"], "SHIPPED")
        for name in ("sbx-lib", "sbx-api"):
            wt = workspace.wt_path(self.w.f, s["repositories"][name]["worktree"])
            base = s["repositories"][name]["base_sha"]
            self.assertEqual(g(["rev-list", "--count", f"{base}..HEAD"], wt), "1")
        ships = [e for e in self.w.events(self.rid) if e["type"] == "approval.recorded"
                 and e["data"]["gate"] == "ship"]
        self.assertEqual(len(ships), 1)


if __name__ == "__main__":
    unittest.main()


class H1PreparationTests(unittest.TestCase):
    """The slow synthetic workload (soak) and the SBX-3 sandbox story."""

    def test_soak_sandbox_adds_a_slow_controller_check_to_sbx_api_only(self):
        w = HostWorld()
        try:
            out = sandbox.create(w.f, force=True, soak_s=10)
            self.assertIn("SBX-3", out["stories"])
            self.assertTrue((w.f.sandbox_root / "jira" / "SBX-3.md").is_file())
            reg = load_registry(w.f)
            self.assertEqual([c.name for c in reg.get("sbx-api").checks], ["test", "integration-soak"])
            self.assertEqual(reg.get("sbx-api").checks[1].argv, ("./gradlew", "soak", "10"))
            self.assertEqual([c.name for c in reg.get("sbx-lib").checks], ["test"])
            p = subprocess.run(["./gradlew", "soak", "10"], cwd=w.f.sandbox_root / "checkouts" / "sbx-api",
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("soak: 10/10 s", p.stdout)
            self.assertIn("soak passed", p.stdout)
            with self.assertRaises(FactoryError):
                sandbox.create(w.f, force=True, soak_s=7200)
        finally:
            w.close()

    def test_sbx3_story_and_sbx_api_build_work_with_or_without_an_sbx_lib_worktree(self):
        w = HostWorld()
        try:
            sandbox.create(w.f, force=True, soak_s=10)
            self.assertEqual((w.f.sandbox_root / "jira" / "SBX-3.md").read_text(), sandbox.STORIES["SBX-3"])
            self.assertEqual(sandbox.STORIES["SBX-3"].count("\n1. "), 1)
            for n in (2, 3):
                self.assertIn(f"\n{n}. ", sandbox.STORIES["SBX-3"])
            # SBX-3 resolves through the mock Jira input exactly as `/factory:start ... --mock-jira` does
            rid = state.new_run(w.f, ["SBX-3"], "backend", mock_jira=str(w.f.sandbox_root / "jira"))["run_id"]
            self.assertEqual((w.f.run_dir(rid) / "inputs" / "jira" / "SBX-3.md").read_text(),
                             sandbox.STORIES["SBX-3"])
            # only sbx-api selected (no sibling sbx-lib worktree): the published sandbox library is used
            reg = load_registry(w.f)
            alone = w.tmp / "alone"
            alone.mkdir()
            g(["clone", "-q", "-b", "development", reg.get("sbx-api").remote, str(alone / "sbx-api")], w.tmp)
            for argv in (["./gradlew", "test"], ["./gradlew", "soak", "10"]):
                p = subprocess.run(argv, cwd=alone / "sbx-api", capture_output=True, text=True, timeout=60)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            # with a sibling sbx-lib worktree, the consumer builds against the producer's changes
            g(["clone", "-q", "-b", "main", reg.get("sbx-lib").remote, str(alone / "sbx-lib")], w.tmp)
            (alone / "sbx-lib" / "src" / "ratinglib" / "__init__.py").write_text("raise ImportError('sibling used')\n")
            p = subprocess.run(["./gradlew", "test"], cwd=alone / "sbx-api", capture_output=True, text=True,
                               timeout=60)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("sibling used", p.stdout + p.stderr)
        finally:
            w.close()
