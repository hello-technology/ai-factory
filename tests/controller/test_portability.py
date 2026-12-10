"""Portability: the engine works only through the execution ports, persisted
run data is free of executor-specific paths, events are consistent and
content-free, approvals are enforced by the controller, a run can move to
another executor root mid-flight, and the noninteractive executor builds the
expected Claude Code invocation."""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
import unittest
from unittest import mock
from pathlib import Path

from .fixtures import g
from .test_engine import SandboxWorld

from factory_lib import approvals, decisions, engine, events, local, sandbox, ship, state, workspace
from factory_lib.common import Factory, FactoryError, read_json
from factory_lib.ports import AgentTask, Runtime


class MemorySink:
    def __init__(self):
        self.items = []
        self._inner = None

    def emit(self, run_id, type, data=None, *, actor=None, stage=None, iteration=None):
        from factory_lib.ports import CONTROLLER
        if type not in events.EVENT_TYPES:
            raise FactoryError(type)
        e = {"seq": len([x for x in self.items if x["run_id"] == run_id]) + 1, "run_id": run_id, "type": type,
             "stage": stage, "iteration": iteration, "actor": (actor or CONTROLLER).as_dict(),
             "data": events.sanitize(data or {})}
        self.items.append(e)
        return e

    def read(self, run_id):
        return [e for e in self.items if e["run_id"] == run_id]


def _recorded(name):
    def method(self, *args, **kwargs):
        self.calls.append(name)
        return getattr(local.LocalWorkspaceProvider, name)(self, *args, **kwargs)
    return method


class RecordingWorkspace(local.LocalWorkspaceProvider):
    def __init__(self, factory):
        super().__init__(factory)
        self.calls = []

    fetch = _recorded("fetch")
    create = _recorded("create")
    snapshot = _recorded("snapshot")
    audit = _recorded("audit")
    run_checks = _recorded("run_checks")


class RecordingExecutor(sandbox.SimulatedExecutor):
    name = "recording"

    def __init__(self, factory):
        super().__init__(factory)
        self.tasks, self.prompts = [], []

    def run(self, task, prompt):
        self.tasks.append(task)
        self.prompts.append(prompt)
        return super().run(task, prompt)


def drive_with(w: SandboxWorld, rid: str, rt: Runtime, stop=lambda a: False, factory=None):
    f = factory or w.f
    for _ in range(40):
        a = engine.step(f, rid, runtime=rt)
        if a["kind"] == "blocked" and not stop(a):
            review = next((d for d in state.load(f, rid)["decisions"]
                           if d["kind"] == "plan_review" and d["status"] == "open"), None)
            if review:   # the human plan review (in-process stand-in for the person)
                decisions.resolve(f, rid, review["id"], "approve", "Jane Developer", "plan reviewed")
                engine.resume(f, rid, "plan approved")
                continue
        if stop(a) or a["kind"] in ("done", "blocked", "failed", "error"):
            return a
        if a["kind"] == "agent":            # interactive executor in some tests
            sandbox.simulate_agent(f, rid, a)
        elif a["kind"] == "completed":
            ship.publish(f, rid, "Jane Developer", "explicit publish")
        else:
            return a
    raise AssertionError("did not finish")


class EngineThroughPortsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.w = SandboxWorld()
        cls.sink = MemorySink()
        cls.w.f.event_sink = cls.sink
        cls.ws = RecordingWorkspace(cls.w.f)
        cls.ex = RecordingExecutor(cls.w.f)
        cls.rt = Runtime(store=local.LocalRunStore(cls.w.f), artifacts=local.LocalArtifactStore(cls.w.f),
                         events=cls.sink, workspace=cls.ws, approvals=approvals.authority(cls.w.f), executor=cls.ex)
        cls.rid = cls.w.new_run()
        cls.final = drive_with(cls.w, cls.rid, cls.rt)
        cls.ev = cls.sink.read(cls.rid)

    @classmethod
    def tearDownClass(cls):
        cls.w.close()

    def test_run_completes_with_programmatic_executor(self):
        self.assertEqual(self.final["kind"], "done", self.final)
        self.assertEqual([(t.role, t.mode, t.iteration) for t in self.ex.tasks], [
            ("analyst", "requirements", 0), ("analyst", "plan", 0), ("qa", "scenarios", 0),
            ("implementer", "implement", 0), ("qa", "verify", 0), ("reviewer", "review", 0),
            ("implementer", "fix", 1), ("qa", "verify", 1), ("reviewer", "review", 1)])
        self.assertTrue(all(isinstance(t, AgentTask) and t.handoff_key.startswith("handoffs/") for t in self.ex.tasks))

    def test_workspace_work_goes_through_the_provider(self):
        for name in ("fetch", "create", "snapshot", "audit", "run_checks"):
            self.assertIn(name, self.ws.calls)
        self.assertEqual(self.ws.calls.count("run_checks"), 2)
        # 6 role audits + 1 governed-file backstop after each implementer pass (2)
        self.assertEqual(self.ws.calls.count("audit"), 8)

    def test_events_cover_the_lifecycle_and_are_consistent(self):
        types = [e["type"] for e in self.ev]
        self.assertEqual(types[0], "run.created")
        self.assertIn("run.completed", types)               # durable outcome: COMPLETED
        self.assertEqual(types[-1], "run.published")        # then explicit publishing
        self.assertLess(types.index("run.completed"), types.index("approval.recorded", types.index("run.completed")))
        self.assertEqual([e["seq"] for e in self.ev], list(range(1, len(self.ev) + 1)))
        for t, n in (("agent.started", 9), ("agent.completed", 9), ("findings.gated", 2), ("approval.recorded", 3),
                     ("workspace.fetched", 2), ("workspace.created", 2), ("checks.completed", 4),
                     ("audit.completed", 6), ("ship.prepared", 1), ("ship.recorded", 1)):
            self.assertEqual(types.count(t), n, t)
        started = [(e["data"]["role"], e["data"]["mode"], e["iteration"]) for e in self.ev if e["type"] == "agent.started"]
        self.assertEqual(len(set(started)), 9)
        gated = [e["data"]["decision"] for e in self.ev if e["type"] == "findings.gated"]
        self.assertEqual(gated, ["fix", "pass"])
        for e in self.ev:
            if e["type"] == "approval.recorded":
                self.assertEqual(e["actor"]["kind"], "human")
                self.assertEqual(len(e["data"]["subject"]["sha256"]), 64)
            if e["type"] == "agent.started":
                self.assertEqual(e["data"]["executor"], "recording")
                self.assertEqual(len(e["data"]["prompt_sha256"]), 64)

    def test_events_never_carry_prompts_code_or_secrets(self):
        blob = json.dumps(self.ev)
        for forbidden in ("FACTORY HANDOFF", "def validate_rating", "ghp_", str(self.w.tmp),
                          os.path.realpath(self.w.tmp)):
            self.assertNotIn(forbidden, blob)
        self.assertTrue(self.ex.prompts and all("FACTORY HANDOFF" in p for p in self.ex.prompts))


class PathFreeStateTests(unittest.TestCase):
    """Controller-owned run data contains no executor-specific absolute paths."""

    @classmethod
    def setUpClass(cls):
        cls.w = SandboxWorld()
        cls.result = sandbox.demo(cls.w.f)
        cls.rd = cls.w.f.run_dir(cls.result["run_id"])

    @classmethod
    def tearDownClass(cls):
        cls.w.close()

    def test_no_absolute_paths_in_controller_artifacts(self):
        self.assertEqual(self.result["final_status"], "SHIPPED")
        roots = {str(self.w.tmp), os.path.realpath(self.w.tmp), "/Users/", "/private/var/"}
        owned = ["state.json", "run-spec.json", "events.jsonl", "report.md"]
        owned += [p.relative_to(self.rd).as_posix() for pat in ("handoffs/*.json", "snapshots/*.json",
                                                               "iter-*/*.json", "iter-*/checks/*", "ship/*.json")
                  for p in self.rd.glob(pat)]
        self.assertGreater(len(owned), 25)
        for rel in owned:
            text = (self.rd / rel).read_text(encoding="utf-8", errors="replace")
            for root in roots:
                self.assertNotIn(root, text, f"{rel} contains an absolute path")

    def test_state_uses_logical_references(self):
        s = state.load(self.w.f, self.result["run_id"])
        for name, info in s["repositories"].items():
            self.assertEqual(info["worktree"], f"{s['run_id']}/{name}")
        spec = read_json(self.rd / "run-spec.json")
        self.assertEqual(spec["spec_version"], "factory.run/v1")
        self.assertEqual(spec["work_package"]["order"], ["SBX-1", "SBX-2"])
        self.assertFalse(spec["policy"]["automatic_merge"])

    def test_check_logs_use_placeholders_for_executor_paths(self):
        log = "\n".join(p.read_text() for p in (self.rd / "iter-0" / "checks").glob("*.log"))
        self.assertIn("FAIL", log)
        self.assertIn("<worktree:", log)


class RelocationTests(unittest.TestCase):
    def test_run_moves_to_another_executor_root_mid_flight(self):
        w = SandboxWorld()
        try:
            rid = w.new_run()
            rt1 = local.local_runtime(w.f)   # interactive: stops at each agent so we can move mid-flight
            pause = drive_with(w, rid, rt1, stop=lambda a: a["kind"] == "agent" and a["mode"] == "plan")
            self.assertEqual(pause["status"], "PLANNING")
            sandbox.simulate_agent(w.f, rid, pause)
            # A second executor: different factory root and worktree root.
            root2, wt2 = w.tmp / "executor2", w.tmp / "executor2-worktrees"
            shutil.copytree(w.root / "config", root2 / "config")
            shutil.copytree(w.root / "registry", root2 / "registry")
            cfg = root2 / "config" / "factory.toml"
            cfg.write_text(cfg.read_text().replace(f'{w.tmp}/swt', str(wt2)))
            (root2 / "runs").mkdir()
            shutil.copytree(w.f.run_dir(rid), root2 / "runs" / rid)
            state.deactivate(w.f)
            f2 = Factory(root2)
            s = state.load(f2, rid)
            for name in s["repository_order"]:   # move the worktrees with git's own command
                dev = local.LocalWorkspaceProvider(f2).checkout_path(name)
                (wt2 / rid).mkdir(parents=True, exist_ok=True)
                g(["worktree", "move", str(workspace.wt_path(w.f, s["repositories"][name]["worktree"])),
                   str(workspace.wt_path(f2, s["repositories"][name]["worktree"]))], dev)
            state.activate(f2, rid)
            final = drive_with(w, rid, local.local_runtime(f2, sandbox.SimulatedExecutor(f2)), factory=f2)
            self.assertEqual(final["kind"], "done", final)
            self.assertTrue(read_json(root2 / "runs" / rid / "ship" / "record.json")["repos"])
        finally:
            w.close()


class ApprovalEnforcementTests(unittest.TestCase):
    def setUp(self):
        self.w = SandboxWorld()
        self.f = self.w.f
        self.rid = self.w.new_run()
        self.rt = local.local_runtime(self.f, sandbox.SimulatedExecutor(self.f))

    def tearDown(self):
        os.environ.pop("FACTORY_AGENT_ROLE", None)
        self.w.close()

    def to_completed(self):
        return drive_with(self.w, self.rid, self.rt, stop=lambda a: a["kind"] == "completed")

    def test_agent_and_claude_processes_cannot_decide_or_approve(self):
        from factory_lib import approvals
        rid = self.w.new_run(scope="frontend")            # blocks on scope expansion
        blocked = drive_with(self.w, rid, self.rt)
        self.assertEqual(blocked["kind"], "blocked")
        did = blocked["decisions"][0]["id"]
        os.environ["FACTORY_AGENT_ROLE"] = "implementer"
        with self.assertRaisesRegex(FactoryError, "inside an agent process"):
            decisions.resolve(self.f, rid, did, "approve", "Jane Developer")
        os.environ.pop("FACTORY_AGENT_ROLE")
        # The real presence check: refused inside Claude Code and without a terminal.
        saved = approvals.PRESENCE
        approvals.PRESENCE = approvals.TerminalPresence()
        try:
            for env in ({"CLAUDECODE": "1"}, {}):
                with self.subTest(env), mock.patch.dict(os.environ, env):
                    with self.assertRaisesRegex(FactoryError, "human-only|terminal"):
                        decisions.resolve(self.f, rid, did, "approve", "Jane Developer")
        finally:
            approvals.PRESENCE = saved
        self.assertEqual(state.load(self.f, rid)["decisions"][0]["status"], "open")

    def test_approver_allowlist_applies_to_decisions_and_publishing(self):
        import pwd
        rid = self.w.new_run(scope="frontend")
        did = drive_with(self.w, rid, self.rt)["decisions"][0]["id"]
        self.f.approvers = ["@lead"]
        with self.assertRaisesRegex(FactoryError, "approvers list"):
            decisions.resolve(self.f, rid, did, "approve", "Jane Developer")
        self.f.approvers = [pwd.getpwuid(os.getuid()).pw_name]   # approvers are OS accounts
        decisions.resolve(self.f, rid, did, "approve", "Jane Developer")

    def test_only_repository_selection_is_routine(self):
        self.to_completed()
        s = state.load(self.f, self.rid)
        rec = s["gates"]["repo_selection"]
        self.assertEqual(rec["actor"], {"kind": "human", "id": "Test Developer", "via": "task-submission"})
        self.assertEqual(len(rec["subject"]["sha256"]), 64)
        self.assertEqual(s["gates"]["plan"]["actor"]["via"], "decision")
        self.assertEqual(s["gates"]["plan"]["presence"]["channel"], "test")
        self.assertFalse(s["gates"]["ship"]["approved"])
        with self.assertRaisesRegex(FactoryError, "never authorized by task submission"):
            state.authorize_by_submission(self.f, self.rid, "ship")

    def test_plan_changed_after_authorization_blocks_implementation(self):
        rt = local.local_runtime(self.f)
        a = drive_with(self.w, self.rid, rt, stop=lambda a: a["kind"] == "agent" and a["mode"] == "scenarios")
        sandbox.simulate_agent(self.f, self.rid, a)
        plan = self.f.run_dir(self.rid) / "analyst" / "plan.md"
        plan.write_text(plan.read_text() + "\n3. Also drop the users table.\n")
        a = engine.step(self.f, self.rid, runtime=rt)
        self.assertEqual(a["kind"], "error")
        self.assertIn("changed after it was approved", a["message"])

    def test_worktree_changed_after_ship_approval_is_refused(self):
        self.to_completed()
        state.approve(self.f, self.rid, "ship", "Jane Developer")
        s = state.load(self.f, self.rid)
        wt = workspace.wt_path(self.f, s["repositories"]["sbx-api"]["worktree"])
        (wt / "src" / "ratingapi" / "extra.py").write_text("x = 1\n")
        with self.assertRaisesRegex(FactoryError, "changed after it was approved"):
            ship.publish(self.f, self.rid, "Jane Developer")
        self.assertEqual(state.load(self.f, self.rid)["status"], "COMPLETED")

    def test_ship_record_rejects_a_commit_that_differs_from_the_approved_tree(self):
        self.to_completed()
        state.approve(self.f, self.rid, "ship", "Jane Developer")
        s = state.load(self.f, self.rid)
        prepared = read_json(self.f.run_dir(self.rid) / "ship" / "prepared.json")
        for name, p in prepared["repos"].items():
            wt = workspace.wt_path(self.f, p["worktree"])
            if name == "sbx-api":
                (wt / "sneaky.txt").write_text("not approved\n")
            g(["add", "-A"], wt)
            g(["-c", "commit.gpgsign=false", "commit", "-q", "-m", "x"], wt)
            g(["push", "-q", "-u", "origin", s["branch"]], wt)
        with self.assertRaisesRegex(FactoryError, "differs from the revision approved"):
            ship.record(self.f, self.rid, {})


FAKE_CLAUDE = """#!/bin/sh
# Records how it was invoked; prints a Claude Code JSON result.
out="$FAKE_CLAUDE_LOG"
printf '%s\\n' "$@" > "$out.args"
prev=""; for a in "$@"; do [ "$prev" = "--settings" ] && cp "$a" "$out.settings"; prev="$a"; done
printf '%s' "$FACTORY_AGENT_ROLE" > "$out.role"
cat > "$out.stdin"
if [ -n "$FAKE_CLAUDE_FAIL" ]; then echo '{"type":"result","subtype":"error_max_turns","is_error":true}'; exit 1; fi
echo '{"type":"result","subtype":"success","is_error":false,"num_turns":3,"duration_ms":1200,"total_cost_usd":0.01,"session_id":"s1","result":"wrote the file token=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"}'
"""


class ClaudeCliExecutorTests(unittest.TestCase):
    def setUp(self):
        self.w = SandboxWorld()
        self.f = self.w.f
        self.bin = self.w.tmp / "fake-claude"
        self.bin.write_text(FAKE_CLAUDE)
        self.bin.chmod(self.bin.stat().st_mode | stat.S_IEXEC)
        self.log = self.w.tmp / "claude-call"
        os.environ["FAKE_CLAUDE_LOG"] = str(self.log)
        self.rid = self.w.new_run()

    def tearDown(self):
        for k in ("FAKE_CLAUDE_LOG", "FAKE_CLAUDE_FAIL"):
            os.environ.pop(k, None)
        self.w.close()

    def task(self, role="qa"):
        return AgentTask(self.rid, role, "scenarios", 0, f"factory-{role}", 1, "handoffs/001-qa-scenarios-0.json",
                         ("qa/scenarios.md",))

    def test_invocation_context_and_permissions(self):
        tmp = Path(os.environ.get("TMPDIR", "/tmp"))
        before = set(tmp.glob("factory-agent-*.json"))   # other runs on this host may have their own
        ex = local.ClaudeCliExecutor(self.f, claude_bin=str(self.bin))
        out = ex.run(self.task(), "FACTORY HANDOFF secret-free brief")
        self.assertEqual(out.status, "completed")
        self.assertEqual(out.usage["turns"], 3)
        args = self.log.with_suffix(".args").read_text().split("\n")
        self.assertEqual(args[:3], ["-p", "--agent", "factory-qa"])
        pairs = dict(zip(args, args[1:]))
        self.assertEqual(pairs["--permission-mode"], "dontAsk")          # deny what is not pre-approved
        self.assertEqual(pairs["--permission-prompts"], "none")          # never wait for a person
        self.assertEqual(pairs["--setting-sources"], "project")          # local/user settings cannot weaken it
        for forbidden in ("bypassPermissions", "--dangerously-skip-permissions", "acceptEdits", "auto"):
            self.assertNotIn(forbidden, args)
        settings = json.loads(self.log.with_suffix(".settings").read_text())
        perms, sandbox_cfg = settings["permissions"], settings["sandbox"]
        self.assertEqual((perms["defaultMode"], perms["denyInsteadOfPrompting"], perms["disableBypassPermissionsMode"]),
                         ("dontAsk", True, "disable"))
        wt_run = str(self.f.worktrees_root / self.rid)
        self.assertIn(f"Edit(/{wt_run}/**)", perms["allow"])
        self.assertIn(f"Edit(runs/{self.rid}/qa/**)", perms["allow"])
        self.assertFalse([r for r in perms["allow"] if r.startswith("Write(")])   # Claude Code ignores them
        self.assertFalse([r for r in perms["allow"] if r in ("Edit", "Write")])   # file tools never unscoped
        self.assertIn("Bash", perms["allow"])          # every command allowed, because every command is sandboxed
        self.assertEqual((sandbox_cfg["enabled"], sandbox_cfg["failIfUnavailable"],
                          sandbox_cfg["autoAllowBashIfSandboxed"], sandbox_cfg["allowUnsandboxedCommands"]),
                         (True, True, True, False))
        self.assertIn(wt_run, sandbox_cfg["filesystem"]["allowWrite"])
        home = os.environ["HOME"]
        deny_read = sandbox_cfg["filesystem"]["denyRead"]
        for cred in (".ssh", ".aws", ".docker", ".config/gh", "Library/Keychains", ".claude.json"):
            self.assertIn(f"{home}/{cred}", deny_read)
        rd = str(self.f.run_dir(self.rid))
        for hidden in ("analyst/plan.md", "implementer", "reviewer", "handoffs", "agents", "iter-0/fix-request.json",
                       "iter-0/fault.json", "iter-2/fault.json"):
            self.assertIn(f"{rd}/{hidden}", deny_read)                      # QA independence, OS level
        net = sandbox_cfg["network"]
        self.assertNotIn("allowedDomains", net)                              # no domain allowlist
        self.assertEqual(net["httpProxyPort"], net["socksProxyPort"])        # factory egress proxy
        self.assertTrue(net["allowLocalBinding"])
        self.assertEqual(sandbox_cfg["excludedCommands"], ["factory-env:*"])   # the only unsandboxed command
        self.assertTrue(sandbox_cfg["enableWeakerNetworkIsolation"])           # TLS trust service (pip, Go tools)
        self.assertIs(settings["disableAllHooks"], False)
        self.assertFalse(set(tmp.glob("factory-agent-*.json")) - before)   # this agent's settings cleaned up
        self.assertEqual(self.log.with_suffix(".role").read_text(), "qa")
        self.assertEqual(self.log.with_suffix(".stdin").read_text(), "FACTORY HANDOFF secret-free brief")
        result = read_json(self.f.run_dir(self.rid) / "agents" / "001-qa-scenarios-0.result.json")
        self.assertNotIn("ghp_ABCDEFGHIJ", json.dumps(result))
        self.assertNotIn("FACTORY HANDOFF", json.dumps(result))

    def test_reviewer_and_analyst_cannot_write_worktrees(self):
        ex = local.ClaudeCliExecutor(self.f, claude_bin=str(self.bin))
        wt_run = str(self.f.worktrees_root / self.rid)
        for role in ("reviewer", "analyst"):
            s = ex.agent_settings(self.task(role))
            self.assertFalse([r for r in s["permissions"]["allow"] if wt_run in r], role)
            self.assertNotIn(wt_run, s["sandbox"]["filesystem"]["allowWrite"], role)
            self.assertIn(f"Edit(runs/{self.rid}/{role}/**)", s["permissions"]["allow"])
            self.assertEqual(s["sandbox"]["excludedCommands"], [], role)    # no container access

    def test_agent_environment_carries_no_secrets(self):
        ex = local.ClaudeCliExecutor(self.f, claude_bin=str(self.bin))
        planted = {"GITHUB_TOKEN": "x", "AWS_SECRET_ACCESS_KEY": "x", "NPM_TOKEN": "x", "MY_API_KEY": "x",
                   "DB_PASSWORD": "x", "SSH_AUTH_SOCK": "/tmp/agent.sock", "JAVA_HOME": "/opt/jdk"}
        old = {k: os.environ.get(k) for k in planted}
        os.environ.update(planted)
        try:
            env = ex.env(self.task("implementer"))
        finally:
            for k, v in old.items():
                os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
        for k in planted:
            if k != "JAVA_HOME":
                self.assertNotIn(k, env)
        self.assertEqual(env["JAVA_HOME"], "/opt/jdk")
        self.assertEqual((env["GIT_CONFIG_NOSYSTEM"], env["GIT_CONFIG_GLOBAL"], env["FACTORY_AGENT_ROLE"]),
                         ("1", "/dev/null", "implementer"))
        self.assertTrue(env["PATH"].startswith(f"{self.f.root / 'bin'}:"))    # factory-env resolves to ours

    def test_blocked_hosts_reach_the_proxy_and_are_logged(self):
        self.f.isolation = {"blocked_hosts": ["prod.example"]}
        ex = local.ClaudeCliExecutor(self.f, claude_bin=str(self.bin))
        try:
            port = ex.egress_port()
            ex._run_id = self.rid
            import socket
            with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
                s.sendall(b"CONNECT db.prod.example:5432 HTTP/1.1\r\n\r\n")
                self.assertIn(b" 403 ", s.recv(1024))
        finally:
            ex.close()
        denials = (self.f.run_dir(self.rid) / "policy" / "denials.jsonl").read_text()
        self.assertIn("db.prod.example:5432", denials)
        self.assertIn('"category": "production"', denials)

    def test_failure_is_reported(self):
        os.environ["FAKE_CLAUDE_FAIL"] = "1"
        out = local.ClaudeCliExecutor(self.f, claude_bin=str(self.bin)).run(self.task(), "brief")
        self.assertEqual(out.status, "failed")

    def test_engine_runs_and_retries_through_a_failing_executor(self):
        os.environ["FAKE_CLAUDE_FAIL"] = "1"
        rt = local.local_runtime(self.f, local.ClaudeCliExecutor(self.f, claude_bin=str(self.bin)))
        a = engine.drive(self.f, self.rid, rt)           # unattended: ends in a durable outcome
        self.assertEqual((a["kind"], state.load(self.f, self.rid)["status"]), ("failed", "FAILED"))
        self.assertIn("no valid output after 2 attempts", a["reason"])
        types = [e["type"] for e in events.sink(self.f).read(self.rid)]
        self.assertEqual(types.count("agent.started"), 2)
        self.assertEqual(types.count("agent.failed"), 3)   # 2 executor failures + attempts exhausted
        self.assertIn("run.failed", types)
        self.assertEqual(types[-1], "controller.stopped")


class GuardInForceTests(unittest.TestCase):
    """Agents are never dispatched while Claude Code hooks are disabled."""

    def setUp(self):
        self.w = SandboxWorld()
        self.f = self.w.f
        self.f.executor_config = {"require_guard": True}
        claude = self.w.root / ".claude"
        (claude / "hooks").mkdir(parents=True)
        shutil.copy(Path(__file__).resolve().parents[2] / ".claude" / "settings.json", claude / "settings.json")
        (claude / "hooks" / "guard.py").write_text("# fixture\n")
        self.rid = self.w.new_run()

    def tearDown(self):
        self.w.close()

    def test_wired_guard_allows_dispatch(self):
        from factory_lib import guardcheck
        found = [p for p in guardcheck.problems(self.f) if str(self.w.root) in p or "wired" in p or "missing" in p]
        self.assertEqual(found, [])
        a = engine.step(self.f, self.rid)
        self.assertEqual(a["kind"], "agent")

    def test_disable_all_hooks_blocks_agent_dispatch(self):
        (self.w.root / ".claude" / "settings.local.json").write_text('{"disableAllHooks": true}')
        a = engine.step(self.f, self.rid)
        self.assertEqual(a["kind"], "error")
        self.assertIn("guard is not in force", a["message"])
        self.assertIn("disableAllHooks", a["message"])
        self.assertFalse((self.f.run_dir(self.rid) / "handoffs").exists())
        # Unattended agents load project settings only: a local disableAllHooks cannot switch their guard off...
        task = AgentTask(self.rid, "qa", "scenarios", 0, "factory-qa", 1, "handoffs/x.json")
        out = local.ClaudeCliExecutor(self.f, claude_bin="/nonexistent").run(task, "brief")
        self.assertEqual((out.status, out.detail), ("failed", "/nonexistent not found"))
        # ...but a project-level one stops them before any process starts.
        settings = json.loads((self.w.root / ".claude" / "settings.json").read_text())
        settings["disableAllHooks"] = True
        (self.w.root / ".claude" / "settings.json").write_text(json.dumps(settings))
        with self.assertRaisesRegex(FactoryError, "guard is not in force"):
            local.ClaudeCliExecutor(self.f, claude_bin="/nonexistent").run(task, "brief")

    def test_unwired_guard_blocks_agent_dispatch(self):
        (self.w.root / ".claude" / "settings.json").write_text('{"permissions": {}}')
        self.assertEqual(engine.step(self.f, self.rid)["kind"], "error")


class InterruptionEventTests(unittest.TestCase):
    def test_interrupted_interactive_run_records_each_completion_once(self):
        w = SandboxWorld()
        try:
            rid = w.new_run()
            a = engine.step(w.f, rid)                     # interactive: handoff returned
            self.assertEqual(a["kind"], "agent")
            engine.step(w.f, rid)                         # "crash": re-dispatched, attempt 2
            sandbox.simulate_agent(w.f, rid, a)
            w.drive(rid)
            ev = events.sink(w.f).read(rid)
            completed = [(e["data"]["role"], e["data"]["mode"], e["iteration"]) for e in ev
                         if e["type"] == "agent.completed"]
            self.assertEqual(len(completed), len(set(completed)))
            self.assertEqual([e["seq"] for e in ev], list(range(1, len(ev) + 1)))
            self.assertEqual(ev[-1]["type"], "run.published")
        finally:
            w.close()


if __name__ == "__main__":
    unittest.main()
