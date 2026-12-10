"""Pilot prerequisites: factory commit scan, live-only integration tools,
check sandboxing and the local configuration overlay."""
from __future__ import annotations

import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

from .fixtures import World  # noqa: F401  (puts scripts/ on sys.path)
from .test_engine import SandboxWorld

from factory_lib import commitscan, local, state
from factory_lib.ports import AgentTask

FAKE_GH = "gh" + "p_" + "A" * 36          # assembled, so this file holds no token-shaped literal


def git(args, cwd):
    return subprocess.run(["git", "-c", "user.email=t@example.invalid", "-c", "user.name=t", *args], cwd=cwd,
                          capture_output=True, text=True, check=True)


class CommitScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        git(["init", "-q"], self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def stage(self, rel, text):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        git(["add", "-f", rel], self.root)

    def test_run_artifacts_personal_settings_and_key_files_are_refused(self):
        for rel in ("runs/R1/state.json", ".claude/settings.local.json", "registry/sandbox.toml", "svc/.env",
                    "certs/server.pem", "deploy/id_rsa", "x/gradle.properties", "aws/credentials"):
            self.stage(rel, "x\n")
        self.stage("runs/.gitkeep", "")
        self.stage("README.md", "plain docs\n")
        refused = {p for p, _ in commitscan.scan(self.root)}
        self.assertEqual(refused, {"runs/R1/state.json", ".claude/settings.local.json", "registry/sandbox.toml",
                                   "svc/.env", "certs/server.pem", "deploy/id_rsa", "x/gradle.properties",
                                   "aws/credentials"})

    def test_token_shaped_text_is_refused_but_security_rules_are_not(self):
        self.stage("scripts/leak.py", f'TOKEN = "{FAKE_GH}"\n')
        self.stage("scripts/rules.py", 'SECRET_RE = r"(TOKEN|SECRET|PASSWORD)"\npassword = getenv("X")\n')
        self.stage("tests/test_fake.py", f'FAKE = "{FAKE_GH}"\n')          # fixtures: content not scanned
        problems = dict(commitscan.scan(self.root))
        self.assertEqual(set(problems), {"scripts/leak.py"})
        self.assertIn("line(s) 1", problems["scripts/leak.py"])

    def test_the_factory_hook_runs_the_scan(self):
        hook = Path(__file__).resolve().parents[2] / ".githooks" / "pre-commit"
        self.assertTrue(os.access(hook, os.X_OK))
        self.assertIn("commit-scan", hook.read_text())


class LiveOnlyIntegrationToolsTests(unittest.TestCase):
    def setUp(self):
        self.w = SandboxWorld()
        self.f = self.w.f
        self.rid = self.w.new_run()        # mock Jira

    def tearDown(self):
        self.w.close()

    def settings(self):
        ex = local.ClaudeCliExecutor(self.f)
        ex.extra_tools = {"analyst": ["mcp__claude_ai_Atlassian_Rovo__getJiraIssue", "Read(/docs/**)"]}
        task = AgentTask(run_id=self.rid, role="analyst", mode="requirements", iteration=0,
                         subagent_type="factory-analyst", attempt=1, handoff_key="handoffs/x.json")
        return ex.agent_settings(task)["permissions"]["allow"]

    def test_mock_runs_get_no_mcp_tools_live_runs_do(self):
        allow = self.settings()
        self.assertNotIn("mcp__claude_ai_Atlassian_Rovo__getJiraIssue", allow)
        self.assertIn("Read(/docs/**)", allow)                               # non-MCP extras unchanged
        with state.locked(self.f, self.rid) as s:
            s["jira_source"] = "jira"
        self.assertIn("mcp__claude_ai_Atlassian_Rovo__getJiraIssue", self.settings())


@unittest.skipUnless(__import__("factory_lib.osbox", fromlist=["x"]).available(), "needs sandbox-exec (macOS)")
class CheckSandboxNetworkAndDaemonTests(unittest.TestCase):
    """Checks run agent-written code: with blocked_hosts set they reach the
    network only through the egress proxy, and no sandboxed build can join a
    build daemon started outside the sandbox."""

    def setUp(self):
        from factory_lib import osbox
        self.osbox = osbox
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "home"
        (self.home / ".gradle" / "daemon" / "8.5").mkdir(parents=True)
        (self.home / ".gradle" / "daemon" / "8.5" / "registry.bin").write_text("outside daemon registry")

    def tearDown(self):
        self.tmp.cleanup()

    def run_py(self, code, egress_only):
        import sys
        argv = self.osbox.wrap([sys.executable, "-c", code], [self.tmp.name], home=str(self.home),
                               egress_only=egress_only)
        return subprocess.run(argv, capture_output=True, text=True, timeout=60)

    def test_egress_only_allows_loopback_and_refuses_everything_else(self):
        import socket
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
        port = srv.getsockname()[1]
        try:
            code = textwrap.dedent(f"""
                import socket
                for host, port in (("127.0.0.1", {port}), ("1.1.1.1", 443)):
                    try:
                        socket.create_connection((host, port), timeout=5).close(); print(host, "OK")
                    except OSError as exc:
                        print(host, type(exc).__name__, exc.errno)
                """)
            out = self.run_py(code, egress_only=True).stdout
            self.assertIn("127.0.0.1 OK", out)
            self.assertIn("1.1.1.1 PermissionError 1", out)
        finally:
            srv.close()

    def test_the_outside_daemon_registry_is_unreadable_and_unwritable(self):
        reg = self.home / ".gradle" / "daemon" / "8.5" / "registry.bin"
        code = textwrap.dedent(f"""
            for op in ("read", "write"):
                try:
                    open({str(reg)!r}, "r" if op == "read" else "a").close(); print(op, "OK")
                except OSError as exc:
                    print(op, type(exc).__name__)
            """)
        out = self.run_py(code, egress_only=False).stdout
        self.assertIn("read PermissionError", out)
        self.assertIn("write PermissionError", out)

    def test_build_environment_uses_the_proxy_and_a_private_daemon_registry(self):
        env = self.osbox.egress_env(self.osbox.no_shared_daemons({}, Path(self.tmp.name) / "d"), 4321)
        self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:4321")
        for opt in ("-Dorg.gradle.daemon=false", f"-Dorg.gradle.daemon.registry.base={Path(self.tmp.name) / 'd'}",
                    "-Dhttps.proxyPort=4321", "-Djava.net.preferIPv4Stack=true"):
            self.assertIn(opt, env["GRADLE_OPTS"])
        self.assertIn("-Dhttps.proxyHost=127.0.0.1", env["JAVA_TOOL_OPTIONS"])


class AgentDaemonIsolationTests(unittest.TestCase):
    def test_agents_cannot_read_or_write_the_developers_daemon_registry(self):
        w = SandboxWorld()
        try:
            ex = local.ClaudeCliExecutor(w.f)
            rid = w.new_run()
            task = AgentTask(run_id=rid, role="implementer", mode="implement", iteration=0,
                             subagent_type="factory-implementer", attempt=1, handoff_key="handoffs/x.json")
            fs = ex.agent_settings(task)["sandbox"]["filesystem"]
            daemon = str(Path(os.environ["HOME"]) / ".gradle" / "daemon")
            self.assertIn(daemon, fs["denyRead"])
            self.assertIn(daemon, fs["denyWrite"])
            env = ex.env(task)
            self.assertIn(f"-Dorg.gradle.daemon.registry.base={w.f.worktrees_root / rid / '.gradle-daemon'}",
                          env["GRADLE_OPTS"])
        finally:
            w.close()


class LocalConfigOverlayTests(unittest.TestCase):
    """Per-developer settings live in a gitignored overlay; shared policy cannot be overridden there."""

    def test_overlay_sets_this_developers_values_but_never_policy(self):
        from factory_lib.common import Factory
        w = SandboxWorld()
        try:
            local = w.root / "config" / "factory.local.toml"
            local.write_text('[approvals]\napprovers = ["dev-a"]\n')
            f = Factory(w.root)
            self.assertEqual(f.approvers, ["dev-a"])
            for table in ("workflow", "environments", "isolation", "executor"):
                local.write_text(f"[{table}]\nx = 1\n")
                with self.assertRaisesRegex(Exception, "may only set"):
                    Factory(w.root)
        finally:
            w.close()
