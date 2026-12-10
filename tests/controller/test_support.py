"""Redaction, safe-view and the CLI."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest

from .fixtures import CODE_ROOT, World

from factory_lib import safe_view, state
from factory_lib.common import FactoryError
from factory_lib.redact import redact

CLI = CODE_ROOT / "scripts" / "factory.py"


class RedactTests(unittest.TestCase):
    def test_known_secret_shapes_are_masked(self):
        samples = [
            "token ghp_" + "a" * 36, "github_pat_" + "b" * 40, "AKIA" + "C" * 16,
            "password = \"hunter2hunter2\"", "spring.datasource.password: s3cr3t-value",
            "https://user:pa55word@github.com/org/repo.git", "Authorization: Bearer abc.def.ghi",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.c2lnbmF0dXJlLXZhbHVl",
        ]
        for s in samples:
            with self.subTest(s[:20]):
                out = redact(s)
                self.assertIn("[REDACTED]", out)
                for secret in ("a" * 36, "b" * 40, "hunter2", "s3cr3t", "pa55word", "MIIEow", "c2lnbmF0"):
                    self.assertNotIn(secret, out)

    def test_ordinary_text_is_kept(self):
        text = "BUILD SUCCESSFUL in 12s\n7 tests completed, 0 failed"
        self.assertEqual(redact(text), text)


class SafeViewTests(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.f, self.rid = self.w.run_with_worktrees(repos=("svc",))
        self.wt = self.w.worktree(self.f, self.rid, "svc")
        (self.wt / "build.gradle").write_text(
            "plugins { id 'java' }\nrepositories {\n  maven {\n    url = 'https://maven.pkg.github.com/o/common'\n"
            "    credentials {\n      username = \"developer\"\n      password = \"ghp_" + "Z" * 36 + "\"\n    }\n"
            "  }\n}\ndependencies { implementation 'com.example:lib:1.0' }\n")

    def tearDown(self):
        state.deactivate(self.f)
        self.w.close()

    def test_credentials_block_is_masked_and_line_numbers_kept(self):
        state.activate(self.f, self.rid)
        out = safe_view.view(self.f, str(self.wt / "build.gradle"))
        self.assertNotIn("Z" * 36, out)
        self.assertNotIn("developer", out)
        self.assertIn("com.example:lib:1.0", out)
        self.assertEqual(len(out.splitlines()), 11)
        self.assertRegex(out.splitlines()[10], r"^\s+11\s+dependencies")

    def test_only_build_files_in_the_active_run(self):
        with self.assertRaisesRegex(FactoryError, "current run"):
            safe_view.view(self.f, str(self.wt / "build.gradle"))
        state.activate(self.f, self.rid)
        (self.wt / ".env").write_text("X=1\n")
        with self.assertRaisesRegex(FactoryError, "only serves"):
            safe_view.view(self.f, str(self.wt / ".env"))
        with self.assertRaisesRegex(FactoryError, "current run"):
            safe_view.view(self.f, str(self.w.repos / "svc-dev" / "build.gradle"))


    def test_cloud_sessions_also_view_their_own_checkouts(self):
        from unittest import mock
        from factory_lib import common
        checkout = self.w.repos / "svc-dev"
        (checkout / "build.gradle").write_text((self.wt / "build.gradle").read_text())
        work = self.f.runs_dir.parent / "work" / "cse_X" / "svc"
        work.mkdir(parents=True)
        (work / "build.gradle").write_text((self.wt / "build.gradle").read_text())
        self.f.cloud_mode, self.f.repos_root = True, self.w.repos
        with mock.patch.object(common, "cloud_session_key", lambda: "cse_X"):
            for path in (checkout / "build.gradle", work / "build.gradle"):
                out = safe_view.view(self.f, str(path))
                self.assertNotIn("Z" * 36, out)
                self.assertIn("com.example:lib:1.0", out)
        with mock.patch.object(common, "cloud_session_key", lambda: "cse_OTHER"):
            with self.assertRaisesRegex(FactoryError, "session's checkouts"):
                safe_view.view(self.f, str(work / "build.gradle"))


class CliTests(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.env = dict(os.environ, FACTORY_ROOT=str(self.w.root))

    def tearDown(self):
        self.w.close()

    def cli(self, *args):
        p = subprocess.run([sys.executable, str(CLI), *args], capture_output=True, text=True, env=self.env)
        return p.returncode, (json.loads(p.stdout) if p.stdout.strip().startswith(("{", "[")) else p.stdout), p.stderr

    def test_end_to_end_workspace_flow(self):
        code, out, _ = self.cli("run", "new", "--stories", "HA-7", "HA-8", "--story-dep", "HA-8=HA-7",
                                "--scope", "full")
        self.assertEqual(code, 0)
        rid = out["run_id"]
        for to in ("ANALYSIS", "REPO_SELECTION"):
            self.assertEqual(self.cli("run", "advance", rid, "--to", to)[0], 0)
        self.assertEqual(self.cli("run", "set-repos", rid, "--repos", "svc", "common")[1]["repositories"],
                         ["common", "svc"])
        code, _, err = self.cli("ws", "fetch", rid)
        self.assertEqual(code, 1)
        self.assertIn("selection has not been approved", err)
        # Approvals are human-only: the CLI refuses without a person at a terminal
        # (this subprocess has no terminal and runs under Claude Code or CI).
        code, _, err = self.cli("run", "approve", rid, "--gate", "repo_selection", "--by", "dev")
        self.assertEqual(code, 1)
        self.assertRegex(err, "human-only|interactive terminal|controlling terminal")
        state.approve(self.w.factory(), rid, "repo_selection", "dev")   # in-process stand-in for the person
        code, out, _ = self.cli("ws", "fetch", rid)
        self.assertEqual((code, set(out)), (0, {"common", "svc"}))
        self.assertEqual(self.cli("ws", "create", rid)[0], 0)
        code, out, _ = self.cli("ws", "status", rid)
        self.assertEqual(out["svc"]["dirty_files"], 0)
        self.assertEqual(self.cli("ws", "drift", rid)[0], 0)

    def test_errors_exit_nonzero_with_message(self):
        code, _, err = self.cli("run", "show", "does-not-exist")
        self.assertEqual(code, 1)
        self.assertIn("factory:", err)
        code, _, err = self.cli("run", "new", "--stories", "bad-key", "--scope", "backend")
        self.assertEqual(code, 1)

    def test_findings_validate_exit_codes(self):
        bad = self.w.tmp / "bad.json"
        bad.write_text('{"source": "qa"}')
        self.assertEqual(self.cli("findings", "validate", str(bad))[0], 1)
        good = self.w.tmp / "good.json"
        good.write_text(json.dumps({"schema_version": 1, "source": "qa", "run_id": "R1", "iteration": 0,
                                    "verdict": "pass", "findings": []}))
        self.assertEqual(self.cli("findings", "validate", str(good))[0], 0)


if __name__ == "__main__":
    unittest.main()
