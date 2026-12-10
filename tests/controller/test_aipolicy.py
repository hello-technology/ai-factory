"""Repository-owner AI-use approval, environment-limited AI use and the
stricter rules for infrastructure repositories."""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from unittest import mock

from . import RecordingPresence
from .fixtures import g  # noqa: F401  (puts scripts/ on sys.path)
from .test_engine import SandboxWorld

from factory_lib import aipolicy, engine, state
from factory_lib.common import Factory, FactoryError
from factory_lib.registry import load_registry

REPO = Path(__file__).resolve().parents[2]


class AiApprovalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="aipolicy-"))
        for d in ("config", "registry"):
            shutil.copytree(REPO / d, self.tmp / d, ignore=shutil.ignore_patterns("sandbox.toml", "*.local.toml",
                                                                                  "ai-approvals.jsonl"))
        # start from a registry without approvals (the project's own may already have some)
        import re
        reg = self.tmp / "registry" / "repositories.toml"
        text = re.sub(r"(?m)^approved = true$", "approved = false", reg.read_text())
        text = re.sub(r'(?m)^(approved_by|approved_on|approval_basis) = ".*"\n', "", text)
        reg.write_text(text)
        self.f = Factory(self.tmp)
        self.presence = RecordingPresence()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def approve(self, names, **kw):
        from factory_lib import approvals
        with mock.patch.object(approvals, "PRESENCE", self.presence):
            return aipolicy.approve(self.f, names, **{"by": "kulic", "github": "n-kulic",
                                                      "basis": "GitHub Admin via hello-technology/admins", **kw})

    def test_approval_is_recorded_with_identity_basis_date_and_a_typed_code(self):
        out = self.approve(["admin-panel", "devops"])
        self.assertEqual(out["approved"], ["admin-panel", "devops"])
        self.assertEqual(len(self.presence.calls), 1)                      # the terminal presence check ran
        self.assertIn("does not give any developer access", " ".join(self.presence.calls[-1]["summary"]))
        reg = load_registry(self.f)
        ap = reg.get("admin-panel").ai_policy
        self.assertEqual((ap["approved"], ap["approved_by"], ap["environments"]),
                         (True, "kulic (GitHub: n-kulic)", ["development"]))
        self.assertTrue(ap["approved_on"] and ap["approval_basis"].startswith("GitHub Admin"))
        self.assertTrue(reg.get("admin-panel").ai_approved_for("development"))
        self.assertFalse(reg.get("admin-panel").ai_approved_for("test"))
        self.assertFalse(reg.get("catalog-service").ai_approved)              # only what was named
        self.assertTrue(reg.get("devops").infrastructure)                      # the stricter class stays
        log = [json.loads(x) for x in (self.tmp / "registry" / "ai-approvals.jsonl").read_text().splitlines()]
        self.assertEqual(log[0]["repositories"], ["admin-panel", "devops"])
        self.assertEqual(log[0]["presence"]["channel"], "test")
        self.assertTrue(aipolicy.verify_log(self.f)["ok"])

    def test_refusals(self):
        with self.assertRaisesRegex(FactoryError, "production"):
            self.approve(["admin-panel"], environments=["development", "production"])
        with self.assertRaisesRegex(FactoryError, "not a registered"):
            self.approve(["payments"])
        with self.assertRaisesRegex(FactoryError, "--basis"):
            self.approve(["admin-panel"], basis='say "yes"')
        self.f.cloud_mode = True
        with self.assertRaisesRegex(FactoryError, "never inside a cloud session"):
            self.approve(["admin-panel"])
        self.assertFalse(load_registry(Factory(self.tmp)).get("admin-panel").ai_approved)

    def test_tampering_with_the_approval_log_is_detected(self):
        self.approve(["common"])
        self.approve(["worker-app"])
        path = self.tmp / "registry" / "ai-approvals.jsonl"
        rows = path.read_text().splitlines()
        path.write_text(rows[0].replace("common", "rating-service") + "\n" + rows[1] + "\n")
        self.assertFalse(aipolicy.verify_log(self.f)["ok"])


class AiUseInRunsTests(unittest.TestCase):
    def setUp(self):
        self.w = SandboxWorld()
        self.f = self.w.f
        self.reg = self.f.sandbox_registry_path

    def tearDown(self):
        self.w.close()

    def test_ai_use_approved_for_another_environment_stops_the_run(self):
        self.reg.write_text(self.reg.read_text().replace('approved = true', 'approved = true\nenvironments = ["test"]'))
        rid = self.w.new_run()
        a = self.w.drive(rid, approve_plan=False, publish=False)
        s = state.load(self.f, rid)
        self.assertEqual(a["kind"], "blocked")
        d = next(x for x in s["decisions"] if x["kind"] == "ai_policy")
        self.assertIn("not approved for the development environment", d["summary"])
        self.assertFalse(any(r.get("worktree") for r in s["repositories"].values()))

    def test_an_infrastructure_repository_always_needs_a_separate_authorization(self):
        text = self.reg.read_text()
        marker = 'name = "sbx-api"'
        head, tail = text.split(marker, 1)
        tail = tail.replace("approved = true", 'approved = true\nchange_class = "infrastructure"\n'
                                               'senior_only = ["any infrastructure change"]', 1)
        self.reg.write_text(head + marker + tail)
        rid = self.w.new_run()
        a = self.w.drive(rid, approve_plan=False, publish=False)
        s = state.load(self.f, rid)
        d = next(x for x in s["decisions"] if x["kind"] == "restricted_change")
        self.assertTrue(any("infrastructure change in sbx-api" in i for i in d["details"]["items"]))
        self.assertFalse(s["gates"]["plan"]["approved"])
        self.assertFalse(engine.step(self.f, rid)["kind"] == "agent")      # nothing continues on its own


if __name__ == "__main__":
    unittest.main()
