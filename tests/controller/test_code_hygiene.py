"""Generated code stays free of ticket noise.

Regression for order-service PR #2056 (HMP-14256): QA acceptance tests carried
the ticket and scenario ids in Javadoc, @DisplayName and comments, an AI marker
sat inside an existing method, and two near-duplicate acceptance test classes
were added. The controller now flags a run's own Jira ids added to source
files (QA gets the ones in acceptance tests), and the agent definitions state
the comment, test and AI-marker rules the reviewer enforces.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from .fixtures import World

from factory_lib import checks, findings, handoff
from factory_lib.common import CODE_ROOT

IMPL = "src/main/java/com/helloapp/order_service/domain/billing/sp/SpBillingServiceImpl.java"
ACCEPTANCE = "src/test/java/com/helloapp/order_service/domain/billing/sp/SpCancellationCreditNoteAcceptanceTest.java"
ACCEPTANCE_FROM_2056 = '''package com.helloapp.order_service.domain.billing.sp;

/**
 * Acceptance tests for HMP-14256 - a fresh CART order cancellation must produce a sequential credit note.
 */
@DisplayName("HMP-14256 - SP cancellation credit note routing")
class SpCancellationCreditNoteAcceptanceTest {
    // HMP-14256-AC1-S1 - SP cancellation of a fresh CART order whose invoice is now present
    @Test
    void cancellationOfFreshCartOrderCreatesCreditNote() {
        assertThat(name).isEqualTo("HA-123-CN-1");
    }
}
'''


def g(args, cwd):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout


class JiraReferenceScanTests(unittest.TestCase):
    """checks.jira_reference_findings on a repository shaped like order-service."""

    def setUp(self):
        self.repo = Path(tempfile.mkdtemp(prefix="jira-scan-"))
        g(["init", "-q", "-b", "development"], self.repo)
        g(["config", "user.email", "t@example.invalid"], self.repo)
        g(["config", "user.name", "t"], self.repo)
        self.write(IMPL, "class SpBillingServiceImpl {\n    // Legacy note from HMP-14256 already on the base.\n"
                         "    void cancel() {\n        refund();\n    }\n}\n")
        self.write("src/test/resources/fixtures/order.json", '{"note": "base"}\n')
        g(["add", "-A"], self.repo)
        g(["commit", "-q", "-m", "base"], self.repo)
        self.base = g(["rev-parse", "HEAD"], self.repo).strip()

    def tearDown(self):
        shutil.rmtree(self.repo, ignore_errors=True)

    def write(self, rel, text):
        path = self.repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def scan(self, keys=("HMP-14256",)):
        return checks.jira_reference_findings(self.repo, self.base, list(keys), "order-service")

    def test_the_pr_2056_patterns_are_flagged_and_routed_to_their_owner(self):
        self.write(IMPL, "class SpBillingServiceImpl {\n    // Legacy note from HMP-14256 already on the base.\n"
                         "    void cancel() {\n        // HMP-14256: persist the re-derived flag\n"
                         "        refund();\n    }\n}\n")
        self.write(ACCEPTANCE, ACCEPTANCE_FROM_2056)
        found = {f["file"]: f for f in self.scan()}
        self.assertEqual(set(found), {IMPL, ACCEPTANCE})
        impl, acc = found[IMPL], found[ACCEPTANCE]
        self.assertEqual(impl["line"], 4)                                   # only the added line, not the base one
        self.assertNotIn("Legacy note", impl["evidence"])
        self.assertEqual([ln.split(":")[1] for ln in acc["evidence"].splitlines()], ["4", "6", "8"])
        self.assertIn("QA owns this acceptance test", acc["suggested_fix"])
        self.assertTrue(all(f["severity"] == "major" for f in found.values()))
        doc = {"schema_version": 1, "source": "checks", "run_id": "r", "iteration": 0, "verdict": "fail",
               "findings": list(found.values()), "resolved_findings": []}
        self.assertEqual(findings.validate_document(doc), [])
        self.assertEqual(sorted(f["id"] for f in self.scan()), sorted(f["id"] for f in found.values()))  # stable ids

    def test_data_fixtures_other_tickets_and_longer_keys_are_not_flagged(self):
        self.write("src/test/resources/fixtures/order.json", '{"note": "HMP-14256"}\n')   # test data
        self.write("src/main/resources/messages.yml", "ticket: HMP-14256\n")
        self.write(IMPL, "class SpBillingServiceImpl {\n    // Legacy note from HMP-14256 already on the base.\n"
                         "    void cancel() {\n        parse(\"HMP-9999\");\n        parse(\"HMP-142560\");\n"
                         "        refund();\n    }\n}\n")
        self.assertEqual(self.scan(), [])
        self.assertEqual(self.scan(keys=()), [])


class JiraReferenceCheckFlowTests(unittest.TestCase):
    """The scan runs with the controller's checks; QA receives the acceptance-test
    findings in its next brief, the implementer the rest."""

    def setUp(self):
        self.w = World()
        self.f, self.rid = self.w.run_verifying()
        self.svc = self.w.worktree(self.f, self.rid, "svc")

    def tearDown(self):
        self.w.close()

    def test_check_findings_reach_the_agent_that_owns_the_file(self):
        (self.svc / "src").mkdir(exist_ok=True)
        (self.svc / "src" / "Billing.java").write_text("class Billing {\n    // HA-1: keep the flag\n}\n")
        acc = self.svc / "src" / "test" / "java" / "BillingAcceptanceTest.java"
        acc.parent.mkdir(parents=True)
        acc.write_text('@DisplayName("HA-1-AC1-S1 credit note")\nclass BillingAcceptanceTest {}\n')
        checks.run_checks(self.f, self.rid, 0)
        fd = json.loads((self.f.run_dir(self.rid) / "iter-0" / "checks" / "findings.json").read_text())
        self.assertEqual(findings.validate_document(fd), [])
        by_file = {x["file"]: x for x in fd["findings"]}
        self.assertEqual(set(by_file), {"src/Billing.java", "src/test/java/BillingAcceptanceTest.java"})
        for source, name in (("qa", "qa"), ("review", "reviewer")):
            (self.f.run_dir(self.rid) / name / "iter-0.json").write_text(json.dumps(
                {"schema_version": 1, "source": source, "run_id": self.rid, "iteration": 0, "verdict": "pass",
                 "findings": [], "resolved_findings": []}))
        gate = findings.gate(self.f, self.rid, 0)
        self.assertEqual(gate["decision"], "fix")                           # corrected in the run, not accepted
        fix = json.loads((self.f.run_dir(self.rid) / "iter-0" / "fix-request.json").read_text())
        self.assertIn("src/Billing.java", {x["file"] for x in fix["findings"]})
        s = {"run_id": self.rid}
        self.assertEqual([x["file"] for x in handoff._open_findings(self.f, s, 1, "qa")],
                         ["src/test/java/BillingAcceptanceTest.java"])
        self.assertEqual(handoff._open_findings(self.f, s, 1, "review"), [])


class AgentRulesTests(unittest.TestCase):
    """The rules each agent definition carries (shipped into the runner image)."""

    def text(self, name):
        return " ".join((CODE_ROOT / ".claude" / "agents" / f"{name}.md").read_text().split())

    def test_implementer_writes_short_why_comments_and_minimal_ai_markers(self):
        t = self.text("factory-implementer")
        for rule in ("Comments explain why, not what", "No history, speculation, TODOs, plan references or Jira ids",
                     "one above a new class or a new method", "Never put a marker inside an existing method",
                     "do not tag every method"):
            self.assertIn(rule, t)

    def test_qa_keeps_ids_in_run_evidence_and_reuses_test_classes(self):
        t = self.text("factory-qa")
        for rule in ("Name tests by the behaviour they check", "never in test names, display names, comments or Javadoc",
                     "instead of adding a near-duplicate", "update your own tests in place"):
            self.assertIn(rule, t)

    def test_reviewer_requires_fixes_for_comment_tag_and_duplication_violations(self):
        t = self.text("factory-reviewer")
        for rule in ("Jira, acceptance-criterion or scenario ids", "AI markers inside existing methods",
                     "duplicate or near-duplicate test classes", "as major findings", "do not accept them"):
            self.assertIn(rule, t)
