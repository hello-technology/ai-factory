"""Self-hosted Claude Code cloud mode: verified session identity, the
administrator's developer scope, approvals typed as the developer's own
prompt, the runner admission wrapper, the orchestrator's spawn hook, the
egress allowlist and the guard's single draft-PR exception.

Session tokens are minted here with a test P-256 key and verified by the real
code against a test key set (JWKS); nothing contacts Anthropic or GitHub.
"""
from __future__ import annotations

import base64
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from contextlib import redirect_stdout
from unittest import mock

from .fixtures import g  # noqa: F401  (puts scripts/ on sys.path)
from .test_engine import SandboxWorld

from factory_lib import approvals, cloud, decisions, engine, guardcheck, preview, sessionid, state
from factory_lib.common import FactoryError
from factory_lib.egress import EgressProxy

FACTORY = Path(__file__).resolve().parents[2]
POOL = "ccpool_01TESTENVIRONMENT"
_RealJWKSCache = sessionid.JWKSCache
DEV_A, DEV_B, DEV_C = "user:01AAAAdeveloperA", "user:01BBBBdeveloperB", "user:01CCCCoutsider"


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def der_to_raw(der: bytes) -> bytes:
    assert der[0] == 0x30
    i = 2
    out = b""
    for _ in range(2):
        assert der[i] == 0x02
        n = der[i + 1]
        out += der[i + 2:i + 2 + n].lstrip(b"\x00").rjust(32, b"\x00")
        i += 2 + n
    return out


class TokenMint:
    """Signs session JWTs like Anthropic's (ES256, kid), with a test key."""

    def __init__(self, tmp: Path, kid="test-key-1"):
        self.kid, self.key = kid, tmp / f"{kid}.pem"
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(self.key)],
                       check=True, capture_output=True)
        der = subprocess.run(["openssl", "ec", "-in", str(self.key), "-pubout", "-outform", "DER"],
                             check=True, capture_output=True).stdout
        self.x, self.y = der[-64:-32], der[-32:]

    def jwks(self) -> dict:
        return {"keys": [{"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": self.kid,
                          "x": b64u(self.x), "y": b64u(self.y)}]}

    def mint(self, claims: dict, header: dict | None = None) -> str:
        h = b64u(json.dumps(header or {"alg": "ES256", "typ": "JWT", "kid": self.kid}).encode())
        p = b64u(json.dumps(claims).encode())
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(self.key)], input=f"{h}.{p}".encode(),
                             check=True, capture_output=True).stdout
        return f"sk-ant-cc-{h}.{p}.{b64u(der_to_raw(sig))}"


def claims(sub=DEV_A, exp_in=3600, **over) -> dict:
    now = int(time.time())
    c = {"iss": "ccr", "sub": "ccr:session:cse_01TESTSESSION", "aud": ["anthropic-api", POOL],
         "exp": now + exp_in, "iat": now, "jti": "j1", "ccr:role": "session_worker",
         "ccr:session_id": "cse_01TESTSESSION", "ccr:pool_id": POOL, "ccr:org_id": "org_x",
         "ccr:account_id": sub.removeprefix("user:"), "act": {"sub": sub, "email": "dev@example.invalid"}}
    c.update(over)
    return c


COMMIT_A = ("Developer A Commits", "deva.commits@example.invalid")   # synthetic test identity


def policy_text(dev_a=None, dev_b=None) -> str:
    a = {"environments": '["development", "test"]', "repositories": '["sbx-lib", "sbx-api"]', "publish": "true",
         "commit": f'commit_name = "{COMMIT_A[0]}"\ncommit_email = "{COMMIT_A[1]}"\n', **(dev_a or {})}
    b = {"environments": '["development"]', "repositories": '["sbx-lib", "sbx-api"]', "publish": "false",
         **(dev_b or {})}
    return (f'[[developer]]\nsub = "{DEV_A}"\nhandle = "deva"\nname = "Developer A"\n'
            f'environments = {a["environments"]}\nrepositories = {a["repositories"]}\npublish = {a["publish"]}\n'
            f'{a["commit"]}\n'
            f'[[developer]]\nsub = "{DEV_B}"\nhandle = "devb"\nname = "Developer B"\n'
            f'environments = {b["environments"]}\nrepositories = {b["repositories"]}\npublish = {b["publish"]}\n')


class _Keys:
    """sessionid.JWKSCache replacement serving the test key set."""

    def __init__(self, mint, log):
        self.mint, self.log = mint, log

    def __call__(self, *a, **k):
        cache_file = Path(tempfile.mkdtemp(prefix="jwks-")) / "jwks.json"
        return _RealJWKSCache(cache_file=cache_file, fetch=lambda: (self.log.append(1), self.mint.jwks())[1])


# ------------------------------------------------------------------ token verification

class SessionTokenTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="cloud-token-"))
        cls.mint = TokenMint(cls.tmp)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def keys(self):
        return sessionid.JWKSCache(cache_file=self.tmp / f"jwks-{time.time_ns()}.json", fetch=self.mint.jwks)

    def verify(self, token, pool=POOL):
        return sessionid.verify_token(token, pool, self.keys())

    def test_valid_token_yields_the_creator(self):
        ident = sessionid.identity(self.verify(self.mint.mint(claims())))
        self.assertEqual(ident["sub"], DEV_A)
        self.assertEqual(ident["session_url"], "https://claude.ai/code/session_01TESTSESSION")

    def test_every_documented_check_refuses(self):
        cases = {
            "other environment": claims(aud=["anthropic-api", "ccpool_OTHER"]),
            "wrong issuer": claims(iss="evil"),
            "not a session token": claims(**{"ccr:role": "runner"}),
            "expired": claims(exp_in=-3600),
            "service identity": claims(sub="agent:01bot", act={"sub": "agent:01bot"}),
        }
        for label, c in cases.items():
            with self.subTest(label), self.assertRaises(FactoryError):
                self.verify(self.mint.mint(c))

    def test_tampered_payload_and_foreign_prefix_refused(self):
        token = self.mint.mint(claims())
        h, p, s = token.removeprefix("sk-ant-cc-").split(".")
        forged = json.loads(base64.urlsafe_b64decode(p + "=="))
        forged["act"]["sub"] = DEV_B
        with self.assertRaisesRegex(FactoryError, "signature"):
            self.verify(f"sk-ant-cc-{h}.{b64u(json.dumps(forged).encode())}.{s}")
        with self.assertRaisesRegex(FactoryError, "sk-ant-cc"):
            self.verify("sk-ant-si-" + token.removeprefix("sk-ant-cc-"))
        with self.assertRaisesRegex(FactoryError, "ES256"):
            self.verify(self.mint.mint(claims(), {"alg": "none", "kid": self.mint.kid}))

    def test_unknown_key_refetches_once_then_refuses(self):
        other = TokenMint(self.tmp, kid="rotated-key")
        fetches = []
        keys = sessionid.JWKSCache(cache_file=self.tmp / "rot.json",
                                   fetch=lambda: (fetches.append(1), self.mint.jwks())[1])
        with self.assertRaisesRegex(FactoryError, "unknown key"):
            sessionid.verify_token(other.mint(claims()), POOL, keys)
        self.assertEqual(len(fetches), 2)   # cached set, then one refetch after the rotation miss

    def test_environment_id_comes_from_the_administrators_file(self):
        f = self.tmp / "environment.toml"
        f.write_text(f'environment_id = "{POOL}"\n')
        self.assertEqual(cloud.config(mock.Mock(cloud_config={"environment_file": str(f)}))["environment_id"], POOL)
        for bad in ('environment_id = ""\n', 'environment_id = "pool_x"\n', "not toml ="):
            f.write_text(bad)
            with self.subTest(bad), self.assertRaises(FactoryError):
                cloud.config(mock.Mock(cloud_config={"environment_file": str(f)}))
        with self.assertRaisesRegex(FactoryError, "missing"):
            cloud.config(mock.Mock(cloud_config={"environment_file": str(self.tmp / "absent.toml")}))

    def test_environment_id_must_be_configured(self):
        with self.assertRaisesRegex(FactoryError, "environment_id"):
            sessionid.verify_token(self.mint.mint(claims()), "", self.keys())


# ------------------------------------------------------------------ policy and repositories

class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="cloud-policy-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def load(self, text):
        p = self.tmp / "developers.toml"
        p.write_text(text)
        return cloud.load_policy(p)

    def test_scope_is_enforced_per_developer(self):
        pol = self.load(policy_text())
        a, b = pol[DEV_A], pol[DEV_B]
        self.assertEqual(cloud.scope_problems(a, "development", "regular", ["sbx-api"], publish=True), [])
        self.assertTrue(cloud.scope_problems(a, "staging", "hotfix"))
        self.assertTrue(cloud.scope_problems(a, "development", "regular", ["catalog-service"]))
        self.assertTrue(cloud.scope_problems(b, "development", publish=True))

    def test_invalid_policies_are_refused(self):
        for bad in ('[[developer]]\nsub = "agent:x"\nhandle = "x1"\n',
                    f'[[developer]]\nsub = "{DEV_A}"\nhandle = "Bad Handle"\n',
                    f'[[developer]]\nsub = "{DEV_A}"\nhandle = "ok"\nenvironments = ["prod"]\n',
                    f'[[developer]]\nsub = "{DEV_A}"\nhandle = "a1"\n[[developer]]\nsub = "{DEV_A}"\nhandle = "a2"\n',
                    f'[[developer]]\nsub = "{DEV_A}"\nhandle = "ok"\ncommit_name = "Only Name"\n',
                    f'[[developer]]\nsub = "{DEV_A}"\nhandle = "ok"\ncommit_name = "A"\ncommit_email = "not-an-email"\n',
                    f'[[developer]]\nsub = "{DEV_A}"\nhandle = "ok"\ncommit_name = "A <x@y.z>"\ncommit_email = "a@b.cd"\n'):
            with self.subTest(bad), self.assertRaises(FactoryError):
                self.load(bad)
        with self.assertRaisesRegex(FactoryError, "missing"):
            cloud.load_policy(self.tmp / "absent.toml")

    def test_repository_identity_across_remote_forms(self):
        reg = "git@github.com:hello-technology/catalog-service.git"
        for url in ("https://github.com/hello-technology/catalog-service",
                    "https://api.anthropic.com/v1/git_proxy/session_x/github.com/hello-technology/catalog-service.git",
                    "git@github.com:hello-technology/catalog-service"):
            self.assertTrue(cloud.same_repository(url, reg), url)
        self.assertFalse(cloud.same_repository("https://github.com/hello-technology/order-service", reg))
        self.assertFalse(cloud.same_repository("https://github.com/evil/catalog-service", reg))

    def test_confirmation_phrases_parse_strictly(self):
        ok = cloud.parse_phrase("approve 20261202-1-deva-SBX-1-ab12 D2 1a2b3c4d")
        self.assertEqual((ok["option"], ok["decision"], ok["code"]), ("approve", "D2", "1a2b3c4d"))
        self.assertEqual(cloud.parse_phrase("revise RUN-ABCDEF D1 1a2b3c4d add tests")["rest"], "add tests")
        self.assertEqual(cloud.parse_phrase("publish RUN-ABCDEF 1a2b3c4d")["option"], "publish")
        for bad in ("please approve RUN-ABCDEF D2 1a2b3c4d", "approve RUN-ABCDEF 1a2b3c4d",
                    "publish RUN-ABCDEF D1 1a2b3c4d", "approve RUN-ABCDEF D2 XYZ", "looks good, approve it"):
            self.assertIsNone(cloud.parse_phrase(bad), bad)
        self.assertEqual(cloud.parse_answers("Q1=yes; Q2 = use UTC"), {"Q1": "yes", "Q2": "use UTC"})


# ------------------------------------------------------------------ cloud runs end to end (synthetic)

class CloudRunTests(unittest.TestCase):
    """A synthetic two-repository run in cloud mode: start inside the scope,
    plan approval and publishing only from the creator's typed prompt."""

    @classmethod
    def setUpClass(cls):
        cls.ktmp = Path(tempfile.mkdtemp(prefix="cloud-run-keys-"))
        cls.mint = TokenMint(cls.ktmp)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.ktmp, ignore_errors=True)

    def setUp(self):
        self.w = SandboxWorld()
        self.f = self.w.f
        self.policy = self.w.tmp / "developers.toml"
        self.policy.write_text(policy_text())
        self.f.cloud_mode = True
        self.f.cloud_config = {"environment_id": POOL, "developers_file": str(self.policy)}
        self.fetches = []
        patcher = mock.patch.object(sessionid, "JWKSCache", _Keys(self.mint, self.fetches))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(os.environ.pop, sessionid.TOKEN_ENV, None)
        sessionid._CACHE.clear()
        self.as_dev(DEV_A)

    def tearDown(self):
        self.w.close()

    def as_dev(self, sub):
        os.environ[sessionid.TOKEN_ENV] = self.mint.mint(claims(sub))
        sessionid._CACHE.clear()

    def new_run(self, environment="development", work_type="regular"):
        s = state.new_run(self.f, ["SBX-2", "SBX-1"], "backend", story_deps=["SBX-2=SBX-1"],
                          mock_jira=str(self.f.sandbox_root / "jira"), senior_reviewer="@sandbox.senior",
                          environment=environment, work_type=work_type)
        state.activate(self.f, s["run_id"], switch=True)
        return s["run_id"]

    def drive(self, rid, select=("sbx-lib", "sbx-api")):
        """Drive with simulated agents; the developer's component selection is
        typed as their own phrase (all discovered repositories by default)."""
        for _ in range(4):
            a = self.w.drive(rid, approve_plan=False, publish=False)
            d = next((x for x in state.load(self.f, rid)["decisions"]
                      if x["kind"] == "repository_selection" and x["status"] == "open"), None)
            if a["kind"] != "blocked" or d is None or select is None:
                return a
            from factory_lib import choice
            choice.act_on_choice(self.f, " + ".join(select))          # the developer's plain reply
        return a

    def phrase(self, rid, option, decision=None):
        for p in cloud.confirmation_phrases(self.f, rid):
            if p["option"] == option and (decision is None or p["decision"] == decision):
                return p["type"]
        raise AssertionError(f"no {option} phrase in {cloud.confirmation_phrases(self.f, rid)}")

    def test_full_cloud_run_plan_and_publish_only_from_the_creators_prompt(self):
        rid = self.new_run()
        s = state.load(self.f, rid)
        self.assertEqual(s["owner_sub"], DEV_A)
        self.assertEqual(s["origin_session"], "https://claude.ai/code/session_01TESTSESSION")
        a = self.drive(rid)
        self.assertEqual(a["kind"], "blocked")
        d = next(x for x in state.load(self.f, rid)["decisions"] if x["kind"] == "plan_review")
        approve = self.phrase(rid, "approve", d["id"])

        # Claude's own commands cannot approve in a cloud session.
        with self.assertRaisesRegex(FactoryError, "developer's own reply"):
            decisions.resolve(self.f, rid, d["id"], "approve", "Claude")
        # A wrong code, or the right code from another developer, approves nothing.
        with self.assertRaisesRegex(FactoryError, "confirmation code"):
            cloud.act_on_prompt(self.f, approve[:-8] + "00000000")
        self.as_dev(DEV_B)
        with self.assertRaisesRegex(FactoryError, "belongs to|developer who started|no factory run"):
            cloud.act_on_prompt(self.f, approve)
        self.as_dev(DEV_C)
        with self.assertRaisesRegex(FactoryError, "not enabled"):
            cloud.act_on_prompt(self.f, approve)
        self.assertFalse(state.load(self.f, rid)["gates"]["plan"]["approved"])

        self.as_dev(DEV_A)
        out = cloud.act_on_prompt(self.f, approve)
        self.assertEqual((out["kind"], out["option"]), ("decided", "approve"))
        self.assertNotEqual(out["status"], "BLOCKED")
        s = state.load(self.f, rid)
        ev = s["gates"]["plan"]["presence"]
        self.assertEqual(ev["channel"], "claude-session-prompt")
        self.assertEqual((ev["sub"], ev["developer"]), (DEV_A, "deva"))
        self.assertEqual(ev["session_url"], "https://claude.ai/code/session_01TESTSESSION")
        with self.assertRaises(FactoryError):          # a phrase is good for one decision once
            cloud.act_on_prompt(self.f, approve)

        a = self.drive(rid)
        self.assertEqual(a["kind"], "completed", a)
        publish = self.phrase(rid, "publish")
        with self.assertRaisesRegex(FactoryError, "developer's own reply"):
            from factory_lib import ship
            ship.publish(self.f, rid, "Claude")
        out = cloud.act_on_prompt(self.f, publish)
        self.assertEqual(out["kind"], "published")
        s = state.load(self.f, rid)
        self.assertEqual(s["status"], "SHIPPED")
        self.assertEqual(s["gates"]["ship"]["presence"]["channel"], "claude-session-prompt")
        record = json.loads((self.f.run_dir(rid) / "ship" / "record.json").read_text())
        for name in ("sbx-lib", "sbx-api"):
            pushed = g(["rev-parse", f"refs/heads/{s['branch']}"],
                       self.f.sandbox_root / "remotes" / f"{name}.git").strip()
            self.assertEqual(pushed, record["repos"][name]["commit"])     # factory/<run> only, never the base

    def test_publish_commits_as_the_developers_recorded_identity(self):
        # The runner has no git identity of its own; the fixture's GIT_AUTHOR_*
        # environment stands in for "whatever the process happens to have".
        rid = self.new_run()
        self.drive(rid)
        d = next(x for x in state.load(self.f, rid)["decisions"] if x["kind"] == "plan_review")
        cloud.act_on_prompt(self.f, self.phrase(rid, "approve", d["id"]))
        self.assertEqual(self.drive(rid)["kind"], "completed")
        self.assertEqual(cloud.act_on_prompt(self.f, self.phrase(rid, "publish"))["kind"], "published")
        s = state.load(self.f, rid)
        for name in ("sbx-lib", "sbx-api"):
            remote = self.f.sandbox_root / "remotes" / f"{name}.git"
            who = g(["log", "-1", "--format=%an|%ae|%cn|%ce", f"refs/heads/{s['branch']}"], remote).strip()
            self.assertEqual(who, "|".join(COMMIT_A * 2), name)

    def test_publish_without_a_commit_identity_commits_nothing(self):
        self.policy.write_text(policy_text(dev_a={"commit": ""}))
        rid = self.new_run()
        self.drive(rid)
        d = next(x for x in state.load(self.f, rid)["decisions"] if x["kind"] == "plan_review")
        cloud.act_on_prompt(self.f, self.phrase(rid, "approve", d["id"]))
        self.assertEqual(self.drive(rid)["kind"], "completed")
        publish = self.phrase(rid, "publish")
        with self.assertRaisesRegex(FactoryError, "no commit identity for deva.*nothing was committed"):
            cloud.act_on_prompt(self.f, publish)
        s = state.load(self.f, rid)
        self.assertEqual(s["status"], "COMPLETED")
        self.assertFalse((self.f.run_dir(rid) / "ship" / "progress.json").exists())
        for name in ("sbx-lib", "sbx-api"):
            remote = self.f.sandbox_root / "remotes" / f"{name}.git"
            self.assertEqual(g(["branch", "--list", s["branch"]], remote).strip(), "")
        # The administrator records it; the same completed run then publishes.
        self.policy.write_text(policy_text())
        self.assertEqual(cloud.act_on_prompt(self.f, publish)["kind"], "published")

    def test_pr_body_declares_ai_generated_code(self):
        from factory_lib import ship
        body = ("## AI Usage Declaration\n\n"
                "- [ ] This PR contains AI-generated code (tagged with `[AI-GENERATED]`)\n"
                "- [ ] This PR contains AI-assisted code (tagged with `[AI-ASSISTED]`)\n"
                "- [ ] This PR contains NO AI-generated or AI-assisted code\n")
        out = ship.declare_ai(body)
        self.assertIn("- [x] This PR contains AI-generated code", out)
        self.assertIn("- [ ] This PR contains AI-assisted code", out)
        self.assertIn("- [ ] This PR contains NO AI-generated", out)
        self.assertEqual(ship.declare_ai("no template here"), "no template here")

    def test_developer_without_publish_permission_cannot_publish(self):
        self.policy.write_text(policy_text(dev_a={"publish": "false"}))
        rid = self.new_run()
        self.drive(rid)
        d = next(x for x in state.load(self.f, rid)["decisions"] if x["kind"] == "plan_review")
        cloud.act_on_prompt(self.f, self.phrase(rid, "approve", d["id"]))
        self.assertEqual(self.drive(rid)["kind"], "completed")
        with self.assertRaisesRegex(FactoryError, "may not publish"):
            cloud.act_on_prompt(self.f, self.phrase(rid, "publish"))
        self.assertEqual(state.load(self.f, rid)["status"], "COMPLETED")

    def test_environment_and_work_type_outside_the_scope_are_refused(self):
        with self.assertRaisesRegex(FactoryError, "staging"):
            self.new_run("staging", "hotfix")
        p = preview.build(self.f, ["SBX-1"], "backend", "staging", "hotfix", mock_jira=str(self.f.sandbox_root / "jira"))
        self.assertFalse(p["ok"])
        self.assertTrue(any("staging" in x for x in p["problems"]))
        self.as_dev(DEV_C)
        with self.assertRaisesRegex(FactoryError, "not enabled"):
            self.new_run()

    def test_discovery_shows_every_component_but_only_authorized_ones_can_be_selected(self):
        from factory_lib import discovery
        self.policy.write_text(policy_text(dev_a={"repositories": '["sbx-api"]'}))
        rid = self.new_run()
        a = self.drive(rid, select=None)
        s = state.load(self.f, rid)
        d = next(x for x in s["decisions"] if x["kind"] == "repository_selection")
        cands = {c["repository"]: c for c in d["details"]["candidates"]}
        self.assertEqual(set(cands), {"sbx-lib", "sbx-api"})             # both shown
        self.assertFalse(cands["sbx-lib"]["selectable"])
        self.assertIn("unavailable to you", cands["sbx-lib"]["unavailable"])
        self.assertTrue(cands["sbx-api"]["selectable"])
        self.assertIn("| sbx-lib | shared |", discovery.text(discovery.build(self.f, rid)))
        from factory_lib import choice
        with self.assertRaisesRegex(FactoryError, "not authorized to implement: sbx-lib"):
            choice.act_on_choice(self.f, "sbx-lib + sbx-api")
        with self.assertRaisesRegex(FactoryError, "not among the discovered"):
            decisions.resolve(self.f, rid, d["id"], "select", repositories=["payments"])
        with self.assertRaisesRegex(FactoryError, "no mobile component"):
            choice.act_on_choice(self.f, "mobile only")
        self.assertIsNone(choice.act_on_choice(self.f, "show me the backend plan"))   # ordinary chat
        self.as_dev(DEV_B)                               # another developer cannot choose for the owner
        self.assertIsNone(choice.act_on_choice(self.f, "Backend only"))
        self.as_dev(DEV_A)
        self.assertIn("not available to you", choice.describe(d, "SBX-1, SBX-2"))
        out = choice.act_on_choice(self.f, "Backend only")             # sbx-api is the backend component
        self.assertEqual((out["implement"], out["deferred"]), (["sbx-api"], ["sbx-lib"]))
        a = self.drive(rid)
        s = state.load(self.f, rid)
        self.assertEqual(s["repository_order"], ["sbx-api"])             # nothing unselected was included
        self.assertEqual(s["selection"]["not_selected"], ["sbx-lib"])
        self.assertTrue(any(x["kind"] == "plan_review" and x["status"] == "open" for x in s["decisions"]))

    def test_runs_of_another_developer_are_not_visible(self):
        rid = self.new_run()
        self.as_dev(DEV_B)
        with self.assertRaisesRegex(FactoryError, "belongs to"):
            state.require_owner(self.f, rid, "see")


# ------------------------------------------------------------------ publishing from a later session

class LaterSessionPublishTests(unittest.TestCase):
    """The run's worktree is on the state volume; its git metadata was in the
    previous session's /workspace checkout, which a new session re-clones shallow."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="cloud-reattach-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        # Hermetic git, like fixtures.World: no host identity or global config.
        (self.tmp / "gitconfig").write_text("")
        env = mock.patch.dict(os.environ, {
            "GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
            "GIT_CONFIG_GLOBAL": str(self.tmp / "gitconfig"), "GIT_CONFIG_NOSYSTEM": "1"})
        env.start()
        self.addCleanup(env.stop)
        seed, self.remote = self.tmp / "seed", self.tmp / "remote.git"
        seed.mkdir()
        g(["init", "-q", "-b", "development"], seed)
        (seed / ".gitignore").write_text("build/\n")
        (seed / "Service.java").write_text("class Service { int hits = 5; }\n")
        g(["add", "-A"], seed)
        g(["commit", "-qm", "base"], seed)
        self.base = g(["rev-parse", "HEAD"], seed)
        g(["clone", "-q", "--bare", str(seed), str(self.remote)], self.tmp)
        g(["config", "uploadpack.allowAnySHA1InWant", "true"], self.remote)
        # Session 1: checkout and the run's worktree with the approved changes.
        old = self.tmp / "workspace-old" / "catalog-service"
        g(["clone", "-q", f"file://{self.remote}", str(old)], self.tmp)
        self.wt = self.tmp / "state" / "worktrees" / "RUN" / "catalog-service"
        self.wt.parent.mkdir(parents=True)
        self.branch = "factory/RUN"
        g(["worktree", "add", "-q", "-b", self.branch, str(self.wt), self.base], old)
        (self.wt / "Service.java").write_text("class Service { int hits = 50; }\n")
        (self.wt / "ServiceTest.java").write_text("class ServiceTest {}\n")
        (self.wt / "build").mkdir()
        (self.wt / "build" / "out.class").write_text("ignored")
        from factory_lib import workspace
        self.tree_of = workspace._tree_of_working_state
        self.approved_tree = self.tree_of(self.wt)
        shutil.rmtree(self.tmp / "workspace-old")            # session 1's container is gone
        # The base moved on since, so a depth-1 clone does not contain it.
        g(["commit", "-q", "--allow-empty", "-m", "later"], seed)
        g(["push", "-q", str(self.remote), "development"], seed)
        self.new = self.tmp / "workspace-new" / "catalog-service"
        g(["clone", "-q", "--depth=1", "-b", "development", f"file://{self.remote}", str(self.new)], self.tmp)

    def test_worktree_from_an_earlier_session_is_reattached_unchanged_and_publishes(self):
        self.assertNotEqual(subprocess.run(["git", "status"], cwd=self.wt, capture_output=True).returncode, 0)
        self.assertTrue(cloud.reattach_worktree(self.new, self.wt, self.branch, self.base))
        self.assertEqual(g(["rev-parse", "HEAD"], self.wt), self.base)
        self.assertEqual(g(["symbolic-ref", "--short", "HEAD"], self.wt), self.branch)
        self.assertEqual(self.tree_of(self.wt), self.approved_tree)        # same files as approved
        self.assertEqual((self.wt / "build" / "out.class").read_text(), "ignored")
        self.assertFalse(cloud.reattach_worktree(self.new, self.wt, self.branch, self.base))   # idempotent
        g(["add", "-A"], self.wt)
        g(["commit", "-qm", "HMP-1"], self.wt)
        self.assertEqual(g(["rev-parse", "HEAD^{tree}"], self.wt), self.approved_tree)
        g(["push", "-q", "-u", "origin", self.branch], self.wt)
        self.assertEqual(g(["rev-parse", f"refs/heads/{self.branch}^"], self.remote), self.base)

    def test_existing_run_branch_in_the_new_checkout_is_not_reused(self):
        g(["fetch", "-q", "--depth=1", "origin", self.base], self.new)
        g(["branch", self.branch, self.base], self.new)
        with self.assertRaisesRegex(FactoryError, "already exists"):
            cloud.reattach_worktree(self.new, self.wt, self.branch, self.base)

    def test_draft_pr_command_is_exactly_what_the_guard_allows(self):
        from factory_lib import ship
        from factory_lib.common import Factory
        f = mock.Mock(spec=Factory)
        f.run_dir.return_value = self.tmp / "runs" / "RUN"
        req = self.tmp / "runs" / "RUN" / "ship" / "catalog-service" / "pr-request.json"
        req.parent.mkdir(parents=True)
        req.write_text("{}")
        repo = mock.Mock(remote="git@github.com:hello-technology/catalog-service.git")
        repo.name = "catalog-service"
        cmd = ship.draft_pr_command(f, "RUN", repo)
        self.assertEqual(cmd.split(), ["gh", "api", "-X", "POST", "repos/hello-technology/catalog-service/pulls",
                                       "--input", str(req)])
        repo.remote = "git@gitlab.example.com:hello-technology/catalog-service.git"
        self.assertIsNone(ship.draft_pr_command(f, "RUN", repo))


class ScopeCheckQuestionMatchingTests(unittest.TestCase):
    """HMP-12353 (run 20261207-091745-...-f3ae) failed planning twice: every
    technical question was answered with evidence, but two answers re-typed the
    question with other punctuation and the exact-text match rejected them."""

    ASKED = [
        "Does returning EN/AR background media for Packages & Bundles and New & Trending require a new or "
        "changed shared DTO in common, or can it be contained within catalog-service?",
        "Does the Seasonal Promotion media/preview already have a reusable media-storage pattern (storage "
        "location, EN/AR handling, upload endpoint) in catalog-service and admin-panel that the Packages & "
        "Bundles / New & Trending implementation should mirror, as AC7/AC8 require \"same behaviour of "
        "Seasonal Promotion\"?",
        "How is background media persisted and served (object storage reference vs. inline), and what API "
        "shape does the New & Trending home section in customer-app expect so the mobile client can render it?",
        "In the HA Admin Preview (AC7), how is the per-service price value sourced given the price feature is "
        "delivered under HMP-12934 \u2014 does the preview read price from catalog-service already, or does it "
        "depend on HMP-12934 being merged first?",
    ]
    # as the analyst wrote them back: single quotes in 2, " - " for the em dash in 4
    RETYPED = [ASKED[0], ASKED[1].replace('"', "'"), ASKED[2], ASKED[3].replace(" \u2014 ", " - ")]

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        (self.tmp / "analyst").mkdir()
        (self.tmp / "analyst" / "analysis.json").write_text(json.dumps({"technical_questions": self.ASKED}))
        self.f = mock.Mock(run_dir=lambda rid: self.tmp)
        self.s = {"run_id": "r", "selection": {"repositories": ["catalog-service", "admin-panel"]}}

    def errors(self, questions, answers=None):
        answers = answers or ["Answered from the code."] * len(questions)
        doc = {"technical_answers": [{"question": q, "answer": a, "evidence": "repo:path:1"}
                                     for q, a in zip(questions, answers)],
               "deferred": [], "works_without_deferred": True, "missing": []}
        (self.tmp / "analyst" / "scope-check.json").write_text(json.dumps(doc))
        return engine._scope_check_errors(self.f, self.s)

    def test_hmp_12353_retyped_punctuation_is_the_same_question(self):
        self.assertNotEqual(self.RETYPED, self.ASKED)
        self.assertEqual(self.errors(self.RETYPED), [])

    def test_every_question_still_needs_its_own_non_empty_answer(self):
        errs = self.errors(self.RETYPED[:3])                     # question 4 not answered
        self.assertEqual(len(errs), 1)
        self.assertIn("HMP-12934", errs[0])
        errs = self.errors(self.RETYPED, ["a", "b", "c", "   "])  # blank answer is no answer
        self.assertEqual(len(errs), 1)
        self.assertIn("HMP-12934", errs[0])

    def test_a_different_question_is_not_matched(self):
        changed = list(self.RETYPED)
        changed[0] = changed[0].replace("shared DTO in common", "shared DTO in catalog-service")
        changed[3] = changed[3].replace("merged first", "deployed first")
        errs = self.errors(changed)
        self.assertEqual(len(errs), 2)
        self.assertEqual(engine.question_key("a - b"), engine.question_key("A \u2013 b."))
        self.assertNotEqual(engine.question_key("price in AED"), engine.question_key("price in USD"))


class CloneAttachedTests(unittest.TestCase):
    """cloud.clone_attached: after add_repo, the repository is cloned through
    the session's git (here a local bare repository stands in for the proxy)
    into <repos_root>/<owner>/<repo>, where find_checkout finds it."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="cloud-clone-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        (self.tmp / "gitconfig").write_text("")
        env = mock.patch.dict(os.environ, {
            "GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
            "GIT_CONFIG_GLOBAL": str(self.tmp / "gitconfig"), "GIT_CONFIG_NOSYSTEM": "1"})
        env.start()
        self.addCleanup(env.stop)
        seed = self.tmp / "seed"
        seed.mkdir()
        g(["init", "-q", "-b", "development"], seed)
        (seed / "README.md").write_text("x\n")
        g(["add", "-A"], seed)
        g(["commit", "-qm", "base"], seed)
        self.served = self.tmp / "served"
        (self.served / "hello-technology").mkdir(parents=True)
        g(["clone", "-q", "--bare", str(seed), str(self.served / "hello-technology" / "admin-panel")], self.tmp)
        self.f = mock.Mock(repos_root=self.tmp / "workspace")
        self.repo = mock.Mock(remote="git@github.com:hello-technology/admin-panel.git")
        self.repo.name = "admin-panel"
        p = mock.patch.object(cloud, "clone_url", lambda key: f"file://{self.served}/{key}")
        p.start()
        self.addCleanup(p.stop)

    def test_clones_into_the_folder_find_checkout_uses(self):
        dest = cloud.clone_attached(self.f, self.repo, "development")
        self.assertEqual(dest, self.tmp / "workspace" / "hello-technology" / "admin-panel")
        self.assertEqual(g(["rev-parse", "--abbrev-ref", "HEAD"], dest), "development")
        self.assertEqual(cloud.clone_attached(self.f, self.repo, "development"), dest)    # idempotent

    def test_not_served_leaves_nothing(self):
        self.repo.remote = "git@github.com:hello-technology/catalog-service.git"
        self.assertIsNone(cloud.clone_attached(self.f, self.repo, "development"))
        self.assertEqual([p.name for p in (self.tmp / "workspace" / "hello-technology").iterdir()], [])
        self.assertIsNone(cloud.clone_attached(self.f, self.repo, None))


# ------------------------------------------------------------------ runner image pieces

class RunnerAdmissionTests(unittest.TestCase):
    """cloud/runner/verify_session.py: the wrapper's admission after decode-token."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="cloud-admit-"))
        (self.tmp / "developers.toml").write_text(policy_text())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def admit(self, c, assigned=None, pool=POOL):
        (self.tmp / "environment.toml").write_text(f'environment_id = "{pool}"\n')
        env = {"PATH": os.environ["PATH"], "FACTORY_ENVIRONMENT_FILE": str(self.tmp / "environment.toml"),
               "FACTORY_POLICY_FILE": str(self.tmp / "developers.toml"),
               "FACTORY_ASSIGNED_ACCOUNT": assigned if assigned is not None else c["ccr:account_id"]}
        p = subprocess.run(["python3", "-I", str(FACTORY / "cloud" / "runner" / "verify_session.py"), "--reason"],
                           input=json.dumps(c), capture_output=True, text=True, env=env, timeout=30)
        q = subprocess.run(["python3", "-I", str(FACTORY / "cloud" / "runner" / "verify_session.py")],
                           input=json.dumps(c), capture_output=True, text=True, env=env, timeout=30)
        return q.returncode, q.stdout.strip(), p.stderr.strip()

    def test_admits_only_policy_developers_on_their_own_container(self):
        self.assertEqual(self.admit(claims())[:2], (0, "deva"))
        refusals = {
            "not in policy": (claims(DEV_C), None),
            "other container": (claims(), "01BBBBdeveloperB"),
            "other environment": (claims(aud=["anthropic-api", "ccpool_X"], **{"ccr:pool_id": "ccpool_X"}), None),
            "runner token": (claims(**{"ccr:role": "runner"}), None),
            "service identity": (claims(act={"sub": "agent:01bot"}), None),
        }
        for label, (c, assigned) in refusals.items():
            with self.subTest(label):
                code, out, reason = self.admit(c, assigned)
                self.assertEqual((code, out), (1, ""), reason)
                self.assertTrue(reason)
        self.assertEqual(self.admit(claims(), pool="")[0], 1)

    def test_commit_identity_comes_from_the_developer_policy(self):
        (self.tmp / "environment.toml").write_text(f'environment_id = "{POOL}"\n')
        env = {"PATH": os.environ["PATH"], "FACTORY_ENVIRONMENT_FILE": str(self.tmp / "environment.toml"),
               "FACTORY_POLICY_FILE": str(self.tmp / "developers.toml")}

        def commit(c):
            p = subprocess.run(["python3", "-I", str(FACTORY / "cloud" / "runner" / "verify_session.py"), "--commit"],
                               input=json.dumps(c), capture_output=True, text=True, timeout=30,
                               env={**env, "FACTORY_ASSIGNED_ACCOUNT": c["ccr:account_id"]})
            return p.returncode, p.stdout.strip()
        self.assertEqual(commit(claims()), (0, "\t".join(COMMIT_A)))
        self.assertEqual(commit(claims(DEV_B)), (0, ""))           # none recorded: git refuses to commit
        self.assertEqual(commit(claims(DEV_C))[0], 1)              # not admitted at all


class SpawnHookTests(unittest.TestCase):
    """cloud/orchestrator/hooks/spawn-runner against a fake `docker`."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="cloud-spawn-"))
        (self.tmp / "policy").mkdir()
        (self.tmp / "policy" / "developers.toml").write_text(policy_text())
        self.log = self.tmp / "docker.log"
        fake = self.tmp / "docker"
        fake.write_text("#!/bin/bash\n"
                        f'printf "%s\\n" "$*" >> "{self.log}"\n'
                        f'printf "SECRET_ENV=%s\\n" "${{SELF_HOSTED_RUNNER_ENVIRONMENT_SECRET:-}}" >> "{self.log}"\n'
                        f'if [ "$1 $2" = "container inspect" ]; then [ -f "{self.tmp}/exists" ]; exit $?; fi\n'
                        # running session containers: one line each in {tmp}/running ("<id> [<state volume>]");
                        # `ps --filter volume=V` lists only those mounting V
                        f'if [ "$1" = "ps" ]; then [ -f "{self.tmp}/running" ] || exit 0; vol=""\n'
                        '  for a in "$@"; do case "$a" in volume=*) vol="${a#volume=}" ;; esac; done\n'
                        f'  if [ -n "$vol" ]; then awk -v v="$vol" \'$2 == v\' "{self.tmp}/running"; '
                        f'else cat "{self.tmp}/running"; fi; exit 0; fi\n'
                        f'if [ "$1" = "run" ]; then sleep "${{FAKE_RUN_DELAY:-0}}"; '
                        'vol=$(printf "%s\\n" "$@" | sed -n "s/^type=volume,source=\\([^,]*\\),target=\\/factory-state$/\\1/p"); '
                        f'echo "started $vol" >> "{self.tmp}/running"; fi\n'
                        "exit 0\n")
        fake.chmod(0o755)
        self.order = self.tmp / "work-order"
        self.order.write_text("WORK-ORDER-JWT-FAKE")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def spawn(self, account="01AAAAdeveloperA", session="session_01X", **extra):
        env = {"PATH": os.environ["PATH"], "DOCKER": str(self.tmp / "docker"),
               "CLAUDE_RUNNER_ORDER_ID": "order-123", "CLAUDE_RUNNER_WORK_ORDER_FILE": str(self.order),
               "CLAUDE_RUNNER_SESSION_ID": session, "CLAUDE_RUNNER_ACCOUNT_ID": account,
               "FACTORY_RUNNER_IMAGE": "ai-factory/runner:test", "FACTORY_POLICY_HOST_DIR": str(self.tmp / "policy"),
               "FACTORY_POLICY_FILE": str(self.tmp / "policy" / "developers.toml"),
               "FACTORY_REGISTRY_FILE": str(FACTORY / "registry" / "repositories.toml"),
               "FACTORY_ROOT": str(FACTORY), "FACTORY_QUEUE_DIR": str(self.tmp / "queue"),
               "FACTORY_QUEUE_WAIT_SEC": "0", **extra}
        p = subprocess.run(["bash", str(FACTORY / "cloud" / "orchestrator" / "hooks" / "spawn-runner")], env=env,
                           capture_output=True, text=True, timeout=120)
        return p.returncode, p.stdout + p.stderr, self.log.read_text() if self.log.exists() else ""

    def test_a_full_host_queues_the_session_without_starting_anything(self):
        lock = str(self.tmp / "spawn.lock")
        (self.tmp / "running").write_text("abc123\n")
        code, out, log = self.spawn(FACTORY_MAX_RUNNERS="1", FACTORY_SPAWN_LOCK=lock)
        self.assertEqual(code, 0, out)                                    # queued: the server re-hints it
        self.assertIn("queued, all 1 factory runner(s) are busy", out)
        self.assertIn("ps -q --filter label=ai-factory.role=session-runner", log)
        self.assertFalse(any(line.startswith("run ") for line in log.splitlines()))
        self.assertFalse(any(line.startswith(("stop", "kill", "rm")) for line in log.splitlines()))  # never evicts
        code, out, log = self.spawn(FACTORY_MAX_RUNNERS="1", FACTORY_SPAWN_LOCK=lock, FACTORY_QUEUE_EXIT="1")
        self.assertEqual(code, 1, out)                                    # optional: retryable refusal instead
        self.assertIn("all 1 factory runner(s) are busy", out)
        (self.tmp / "running").unlink()
        code, out, log = self.spawn(FACTORY_MAX_RUNNERS="1", FACTORY_SPAWN_LOCK=lock)
        self.assertEqual(code, 0, out)
        self.assertTrue(any(line.startswith("run ") for line in log.splitlines()))

    def test_per_developer_limit_keeps_a_slot_for_every_developer(self):
        lock = str(self.tmp / "spawn.lock")
        limits = dict(FACTORY_MAX_RUNNERS="2", FACTORY_MAX_RUNNERS_PER_DEVELOPER="1", FACTORY_SPAWN_LOCK=lock)
        (self.tmp / "running").write_text("old ai-factory-state-01aaaadevelopera\n")   # A's session (no account label)
        code, out, log = self.spawn(CLAUDE_RUNNER_ORDER_ID="order-a2", session="session_A2", **limits)
        self.assertEqual(code, 0, out)                                                  # A's second session waits
        self.assertIn("queued, you already have 1 factory session(s) running (at most 1 per developer)", out)
        self.assertIn("--filter volume=ai-factory-state-01aaaadevelopera", log)
        self.assertFalse(any(line.startswith("run ") for line in log.splitlines()))
        self.assertFalse(any(line.startswith(("stop", "kill", "rm")) for line in log.splitlines()))
        self.log.unlink()
        code, out, log = self.spawn(account="01BBBBdeveloperB", CLAUDE_RUNNER_ORDER_ID="order-b1",
                                    session="session_B1", **limits)
        self.assertEqual(code, 0, out)                                                  # B still gets the free slot
        run = next(line for line in log.splitlines() if line.startswith("run "))
        self.assertIn("--label ai-factory.account=01BBBBdeveloperB", run)
        self.log.unlink()
        (self.tmp / "running").write_text("x ai-factory-state-other1\ny ai-factory-state-other2\n")
        code, out, log = self.spawn(CLAUDE_RUNNER_ORDER_ID="order-a3", session="session_A3", **limits)
        self.assertEqual(code, 0, out)                                                  # A has none, host is full
        self.assertIn("all 2 factory runner(s) are busy", out)
        self.assertFalse(any(line.startswith("run ") for line in log.splitlines()))
        (self.tmp / "running").write_text("x ai-factory-state-01bbbbdeveloperb\n")      # A's session ended
        self.log.unlink()
        code, out, log = self.spawn(CLAUDE_RUNNER_ORDER_ID="order-a2", session="session_A2", **limits)
        self.assertEqual(code, 0, out)                                                  # A's waiting session starts
        self.assertTrue(any(line.startswith("run ") for line in log.splitlines()))

    def test_concurrent_spawns_of_one_developer_start_one_runner(self):
        import threading
        lock, results = str(self.tmp / "spawn.lock"), {}

        def go(i):
            results[i] = self.spawn(CLAUDE_RUNNER_ORDER_ID=f"order-{i}", session=f"session_{i}", FACTORY_MAX_RUNNERS_PER_DEVELOPER="1",
                                    FACTORY_SPAWN_LOCK=lock, FAKE_RUN_DELAY="1")
        threads = [threading.Thread(target=go, args=(i,)) for i in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual([r[0] for r in results.values()], [0, 0, 0])             # two of them queued
        self.assertEqual(sum("queued" in r[1] for r in results.values()), 2)
        self.assertEqual((self.tmp / "running").read_text().count("started"), 1)

    def test_bad_per_developer_limit_is_refused(self):
        for bad in ("abc", "-1", "1x"):
            self.log.unlink(missing_ok=True)
            code, out, log = self.spawn(FACTORY_MAX_RUNNERS_PER_DEVELOPER=bad)
            self.assertEqual(code, 2, out)
            self.assertIn("FACTORY_MAX_RUNNERS_PER_DEVELOPER", out)
            self.assertFalse(any(line.startswith("run ") for line in log.splitlines()))

    def test_no_runner_limit_by_default_and_bad_values_refused(self):
        (self.tmp / "running").write_text("a\nb\nc\n")
        code, out, log = self.spawn()
        self.assertEqual(code, 0, out)
        self.assertNotIn("ps -q", log)                                   # unchanged behaviour without a limit
        for bad in ("abc", "-1", "2x"):
            self.log.unlink(missing_ok=True)
            code, out, log = self.spawn(FACTORY_MAX_RUNNERS=bad)
            self.assertEqual(code, 2, out)
            self.assertFalse(any(line.startswith("run ") for line in log.splitlines()))

    def test_concurrent_spawns_respect_the_limit(self):
        import threading
        lock, results = str(self.tmp / "spawn.lock"), {}

        def go(i):
            results[i] = self.spawn(CLAUDE_RUNNER_ORDER_ID=f"order-{i}", session=f"session_{i}", FACTORY_MAX_RUNNERS="1",
                                    FACTORY_SPAWN_LOCK=lock, FAKE_RUN_DELAY="1")
        threads = [threading.Thread(target=go, args=(i,)) for i in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual([r[0] for r in results.values()], [0, 0, 0])             # two of them queued
        self.assertEqual(sum("queued" in r[1] for r in results.values()), 2)
        self.assertEqual((self.tmp / "running").read_text().count("started"), 1)

    def test_starts_one_hardened_ephemeral_runner_for_a_policy_developer(self):
        code, out, log = self.spawn()
        self.assertEqual(code, 0, out)
        run = next(line for line in log.splitlines() if line.startswith("run "))
        for flag in ("--rm", "--name ai-factory-runner-order-123", "--network ai-factory-sessions",
                     "--user 10001:10001", "--stop-timeout 150", "--cap-drop ALL", "no-new-privileges", "--capacity 1",
                     "--use-anthropic-git-proxy", "--lock-to-account 01AAAAdeveloperA", "--confine-repo-settings enforce",
                     "--trust-workspace false", "source=ai-factory-state-01aaaadevelopera,target=/factory-state",
                     "target=/etc/ai-factory/policy,readonly", "--exec-path /opt/ai-factory/cloud/runner/session-wrapper.sh",
                     "HTTPS_PROXY=http://egress:3128", "FACTORY_ASSIGNED_ACCOUNT=01AAAAdeveloperA"):
            self.assertIn(flag, run)
        self.assertNotIn("WORK-ORDER-JWT-FAKE", run)                 # never on the command line
        self.assertIn("SECRET_ENV=WORK-ORDER-JWT-FAKE", log)          # only in the container's environment
        self.assertNotIn("docker.sock", run)
        self.assertNotIn("FACTORY_ENVIRONMENT_ID", run)               # single source: the read-only policy folder
        self.assertNotIn("--privileged", run)

    def test_sessions_with_repositories_outside_the_developers_scope_are_refused(self):
        reg = self.tmp / "registry.toml"
        reg.write_text('[[repository]]\nname = "sbx-api"\nremote = "git@github.com:acme/sbx-api.git"\n'
                       '[[repository]]\nname = "sbx-lib"\nremote = "git@github.com:acme/sbx-lib.git"\n'
                       '[[repository]]\nname = "payments"\nremote = "git@github.com:acme/payments.git"\n')
        ok = json.dumps([{"url": "https://github.com/acme/sbx-api", "revision": "main"},
                         {"url": "https://github.com/acme/sbx-lib.git", "revision": ""}])
        self.assertEqual(self.spawn(CLAUDE_RUNNER_REPO_SOURCES=ok, FACTORY_REGISTRY_FILE=str(reg))[0], 0)
        for bad in ([{"url": "https://github.com/acme/payments"}], [{"url": "https://github.com/evil/other"}]):
            (self.tmp / "docker.log").unlink(missing_ok=True)
            code, out, log = self.spawn(CLAUDE_RUNNER_REPO_SOURCES=json.dumps(bad), FACTORY_REGISTRY_FILE=str(reg))
            self.assertEqual(code, 2, out)
            self.assertIn("outside your factory scope", out)
            self.assertFalse(any(line.startswith("run ") for line in log.splitlines()))

    def test_an_active_grant_allows_attaching_and_a_revoked_or_expired_one_does_not(self):
        reg = self.tmp / "registry.toml"
        reg.write_text('[[repository]]\nname = "payments"\nremote = "git@github.com:acme/payments.git"\n'
                       'area = "backend"\n')
        src = json.dumps([{"url": "https://github.com/acme/payments"}])
        grant = {"id": "G0000abcd", "developer": "user:01AAAAdeveloperA", "repositories": ["payments"],
                 "issues": ["HMP-1"], "granted_by": "admin", "granted_at": "2026-12-03T00:00:00Z", "reason": "x"}
        grants = self.tmp / "policy" / "grants.json"
        for g, code in ((grant, 0), ({**grant, "revoked_at": "2026-12-03T01:00:00Z"}, 2),
                        ({**grant, "expires": "2020-01-01T00:00:00Z"}, 2)):
            grants.write_text(json.dumps({"grants": [g]}))
            got, out, _ = self.spawn(CLAUDE_RUNNER_REPO_SOURCES=src, FACTORY_REGISTRY_FILE=str(reg))
            self.assertEqual(got, code, out)

    def test_runners_bypass_the_egress_proxy_only_for_localhost(self):
        code, out, log = self.spawn()
        self.assertEqual(code, 0, out)
        run = next(line for line in log.splitlines() if line.startswith("run "))
        self.assertIn("NO_PROXY=localhost,127.0.0.1 ", run)

    def test_idempotent_on_the_order_id(self):
        (self.tmp / "exists").write_text("")
        code, out, log = self.spawn()
        self.assertEqual(code, 0)
        self.assertFalse(any(line.startswith("run ") for line in log.splitlines()))

    def test_refuses_accounts_outside_the_policy_and_unbound_requests(self):
        code, out, _ = self.spawn(account="01CCCCoutsider")
        self.assertEqual(code, 2)
        self.assertIn("not enabled", out)
        self.assertIn("account id 01CCCCoutsider", out)     # what the administrator needs to enroll them
        self.assertEqual(self.spawn(account="")[0], 2)
        self.assertEqual(self.spawn(session="")[0], 1)            # pre-warming is not used
        self.assertEqual(self.spawn(account="x;rm -rf /")[0], 2)


class EgressAllowlistTests(unittest.TestCase):
    def test_default_deny_with_allowlist(self):
        p = EgressProxy(allowed_hosts=["api.anthropic.com", "repo.maven.apache.org"], blocked_hosts=["prod.example.com"])
        try:
            self.assertTrue(p.allowed("api.anthropic.com", 443))
            self.assertTrue(p.allowed("API.Anthropic.com.", 443))
            self.assertFalse(p.allowed("api.anthropic.com", 80))
            self.assertFalse(p.allowed("github.com", 443))
            self.assertFalse(p.allowed("169.254.169.254", 443))
            self.assertFalse(p.allowed("evil-anthropic.com", 443))
            self.assertFalse(p.allowed("anthropic.com.evil.net", 443))
        finally:
            p.stop()
        q = EgressProxy(allowed_hosts=["example.com"], blocked_hosts=["prod.example.com"])
        try:
            self.assertTrue(q.allowed("dev.example.com", 443))
            self.assertFalse(q.allowed("prod.example.com", 443))     # blocked_hosts always win
        finally:
            q.stop()
        self.assertIsNone(EgressProxy().allow)                          # local runs stay open (unchanged)

    def test_shipped_allowlist_has_no_git_host(self):
        text = (FACTORY / "cloud" / "egress" / "allowlist.txt").read_text()
        hosts = [ln.split("#")[0].strip() for ln in text.splitlines() if ln.split("#")[0].strip()]
        self.assertIn("api.anthropic.com", hosts)
        self.assertNotIn("github.com", hosts)
        self.assertNotIn("api.github.com", hosts)

    def test_shipped_allowlist_is_exactly_the_reviewed_set(self):
        # Every addition is a security review: change this list deliberately.
        text = (FACTORY / "cloud" / "egress" / "allowlist.txt").read_text()
        hosts = [ln.split("#")[0].strip() for ln in text.splitlines() if ln.split("#")[0].strip()]
        self.assertEqual(sorted(hosts), sorted([
            "api.anthropic.com",
            "repo.maven.apache.org", "repo1.maven.org", "plugins.gradle.org", "plugins-artifacts.gradle.org",
            "maven.pkg.github.com", "github-registry-files.githubusercontent.com",
            "registry.npmjs.org", "registry.yarnpkg.com"]))
        p = EgressProxy(allowed_hosts=hosts)
        try:
            self.assertTrue(p.allowed("registry.npmjs.org", 443))
            self.assertTrue(p.allowed("registry.yarnpkg.com", 443))
            # Install-time binary downloads stay closed (turned off in the image instead).
            for host in ("download.cypress.io", "downloads.sentry-cdn.com", "nodejs.org", "github.com",
                         "objects.githubusercontent.com", "codeload.github.com", "cloud.nx.app",
                         "npmjs.com", "www.npmjs.com", "registry.npmjs.org.evil.net"):
                self.assertFalse(p.allowed(host, 443), host)
        finally:
            p.stop()


class RunnerImageTests(unittest.TestCase):
    DOCKERFILE = FACTORY / "cloud" / "runner" / "Dockerfile"

    def test_frontend_toolchain_is_pinned_and_install_downloads_are_off(self):
        text = self.DOCKERFILE.read_text()
        self.assertRegex(text, r"ARG NODE_IMAGE=node:24\.12\.0-[a-z-]+@sha256:[0-9a-f]{64}\n")
        self.assertIn("/opt/yarn-v1.22.22", text)
        self.assertNotIn("/usr/local/bin/corepack", text)                 # no run-time package-manager fetch
        self.assertNotRegex(text, r"(npm|yarn) (install|add) -g|npm i -g|yarn global")   # tools come from the lockfile
        for setting in ("HUSKY=0", "CYPRESS_INSTALL_BINARY=0", "SENTRYCLI_SKIP_DOWNLOAD=1",
                        "NX_NO_CLOUD=true", "NX_DAEMON=false", "NEXT_TELEMETRY_DISABLED=1"):
            self.assertIn(setting, text)
        # Runner /tmp is a noexec tmpfs; Nx must load its native binary from elsewhere.
        self.assertRegex(text, r"NX_NATIVE_FILE_CACHE_DIRECTORY=/home/runner/")
        spawn = (FACTORY / "cloud" / "orchestrator" / "hooks" / "spawn-runner").read_text()
        self.assertIn("--tmpfs /tmp:rw,nosuid,nodev,", spawn)
        self.assertNotIn("exec,", spawn.split("--tmpfs /tmp:")[1].split()[0].replace("noexec", ""))

    def test_frontend_settings_survive_the_build_environment_filter(self):
        from factory_lib import osbox
        env = {"HUSKY": "0", "CYPRESS_INSTALL_BINARY": "0", "SENTRYCLI_SKIP_DOWNLOAD": "1",
               "NX_NO_CLOUD": "true", "NX_DAEMON": "false", "NODE_OPTIONS": "--max-old-space-size=4096",
               "NPM_TOKEN": "x", "NODE_AUTH_TOKEN": "x", "NPM_CONFIG__AUTH": "x", "NX_CLOUD_ACCESS_TOKEN": "x"}
        kept = osbox.safe_env(env)
        for k in ("HUSKY", "CYPRESS_INSTALL_BINARY", "SENTRYCLI_SKIP_DOWNLOAD", "NX_NO_CLOUD", "NX_DAEMON",
                  "NODE_OPTIONS"):
            self.assertIn(k, kept)
        for k in ("NPM_TOKEN", "NODE_AUTH_TOKEN", "NPM_CONFIG__AUTH", "NX_CLOUD_ACCESS_TOKEN"):
            self.assertNotIn(k, kept)


class ManagedSettingsTests(unittest.TestCase):
    def test_shipped_managed_settings_force_the_guard_and_the_prompt_hook(self):
        f = mock.Mock(cloud_mode=True, root=FACTORY,
                      managed_settings_path=FACTORY / "cloud" / "runner" / "managed-settings.json")
        self.assertEqual(guardcheck.cloud_problems(f), [])
        data = json.loads((FACTORY / "cloud" / "runner" / "managed-settings.json").read_text())
        self.assertEqual(data["env"]["FACTORY_MODE"], "cloud")     # a repository's settings cannot switch it off
        post = data["hooks"]["PostToolUse"][0]
        self.assertEqual(post["matcher"], "AskUserQuestion")                 # clicks reach the prompt hook
        self.assertIn("cloud_prompt.py", post["hooks"][0]["command"])
        self.assertIn("AskUserQuestion", data["hooks"]["PreToolUse"][0]["matcher"])

    def test_weakened_managed_settings_are_detected(self):
        tmp = Path(tempfile.mkdtemp(prefix="cloud-managed-"))
        try:
            data = json.loads((FACTORY / "cloud" / "runner" / "managed-settings.json").read_text())
            for mutate in (lambda d: d.update(disableAllHooks=True), lambda d: d.pop("allowManagedHooksOnly"),
                           lambda d: d["hooks"].pop("UserPromptSubmit"),
                           lambda d: d["permissions"].pop("disableBypassPermissionsMode")):
                d = json.loads(json.dumps(data))
                mutate(d)
                (tmp / "m.json").write_text(json.dumps(d))
                f = mock.Mock(cloud_mode=True, root=FACTORY, managed_settings_path=tmp / "m.json")
                self.assertTrue(guardcheck.cloud_problems(f))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class PromptHookTests(unittest.TestCase):
    def hook(self, prompt, env_extra=None, root=None):
        env = {"PATH": os.environ["PATH"], "HOME": tempfile.gettempdir(), "FACTORY_MODE": "cloud",
               "FACTORY_ROOT": str(root or Path(tempfile.mkdtemp(prefix="cloud-hook-root-"))), **(env_extra or {})}
        p = subprocess.run(["python3", "-I", str(FACTORY / ".claude" / "hooks" / "cloud_prompt.py")],
                           input=json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": prompt}),
                           capture_output=True, text=True, env=env, timeout=60)
        return p.returncode, p.stdout.strip()

    def test_ordinary_prompts_pass_through(self):
        self.assertEqual(self.hook("please start HMP-1 for development"), (0, ""))

    def test_phrases_never_approve_without_a_valid_setup(self):
        code, out = self.hook("approve RUN-ABCDEF D1 1a2b3c4d")
        self.assertEqual(code, 0)
        ctx = json.loads(out)["hookSpecificOutput"]["additionalContext"]
        self.assertIn("Nothing was approved", ctx)

    def test_a_plain_reply_without_a_waiting_choice_is_ordinary_chat(self):
        self.assertEqual(self.hook("Backend + Frontend only"), (0, ""))
        self.assertEqual(self.hook("1 and 2"), (0, ""))

    def test_outside_cloud_mode_the_hook_is_inert(self):
        code, out = self.hook("approve RUN-ABCDEF D1 1a2b3c4d", {"FACTORY_MODE": ""})
        self.assertEqual((code, out), (0, ""))


class PromptOriginTests(unittest.TestCase):
    """Only the session's top-level Claude Code process (child of the runner,
    the container's first process after PID 1) can deliver a confirmation."""

    RUNNER = ["/usr/local/bin/claude", "self-hosted-runner", "--capacity", "1"]

    def check(self, procs, payload=None, start=40):
        return cloud.prompt_origin_problem(payload or {}, start, lambda pid: procs[pid], lambda: list(procs))

    def base(self):
        # pid: (ppid, argv, starttime)
        return {1: (0, ["/usr/bin/tini", "--", "claude"], 1), 20: (1, self.RUNNER, 10),
                30: (20, ["/usr/local/bin/claude", "--sdk-url", "x"], 50), 40: (30, ["/bin/sh", "-c", "hook"], 90)}

    def test_the_sessions_own_prompt_is_accepted(self):
        self.assertIsNone(self.check(self.base()))

    def test_agent_started_claude_is_refused_however_it_is_disguised(self):
        nested = self.base()
        nested.update({60: (30, ["/bin/bash"], 60), 61: (60, ["claude", "-p", "approve RUN D2 1a2b3c4d"], 61),
                       62: (61, ["sh", "-c", "hook"], 62)})
        self.assertIn("own Claude Code", self.check(nested, start=62))
        orphan = self.base()
        orphan.update({61: (1, ["claude", "-p", "approve"], 61), 62: (61, ["sh"], 62)})
        self.assertIsNotNone(self.check(orphan, start=62))
        fake = self.base()   # exec -a claude ... self-hosted-runner, double-forked to PID 1, nested claude below
        fake.update({70: (1, ["claude", "self-hosted-runner"], 70), 71: (70, ["claude", "-p", "approve"], 71),
                     72: (71, ["sh"], 72)})
        self.assertIn("own Claude Code", self.check(fake, start=72))

    def test_subagents_and_unreadable_ancestry_are_refused(self):
        self.assertIn("subagent", self.check({}, {"agent_id": "a1", "agent_type": "factory-qa"}))

        def broken(pid):
            raise PermissionError(pid)
        self.assertIn("could not be verified", cloud.prompt_origin_problem({}, 40, broken, lambda: []))


if __name__ == "__main__":
    unittest.main()


class DeployScriptTests(unittest.TestCase):
    """cloud/deploy.sh: shell syntax, the Python it embeds, and the secret
    installer's refusal to run without a terminal (it never takes the secret
    from arguments, pipes or files)."""

    SCRIPT = Path(__file__).resolve().parents[2] / "cloud" / "deploy.sh"

    def test_shell_and_embedded_python_parse(self):
        subprocess.run(["bash", "-n", str(self.SCRIPT)], check=True)
        text = self.SCRIPT.read_text()
        body = text[text.index("-I -c '") + len("-I -c '"):]
        body = body[:body.index("' 2>&1)")]
        self.assertNotIn("'", body)            # a single quote would end the bash string early
        compile(body, "deploy.sh:policy-check", "exec")

    def test_resources_changes_only_memory_and_runner_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            original = ("# comment\nFACTORY_RUNNER_IMAGE=ai-factory/runner:2.1.331\nFACTORY_MEMORY=4g\n"
                        'FACTORY_ENVIRONMENT_SECRET_FILE="/x/secret"\nFACTORY_CPUS=4\nFACTORY_MEMORY=6g\n')
            env_file.write_text(original)
            env_file.chmod(0o600)
            run = lambda *a: subprocess.run(["bash", str(self.SCRIPT), "resources", *a], capture_output=True, text=True,
                                            env={**os.environ, "FACTORY_DEPLOY_ENV": str(env_file)})
            r = run("12g", "1")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(env_file.read_text(),
                             "# comment\nFACTORY_RUNNER_IMAGE=ai-factory/runner:2.1.331\nFACTORY_MEMORY=12g\n"
                             'FACTORY_ENVIRONMENT_SECRET_FILE="/x/secret"\nFACTORY_CPUS=4\nFACTORY_MAX_RUNNERS=1\n')
            self.assertEqual(env_file.stat().st_mode & 0o777, 0o600)          # permissions kept
            self.assertNotIn("/x/secret", r.stdout + r.stderr)                 # prints only what it set
            self.assertEqual([p.name for p in Path(tmp).iterdir()], [".env"])  # no temp file left
            before = env_file.read_text()
            for bad in (("12", "1"), ("12g", "x"), ("12g", "-1"), ("lots", "1"), ()):
                self.assertEqual(run(*bad).returncode, 2, bad)
            self.assertEqual(env_file.read_text(), before)                     # refused input changes nothing

    def test_preflight_runner_limit_helpers(self):
        text = self.SCRIPT.read_text()
        self.assertIn("runner_resources\n", text[text.index("preflight() {"):])
        out = subprocess.run(["bash", "-c", f'eval "$(sed -n "/^to_mb()/,/^}}/p" "{self.SCRIPT}")"; '
                              'echo "$(to_mb 12g) $(to_mb 8192m) [$(to_mb 12)] [$(to_mb x)]"'],
                             capture_output=True, text=True).stdout.strip()
        self.assertEqual(out, "12288 8192 [] []")

    def test_install_secret_needs_a_terminal_and_writes_nothing_otherwise(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            secret = Path(tmp) / "s" / "environment-secret"
            env_file.write_text(f'FACTORY_ENVIRONMENT_SECRET_FILE="{secret}"\n')
            r = subprocess.run(["bash", str(self.SCRIPT), "install-secret"], input="not-a-secret\n",
                               capture_output=True, text=True, env={**os.environ, "FACTORY_DEPLOY_ENV": str(env_file)})
            self.assertEqual(r.returncode, 2)
            self.assertIn("hidden prompt", r.stderr)
            self.assertFalse(secret.exists())
            self.assertNotIn("not-a-secret", r.stdout + r.stderr)


class DiscoveryTests(CloudRunTests):
    """Jira-first repository discovery in cloud sessions: the analysis runs in a
    session without the repositories, the run stops with the discovery result,
    and a later session that has them continues without analysing again."""

    def attach(self, names):
        from factory_lib import registry as reg_mod
        orig = reg_mod.Registry.local_path

        def local_path(registry, repo):
            if repo.name not in names:
                raise FactoryError(f"{repo.name} is not attached to this session")
            return orig(registry, repo)
        p = mock.patch.object(reg_mod.Registry, "local_path", local_path)
        p.start()
        self.addCleanup(p.stop)
        return p

    def test_discovery_without_repositories_then_continue_in_a_session_that_has_them(self):
        from factory_lib import discovery
        first = self.attach(set())                       # a "No repository" session
        rid = self.new_run()
        a = self.drive(rid)
        self.assertEqual(a["kind"], "blocked")
        s = state.load(self.f, rid)
        self.assertEqual(s["halted_from"], "WORKSPACE")
        self.assertEqual(s["awaiting_repositories"], ["sbx-lib", "sbx-api"])
        self.assertFalse(any(r.get("worktree") for r in s["repositories"].values()))   # nothing checked out
        self.assertIn("add_repo", s["halt_reason"])
        self.assertNotIn("new session", s["halt_reason"])
        saved = json.loads((self.f.run_dir(rid) / "discovery.json").read_text())
        self.assertEqual([x["repository"] for x in saved["recommended"]], ["sbx-lib", "sbx-api"])
        self.assertTrue(all(x["confidence"] == "medium" and x["evidence"] for x in saved["recommended"]))
        r = discovery.build(self.f, rid)
        self.assertIn("add_repo", r["next"])
        self.assertEqual([x["attached"] for x in r["recommended"]], [False, False])
        self.assertIn("| sbx-lib | shared | medium |", discovery.text(r))
        # Still missing: stepping again changes nothing.
        self.assertEqual(engine.step(self.f, rid)["kind"], "blocked")

        first.stop()
        self.attach({"sbx-lib", "sbx-api"})              # the new session has both repositories
        a = self.drive(rid)
        s = state.load(self.f, rid)
        self.assertEqual(a["kind"], "blocked")
        self.assertTrue(any(d["kind"] == "plan_review" and d["status"] == "open" for d in s["decisions"]))
        self.assertNotIn("awaiting_repositories", s)
        handoffs = sorted(p.name for p in (self.f.run_dir(rid) / "handoffs").glob("*analyst-requirements*"))
        self.assertEqual(len(handoffs), 1)               # the analysis was reused, not repeated

    def test_native_attach_continues_in_the_same_session(self):
        """The engine lists the awaited repositories for add_repo; once attached
        (clone through the session's git proxy succeeds) the same session
        continues to the plan without analysing again."""
        from factory_lib import cloud
        attached = set()
        self.attach(attached)                            # a "No repository" session
        clones = []

        def clone_attached(factory, repo, base_branch, run_id=None):
            clones.append((repo.name, base_branch))
            if repo.name in proxy_serves:                # add_repo was called for it
                attached.add(repo.name)
                return Path("/workspace") / repo.name
            return None
        proxy_serves = set()
        p = mock.patch.object(cloud, "clone_attached", clone_attached)
        p.start()
        self.addCleanup(p.stop)
        rid = self.new_run()
        a = self.drive(rid)
        self.assertEqual(a["kind"], "blocked")
        self.assertEqual([(x["repo"], x["access"]) for x in a["attach"]], [("sbx-lib", "read"), ("sbx-api", "read")])
        self.assertEqual(engine.step(self.f, rid)["kind"], "blocked")      # not attached yet: still waiting
        proxy_serves.update({"sbx-lib", "sbx-api"})       # the factory session called add_repo for both
        a = self.drive(rid)
        s = state.load(self.f, rid)
        self.assertTrue(any(d["kind"] == "plan_review" and d["status"] == "open" for d in s["decisions"]))
        self.assertNotIn("awaiting_repositories", s)
        self.assertNotIn("attach", a)
        self.assertTrue(all(b for _n, b in clones))                        # cloned at the recorded base branch
        self.assertEqual(len(list((self.f.run_dir(rid) / "handoffs").glob("*analyst-requirements*"))), 1)

    def test_attach_list_needs_the_developers_scope(self):
        self.attach(set())
        rid = self.new_run()
        self.drive(rid)
        with mock.patch.object(engine, "_access_problems", lambda f, s, names: ["out of scope"]):
            self.assertNotIn("attach", engine.step(self.f, rid))

    def test_continue_is_refused_to_another_developer(self):
        self.attach(set())
        rid = self.new_run()
        self.drive(rid)
        self.as_dev(DEV_B)
        from factory_lib import discovery
        with self.assertRaisesRegex(FactoryError, "belongs to|only its owner"):
            state.require_owner(self.f, rid, "see")
        self.as_dev(DEV_A)
        self.assertTrue(discovery.build(self.f, rid)["ready"])

    def test_unconfirmed_repositories_need_evidence_or_a_blocking_question(self):
        rid = self.new_run()
        self.drive(rid)
        path = self.f.run_dir(rid) / "analyst" / "analysis.json"
        doc = json.loads(path.read_text())
        s = state.load(self.f, rid)

        def errors_with(**changes):
            path.write_text(json.dumps({**doc, **changes}))
            return " ".join(engine.analysis_errors(self.f, s))
        self.assertIn("need a blocking product or scope question",
                      errors_with(unconfirmed_repositories=[{"name": "sbx-api", "reason": "maybe"}],
                                  repositories=[doc["repositories"][0]]))
        self.assertIn("both proposed and unconfirmed",
                      errors_with(unconfirmed_repositories=[{"name": "sbx-api", "reason": "maybe"}]))
        self.assertIn("not in the registry",
                      errors_with(unconfirmed_repositories=[{"name": "nope", "reason": "maybe"}]))
        self.assertIn("must be one of",
                      errors_with(repositories=[{**doc["repositories"][0], "confidence": "low"}]))


for _name in [n for n in dir(CloudRunTests) if n.startswith("test_")]:
    setattr(DiscoveryTests, _name, None)               # run only the discovery tests here


class AccessTests(CloudRunTests):
    """Per-developer repository permissions: team defaults, personal entries
    and exclusions, administrator grants (permanent or limited by issue,
    environment, operation, expiry), checked again at every step."""

    def policy_with(self, dev_a_extra: str, teams: str = "") -> None:
        text = policy_text(dev_a={"repositories": "[]"})
        text = text.replace('name = "Developer A"\n', 'name = "Developer A"\n' + dev_a_extra, 1)
        text = text.replace('name = "Developer B"\n', 'name = "Developer B"\nadministrator = true\n', 1)
        self.policy.write_text(teams + text)

    def grant(self, **kw):
        from factory_lib import access, approvals
        with mock.patch.object(approvals, "PRESENCE", mock.Mock(verify=lambda summary, code: {"channel": "test"})):
            return access.grant(self.policy.parent, **{"by": "devb", "developer": "deva", "reason": "pilot",
                                                       **kw})

    def setUp(self):
        super().setUp()
        self.f.cloud_config["grants_file"] = str(self.policy.parent / "grants.json")
        # access.grant/report resolve the registry through Factory(): point it at the test world
        p = mock.patch("factory_lib.common.Factory", lambda *a, **k: self.f)
        p.start()
        self.addCleanup(p.stop)

    def evaluate(self, names, **kw):
        from factory_lib import access
        return access.evaluate(self.f, cloud.developer(self.f)[1], names, **kw)

    def test_team_defaults_exclusions_and_personal_additions(self):
        self.policy_with('team = "frontend"\n')                      # frontend team: shared, not backend
        r = self.evaluate(["sbx-lib", "sbx-api"])
        self.assertTrue(r["sbx-lib"]["allowed"])
        self.assertIn("team frontend", r["sbx-lib"]["source"])
        self.assertFalse(r["sbx-api"]["allowed"])
        self.assertIn("outside team frontend", r["sbx-api"]["reason"])
        self.policy_with('team = "backend"\nexclude = ["sbx-lib"]\n')  # exclusion beats the team default
        r = self.evaluate(["sbx-lib", "sbx-api"])
        self.assertFalse(r["sbx-lib"]["allowed"])
        self.assertTrue(r["sbx-api"]["allowed"])
        self.policy_with('team = "frontend"\nrepositories = ["sbx-api"]\n'.replace(
            'repositories = ["sbx-api"]', 'exclude = []'), teams='[teams]\nfrontend = ["frontend", "backend"]\n\n')
        self.assertTrue(self.evaluate(["sbx-api"])["sbx-api"]["allowed"])  # team areas are administrator-defined

    def test_grants_by_issue_environment_operation_and_expiry(self):
        self.policy_with('team = "frontend"\n')
        g = self.grant(repositories=["sbx-api"], issues=["SBX-2"], environments=["development"],
                       operations=["implement"], expires="2099-01-01T00:00:00Z")
        ok = self.evaluate(["sbx-api"], issues=("SBX-2",), environment="development")["sbx-api"]
        self.assertTrue(ok["allowed"])
        self.assertIn(g["id"], ok["source"])
        self.assertFalse(self.evaluate(["sbx-api"], issues=("SBX-9",), environment="development")["sbx-api"]["allowed"])
        self.assertFalse(self.evaluate(["sbx-api"], issues=("SBX-2",), environment="test")["sbx-api"]["allowed"])
        self.assertFalse(self.evaluate(["sbx-api"], issues=("SBX-2",), environment="development",
                                       operation="publish")["sbx-api"]["allowed"])
        import datetime as dt
        later = dt.datetime(2099, 1, 2, tzinfo=dt.timezone.utc)
        self.assertFalse(self.evaluate(["sbx-api"], issues=("SBX-2",), environment="development",
                                       now=later)["sbx-api"]["allowed"])

    def test_only_an_administrator_at_a_terminal_can_grant_and_every_change_is_audited(self):
        from factory_lib import access, approvals
        self.policy_with('team = "frontend"\n')
        with self.assertRaisesRegex(FactoryError, "not a factory administrator"):
            self.grant(by="deva", repositories=["sbx-api"])                 # no self-grants
        with self.assertRaisesRegex(FactoryError, "reason"):
            self.grant(repositories=["sbx-api"], reason=" ")
        refuse = mock.Mock(verify=mock.Mock(side_effect=FactoryError("approvals are human-only: run this yourself")))
        with mock.patch.object(approvals, "PRESENCE", refuse):            # the terminal presence check decides
            with self.assertRaisesRegex(FactoryError, "human-only"):
                access.grant(self.policy.parent, by="devb", developer="deva", repositories=["sbx-api"], reason="x")
        self.assertFalse((self.policy.parent / "grants.json").exists())
        g = self.grant(repositories=["sbx-api"])
        with mock.patch.object(approvals, "PRESENCE", mock.Mock(verify=lambda summary, code: {"channel": "test"})):
            access.revoke(self.policy.parent, g["id"], by="devb", reason="done")
        self.assertFalse(self.evaluate(["sbx-api"])["sbx-api"]["allowed"])
        log = [json.loads(x) for x in (self.policy.parent / "access-audit.jsonl").read_text().splitlines()]
        self.assertEqual([x["action"] for x in log], ["grant", "revoke"])
        self.assertEqual((log[0]["grant"]["granted_by"], log[0]["grant"]["reason"]), ("devb", "pilot"))
        self.assertTrue(access.verify_audit(self.policy.parent)["ok"])
        lines = (self.policy.parent / "access-audit.jsonl").read_text().splitlines()
        (self.policy.parent / "access-audit.jsonl").write_text("\n".join([lines[0].replace("pilot", "PILOT"),
                                                                           lines[1]]) + "\n")
        self.assertFalse(access.verify_audit(self.policy.parent)["ok"])   # tampering is detected

    def test_revoking_access_mid_run_stops_it_and_a_new_grant_continues_it(self):
        from factory_lib import access, approvals
        self.policy_with('team = "frontend"\n')
        g = self.grant(repositories=["sbx-api"], issues=["SBX-2"])
        rid = self.new_run()
        a = self.drive(rid)                       # selects sbx-lib (team) + sbx-api (grant): plan review
        d = next(x for x in state.load(self.f, rid)["decisions"] if x["kind"] == "plan_review")
        cloud.act_on_prompt(self.f, self.phrase(rid, "approve", d["id"]))
        with mock.patch.object(approvals, "PRESENCE", mock.Mock(verify=lambda summary, code: {"channel": "test"})):
            access.revoke(self.policy.parent, g["id"], by="devb", reason="moved to another team")
        a = self.drive(rid)
        s = state.load(self.f, rid)
        self.assertEqual(a["kind"], "blocked")
        self.assertIn("sbx-api", " ".join(s["awaiting_access"]))
        self.assertIn("revoked", s["halt_reason"])
        self.assertFalse(any((self.f.run_dir(rid) / "implementer").glob("*")))  # no implementation ran
        self.grant(repositories=["sbx-api"], issues=["SBX-2"], reason="back on the story")
        a = self.drive(rid)
        self.assertEqual(a["kind"], "completed", a)
        self.assertNotIn("awaiting_access", state.load(self.f, rid))


    # --- the eight acceptance cases of the access model --------------------------------

    def test_1_team_defaults_and_individual_overrides_are_independent_per_developer(self):
        text = policy_text(dev_a={"repositories": '["sbx-api"]'}, dev_b={"repositories": "[]"})
        text = text.replace('name = "Developer A"\n', 'name = "Developer A"\nteam = "frontend"\n', 1)  # + personal sbx-api
        text = text.replace('name = "Developer B"\n', 'name = "Developer B"\nteam = "frontend"\n'
                            'exclude = ["sbx-lib"]\n', 1)                         # same team, own exclusion
        self.policy.write_text(text)
        a = self.evaluate(["sbx-lib", "sbx-api"])
        self.assertTrue(a["sbx-lib"]["allowed"] and a["sbx-api"]["allowed"])
        self.as_dev(DEV_B)                                    # same team, own exclusion, no personal addition
        b = self.evaluate(["sbx-lib", "sbx-api"])
        self.assertFalse(b["sbx-lib"]["allowed"])
        self.assertFalse(b["sbx-api"]["allowed"])

    def test_3_revoking_publish_access_stops_publishing_of_a_completed_run(self):
        self.policy_with('team = "frontend"\n')
        g = self.grant(repositories=["sbx-api"], issues=["SBX-2"])
        rid = self.new_run()
        self.drive(rid)
        d = next(x for x in state.load(self.f, rid)["decisions"] if x["kind"] == "plan_review")
        cloud.act_on_prompt(self.f, self.phrase(rid, "approve", d["id"]))
        self.assertEqual(self.drive(rid)["kind"], "completed")
        publish = self.phrase(rid, "publish")
        from factory_lib import access, approvals, ship
        with mock.patch.object(approvals, "PRESENCE", mock.Mock(verify=lambda summary, code: {"channel": "test"})):
            access.revoke(self.policy.parent, g["id"], by="devb", reason="story moved")
        with self.assertRaisesRegex(FactoryError, "revoked"):
            cloud.act_on_prompt(self.f, publish)
        self.assertEqual(state.load(self.f, rid)["status"], "COMPLETED")
        # an implement-only grant does not allow publishing either
        self.grant(repositories=["sbx-api"], issues=["SBX-2"], operations=["implement"])
        with self.assertRaisesRegex(FactoryError, "does not cover publish"):
            cloud.act_on_prompt(self.f, publish)
        self.grant(repositories=["sbx-api"], issues=["SBX-2"], operations=["publish"], reason="publish now")
        self.assertEqual(cloud.act_on_prompt(self.f, publish)["kind"], "published")

    def test_4_broad_administrator_access_does_not_bypass_repository_owner_ai_approval(self):
        self.policy_with('team = "all"\nadministrator = true\n')
        reg = self.f.sandbox_registry_path
        reg.write_text(reg.read_text().replace("approved = true", "approved = false"))
        rid = self.new_run()
        a = self.drive(rid)
        s = state.load(self.f, rid)
        self.assertEqual(a["kind"], "blocked")
        self.assertTrue(any(d["kind"] == "ai_policy" and d["status"] == "open" for d in s["decisions"]))
        self.assertFalse(any(r.get("worktree") for r in s["repositories"].values()))
        # the administrator flag itself grants no repository access
        self.policy_with('administrator = true\n')
        self.assertFalse(self.evaluate(["sbx-api"])["sbx-api"]["allowed"])

    def test_5_and_6_backend_only_selection_is_kept_and_never_touches_other_components(self):
        from factory_lib import handoff, workspace
        self.policy_with('team = "all"\n')
        lib_checkout = self.f.sandbox_root / "checkouts" / "sbx-lib"
        before = workspace.fingerprint(lib_checkout)
        rid = self.new_run()
        a = self.drive(rid, select=("sbx-api",))                # backend only; sbx-lib (shared) not selected
        s = state.load(self.f, rid)
        self.assertEqual(s["selection"]["repositories"], ["sbx-api"])
        self.assertEqual(s["selection"]["not_selected"], ["sbx-lib"])
        self.assertEqual(s["selection"]["by"]["kind"], "human")
        self.assertEqual(s["repository_order"], ["sbx-api"])
        self.assertEqual(list(s["repositories"]), ["sbx-api"])
        self.assertFalse((self.f.worktrees_root / rid / "sbx-lib").exists())
        with self.assertRaisesRegex(FactoryError, "cannot change"):        # no later widening
            state.set_repositories(self.f, rid, ["sbx-api", "sbx-lib"])
        d = next(x for x in s["decisions"] if x["kind"] == "plan_review")
        cloud.act_on_prompt(self.f, self.phrase(rid, "approve", d["id"]))
        a = engine.step(self.f, rid)                           # QA scenarios, then the implementer handoff
        while a["kind"] == "agent" and a["role"] != "implementer":
            from factory_lib import sandbox
            sandbox.simulate_agent(self.f, rid, a)
            a = engine.step(self.f, rid)
        self.assertEqual(a["role"], "implementer")
        self.assertIn(str(self.f.worktrees_root / rid / "sbx-api"), a["prompt"])
        self.assertNotIn("sbx-lib:", a["prompt"].split("Repositories:")[-1].split("\n\n")[0])
        self.assertEqual(workspace.fingerprint(lib_checkout), before)   # shared library checkout untouched
        # the dependency is surfaced: at the choice, and in the plan review the developer approves
        self.assertIn("sbx-api needs changes in sbx-lib, which is deferred", s["selection"]["warnings"][0])
        scope = d["details"]["scope"]
        self.assertEqual((scope["implement"], scope["deferred"], scope["works_without_deferred"]),
                         (["sbx-api"], ["sbx-lib"], False))
        self.assertEqual(scope["missing"][0]["repository"], "sbx-lib")

    def test_8_only_the_trusted_administrator_context_changes_access(self):
        from factory_lib import approvals
        self.policy_with('team = "frontend"\n')
        with mock.patch.dict(os.environ, {"CLAUDECODE": "1"}):       # the real presence check, under Claude
            with self.assertRaisesRegex(FactoryError, "human-only"):
                approvals.TerminalPresence().verify(["grant"], "deadbeef")
        env = {**os.environ, "FACTORY_MODE": "cloud", "FACTORY_POLICY_HOST_DIR": str(self.policy.parent)}
        r = subprocess.run([sys.executable, str(FACTORY / "scripts" / "factory.py"), "access", "grant", "--by", "devb",
                            "--developer", "deva", "--repos", "sbx-api", "--reason", "x"],
                           capture_output=True, text=True, env=env)
        self.assertNotEqual(r.returncode, 0)                   # never from inside a cloud session
        self.assertFalse((self.policy.parent / "grants.json").exists())
        with self.assertRaisesRegex(FactoryError, "not a factory administrator"):
            self.grant(by="deva", developer="deva", repositories=["sbx-api"])


class PlainChoiceTests(CloudRunTests):
    """Plain-language component choices and Jira-key phrases."""

    CANDS = [{"repository": "catalog-service", "area": "backend", "selectable": True},
             {"repository": "admin-panel", "area": "frontend", "selectable": True},
             {"repository": "customer-app", "area": "mobile", "selectable": False}]

    def test_replies_are_parsed_strictly(self):
        from factory_lib import choice
        p = lambda t: choice.parse(t, self.CANDS)                       # noqa: E731
        self.assertEqual(p("Backend + Frontend only"), ["catalog-service", "admin-panel"])
        self.assertEqual(p("backend only"), ["catalog-service"])
        self.assertEqual(p("2"), ["admin-panel"])
        self.assertEqual(p("1 and 2"), ["catalog-service", "admin-panel"])
        self.assertEqual(p("recommended"), ["catalog-service", "admin-panel"])
        self.assertEqual(p("HMP-12353: everything except frontend"), ["catalog-service"])
        self.assertEqual(p("FE"), ["admin-panel"])
        for chat in ("show me the backend plan", "is backend enough?", "what about mobile", "thanks", ""):
            self.assertIsNone(p(chat), chat)
        with self.assertRaisesRegex(FactoryError, "1 to 3"):
            p("4")
        with self.assertRaisesRegex(FactoryError, "no shared library component"):
            p("shared only")

    def test_a_plain_reply_cannot_confirm_a_protected_decision(self):
        rid = self.new_run()
        self.drive(rid)
        s = state.load(self.f, rid)
        d = next(x for x in s["decisions"] if x["kind"] == "plan_review")
        ident, entry = cloud.developer(self.f)
        self.f.approval_authority = cloud.PromptAuthority(self.f, "approve it", ident, entry, require_code=False)
        try:
            with self.assertRaisesRegex(FactoryError, "needs the typed confirmation code"):
                decisions.resolve(self.f, rid, d["id"], "approve")
        finally:
            self.f.__dict__.pop("approval_authority", None)
        self.assertFalse(state.load(self.f, rid)["gates"]["plan"]["approved"])
        # the protected confirmation is short (Jira key + code) and still digest-bound
        approve = self.phrase(rid, "approve", d["id"])
        self.assertRegex(approve, r"^approve SBX-1 [0-9a-f]{8}$")
        with self.assertRaisesRegex(FactoryError, "confirmation code"):
            cloud.act_on_prompt(self.f, approve[:-8] + "00000000")
        self.assertEqual(cloud.act_on_prompt(self.f, approve)["option"], "approve")
        sel = state.load(self.f, rid)["selection"]
        self.assertEqual(sel["evidence"]["kind"], "choice")                # recorded from the developer's prompt
        self.assertTrue(sel["evidence"]["prompt_sha256"])

    def test_a_new_submission_supersedes_a_waiting_run_of_the_same_story(self):
        from factory_lib import choice
        old = self.new_run()
        with self.assertRaisesRegex(FactoryError, "already being worked on"):   # still INIT: not superseded
            self.new_run()
        self.drive(old, select=None)                                          # waits for the choice
        new = self.new_run()
        s = state.load(self.f, old)
        self.assertEqual(s["status"], "FAILED")
        self.assertIn(f"superseded by a new submission ({new})", s["halt_reason"])
        self.assertEqual(choice.resolve_run(self.f, "SBX-1"), new)           # "Continue SBX-1" is unambiguous
        self.as_dev(DEV_B)
        with self.assertRaisesRegex(FactoryError, "no factory run"):          # another developer's runs are not theirs
            choice.resolve_run(self.f, "SBX-1")

    def test_agent_briefs_in_cloud_sessions_use_the_factory_command(self):
        rid = self.new_run()
        a = engine.step(self.f, rid)
        self.assertEqual((a["kind"], a["role"]), ("agent", "analyst"))
        self.assertIn("`factory registry list`", a["prompt"])
        self.assertNotIn("/scripts/factory.py", a["prompt"])

    def test_technical_questions_never_block_the_developer(self):
        rid = self.new_run()
        self.drive(rid, select=None)
        path = self.f.run_dir(rid) / "analyst" / "analysis.json"
        doc = json.loads(path.read_text())
        doc["questions"] = [{"id": "Q1", "question": "Does common need a new DTO?", "blocking": True,
                             "resolves": "backend"}]
        path.write_text(json.dumps(doc))
        errs = " ".join(engine.analysis_errors(self.f, state.load(self.f, rid)))
        self.assertIn("Q1 is a technical question", errs)
        doc["questions"] = []
        doc["technical_questions"] = ["Does common need a new DTO?"]
        doc["unconfirmed_repositories"] = [{"name": "sbx-lib", "reason": "maybe", "resolve_by": "plan"}]
        doc["repositories"] = [doc["repositories"][1]]
        doc["repositories"][0]["needs"] = []
        path.write_text(json.dumps(doc))
        self.assertEqual(engine.analysis_errors(self.f, state.load(self.f, rid)), [])

for _name in [n for n in dir(CloudRunTests) if n.startswith("test_")]:
    setattr(AccessTests, _name, None)

for _name in [n for n in dir(CloudRunTests) if n.startswith("test_")]:
    setattr(PlainChoiceTests, _name, None)


class AttachedPublishTests(CloudRunTests):
    """Repositories the session attached with add_repo (read access) are pushed
    only after the developer's `publish` phrase, once the session attached push
    access; `factory ship continue` finishes it and resumes per repository."""

    def completed_run(self):
        rid = self.new_run()
        self.drive(rid)
        d = next(x for x in state.load(self.f, rid)["decisions"] if x["kind"] == "plan_review")
        cloud.act_on_prompt(self.f, self.phrase(rid, "approve", d["id"]))
        self.assertEqual(self.drive(rid)["kind"], "completed")
        from factory_lib import events
        for name in ("sbx-lib", "sbx-api"):            # as engine._unattached records a native attach
            events.emit(self.f, rid, "workspace.attached", {"repository": name, "base_branch": "main"})
        return rid

    def remote_branch(self, rid, name):
        remote = self.f.sandbox_root / "remotes" / f"{name}.git"
        return g(["branch", "--list", state.load(self.f, rid)["branch"]], remote).strip()

    def test_publish_commits_then_asks_for_push_access_and_continue_publishes(self):
        from factory_lib import ship
        rid = self.completed_run()
        with self.assertRaisesRegex(FactoryError, "nothing to continue"):     # no authorization yet
            ship.continue_publish(self.f, rid)
        out = cloud.act_on_prompt(self.f, self.phrase(rid, "publish"))
        res = out["result"]
        self.assertEqual(res["status"], "needs_push_access")
        self.assertEqual(sorted(x["repo"] for x in res["push_access"]), ["sbx-api", "sbx-lib"])
        self.assertTrue(all(x["access"] == "push" for x in res["push_access"]))
        s = state.load(self.f, rid)
        self.assertEqual((s["status"], s["gates"]["ship"]["approved"]), ("COMPLETED", True))
        for name in ("sbx-lib", "sbx-api"):
            self.assertEqual(self.remote_branch(rid, name), "")             # nothing pushed before push access
        out = ship.continue_publish(self.f, rid)
        s = state.load(self.f, rid)
        self.assertEqual(s["status"], "SHIPPED")
        record = json.loads((self.f.run_dir(rid) / "ship" / "record.json").read_text())
        for name in ("sbx-lib", "sbx-api"):
            pushed = g(["rev-parse", f"refs/heads/{s['branch']}"], self.f.sandbox_root / "remotes" / f"{name}.git")
            self.assertEqual(pushed.strip(), record["repos"][name]["commit"])
        again = ship.continue_publish(self.f, rid)                             # shipped: the record, no action
        self.assertEqual((again["status"], again["record"]), ("already_published", record))

    def test_second_repository_fails_then_continue_resumes_without_repeating_the_first(self):
        from factory_lib import ship
        rid = self.completed_run()
        cloud.act_on_prompt(self.f, self.phrase(rid, "publish"))
        order = list(json.loads((self.f.run_dir(rid) / "ship" / "prepared.json").read_text())["repos"])
        first, second = order
        remote2 = self.f.sandbox_root / "remotes" / f"{second}.git"
        broken = remote2.with_name(remote2.name + ".away")
        remote2.rename(broken)                                   # the second push fails
        with self.assertRaises(FactoryError):
            ship.continue_publish(self.f, rid)
        progress = json.loads((self.f.run_dir(rid) / "ship" / "progress.json").read_text())
        self.assertTrue(progress[first].get("pushed"))
        self.assertIn("pr", progress[first])
        self.assertFalse(progress[second].get("pushed"))
        self.assertEqual(state.load(self.f, rid)["status"], "COMPLETED")
        first_commit = progress[first]["committed"]
        first_ref = g(["rev-parse", f"refs/heads/{state.load(self.f, rid)['branch']}"],
                      self.f.sandbox_root / "remotes" / f"{first}.git").strip()
        broken.rename(remote2)
        ship.continue_publish(self.f, rid)                       # retry: only the second is pushed now
        s = state.load(self.f, rid)
        self.assertEqual(s["status"], "SHIPPED")
        progress = json.loads((self.f.run_dir(rid) / "ship" / "progress.json").read_text())
        self.assertEqual(progress[first]["committed"], first_commit)
        self.assertEqual(g(["rev-parse", f"refs/heads/{s['branch']}"],
                           self.f.sandbox_root / "remotes" / f"{first}.git").strip(), first_ref)
        self.assertNotEqual(self.remote_branch(rid, second), "")

    def single_branch_checkouts(self):
        """Checkouts as the factory clones attached repositories (clone_attached:
        --single-branch), so a push never creates refs/remotes/origin/factory/<run>."""
        for name in ("sbx-lib", "sbx-api"):
            co = self.f.sandbox_root / "checkouts" / name
            g(["config", "--replace-all", "remote.origin.fetch", "+refs/heads/main:refs/remotes/origin/main"], co)

    def test_push_from_a_single_branch_checkout_is_verified_on_origin(self):
        # HMP-14253: pushed and PR opened, then "origin/<branch> does not point at the commit"
        from factory_lib import ship
        self.single_branch_checkouts()
        rid = self.completed_run()
        cloud.act_on_prompt(self.f, self.phrase(rid, "publish"))
        ship.continue_publish(self.f, rid)
        s = state.load(self.f, rid)
        self.assertEqual(s["status"], "SHIPPED")
        record = json.loads((self.f.run_dir(rid) / "ship" / "record.json").read_text())
        for name in ("sbx-lib", "sbx-api"):
            remote = self.f.sandbox_root / "remotes" / f"{name}.git"
            self.assertEqual(record["repos"][name]["commit"], g(["rev-parse", f"refs/heads/{s['branch']}"], remote).strip())

    def test_a_later_session_records_a_finished_push_without_new_approvals(self):
        # The same session continues in a new runner container: the worktree's git
        # metadata is gone, the push and PR are done; `continue` only records them.
        from factory_lib import ship
        rid = self.completed_run()
        cloud.act_on_prompt(self.f, self.phrase(rid, "publish"))
        with mock.patch.object(ship, "record", side_effect=FactoryError("push first")):
            with self.assertRaisesRegex(FactoryError, "push first"):
                ship.continue_publish(self.f, rid)            # the failure HMP-14253 hit
        progress = json.loads((self.f.run_dir(rid) / "ship" / "progress.json").read_text())
        self.assertTrue(all(v.get("pushed") for v in progress.values()))
        approvals_before = state.load(self.f, rid)["gates"]
        prepared = json.loads((self.f.run_dir(rid) / "ship" / "prepared.json").read_text())
        for p in prepared["repos"].values():                 # new container: gitdir gone
            (self.f.worktrees_root / p["worktree"] / ".git").write_text("gitdir: /nonexistent/worktrees/x\n")
        self.single_branch_checkouts()
        ship.continue_publish(self.f, rid)
        s = state.load(self.f, rid)
        self.assertEqual(s["status"], "SHIPPED")
        self.assertEqual(s["gates"], approvals_before)        # nothing approved again
        record = json.loads((self.f.run_dir(rid) / "ship" / "record.json").read_text())
        for name, step in progress.items():
            remote = self.f.sandbox_root / "remotes" / f"{name}.git"
            self.assertEqual(record["repos"][name]["commit"], step["committed"])
            self.assertEqual(step["committed"], g(["rev-parse", f"refs/heads/{s['branch']}"], remote).strip())
        self.assertEqual(json.loads((self.f.run_dir(rid) / "ship" / "progress.json").read_text()), progress)
        again = ship.continue_publish(self.f, rid)                 # idempotent: the record, nothing redone
        self.assertEqual((again["status"], again["record"]), ("already_published", record))

    def test_unreachable_origin_records_nothing_and_continue_retries(self):
        from factory_lib import ship
        self.single_branch_checkouts()
        rid = self.completed_run()
        cloud.act_on_prompt(self.f, self.phrase(rid, "publish"))
        with mock.patch.object(ship, "record", side_effect=FactoryError("push first")):
            with self.assertRaises(FactoryError):
                ship.continue_publish(self.f, rid)                 # pushed, not recorded
        progress = (self.f.run_dir(rid) / "ship" / "progress.json").read_text()
        remotes = [self.f.sandbox_root / "remotes" / f"{n}.git" for n in ("sbx-lib", "sbx-api")]
        for r in remotes:
            r.rename(r.with_name(r.name + ".away"))                # GitHub cannot be reached
        with self.assertRaisesRegex(FactoryError, "could not read origin/.*retry"):
            ship.continue_publish(self.f, rid)
        self.assertEqual(state.load(self.f, rid)["status"], "COMPLETED")
        self.assertFalse((self.f.run_dir(rid) / "ship" / "record.json").exists())
        self.assertEqual((self.f.run_dir(rid) / "ship" / "progress.json").read_text(), progress)
        for r in remotes:
            r.with_name(r.name + ".away").rename(r)
        ship.continue_publish(self.f, rid)                         # retry
        self.assertEqual(state.load(self.f, rid)["status"], "SHIPPED")

    def test_a_stale_local_tracking_ref_is_not_evidence(self):
        from factory_lib import ship
        rid = self.completed_run()                                 # full-refspec checkouts: push sets the ref
        cloud.act_on_prompt(self.f, self.phrase(rid, "publish"))
        with mock.patch.object(ship, "record", side_effect=FactoryError("push first")):
            with self.assertRaises(FactoryError):
                ship.continue_publish(self.f, rid)
        branch = state.load(self.f, rid)["branch"]
        base = json.loads((self.f.run_dir(rid) / "ship" / "prepared.json").read_text())["repos"]["sbx-api"]["base_sha"]
        g(["update-ref", f"refs/heads/{branch}", base], self.f.sandbox_root / "remotes" / "sbx-api.git")
        with self.assertRaisesRegex(FactoryError, "sbx-api: origin/.* does not point at the commit"):
            ship.continue_publish(self.f, rid)                     # local origin/<branch> still says pushed
        self.assertEqual(state.load(self.f, rid)["status"], "COMPLETED")

    def test_a_later_session_refuses_when_origin_has_a_different_commit(self):
        from factory_lib import ship
        rid = self.completed_run()
        cloud.act_on_prompt(self.f, self.phrase(rid, "publish"))
        with mock.patch.object(ship, "record", side_effect=FactoryError("push first")):
            with self.assertRaises(FactoryError):
                ship.continue_publish(self.f, rid)
        prepared = json.loads((self.f.run_dir(rid) / "ship" / "prepared.json").read_text())
        for p in prepared["repos"].values():
            (self.f.worktrees_root / p["worktree"] / ".git").write_text("gitdir: /nonexistent/worktrees/x\n")
        branch = state.load(self.f, rid)["branch"]
        remote = self.f.sandbox_root / "remotes" / "sbx-lib.git"
        g(["update-ref", f"refs/heads/{branch}", g(["rev-parse", "refs/heads/main"], remote).strip()], remote)
        with self.assertRaisesRegex(FactoryError, "does not point at the commit"):
            ship.continue_publish(self.f, rid)
        self.assertEqual(state.load(self.f, rid)["status"], "COMPLETED")

    def as_github(self):
        """Registry remotes as GitHub repositories (pushes still go to the local
        bare remotes); no gh binary, so nothing can reach the real GitHub."""
        from factory_lib import ship
        real = ship.normalize_remote
        fake = lambda r: (f"github.com/hello/{Path(str(r)).name.removesuffix('.git')}"
                          if "remotes" in str(r) else real(r))
        for p in (mock.patch.object(ship, "normalize_remote", fake), mock.patch("shutil.which", return_value=None)):
            p.start()
            self.addCleanup(p.stop)

    def open_pr_on_github(self, rid, name, number, commit=None):
        """What `gh api -X POST .../pulls` leaves on GitHub: refs/pull/<n>/head."""
        remote = self.f.sandbox_root / "remotes" / f"{name}.git"
        commit = commit or g(["rev-parse", f"refs/heads/{state.load(self.f, rid)['branch']}"], remote).strip()
        g(["update-ref", f"refs/pull/{number}/head", commit], remote)

    def test_draft_prs_are_reconciled_recorded_and_publish_is_idempotent(self):
        from factory_lib import ship
        self.as_github()
        rid = self.completed_run()
        publish = self.phrase(rid, "publish")
        cloud.act_on_prompt(self.f, publish)
        out = ship.continue_publish(self.f, rid)                 # pushed; the session opens the PRs
        self.assertEqual(out["status"], "open_draft_prs")
        self.assertEqual(sorted(out["open_draft_pr"]), ["sbx-api", "sbx-lib"])
        self.assertIn("gh api -X POST repos/hello/sbx-api/pulls --input", out["open_draft_pr"]["sbx-api"])
        self.assertEqual(state.load(self.f, rid)["status"], "COMPLETED")
        self.open_pr_on_github(rid, "sbx-lib", 3, commit=g(["rev-parse", "HEAD"],
                               self.f.sandbox_root / "remotes" / "sbx-lib.git").strip())   # unrelated older PR
        self.open_pr_on_github(rid, "sbx-lib", 7)
        out = ship.continue_publish(self.f, rid)                 # opened, result never recorded: found, not re-opened
        self.assertEqual(list(out["open_draft_pr"]), ["sbx-api"])
        progress = json.loads((self.f.run_dir(rid) / "ship" / "progress.json").read_text())
        self.assertEqual(progress["sbx-lib"]["pr"], "https://github.com/hello/sbx-lib/pull/7")
        self.open_pr_on_github(rid, "sbx-api", 9)
        ship.continue_publish(self.f, rid)
        s = state.load(self.f, rid)
        self.assertEqual(s["status"], "SHIPPED")
        record = json.loads((self.f.run_dir(rid) / "ship" / "record.json").read_text())
        for name, n in (("sbx-lib", 7), ("sbx-api", 9)):
            remote = self.f.sandbox_root / "remotes" / f"{name}.git"
            self.assertEqual(record["repos"][name]["pr"], f"https://github.com/hello/{name}/pull/{n}")
            self.assertEqual(record["repos"][name]["commit"],
                             g(["rev-parse", f"refs/heads/{s['branch']}"], remote).strip())
        before = (self.f.run_dir(rid) / "ship" / "progress.json").read_text()
        again = cloud.act_on_prompt(self.f, publish)["result"]  # the developer publishes again: nothing happens
        self.assertEqual((again["status"], again["record"]), ("already_published", record))
        self.assertEqual(ship.continue_publish(self.f, rid)["record"], record)
        self.assertEqual((self.f.run_dir(rid) / "ship" / "progress.json").read_text(), before)

    def test_continue_pushes_only_the_approved_commit(self):
        from factory_lib import ship
        rid = self.completed_run()
        cloud.act_on_prompt(self.f, self.phrase(rid, "publish"))
        name = next(iter(json.loads((self.f.run_dir(rid) / "ship" / "prepared.json").read_text())["repos"]))
        prepared = json.loads((self.f.run_dir(rid) / "ship" / "prepared.json").read_text())
        wt = self.f.worktrees_root / rid / name
        self.assertTrue(wt.is_dir(), prepared["repos"][name]["worktree"])
        g(["-c", "core.hooksPath=/dev/null", "commit", "-q", "--allow-empty", "-m", "unapproved"], wt)
        with self.assertRaisesRegex(FactoryError, "no longer the approved commit"):
            ship.continue_publish(self.f, rid)
        self.assertEqual(self.remote_branch(rid, name), "")


for _name in [n for n in dir(CloudRunTests) if n.startswith("test_")]:
    if _name not in AttachedPublishTests.__dict__:
        setattr(AttachedPublishTests, _name, None)


class RecreatedCheckoutTests(CloudRunTests):
    """HMP-14223: the session continued in a new container after the plan was
    approved. Its /workspace checkouts were created afresh (shallow), so the run
    worktrees on the state volume pointed at git metadata that no longer
    existed. The next step registers them with the new checkouts and the run
    continues: same run, plan approval, frozen scenarios and recorded bases."""

    def recreate_checkouts(self, names):
        for name in names:
            checkout = self.f.sandbox_root / "checkouts" / name
            shutil.rmtree(checkout)                                   # the old container is gone
            remote = self.f.sandbox_root / "remotes" / f"{name}.git"
            g(["clone", "-q", "--depth=1", f"file://{remote}", str(checkout)], self.f.sandbox_root)  # shallow
            g(["remote", "set-url", "origin", str(remote)], checkout)            # the registered remote

    def test_two_attached_repositories_survive_checkouts_recreated_after_plan_approval(self):
        rid = self.new_run()
        self.assertEqual(self.drive(rid)["kind"], "blocked")
        d = next(x for x in state.load(self.f, rid)["decisions"] if x["kind"] == "plan_review")
        cloud.act_on_prompt(self.f, self.phrase(rid, "approve", d["id"]))
        before = state.load(self.f, rid)
        names = list(before["repository_order"])
        self.assertEqual(sorted(names), ["sbx-api", "sbx-lib"])
        bases = {n: before["repositories"][n]["base_sha"] for n in names}
        worktrees = {n: self.f.worktrees_root / before["repositories"][n]["worktree"] for n in names}
        files = {n: sorted(p.relative_to(worktrees[n]).as_posix() for p in worktrees[n].rglob("*")
                           if ".git" not in p.parts) for n in names}

        self.recreate_checkouts(names)
        for n in names:            # exactly the HMP-14223 failure: "fatal: not a git repository"
            self.assertNotEqual(subprocess.run(["git", "status"], cwd=worktrees[n], capture_output=True).returncode, 0)
            self.assertEqual(sorted(p.relative_to(worktrees[n]).as_posix() for p in worktrees[n].rglob("*")
                                    if ".git" not in p.parts), files[n])            # files untouched so far

        self.assertEqual(self.drive(rid)["kind"], "completed")
        s = state.load(self.f, rid)
        self.assertEqual(s["run_id"], rid)
        self.assertEqual(s["gates"]["plan"], before["gates"]["plan"])               # the approval as given
        self.assertEqual({n: s["repositories"][n]["base_sha"] for n in names}, bases)
        frozen = (self.f.run_dir(rid) / "qa" / "scenarios.sha256").read_text().split()[0]
        import hashlib
        self.assertEqual(hashlib.sha256((self.f.run_dir(rid) / "qa" / "scenarios.md").read_bytes()).hexdigest(),
                         frozen)
        reattached = [e["data"] for e in map(json.loads, (self.f.run_dir(rid) / "events.jsonl").read_text().splitlines())
                      if e["type"] == "workspace.worktree_reattached"]
        self.assertEqual(sorted(e["repository"] for e in reattached), sorted(names))
        self.assertTrue(all(e["base_sha"] == bases[e["repository"]] for e in reattached))
        for n in names:
            self.assertEqual(g(["merge-base", "HEAD", bases[n]], worktrees[n]).strip(), bases[n])
            self.assertEqual(g(["symbolic-ref", "--short", "HEAD"], worktrees[n]).strip(), s["branch"])

    def test_working_worktrees_are_left_alone(self):
        rid = self.new_run()
        self.drive(rid)
        s = state.load(self.f, rid)
        self.assertTrue(all(s["repositories"][n].get("worktree") for n in s["repository_order"]))
        self.assertEqual(engine._detached_worktrees(self.f, s), [])


for _name in [n for n in dir(CloudRunTests) if n.startswith("test_")]:
    if _name not in RecreatedCheckoutTests.__dict__:
        setattr(RecreatedCheckoutTests, _name, None)


class PlainConfirmationTests(CloudRunTests):
    """Protected pipeline decisions confirmed with a plain reply ("yes",
    "publish") to the one confirmation Claude presented in this conversation:
    bound to the exact digest, the run owner and the conversation, consumed by
    the developer's next message whatever it says, refused when what is
    approved changed. No codes to type."""

    def setUp(self):
        super().setUp()
        self.session = "cse_01TESTSESSION"
        from factory_lib import common
        patcher = mock.patch.object(common, "cloud_session_key", lambda: self.session)
        patcher.start()
        self.addCleanup(patcher.stop)

    def plan_waiting(self):
        rid = self.new_run()
        self.assertEqual(self.drive(rid)["kind"], "blocked")
        return rid

    def test_yes_confirms_exactly_the_presented_plan(self):
        rid = self.plan_waiting()
        shown = cloud.make_offer(self.f, "SBX-2", "approve")
        self.assertIn("approve for SBX-1, SBX-2", shown["asking"])
        offer = cloud.take_offer(self.f)
        self.assertIsNone(cloud.take_offer(self.f))             # every prompt consumes it
        out = cloud.act_on_reply(self.f, "Yes, looks good", offer)
        self.assertEqual((out["kind"], out["option"]), ("decided", "approve"))
        s = state.load(self.f, rid)
        self.assertTrue(s["gates"]["plan"]["approved"])
        ev = s["gates"]["plan"]["presence"]
        self.assertEqual((ev["channel"], ev["sub"]), ("claude-session-prompt", DEV_A))
        self.assertEqual(ev["confirmed"], "reply to the presented confirmation")
        with self.assertRaises(FactoryError):                   # replaying the same confirmation does nothing
            cloud.act_on_reply(self.f, "yes", offer)

    def test_plain_reply_publishes_after_the_plan(self):
        rid = self.plan_waiting()
        cloud.make_offer(self.f, rid, "approve")
        cloud.act_on_reply(self.f, "approve", cloud.take_offer(self.f))
        with self.assertRaisesRegex(FactoryError, "nothing to publish"):
            cloud.make_offer(self.f, rid, "publish")
        self.assertEqual(self.drive(rid)["kind"], "completed")
        shown = cloud.make_offer(self.f, rid, "publish")
        self.assertIn("draft PRs", shown["asking"])
        out = cloud.act_on_reply(self.f, "Looks good, publish.", cloud.take_offer(self.f))
        self.assertEqual(out["kind"], "published")
        self.assertEqual(state.load(self.f, rid)["status"], "SHIPPED")

    def test_another_conversation_or_account_cannot_answer(self):
        rid = self.plan_waiting()
        cloud.make_offer(self.f, rid, "approve")
        self.session = "cse_01OTHERCHAT"
        self.assertIsNone(cloud.take_offer(self.f))             # another conversation sees no question
        self.session = "cse_01TESTSESSION"
        offer = cloud.take_offer(self.f)
        self.as_dev(DEV_B)
        with self.assertRaisesRegex(FactoryError, "another account"):
            cloud.act_on_reply(self.f, "yes", offer)
        self.as_dev(DEV_A)
        self.assertFalse(state.load(self.f, rid)["gates"]["plan"]["approved"])
        self.as_dev(DEV_B)
        with self.assertRaisesRegex(FactoryError, "belongs|developer who started|no factory run"):
            cloud.make_offer(self.f, rid, "approve")

    def test_changed_or_stale_confirmations_approve_nothing(self):
        rid = self.plan_waiting()
        cloud.make_offer(self.f, rid, "approve")
        offer = cloud.take_offer(self.f)
        plan = self.f.run_dir(rid) / "analyst" / "plan.md"
        original = plan.read_text()
        plan.write_text(original + "\nOne more change.\n")
        with self.assertRaisesRegex(FactoryError, "changed"):
            cloud.act_on_reply(self.f, "yes", offer)
        plan.write_text(original)
        offer["epoch"] -= cloud.OFFER_TTL_S + 1
        with self.assertRaisesRegex(FactoryError, "more than an hour"):
            cloud.act_on_reply(self.f, "yes", offer)
        self.assertFalse(state.load(self.f, rid)["gates"]["plan"]["approved"])

    def test_options_that_need_the_developers_words(self):
        rid = self.plan_waiting()
        with self.assertRaisesRegex(FactoryError, "own words"):
            cloud.make_offer(self.f, rid, "revise")
        cloud.make_offer(self.f, rid, "revise", text="keep the old endpoint")
        out = cloud.act_on_reply(self.f, "yes", cloud.take_offer(self.f))
        self.assertEqual(out["option"], "revise")
        with self.assertRaisesRegex(FactoryError, "no open decision"):
            cloud.make_offer(self.f, rid, "allow")

    def test_only_a_plain_yes_confirms(self):
        for text in ("yes", "Yes.", "approve", "approved", "go ahead", "Publish", "publish it", "update the PR",
                     "Looks good, publish.", "lgtm", "ok", "sure, do it", "Yes please", "ship it"):
            self.assertTrue(cloud.is_affirmative(text), text)
        for text in ("no", "not yet", "don't publish", "wait", "yes but change the title first", "publish?",
                     "can you show me the diff", "reject", "hold on", "stop", "", "yes " + "x" * 200,
                     "approve the other one instead", "let me review it later"):
            self.assertFalse(cloud.is_affirmative(text), text)


class ClickedConfirmationTests(PlainConfirmationTests):
    """Clicks on the AskUserQuestion the factory prepared (PostToolUse hook):
    recorded exactly like a plain reply, only for the presented question's
    confirming option, only from the tool result the UI fills in."""

    def hook(self, answers=None, tool_input_answers=None, **extra):
        import importlib.util
        from factory_lib import common
        spec = importlib.util.spec_from_file_location("cloud_prompt_under_test",
                                                      FACTORY / ".claude" / "hooks" / "cloud_prompt.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        payload = {"hook_event_name": "PostToolUse", "tool_name": "AskUserQuestion",
                   "tool_input": {"questions": [], **({"answers": tool_input_answers} if tool_input_answers else {})},
                   "tool_response": {"answers": answers} if answers is not None else "ok", **extra}
        out = io.StringIO()
        with mock.patch.object(common, "Factory", lambda: self.f), \
                mock.patch.object(cloud, "prompt_origin_problem", lambda p: None), redirect_stdout(out):
            mod.clicked(payload)
        text = out.getvalue().strip()
        return json.loads(text)["hookSpecificOutput"]["additionalContext"] if text else ""

    def test_clicking_the_confirming_option_records_the_presented_decision(self):
        rid = self.plan_waiting()
        shown = cloud.make_offer(self.f, rid, "approve")
        q = shown["ask_with"]["question"]
        self.assertEqual([o["label"] for o in shown["ask_with"]["options"]], ["Approve", "Request changes"])
        self.assertIn("recorded", self.hook({q: "Approve"}))
        s = state.load(self.f, rid)
        self.assertTrue(s["gates"]["plan"]["approved"])
        self.assertEqual(s["gates"]["plan"]["presence"]["channel"], "claude-session-question")
        self.assertIsNone(cloud.peek_offer(self.f))

    def test_other_options_unrelated_questions_agents_and_prefilled_input_approve_nothing(self):
        rid = self.plan_waiting()
        q = cloud.make_offer(self.f, rid, "approve")["ask_with"]["question"]
        self.assertEqual(self.hook({"Which colour?": "Approve"}), "")            # another question: untouched
        self.assertEqual(self.hook({q: "Approve"}, agent_id="a1"), "")          # a subagent's question
        self.assertEqual(self.hook(None, tool_input_answers={q: "Approve"}), "")  # only Claude's input
        self.assertIsNotNone(cloud.peek_offer(self.f))
        self.assertIn("nothing was approved", self.hook({q: "Request changes"}))
        self.assertIsNone(cloud.peek_offer(self.f))                               # the question is closed
        self.assertEqual(self.hook({q: "Approve"}), "")                           # a late click on a closed question
        self.assertFalse(state.load(self.f, rid)["gates"]["plan"]["approved"])

    def test_publish_is_clickable_too(self):
        rid = self.plan_waiting()
        cloud.make_offer(self.f, rid, "approve")
        cloud.act_on_reply(self.f, "yes", cloud.take_offer(self.f))
        self.assertEqual(self.drive(rid)["kind"], "completed")
        shown = cloud.make_offer(self.f, rid, "publish")
        self.assertEqual(shown["ask_with"]["options"][0]["label"], "Publish")
        self.assertIn("recorded", self.hook({shown["ask_with"]["question"]: "Publish"}))
        self.assertEqual(state.load(self.f, rid)["status"], "SHIPPED")

    def test_component_choice_by_click(self):
        rid = self.new_run()
        self.assertEqual(self.drive(rid, select=None)["kind"], "blocked")
        out = self.hook({"Which components should SBX-2, SBX-1 implement?": ["sbx-api", "sbx-lib"]})
        self.assertIn("component choice", out)
        d = next(x for x in state.load(self.f, rid)["decisions"] if x["kind"] == "repository_selection")
        self.assertEqual(d["status"], "resolved")
        self.assertEqual(sorted(state.load(self.f, rid)["selected_repositories"]), ["sbx-api", "sbx-lib"])
