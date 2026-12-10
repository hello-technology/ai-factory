"""Synthetic git world for script tests: bare 'remote' repositories, developer
checkouts with uncommitted work and stashes, and a fixture factory root.

Nothing here touches real repositories, global git configuration or the network.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

CODE_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(CODE_ROOT / "scripts"))

from factory_lib import state, workspace  # noqa: E402
from factory_lib.common import Factory  # noqa: E402

FAKE_TOKEN = "ghp_" + "F4KE" * 9
CHECK_SH = f"""#!/bin/sh
echo "building token={FAKE_TOKEN}"
if [ -f FAIL ]; then echo "simulated test failure"; exit 1; fi
echo "all checks passed"
"""
_ENV_KEYS = ("GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL",
             "GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM", "FACTORY_ROOT")


def g(args, cwd, check=True) -> str:
    p = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if check and p.returncode != 0:
        raise RuntimeError(f"git {args} failed in {cwd}: {p.stderr}")
    return p.stdout.strip()


class World:
    def __init__(self):
        self.tmp = Path(os.path.realpath(tempfile.mkdtemp(prefix="factory-scripts-test-")))
        self._saved = {k: os.environ.get(k) for k in _ENV_KEYS}
        gitconfig = self.tmp / "gitconfig"
        gitconfig.write_text("[init]\n\tdefaultBranch = main\n[advice]\n\tdetachedHead = false\n")
        os.environ.update({"GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
                           "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
                           "GIT_CONFIG_GLOBAL": str(gitconfig), "GIT_CONFIG_NOSYSTEM": "1"})
        os.environ.pop("FACTORY_ROOT", None)
        self.remotes, self.repos = self.tmp / "remotes", self.tmp / "repos"
        self.seeds, self.worktrees = self.tmp / "seeds", self.tmp / "worktrees"
        self.root = self.tmp / "factory"
        for d in (self.remotes, self.repos, self.seeds):
            d.mkdir()

        self.make_remote("common", {"main": {"README.md": "common\n"}})
        self.make_remote("svc", {"main": {"README.md": "svc main\n"},
                                 "development": {"README.md": "svc development\n", "src/App.java": "class App {}\n"}})
        self.make_remote("unapproved", {"main": {"README.md": "x\n"}})
        self.make_remote("other", {"main": {"README.md": "other\n"}})

        # Developer checkouts with work in progress that must never be touched.
        self.clone("common", "common-dev")
        common = self.repos / "common-dev"
        (common / "README.md").write_text("stashed edit\n")
        g(["stash", "push", "-m", "developer stash"], common)
        (common / "README.md").write_text("uncommitted developer edit\n")
        (common / "notes.txt").write_text("untracked developer file\n")

        self.clone("svc", "svc-dev")
        svc = self.repos / "svc-dev"
        g(["checkout", "-q", "-b", "feature/local"], svc)
        (svc / "README.md").write_text("developer change on a feature branch\n")
        hooks = svc / ".git" / "hooks"
        (hooks / "post-checkout").write_text(f"#!/bin/sh\ntouch {self.tmp}/HOOK_RAN\n")
        (hooks / "post-checkout").chmod(0o755)

        self.clone("unapproved", "unapproved-dev")
        self.clone("common", "mismatch-dev")  # origin is common.git, registry says other.git
        self.write_factory()

    # -------------------------------------------------------------- builders

    def make_remote(self, name: str, branches: dict) -> None:
        bare = self.remotes / f"{name}.git"
        g(["init", "-q", "--bare", str(bare)], self.tmp)
        seed = self.seeds / name
        g(["clone", "-q", str(bare), str(seed)], self.tmp)
        first = True
        for branch, files in branches.items():
            if first:
                g(["checkout", "-q", "-b", branch], seed)
            else:
                g(["checkout", "-q", "-b", branch], seed)
            for rel, content in {**files, "check.sh": CHECK_SH}.items():
                p = seed / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content)
            (seed / "check.sh").chmod(0o755)
            g(["add", "-A"], seed)
            g(["commit", "-q", "-m", f"{name} {branch}"], seed)
            g(["push", "-q", "origin", branch], seed)
            first = False
        g(["--git-dir", str(bare), "symbolic-ref", "HEAD", f"refs/heads/{next(iter(branches))}"], self.tmp)

    def clone(self, remote: str, local: str) -> None:
        g(["clone", "-q", str(self.remotes / f"{remote}.git"), str(self.repos / local)], self.tmp)

    def push_commit(self, remote: str, branch: str, rel: str, content: str) -> str:
        seed = self.seeds / remote
        g(["checkout", "-q", branch], seed)
        (seed / rel).write_text(content)
        g(["add", "-A"], seed)
        g(["commit", "-q", "-m", f"update {rel}"], seed)
        g(["push", "-q", "origin", branch], seed)
        return g(["rev-parse", "HEAD"], seed)

    def remote_sha(self, remote: str, branch: str) -> str:
        return g(["--git-dir", str(self.remotes / f"{remote}.git"), "rev-parse", f"refs/heads/{branch}"], self.tmp)

    def write_factory(self, registry_extra: str = "") -> None:
        (self.root / "config").mkdir(parents=True, exist_ok=True)
        (self.root / "registry").mkdir(parents=True, exist_ok=True)
        (self.root / "runs").mkdir(parents=True, exist_ok=True)
        (self.root / "config" / "factory.toml").write_text(
            f'[workspace]\nrepos_root = "{self.repos}"\nworktrees_root = "{self.worktrees}"\n'
            "[workflow]\nmax_fix_iterations = 2\n"
            "[executor]\nrequire_guard = false  # fixture factories have no Claude Code settings\n")

        def repo(name, remote, path, base, deps="[]", approved="true", area="backend"):
            return (f'[[repository]]\nname = "{name}"\nremote = "{self.remotes / remote}.git"\npath = "{path}"\n'
                    f'base_branch = "{base}"\nstack = "spring-gradle"\narea = "{area}"\ndepends_on = {deps}\n'
                    f'checks = [{{ name = "check", argv = ["./check.sh"], timeout_s = 60 }}]\n'
                    f"[repository.ai_policy]\napproved = {approved}\n\n")

        (self.root / "registry" / "repositories.toml").write_text(
            "schema_version = 1\n\n"
            + repo("common", "common", "common-dev", "main", area="shared")
            + repo("svc", "svc", "svc-dev", "development", deps='["common"]')
            + repo("unapproved", "unapproved", "unapproved-dev", "main", approved="false")
            + repo("mismatch", "other", "mismatch-dev", "main")
            + repo("missing", "other", "missing-dev", "main")
            + registry_extra)

    def factory(self) -> Factory:
        return Factory(self.root)

    def dev_state(self, name: str) -> dict:
        """Everything a developer would notice about their checkout."""
        d = self.repos / name
        files = {p.name: p.read_text() for p in d.iterdir() if p.is_file()}
        return {"head": g(["rev-parse", "HEAD"], d), "branch": g(["symbolic-ref", "-q", "HEAD"], d),
                "status": g(["status", "--porcelain", "--untracked-files=all"], d),
                "stash": g(["stash", "list"], d), "files": files,
                "branches": g(["for-each-ref", "--format=%(refname)", "refs/remotes", "refs/tags"], d)}

    def close(self) -> None:
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(self.tmp, ignore_errors=True)

    # -------------------------------------------------------------- run helpers

    def selected_run(self, repos=("common", "svc"), stories=("HA-1",), approve=True):
        f = self.factory()
        rid = state.new_run(f, list(stories), "backend")["run_id"]
        for to in ("ANALYSIS", "REPO_SELECTION"):
            state.advance(f, rid, to)
        state.set_repositories(f, rid, list(repos))
        if approve:
            state.approve(f, rid, "repo_selection", "tester")
        return f, rid

    def run_with_worktrees(self, repos=("common", "svc")):
        f, rid = self.selected_run(repos)
        state.advance(f, rid, "WORKSPACE")
        workspace.fetch(f, rid)
        workspace.create(f, rid)
        state.advance(f, rid, "PLANNING")
        return f, rid

    def run_verifying(self, repos=("common", "svc")):
        f, rid = self.run_with_worktrees(repos)
        self.write_plan(f, rid)
        state.advance(f, rid, "PLAN_APPROVAL")
        state.approve(f, rid, "plan", "tester")
        state.advance(f, rid, "QA_SCENARIOS")
        (f.run_dir(rid) / "qa" / "scenarios.md").write_text("# Scenarios\n- AC1: given/when/then\n")
        state.freeze_scenarios(f, rid)
        state.advance(f, rid, "IMPLEMENTING")
        state.advance(f, rid, "VERIFYING")
        return f, rid

    def worktree(self, f: Factory, rid: str, repo: str) -> Path:
        return workspace.wt_path(f, state.load(f, rid)["repositories"][repo]["worktree"])

    @staticmethod
    def write_plan(f: Factory, rid: str) -> None:
        (f.run_dir(rid) / "analyst" / "requirements.md").write_text("# Requirements\n- **HA-1-AC1**: works\n")
        (f.run_dir(rid) / "analyst" / "plan.md").write_text("# Plan\ncommon, svc\n")
