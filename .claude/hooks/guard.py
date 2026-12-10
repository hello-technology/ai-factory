#!/usr/bin/env python3
"""AI Software Factory PreToolUse guard.

Checks tool inputs before Claude Code runs them and returns a hook decision:
  deny  - the call is blocked, with the reason shown to the model;
  ask   - the developer must approve the call;
  (none) - the normal permission flow applies.
The guard never returns "allow", so it can only tighten permissions.

Fails closed: any internal error exits with code 2, which blocks the call.

File tools (Read, Edit, Write, Grep, Glob) are checked exactly: they run in
the Claude Code process, outside the OS sandbox. Bash is open by default and
only boundary-crossing operations are denied (best effort); agents' Bash runs
inside the OS sandbox, which is the real boundary.
"""
from __future__ import annotations

import fnmatch
import glob as globmod
import json
import os
import re
import shlex
import sys
import time

HOOK_DIR = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HOOK_DIR)

import policy as P  # noqa: E402

ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
PUNCT = set(";&|()<>")
PROFILE_RE = re.compile(r"spring[._]profiles[._]active\s*[=:]?\s*['\"]?([a-z0-9_,-]*)")


class Decision(Exception):
    def __init__(self, kind: str, reason: str, meta=None):
        super().__init__(reason)
        self.kind = kind
        self.reason = reason
        self.meta = meta or {}


class GuardError(Exception):
    """Internal error; the guard fails closed."""


def deny(reason: str, **meta):
    """Refuse silently (no prompt). meta: category, decision_required, repository, path."""
    raise Decision("deny", reason, meta)


def within(path: str, root: str) -> bool:
    root = root.rstrip(os.sep) or os.sep
    return path == root or path.startswith(root + os.sep)


def is_punct(tok: str) -> bool:
    return bool(tok) and all(c in PUNCT for c in tok)


# --------------------------------------------------------------------------
# Context: factory root, active run, role, path policy
# --------------------------------------------------------------------------

class Ctx:
    def __init__(self, payload: dict):
        root = os.environ.get("FACTORY_GUARD_ROOT") or os.path.dirname(os.path.dirname(HOOK_DIR))
        self.root = os.path.realpath(root)
        home = os.environ.get("HOME", "")
        if not os.path.isabs(home):
            raise GuardError("HOME must be an absolute path")
        self.home = os.path.normpath(home)
        self.homes = sorted({self.home.lower(), os.path.realpath(self.home).lower()})
        ws = self._workspace_config()
        self.worktrees_root = os.path.realpath(
            self._expand_config_path(ws.get("worktrees_root", P.DEFAULT_WORKTREES_ROOT)))
        # Run state: <factory>/runs, or the cloud profile's state volume (runs_dir).
        self.runs_root = os.path.realpath(self._expand_config_path(ws["runs_dir"])) if ws.get("runs_dir") \
            else os.path.join(self.root, "runs")
        # Cloud sessions: the session's own checkouts (the runner clones attached repositories there).
        self.repos_root = os.path.realpath(self._expand_config_path(ws["repos_root"])) \
            if cloud_mode() and ws.get("repos_root") else None
        # ... and the conversation's own folder on the state volume ($FACTORY_WORK), kept across release.
        key = _session_key()
        self.session_work = os.path.join(os.path.dirname(self.runs_root), "work", key) \
            if cloud_mode() and key and ws.get("runs_dir") else None
        self.run_id = self._run_context()
        cwd = payload.get("cwd") or os.getcwd()
        if not isinstance(cwd, str) or not os.path.isabs(cwd):
            raise GuardError("hook payload cwd must be an absolute path")
        self.cwd = os.path.normpath(cwd)
        self.role = self._role(payload)
        self.asks: list[str] = []
        self.prompts: list[str] = []   # cloud: actions the developer allows with the native prompt
        self.simple = False  # set by check_command: one plain command, no chaining or redirection

    # -- configuration --------------------------------------------------

    def _workspace_config(self) -> dict:
        path = os.path.join(self.root, "config", "factory.toml")
        if not os.path.exists(path):
            return {}
        import tomllib
        try:
            with open(path, "rb") as fh:
                data = tomllib.load(fh)
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise GuardError(f"cannot read config/factory.toml: {exc}")
        ws = data.get("workspace", {})
        if not isinstance(ws, dict):
            raise GuardError("config/factory.toml [workspace] must be a table")
        if os.environ.get("FACTORY_MODE") == "cloud":
            # Self-hosted cloud session: the version-controlled cloud profile
            # (the same overlay the controller uses) relocates the workspace.
            cloud = os.path.join(self.root, "config", "factory.cloud.toml")
            try:
                with open(cloud, "rb") as fh:
                    over = tomllib.load(fh).get("workspace", {})
            except (OSError, tomllib.TOMLDecodeError) as exc:
                raise GuardError(f"cannot read config/factory.cloud.toml: {exc}")
            if not isinstance(over, dict):
                raise GuardError("config/factory.cloud.toml [workspace] must be a table")
            ws = {**ws, **over}
        return ws

    def _expand_config_path(self, value) -> str:
        if not isinstance(value, str) or not value:
            raise GuardError("worktrees_root must be a non-empty string")
        if value == "~" or value.startswith("~/"):
            value = self.home + value[1:]
        if not os.path.isabs(value):
            raise GuardError("worktrees_root must be absolute or start with ~/")
        return value

    def _run_context(self):
        """The run this process works for. Agent processes (and the controller)
        carry FACTORY_RUN_ID, set by the controller that started them, so a
        developer switching the default run never moves a running agent into
        another run's scope. Attended sessions use the default run (.active;
        in a cloud session the conversation's own .active.d/<session>)."""
        value = os.environ.get("FACTORY_RUN_ID", "").strip()
        if value:
            if not RUN_ID_RE.match(value) or ".." in value:
                raise GuardError("FACTORY_RUN_ID is not a valid run id")
            if not os.path.isfile(os.path.join(self.runs_root, value, "state.json")):
                raise GuardError(f"FACTORY_RUN_ID names an unknown run: {value}")
            return value
        return self._active_run()

    def _active_run(self):
        key = _session_key()
        path = os.path.join(self.runs_root, ".active.d", key) if key else os.path.join(self.runs_root, ".active")
        if not os.path.exists(path):
            return None
        with open(path, encoding="utf-8") as fh:
            run_id = fh.read().strip()
        if not run_id:
            return None
        if not RUN_ID_RE.match(run_id) or ".." in run_id:
            raise GuardError("runs/.active does not contain a valid run id")
        return run_id

    def _role(self, payload: dict):
        """Role from the hook payload, or from FACTORY_AGENT_ROLE, which the
        factory's programmatic executor sets on every agent process (hooks
        inherit it). If both are present and disagree, the call is treated as
        an unknown, read-only agent."""
        payload_role = self._payload_role(payload)
        env_role = os.environ.get(P.AGENT_ENV, "").strip().lower()
        if not env_role:
            return payload_role
        if env_role not in P.FACTORY_ROLES:
            return "other"
        if payload_role is not None and payload_role != env_role:
            return "other"
        return env_role

    def _payload_role(self, payload: dict):
        name = ""
        for key in P.AGENT_FIELDS:
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                name = value.strip().lower()
                break
        if not name:
            return "other" if payload.get(P.AGENT_ID_FIELD) else None
        name = name.rsplit(":", 1)[-1]  # plugin-namespaced agent names
        if name.startswith("factory-") and name[len("factory-"):] in P.FACTORY_ROLES:
            return name[len("factory-"):]
        return "other"

    def active_worktree_root(self):
        if not self.run_id:
            return None
        return os.path.join(self.worktrees_root, self.run_id)

    def active_run_dir(self):
        if not self.run_id:
            return None
        return os.path.join(self.runs_root, self.run_id)

    def cloud_main(self) -> bool:
        """The developer's own cloud conversation (not a factory agent)."""
        return cloud_mode() and self.role is None

    def work_roots(self) -> list:
        return [r for r in (self.repos_root, self.session_work) if r]

    def in_checkouts(self, path: str) -> bool:
        real = os.path.realpath(path)
        return any(within(real, r) and real != r for r in self.work_roots())

    def free_root(self, real: str):
        """Where the cloud main session writes freely: the session's checkouts and /tmp."""
        if not self.cloud_main():
            return None
        roots = self.work_roots()
        roots += sorted({os.path.realpath(p) for p in ("/tmp", os.environ.get("TMPDIR") or "/tmp")})
        return next((r for r in roots if within(real, r) and real != r), None)

    def registry(self) -> list:
        if getattr(self, "_registry", None) is None:
            try:
                import tomllib
                with open(os.path.join(self.root, "registry", "repositories.toml"), "rb") as fh:
                    self._registry = [r for r in tomllib.load(fh).get("repository", []) if isinstance(r, dict)]
            except (OSError, ValueError):
                self._registry = []
        return self._registry

    # -- paths --------------------------------------------------------------

    def expand_home(self, word: str) -> str:
        for prefix in ("${HOME}", "$HOME"):
            if word == prefix or word.startswith(prefix + "/"):
                return self.home + word[len(prefix):]
        work = getattr(self, "session_work", None)
        for prefix in ("${FACTORY_WORK}", "$FACTORY_WORK"):
            if work and (word == prefix or word.startswith(prefix + "/")):
                return work + word[len(prefix):]
        if word == "~" or word.startswith("~/"):
            return self.home + word[1:]
        return word

    def home_credential(self, path: str):
        lp = path.lower()
        for home in self.homes:
            if within(lp, home) and lp != home:
                rel = lp[len(home):].lstrip("/")
                for hp in P.HOME_SECRET_PATHS:
                    if rel == hp or rel.startswith(hp + "/"):
                        return f"protected credential location ~/{hp}"
        return None

    def resolve(self, word: str, base: str):
        word = self.expand_home(word)
        path = word if os.path.isabs(word) else os.path.join(base, word)
        return os.path.normpath(path), os.path.realpath(path)

    def protected_reason(self, path: str):
        lp = path.lower()
        parts = [c for c in lp.split("/") if c]
        if not parts:
            return None
        base = parts[-1]
        why = self.home_credential(path)
        if why:
            return why
        for comp in parts:
            if comp in P.SECRET_DIR_NAMES:
                return f"protected directory '{comp}'"
        if "env" in parts[:-1] and not any(x in lp for x in P.ENV_DIR_EXCEPTIONS):
            return "protected env/ directory"
        if len(parts) >= 2 and parts[-2] == ".git" and base in ("config", "credentials"):
            return "git configuration can contain credentials"
        if not any(fnmatch.fnmatchcase(base, pat) for pat in P.SECRET_BASENAME_EXCEPTIONS):
            for pat in P.SECRET_BASENAMES:
                if fnmatch.fnmatchcase(base, pat):
                    return f"secret file pattern '{pat}'"
        return None

    def repo_paths(self) -> dict:
        """Per-repository ai_policy.secret_paths / protected_paths from the registry
        (e.g. the devops repository's secret manifests)."""
        if getattr(self, "_repo_paths", None) is None:
            self._repo_paths = {}
            try:
                import tomllib
                with open(os.path.join(self.root, "registry", "repositories.toml"), "rb") as fh:
                    for r in tomllib.load(fh).get("repository", []):
                        pol = r.get("ai_policy") or {}
                        self._repo_paths[r.get("name")] = {
                            "secret": [p.strip("/").lower() + "/" for p in pol.get("secret_paths", [])],
                            "protected": [p.strip("/").lower() + "/" for p in pol.get("protected_paths", [])]}
            except (OSError, ValueError):
                pass
        return self._repo_paths

    def repo_path_rule(self, real: str):
        """(repository, repo-relative path, 'secret'|'protected'|None) for a path in the run's worktrees."""
        wt = self.active_worktree_root()
        if not wt or not within(real, os.path.realpath(wt)) or real == os.path.realpath(wt):
            return None, None, None
        rel = os.path.relpath(real, os.path.realpath(wt))
        repo, _, repo_rel = rel.partition("/")
        rules = self.repo_paths().get(repo) or {}
        probe = repo_rel.lower().strip("/") + "/"
        for kind in ("secret", "protected"):
            for pre in rules.get(kind, []):
                if probe.startswith(pre) or pre.startswith(probe):
                    return repo, repo_rel, kind
        return repo, repo_rel, None

    def secret_reason(self, real: str):
        """Why a path is (or contains) a registry secret path of a repository in the run."""
        repo, repo_rel, kind = self.repo_path_rule(real)
        if kind == "secret":
            return f"{repo}:{repo_rel or '.'} is or contains credential material (registry ai_policy.secret_paths)"
        wt = self.active_worktree_root()
        if wt and os.path.isdir(real):
            wt_real = os.path.realpath(wt)
            whole = within(wt_real, real)                          # the worktree root or above
            for name, rules in self.repo_paths().items():
                if rules.get("secret") and os.path.isdir(os.path.join(wt_real, name)) and (
                        whole or real == os.path.join(wt_real, name)):
                    return f"{name} contains credential material (registry ai_policy.secret_paths)"
        return None

    def check_read(self, word: str, base: str, label: str, allow_build_files: bool = False):
        norm, real = self.resolve(word, base)
        for path in (norm, real):
            repo, repo_rel, kind = self.repo_path_rule(os.path.realpath(path))
            if kind == "secret":
                deny(f"{label} `{word}` is blocked: {repo}:{repo_rel or '.'} holds credential material "
                     "(registry ai_policy.secret_paths); agents never read it", category="secret")
        for path in (norm, real):
            why = self.protected_reason(path)
            if why and allow_build_files and why.startswith("build file") \
                    and os.path.basename(path).lower() in P.CREDENTIAL_BUILD_FILES:
                continue
            if why:
                deny(f"{label} `{word}` is blocked: {why}")
        for path in (norm, real):
            why = self.isolation_reason(path)
            if why:
                deny(f"{label} `{word}` is blocked: {why}")
        return norm, real

    def isolation_reason(self, path: str):
        hidden = P.ISOLATED_ROLE_HIDDEN.get(self.role or "")
        run_dir = self.active_run_dir()
        if not hidden or not run_dir:
            return None
        run_real = os.path.realpath(run_dir)
        if not within(path, run_real) or path == run_real:
            return None
        rel = os.path.relpath(path, run_real).lower()
        if any(fnmatch.fnmatchcase(rel, pat) for pat in hidden):
            return f"the {self.role} agent works independently and may not read {rel}"
        return None

    def check_search_root(self, real: str, label: str):
        """QA and the reviewer may not search across the run folder (it holds hidden files).
        Nobody searches a tree that contains a repository's secret paths."""
        wt = self.active_worktree_root()
        if wt and within(os.path.realpath(wt), real):      # the search covers whole worktrees
            secret_repos = [n for n, r in self.repo_paths().items() if r.get("secret")
                            and os.path.isdir(os.path.join(wt, n))]
            if secret_repos:
                deny(f"{label}: {', '.join(secret_repos)} contain credential material (registry "
                     "ai_policy.secret_paths); search specific folders instead", category="secret")
        repo, repo_rel, kind = self.repo_path_rule(real)
        if kind == "secret" or (repo and not repo_rel and (self.repo_paths().get(repo) or {}).get("secret")):
            deny(f"{label}: {repo} contains credential material (registry ai_policy.secret_paths); search "
                 "specific folders outside it", category="secret")
        run_dir = self.active_run_dir()
        if self.role in P.ISOLATED_ROLE_HIDDEN and run_dir and within(os.path.realpath(run_dir), real):
            deny(f"{label}: the {self.role} agent may not search the run folder; read the files named in its brief")

    def check_write(self, word: str, base: str, label: str):
        norm, real = self.resolve(word, base)
        if norm in P.HARMLESS_SINKS or real in P.HARMLESS_SINKS:
            return
        why = self.protected_reason(norm) or self.protected_reason(real)
        ask = None
        # Gradle build files are ordinary files; in a run they need a decision to change.
        governed = os.path.basename(real).lower() in P.CREDENTIAL_BUILD_FILES
        if why:
            deny(f"{label} `{word}` is blocked: {why}", category="secret")
        root = self.free_root(real)
        if root:
            parts = os.path.relpath(real, root).lower().split("/")
            if ".git" in parts:
                deny("writing inside .git is not allowed; use git commands")
            if ".claude" in parts or parts[-1] in P.REPO_AGENT_CONFIG:
                self.prompts.append(f"{label} `{word}` changes the repository's AI instructions")
            return
        section, rel = self._section(real, word, label)
        parts = rel.lower().split("/")
        base_l = parts[-1]
        if section == "worktree":
            if self.role in ("reviewer", "analyst", "other"):
                deny(f"the {self.role} agent is read-only for application code")
            if len(parts) == 1:
                deny("repository worktree roots are managed by factory scripts")
            if ".git" in parts:
                deny("writing inside .git is not allowed")
            if ".claude" in parts or base_l in P.REPO_AGENT_CONFIG:
                deny("repository agent configuration (CLAUDE.md, .claude/) cannot be modified by the factory")
            acceptance = self._is_acceptance_test(parts)
            if self.role == "qa" and not acceptance:
                deny("QA may only write acceptance tests (an 'acceptance' directory inside a test tree, "
                     "or *AcceptanceTest* / *.acceptance.* names)")
            if self.role == "implementer" and acceptance:
                deny("acceptance tests are owned by QA; address the QA finding instead")
            joined = "/".join(parts)
            _r, _rr, kind = self.repo_path_rule(real)
            if kind == "secret":
                deny(f"{rel} is in a secret path of {_r} (registry ai_policy.secret_paths): the factory never "
                     "reads or writes credential material", category="secret")
            governed = governed or kind == "protected"
            if (governed or any(c in P.GOVERNED_DIRS for c in parts) or base_l in P.GOVERNED_BASENAMES
                    or any(f in joined + "/" for f in P.GOVERNED_PATH_FRAGMENTS)):
                repo, repo_rel = rel.split("/", 1)
                if f"{repo}:{repo_rel}".lower() not in self.granted_governed():
                    deny(f"{repo}:{repo_rel} is a governed file (CI, git hooks, migrations, Gradle wrapper or a "
                         "credential-bearing build file); changing it needs a "
                         "human decision. Do not work around this: describe the needed change in your report "
                         "and the run will stop for a decision.",
                         category="governed_change", decision_required=True, repository=repo, path=repo_rel)
        elif section == "run":
            if rel == "state.json":
                deny("run state is written only by factory scripts")
            if cloud_mode() and self.role is None:
                deny("in a cloud session run files are written only by factory commands and factory agents")
            if cloud_mode() and parts[0] in ("ship", "decisions", "approvals", "policy"):
                deny("publishing and decision records are written only by factory commands")
            if base_l.endswith(".sha256"):
                deny("freeze markers are written only by factory scripts")
            if base_l == "scenarios.md" and os.path.exists(os.path.join(os.path.dirname(real), "scenarios.sha256")):
                deny("QA acceptance scenarios are frozen for this run")
            if self.role == "other":
                deny("only factory agents may write run artifacts")
            if self.role and parts[0] != self.role:
                deny(f"the {self.role} agent may only write under runs/{self.run_id}/{self.role}/")
        elif section == "factory":
            if self.role is not None:
                deny("subagents may not modify the factory itself")
            if rel.lower() == "runs/.active":
                deny("runs/.active is managed by factory scripts")
            if parts[0] == ".git":
                deny("writing inside .git is not allowed")
            if parts[0] in P.FACTORY_GOVERNED_DIRS or rel.lower() == "claude.md":
                # Only reachable from an attended developer session with no run
                # active (factory maintenance); never during factory execution.
                ask = "factory governance or controller code"
        if ask:
            self.asks.append(f"{label} `{word}` ({ask}) requires approval")

    def granted_governed(self) -> set:
        """Governed files a human allowed for this run (state.policy_grants)."""
        run_dir = self.active_run_dir()
        if not run_dir:
            return set()
        try:
            with open(os.path.join(run_dir, "state.json"), encoding="utf-8") as fh:
                grants = json.load(fh).get("policy_grants", [])
        except (OSError, ValueError):
            return set()
        return {f"{p.get('repository')}:{p.get('path')}".lower() for g in grants
                if g.get("kind") == "governed_change" for p in g.get("paths", [])}

    def _section(self, real: str, word: str, label: str):
        wt = self.active_worktree_root()
        if wt:
            run_dir = self.active_run_dir()
            if within(real, wt):
                if real == wt:
                    deny("the run's worktree directory itself cannot be modified")
                return "worktree", os.path.relpath(real, wt)
            if within(real, run_dir):
                if real == run_dir:
                    deny("the run directory itself cannot be modified")
                return "run", os.path.relpath(real, run_dir)
            deny(f"{label} `{word}` is outside the active run's write scope "
                 f"({wt} and runs/{self.run_id}/)")
        if within(real, self.root) and real != self.root:
            return "factory", os.path.relpath(real, self.root)
        deny(f"{label} `{word}` is outside the factory folder and no factory run is active")

    @staticmethod
    def _is_acceptance_test(parts) -> bool:
        base = parts[-1]
        if any(fnmatch.fnmatchcase(base, pat) for pat in P.ACCEPTANCE_NAME_PATTERNS):
            return True
        dirs = parts[:-1]
        return "acceptance" in dirs and any(d in P.TEST_DIR_NAMES for d in dirs)


# --------------------------------------------------------------------------
# Bash: open by default; deny only operations that cross a factory boundary
# --------------------------------------------------------------------------

def tokenize(cmd: str):
    text = cmd.replace("\\\r\n", "").replace("\\\n", "")
    # Command substitutions are checked as commands of their own.
    text = text.replace("`", " ; ").replace("$(", " ; ( ")
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\n", " ; ")
    lexer = shlex.shlex(text, posix=True, punctuation_chars=";&|()<>")
    lexer.whitespace_split = True
    lexer.commenters = ""  # '#' must not hide the rest of a line from analysis
    try:
        return list(lexer)
    except ValueError:
        return text.split()  # unbalanced quotes: best-effort word split


def split_segments(tokens):
    segments, words, redirs = [], [], []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if is_punct(tok):
            if ("<" in tok or ">" in tok) and "(" not in tok and ")" not in tok:
                if words and words[-1].isdigit():
                    words.pop()  # file-descriptor prefix such as 2>
                if i + 1 < len(tokens) and not is_punct(tokens[i + 1]):
                    redirs.append((tok, tokens[i + 1]))
                    i += 2
                    continue
                i += 1
                continue
            segments.append((words, redirs))
            words, redirs = [], []
            i += 1
            continue
        words.append(tok)
        i += 1
    segments.append((words, redirs))
    return [(w, r) for w, r in segments if w or r]


def check_profiles(value: str):
    for v in re.split(r"[,\s]+", value.strip("'\" ").lower()):
        if v in P.SHARED_ENV_PROFILES:
            deny(f"Spring profile `{v}` points at a shared environment whose configuration holds its credentials; "
                 "factory runs use the `local` profile with the run's compose environment", category="production")


def prescan(cmd: str):
    if "\x00" in cmd:
        deny("NUL bytes are not allowed in commands")
    low = cmd.lower()
    for marker, why in P.BLOCKED_MARKERS.items():
        if marker in low:
            deny(f"`{marker.upper()}` is blocked: {why}", category="production")
    for m in PROFILE_RE.finditer(low):
        check_profiles(m.group(1))


def _skip_flags(words, with_values=()):
    i = 1
    while i < len(words) and words[i].startswith("-"):
        i += 2 if words[i] in with_values else 1
    return words[i:]


def unwrap(words):
    """Strip assignments and wrappers (env, time, timeout, nice, xargs, ...)
    so the command that actually runs is checked."""
    while words:
        w0 = words[0]
        name = os.path.basename(w0)
        if ASSIGN_RE.match(w0):
            words = words[1:]
        elif name == "env":
            rest = words[1:]
            while rest and (rest[0].startswith("-") or ASSIGN_RE.match(rest[0])):
                if rest[0] in ("-S", "--split-string") and len(rest) > 1:
                    return ["sh", "-c", " ".join(rest[1:])]
                rest = rest[2:] if rest[0] in ("-u", "--unset", "-C", "--chdir") else rest[1:]
            words = rest
        elif name == "timeout":
            rest = _skip_flags(words, ("-s", "-k", "--signal", "--kill-after"))
            words = rest[1:]
        elif name == "nice":
            words = _skip_flags(words, ("-n",))
        elif name == "xargs":
            words = _skip_flags(words, ("-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a"))
        elif name in P.WRAPPERS:
            words = _skip_flags(words)
        else:
            break
    return words


def check_path_word(ctx: Ctx, word: str, cwd: str, allow_build_files: bool = False):
    """Deny words that name a credential location, an existing protected file,
    or (for QA and the reviewer) a hidden run file."""
    values = [word]
    if "=" in word:
        values.append(word.split("=", 1)[1])
    if ":" in word and "://" not in word:
        values.append(word.split(":", 1)[1])  # git REV:PATH
    for value in values:
        value = value.strip()
        if not value or "://" in value or "\n" in value or len(value) > 4096:
            continue
        if value.startswith("~") and not (value == "~" or value.startswith("~/")):
            continue
        for prefix in ("${HOME}", "$HOME"):
            if value == prefix or value.startswith(prefix + "/"):
                value = ctx.home + value[len(prefix):]
        if value == "~" or value.startswith("~/"):
            value = ctx.home + value[1:]
        if value.startswith("-"):
            continue
        candidates = [value]
        if any(ch in value for ch in "*?["):
            pattern = value if os.path.isabs(value) else os.path.join(cwd, value)
            candidates = sorted(globmod.glob(pattern))[:200]
        for cand in candidates:
            path = cand if os.path.isabs(cand) else os.path.join(cwd, cand)
            norm, real = os.path.normpath(path), os.path.realpath(path)
            for p in (norm, real):
                why = ctx.home_credential(p)
                if why:
                    deny(f"`{word}` is blocked: {why}", category="secret")
            if not os.path.lexists(norm):
                continue
            why = ctx.secret_reason(real)
            if why:
                deny(f"`{word}` is blocked: {why}; the factory never reads it", category="secret")
            for p in (norm, real):
                why = ctx.protected_reason(p)
                if why and allow_build_files and why.startswith("build file"):
                    continue
                if why:
                    deny(f"`{word}` is blocked: {why}", category="secret")
                why = ctx.isolation_reason(p)
                if why:
                    deny(f"`{word}` is blocked: {why}", category="role")


def h_git(ctx: Ctx, words, cwd):
    args, repo, i = words[1:], cwd, 0
    while i < len(args) and args[i].startswith("-"):
        a = args[i]
        if a == "-C" and i + 1 < len(args):
            repo = os.path.normpath(os.path.join(repo, ctx.expand_home(args[i + 1])))
            i += 2
            continue
        if a == "-c" or a.startswith("--config-env") or a.startswith("--exec-path"):
            value = args[i + 1].strip().lower() if a == "-c" and i + 1 < len(args) else ""
            if ctx.role is None and value == "core.hookspath=.githooks":
                i += 2
                continue
            deny("git -c / --config-env / --exec-path overrides are not allowed: they can change credential "
                 "helpers, hooks and pagers", category="git")
        i += 2 if a in ("--git-dir", "--work-tree", "--namespace") else 1
    if i >= len(args):
        return
    sub, rest = args[i], args[i + 1:]
    if ctx.cloud_main() and ctx.in_checkouts(repo) and sub in P.CLOUD_GIT_LOCAL | {"push"}:
        return cloud_git(ctx, sub, rest, repo)
    if ctx.cloud_main() and ctx.in_checkouts(repo) and cloud_git_read(sub, rest):
        return
    if sub in P.GIT_DENY:
        cat, why = P.GIT_DENY[sub]
        deny(f"`git {sub}` is not allowed: {why}", category=cat)
    if sub.startswith("credential"):
        deny(f"`git {sub}` is not allowed: {P._CRED}", category="secret")
    if sub == "branch":
        has_list = any(a.split("=", 1)[0] in ("--list", "-l", "--contains", "--no-contains",
                                               "--merged", "--no-merged", "--points-at") for a in rest)
        if any(a.startswith("-") and a.split("=", 1)[0] not in P.GIT_BRANCH_LIST_FLAGS for a in rest) or \
                ([a for a in rest if not a.startswith("-")] and not has_list):
            deny("creating, renaming or deleting branches is not allowed; factory scripts manage branches",
                 category="git")
        return
    if sub == "tag" and rest and rest[0] not in ("-l", "--list"):
        deny("creating or deleting tags is not allowed", category="git")
    if sub in ("worktree", "stash") and rest[:1] != ["list"] and not (sub == "stash" and rest[:1] == ["show"]):
        deny(f"`git {sub}` changes are managed by factory scripts", category="git")
    if sub == "reflog" and rest[:1] in (["expire"], ["delete"]):
        deny(f"`git reflog {rest[0]}` rewrites history", category="git")
    if sub == "checkout" and "--" not in rest:
        deny("only `git checkout -- <paths>` is allowed; use `git restore <paths>` (branches never change)",
             category="git")
    if sub in P.GIT_LOCAL_MUTATE:
        if ctx.role in ("reviewer", "analyst", "other"):
            deny(f"the {ctx.role} agent is read-only for application code", category="role")
        real = os.path.realpath(repo)
        wt = ctx.active_worktree_root()
        inside = (wt and within(real, os.path.realpath(wt)) and real != os.path.realpath(wt)) or \
            (not ctx.run_id and within(real, ctx.root))
        if not inside:
            deny(f"`git {sub}` only runs inside the active run's worktrees; developer checkouts are never modified",
                 category="scope")


def h_gh(ctx: Ctx, words, cwd):
    args = [a for a in words[1:] if not a.startswith("-")]
    if any(a in ("--show-token", "-t") for a in words[1:]) or tuple(args[:2]) == ("auth", "token"):
        deny("printing tokens is not allowed", category="secret")
    if tuple(args[:2]) in P.GH_READ:
        return
    if args[:1] == ["api"] and cloud_mode():
        if cloud_draft_pr_allowed(ctx, words):
            return
        return cloud_gh_api(ctx, words)
    if ctx.cloud_main() and tuple(args[:2]) in P.CLOUD_GH_ASK:
        return cloud_gh_cli(ctx, words, args, cwd)
    deny(f"`gh {' '.join(args[:2])}` is not allowed: {P._PUBLISH}", category="publish")


def cloud_draft_pr_allowed(ctx: Ctx, words) -> bool:
    """Cloud sessions: the one GitHub write Claude may run is opening the draft
    PR the developer already confirmed with `publish RUN CODE`, exactly as the
    factory prepared it: `gh api -X POST repos/<owner>/<repo>/pulls --input
    <runs>/<run>/ship/<repo>/pr-request.json`, after that repository's branch
    was pushed by the publish step and before any PR exists for it."""
    rest = words[1:]
    if len(rest) != 6 or rest[0] != "api" or rest[1:3] != ["-X", "POST"] or rest[4] != "--input":
        return False
    m = re.fullmatch(r"repos/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pulls", rest[3])
    run_dir = ctx.active_run_dir()
    if not m or not run_dir:
        return False
    repo = m.group(2)
    expected = os.path.join(os.path.realpath(run_dir), "ship", repo, "pr-request.json")
    if os.path.realpath(rest[5]) != expected:
        return False
    try:
        with open(expected, encoding="utf-8") as fh:
            req = json.load(fh)
        with open(os.path.join(run_dir, "ship", "progress.json"), encoding="utf-8") as fh:
            progress = json.load(fh).get(repo, {})
        with open(os.path.join(run_dir, "state.json"), encoding="utf-8") as fh:
            state = json.load(fh)
    except (OSError, ValueError):
        return False
    return (req.get("draft") is True and req.get("head") == state.get("branch")
            and str(req.get("head", "")).startswith("factory/")
            and state.get("gates", {}).get("ship", {}).get("approved") is True
            and progress.get("pushed") is True and not progress.get("pr"))


# --------------------------------------------------------------------------
# Cloud sessions: ordinary development (FACTORY_MODE=cloud, main session)
# --------------------------------------------------------------------------

def _developer_access(ctx: Ctx, name: str, area: str, operation: str):
    """(allowed, reason) of this session's verified developer for one registered
    repository: `attach` (read it in this session) or `publish` (push, PR writes).
    Same policy as the spawn hook and the pipeline (factory_lib.access)."""
    scripts = os.path.join(ctx.root, "scripts")
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    from factory_lib import access, cloud as fcloud
    from factory_lib.common import Factory
    f = Factory()
    _ident, entry = fcloud.developer(f)
    actx = access.context(f)
    if operation == "attach":
        ok = access.attachable(entry, name, area, team_areas=actx["team_areas"], grants=actx["grants"])
        return ok, None if ok else f"{name} is outside {entry['handle']}'s repository access"
    out = access.decide(entry, name, area, team_areas=actx["team_areas"], grants=actx["grants"], operation="publish")
    return out["allowed"], out.get("reason")


def cloud_repo_entry(ctx: Ctx, key: str):
    return next((r for r in ctx.registry() if _github_key(r.get("remote")) == key.lower()), None)


def cloud_repo_access(ctx: Ctx, key: str, operation: str):
    """None if the developer may `attach`/`publish` owner/repo, else why not."""
    entry = cloud_repo_entry(ctx, key)
    if entry is None:
        return (f"{key} is not a registered factory repository; only registered repositories are attached or "
                "published from these sessions (an administrator registers new ones)")
    if (entry.get("ai_policy") or {}).get("approved") is not True:
        return f"{entry.get('name')} has no repository AI-use approval"
    try:
        ok, why = _developer_access(ctx, entry.get("name"), entry.get("area", ""), operation)
    except Exception as exc:          # fail closed: identity or policy unavailable
        return f"the developer's access could not be verified ({exc})"
    return None if ok else why


def _origin_key(repo: str):
    import subprocess
    try:
        url = subprocess.run(["git", "-C", repo, "remote", "get-url", "origin"], capture_output=True, text=True,
                             timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    path = re.sub(r"^[a-z+]+://[^/]+/", "", url)
    path = re.sub(r"^[^@/]+@[^:/]+:", "", path)
    parts = [p for p in path.removesuffix(".git").strip("/").split("/") if p]
    return "/".join(parts[-2:]).lower() if len(parts) >= 2 else None


def _current_branch(repo: str):
    import subprocess
    try:
        out = subprocess.run(["git", "-C", repo, "symbolic-ref", "--short", "-q", "HEAD"], capture_output=True,
                             text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return out or None


def cloud_protected(ctx: Ctx, key: str | None, branch: str):
    low = branch.lower()
    entry = cloud_repo_entry(ctx, key) if key else None
    env_branches = {str(b).lower() for b in ((entry or {}).get("environments") or {}).values()}
    env_branches.add(str((entry or {}).get("base_branch") or "").lower())
    if low.startswith("factory/"):
        return "factory/* branches belong to factory runs and are published by the run"
    if low in P.CLOUD_PROTECTED_BRANCHES or low in env_branches or low.startswith(P.CLOUD_PROTECTED_PREFIXES):
        return f"`{branch}` is an environment branch; changes reach it only through a reviewed pull request"
    return None


def cloud_git(ctx: Ctx, sub: str, rest, repo: str):
    """Local git in the session's own checkouts, like Claude Code locally.
    Still closed: hard resets, factory/* branches, and every push other than
    one named, non-forced feature branch the developer allows."""
    if sub == "push":
        return cloud_push(ctx, rest, repo)
    names = [a for a in rest if not a.startswith("-")]
    if sub == "reset" and any(a.split("=", 1)[0] in ("--hard", "--merge", "--keep") for a in rest):
        deny("`git reset --hard` discards work; use `git restore <paths>` or `git stash`", category="git")
    if sub in ("branch", "checkout", "switch") and any(n.lower().startswith("factory/") for n in names):
        deny("factory/* branches belong to factory runs; continue that work through the run", category="git")


def cloud_git_read(sub: str, rest) -> bool:
    """Read-only `git config` and `git remote` (the session's git configuration
    holds no credentials; the git proxy authenticates)."""
    if sub == "remote":
        return rest in ([], ["-v"], ["--verbose"]) or (rest[:1] in (["get-url"], ["show"]) and len(rest) <= 3)
    if sub == "config":
        flags = [a for a in rest if a.startswith("-")]
        reads = {"--get", "--get-all", "--get-regexp", "--list", "-l"}
        return bool(set(flags) & reads) and set(flags) <= reads | {"--name-only", "--show-origin", "--show-scope",
                                                                   "--local", "--global", "-z", "--null"} \
            and len([a for a in rest if not a.startswith("-")]) <= 2
    return False


def cloud_push(ctx: Ctx, rest, repo: str):
    for a in rest:
        if not a.startswith("-"):
            continue
        key = a.split("=", 1)[0]
        if key in ("--force", "--force-with-lease", "--force-if-includes") or \
                (not a.startswith("--") and "f" in a[1:]):
            deny("force-pushing is not allowed: it rewrites published history", category="publish")
        if key not in P.CLOUD_PUSH_FLAGS:
            deny(f"`git push {a}` is not available here (no deletes, mirrors, tags or push options); push one "
                 "branch with `git push origin <branch>`", category="publish")
    pos = [a for a in rest if not a.startswith("-")]
    if len(pos) != 2 or pos[0] != "origin":
        deny("push one named branch: `git push origin <branch>` (or `git push -u origin <branch>`)",
             category="publish")
    spec = pos[1]
    if spec.startswith("+"):
        deny("force-pushing is not allowed: it rewrites published history", category="publish")
    src, sep, dst = spec.partition(":")
    if sep and not src:
        deny("deleting remote branches is not allowed", category="publish")
    dst = dst or src
    if dst == "HEAD":
        dst = _current_branch(repo) or ""
    dst = dst.removeprefix("refs/heads/")
    if not dst or dst.startswith("refs/") or not re.fullmatch(r"[A-Za-z0-9._/-]{1,200}", dst) or ".." in dst:
        deny("push one named branch: `git push origin <branch>`", category="publish")
    key = _origin_key(repo)
    if not key:
        deny("the checkout has no GitHub origin to push to", category="publish")
    why = cloud_protected(ctx, key, dst) or cloud_repo_access(ctx, key, "publish")
    if why:
        deny(f"pushing {dst} to {key} is not allowed: {why}", category="publish")
    ctx.prompts.append(f"push branch `{dst}` to GitHub {key} (not forced)")


_GH_VALUE_FLAGS = {"-X", "--method", "-f", "--raw-field", "-F", "--field", "-H", "--header", "--input", "-q", "--jq",
                   "-t", "--template", "--hostname", "-p", "--preview", "--cache"}


def _gh_api_args(words):
    method, endpoint, fields, inp, i, rest = None, None, [], None, 0, words[2:]
    while i < len(rest):
        a = rest[i]
        if a.startswith("--") and "=" in a:
            k, v = a.split("=", 1)
            i += 1
        elif a in _GH_VALUE_FLAGS and i + 1 < len(rest):
            k, v = a, rest[i + 1]
            i += 2
        elif a.startswith("-X") and len(a) > 2:
            k, v = "-X", a[2:]
            i += 1
        elif a.startswith("-"):
            i += 1
            continue
        else:
            if endpoint is not None:
                deny("`gh api` takes one endpoint", category="publish")
            endpoint = a
            i += 1
            continue
        if k in ("-X", "--method"):
            method = v.upper()
        elif k in ("-f", "--raw-field", "-F", "--field"):
            fields.append(v)
        elif k == "--input":
            inp = v
        elif k == "--hostname" and v.lower() != "github.com":
            deny("`gh api` reaches github.com only", category="publish")
    return method, endpoint, fields, inp


def _gh_payload(fields, inp, cwd) -> dict:
    out = {}
    for f in fields:
        k, _, v = f.partition("=")
        out[k] = v
    if inp:
        if inp == "-":
            deny("GitHub changes from standard input cannot be checked; write the JSON to a file and use --input",
                 category="publish")
        try:
            with open(os.path.join(cwd, inp), encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            deny("the --input file must be readable JSON", category="publish")
        if isinstance(data, dict):
            out.update({k: v for k, v in data.items()})
    return out


def cloud_gh_api(ctx: Ctx, words):
    """Reads (GET, GraphQL queries) are open, for agents too. Writes: only the
    main session, only the PR, comment, review and CI re-run endpoints, only in
    the developer's publish scope, and each one prompts the developer."""
    method, endpoint, fields, inp = _gh_api_args(words)
    if not endpoint:
        deny("`gh api` needs an endpoint", category="publish")
    ep = endpoint.split("?", 1)[0].removeprefix("https://api.github.com/").lstrip("/")
    m = method or ("POST" if fields or inp else "GET")
    if ep == "graphql":
        if inp or any(re.search(r"\bmutation\b", f, re.I) for f in fields):
            deny("GitHub GraphQL mutations are not used; changes go through the REST endpoints the developer "
                 "allows", category="publish")
        return
    if m in ("GET", "HEAD"):
        return
    if not ctx.cloud_main():
        deny("factory agents do not change GitHub", category="publish")
    for meth, pat, what in P.CLOUD_GH_API_ASK:
        mm = re.fullmatch(pat.replace("{r}", r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)"), ep)
        if meth != m or not mm:
            continue
        key = mm.group(1).lower()
        payload = _gh_payload(fields, inp, ctx.cwd)
        if what.startswith("open") and str(payload.get("draft")).lower() != "true":
            deny("pull requests are opened as drafts: add `-F draft=true`", category="publish")
        if "review" in what and str(payload.get("event", "")).upper() == "APPROVE":
            deny("approving pull requests is left to human reviewers", category="publish")
        why = cloud_repo_access(ctx, key, "publish")
        if why:
            deny(f"{what} on {key} is not allowed: {why}", category="publish")
        ctx.prompts.append(f"{what} on GitHub {key} ({m} {ep})")
        return
    deny(f"`gh api -X {m} {ep}` is not available: merges, deletions, branches and refs, file contents, releases, "
         "workflows and settings are changed by people on GitHub", category="publish")


def cloud_gh_cli(ctx: Ctx, words, args, cwd):
    sub = tuple(args[:2])
    flags = words[1:]
    if sub == ("pr", "create") and not any(w in ("--draft", "-d") for w in flags):
        deny("pull requests are opened as drafts: add `--draft`", category="publish")
    if sub == ("pr", "review") and any(w in ("--approve", "-a") for w in flags):
        deny("approving pull requests is left to human reviewers", category="publish")
    key = None
    for j, w in enumerate(flags):
        if w in ("-R", "--repo") and j + 1 < len(flags):
            key = flags[j + 1]
        elif w.startswith("--repo="):
            key = w.split("=", 1)[1]
    key = (key or _origin_key(cwd) or "").lower().removeprefix("https://github.com/").removeprefix("github.com/")
    if key.count("/") != 1:
        deny("name the repository with `-R owner/repo`", category="publish")
    why = cloud_repo_access(ctx, key, "publish")
    if why:
        deny(f"`gh {' '.join(sub)}` on {key} is not allowed: {why}", category="publish")
    ctx.prompts.append(f"`gh {' '.join(sub)}` on GitHub {key}")


def check_publish(ctx: Ctx, name: str, words):
    if name in ("gradlew", "gradle"):
        if any("publish" in w.lower() for w in words[1:] if not w.startswith("-")):
            deny(f"`{name}` publish tasks are not allowed: {P._PUBLISH}", category="publish")
        return
    subs = P.PUBLISH_SUBCOMMANDS.get(name)
    if not subs:
        return
    plain = [w.lower() for w in words[1:] if not w.startswith("-")][:3]
    for w in plain:
        if w in subs:
            deny(f"`{name} {w}` is not allowed: {P._PUBLISH}", category="publish")


def _factory_key(rest):
    words_only = []
    for a in rest:
        if a.startswith("-"):
            break
        words_only.append(a)
    return tuple(words_only[:1]), tuple(words_only[:2])


def h_factory_cli(ctx: Ctx, words, cwd, script_index: int):
    rest = words[script_index + 1:]
    key1, key2 = _factory_key(rest)
    if key1 in P.FACTORY_CLI_HUMAN_ONLY or key2 in P.FACTORY_CLI_HUMAN_ONLY:
        deny(f"`factory.py {' '.join(key2)}` records a human decision or authorization; a person runs it in "
             f"a terminal (bin/factory ...). Factory sessions never do.", category="human_only")
    if key1 in P.FACTORY_CLI_ENV and ctx.role is not None:
        deny("agents start environments with `factory-env up|ps|logs|down <repo>` as its own command "
             "(it runs outside the sandbox to reach Docker)", category="container")
    if ctx.role is not None and key1 not in P.FACTORY_CLI_AGENT and key2 not in P.FACTORY_CLI_AGENT:
        deny(f"`factory.py {' '.join(key2) or '(no command)'}` is reserved for the workflow controller, "
             f"not the {ctx.role} agent", category="role")
    allow_build = key1 in P.FACTORY_CLI_BUILD_FILE_ARGS
    for a in rest:
        check_path_word(ctx, a, cwd, allow_build_files=allow_build)


def h_python(ctx: Ctx, words, cwd):
    i = 1
    while i < len(words) and words[i].startswith("-"):
        if words[i] in ("-c", "-m"):
            return
        i += 2 if words[i] in ("-X", "-W") else 1
    if i >= len(words):
        return
    script = os.path.realpath(os.path.join(cwd, ctx.expand_home(words[i])))
    if script == os.path.join(ctx.root, "scripts", "factory.py"):
        h_factory_cli(ctx, words, cwd, i)
    elif os.path.basename(script) == "factory.py":
        key1, key2 = _factory_key(words[i + 1:])
        if key1 in P.FACTORY_CLI_HUMAN_ONLY or key2 in P.FACTORY_CLI_HUMAN_ONLY:
            deny(f"`factory.py {' '.join(key2)}` records a human decision or authorization; a person runs it",
                 category="human_only")


def h_env_broker(ctx: Ctx, words, cwd):
    if ctx.role is None:
        return
    if ctx.role not in P.ENV_ROLES:
        deny(f"the {ctx.role} agent does not manage containers; the implementer and QA do", category="role")
    if not ctx.simple or os.path.basename(words[0]) != words[0]:
        deny("run the environment broker as its own command, exactly `factory-env <up|ps|logs|down> <repo>`: "
             "no path, cd, pipes, chaining, redirection, variables or prefixes, because it is the one command "
             "that runs outside the sandbox", category="container")


def h_bin_factory(ctx: Ctx, words, cwd):
    sub = next((w for w in words[1:] if not w.startswith("-")), "")
    if sub in P.BIN_FACTORY_HUMAN_ONLY:
        deny(f"`bin/factory {sub}` records a human decision or authorization; a person runs it in a terminal",
             category="human_only")
    if ctx.role is not None:
        deny("bin/factory is the developer's entry point, not an agent tool", category="role")


def cloud_mode() -> bool:
    return os.environ.get("FACTORY_MODE") == "cloud"


def _session_key():
    """The conversation's default-run pointer in a cloud session
    (runs/.active.d/<ccr:session_id>); same rule as
    factory_lib.common.cloud_session_key. A pointer, not an identity."""
    import base64
    if not cloud_mode():
        return None
    parts = os.environ.get("CLAUDE_CODE_SESSION_ACCESS_TOKEN", "").removeprefix("sk-ant-cc-").split(".")
    if len(parts) != 3:
        return None
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, UnicodeDecodeError):
        return None
    sid = str(claims.get("ccr:session_id", "")) if isinstance(claims, dict) else ""
    return sid if re.fullmatch(r"[A-Za-z0-9_-]{1,100}", sid) else None


def cloud_forgery_check(text: str, what: str):
    """Cloud sessions: only the developer's typed prompt (UserPromptSubmit hook)
    and factory commands may touch approvals; nothing may drive the factory's
    internals or a second Claude Code process directly."""
    low = (text or "").lower()
    for marker in P.CLOUD_FORGERY_MARKERS:
        if marker in low:
            deny(f"{what} refers to `{marker}`: in a cloud session the factory is used only through the "
                 "`factory` command, and decisions only through the developer's typed confirmation",
                 category="policy")


def cloud_bash_write(ctx: Ctx, target: str, cwd: str):
    path = ctx.expand_home(target)
    path = path if os.path.isabs(path) else os.path.join(cwd, path)
    real = os.path.realpath(path)
    runs = os.path.realpath(ctx.runs_root)
    if real == runs or within(real, runs):
        deny(f"`{target}` is run state: in a cloud session it is written only by factory commands",
             category="policy")


def check_words(ctx: Ctx, words, cwd: str, depth: int):
    words = unwrap(words)
    if not words:
        return cwd
    exe = words[0]
    name = os.path.basename(exe).lower()
    if cloud_mode():
        if name == "claude" or exe == os.environ.get("CLAUDE_RUNNER_CLAUDE_BIN"):
            deny("starting another Claude Code process is not allowed in a cloud session", category="policy")
        in_place = any(w == "-i" or w.startswith(("-i", "--in-place")) for w in words[1:])
        extracting = name in ("tar", "unzip") and (name == "unzip" or any(
            w.startswith("-") and "x" in w or w.startswith("x") for w in words[1:2]) or "-C" in words)
        if name in P.CLOUD_WRITE_COMMANDS and (name not in ("sed", "perl", "awk", "tar", "unzip")
                                               or in_place or extracting):
            for w in words[1:]:
                if w.startswith("-"):
                    w = w.split("=", 1)[1] if w.startswith(("--output=", "-o=")) else ""
                elif w.startswith("of="):
                    w = w[3:]
                if w:
                    cloud_bash_write(ctx, w, cwd)
    if name in P.SHELLS:
        for j, w in enumerate(words[1:], start=1):
            if re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", w) and j + 1 < len(words):
                check_command(ctx, words[j + 1], cwd, depth + 1)
                break
        return cwd
    if name == "eval":
        check_command(ctx, " ".join(words[1:]), cwd, depth + 1)
        return cwd
    if name == "fvm" and len(words) > 1:
        words, name = words[1:], os.path.basename(words[1]).lower()
    if name in P.DENIED_COMMANDS:
        cat, why = P.DENIED_COMMANDS[name]
        deny(f"`{name}` is not available: {why}", category=cat)
    if name.startswith("git-credential"):
        deny(f"`{name}` is not available: {P._CRED}", category="secret")
    if name in P.BUILD_TOOLS and ctx.role in ("reviewer", "analyst", "other"):
        deny(f"the {ctx.role} agent does not run builds; the controller runs the registry checks and records "
             "the evidence", category="role")
    check_publish(ctx, name, words)
    if name == "git":
        h_git(ctx, words, cwd)
    elif name == "gh":
        h_gh(ctx, words, cwd)
    elif name.startswith("python"):
        h_python(ctx, words, cwd)
    elif name == P.ENV_BROKER_COMMAND:
        h_env_broker(ctx, words, cwd)
    elif name == "factory" and os.path.realpath(os.path.join(cwd, ctx.expand_home(exe))) == \
            os.path.join(ctx.root, "bin", "factory"):
        h_bin_factory(ctx, words, cwd)
    if name == "cd":
        target = next((w for w in words[1:] if not w.startswith("-")), ctx.home)
        return os.path.normpath(os.path.join(cwd, ctx.expand_home(target)))
    return cwd


def check_command(ctx: Ctx, cmd: str, cwd: str, depth: int = 0):
    if depth > 4:
        deny("the command nests shells too deeply to check; simplify it")
    segments = split_segments(tokenize(cmd))
    if depth == 0:
        first = segments[0][0][0] if segments and segments[0][0] else ""
        ctx.simple = (len(segments) == 1 and not segments[0][1] and "$" not in cmd and not ASSIGN_RE.match(first)
                      and os.path.basename(first) not in P.WRAPPERS | {"env", "timeout", "nice", "xargs"})
    for words, redirs in segments:
        for op, target in redirs:
            if not (target.isdigit() or target == "-"):
                check_path_word(ctx, target, cwd)
                if cloud_mode() and ">" in op:
                    cloud_bash_write(ctx, target, cwd)
        is_safe_view = "safe-view" in words and "PATH=" not in cmd and any(
            os.path.basename(w) == "factory.py" or _is_factory_cli(ctx, w, cwd) for w in words[:3])
        for w in words:
            check_path_word(ctx, w, cwd, allow_build_files=is_safe_view)
        cwd = check_words(ctx, words, cwd, depth)


def _is_factory_cli(ctx: Ctx, word: str, cwd: str) -> bool:
    """`factory` (bin/factory on PATH in cloud sessions) or a path to it."""
    import shutil
    real = os.path.join(ctx.root, "bin", "factory")
    if "/" in word:
        return os.path.realpath(os.path.join(cwd, ctx.expand_home(word))) == real
    return word == "factory" and os.path.realpath(shutil.which("factory") or "") == real


def check_bash(ctx: Ctx, ti: dict):
    cmd = ti.get("command")
    if not isinstance(cmd, str):
        raise GuardError("Bash tool_input.command is missing")
    if not cmd.strip():
        return
    prescan(cmd)
    if cloud_mode():
        cloud_forgery_check(cmd, "the command")
        if re.search(r"\bGIT_(AUTHOR|COMMITTER)_(NAME|EMAIL)\s*=", cmd) or re.search(r"\s--author(=|\s|$)", cmd):
            deny("commits carry the developer's recorded identity; it is not changed from a session (an "
                 "administrator sets commit_name and commit_email in the developer policy)", category="git")
    for path in (ctx.cwd, os.path.realpath(ctx.cwd)):
        why = ctx.home_credential(path)
        if why:
            deny(f"the working directory is blocked: {why}", category="secret")
    check_command(ctx, cmd, ctx.cwd)


# --------------------------------------------------------------------------
# File tools and MCP
# --------------------------------------------------------------------------

def required_path(ti: dict, *keys) -> str:
    for key in keys:
        value = ti.get(key)
        if isinstance(value, str) and value:
            return value
    raise GuardError(f"tool_input is missing {'/'.join(keys)}")


def expand_braces(pattern: str):
    m = re.search(r"\{([^{}]*)\}", pattern)
    if not m:
        return [pattern]
    out = []
    for alt in m.group(1).split(","):
        out.extend(expand_braces(pattern[:m.start()] + alt + pattern[m.end():]))
    return out


def check_grep(ctx: Ctx, ti: dict):
    path = ti.get("path") or ctx.cwd
    _, real = ctx.check_read(path, ctx.cwd, "Grep path")
    ctx.check_search_root(real, "Grep")
    mode = ti.get("output_mode") or "files_with_matches"
    if mode in ("files_with_matches", "count") or os.path.isfile(real):
        return
    gl, typ = ti.get("glob"), ti.get("type")
    if typ and str(typ).lower() not in P.GREP_SAFE_TYPES:
        deny(f"Grep type `{typ}` can include protected files; use a narrower glob")
    if gl:
        for pat in expand_braces(str(gl)):
            base_pat = pat.rstrip("/").split("/")[-1].lower()
            if base_pat in ("", "*", "**"):
                deny(f"Grep glob `{gl}` can match protected files; narrow it")
            for sample in P.PROTECTED_SAMPLE_NAMES:
                if fnmatch.fnmatchcase(sample, base_pat):
                    deny(f"Grep glob `{gl}` can match protected files such as `{sample}`; narrow it")
        return
    if typ:
        return
    deny("Grep with output_mode=content over a directory must set `glob` or `type` "
         "so protected files are excluded")


def check_glob(ctx: Ctx, ti: dict):
    path = ti.get("path") or ctx.cwd
    norm, real = ctx.check_read(path, ctx.cwd, "Glob path")
    ctx.check_search_root(real, "Glob")
    pattern = str(ti.get("pattern") or "")
    prefix = re.split(r"[*?\[{]", pattern, maxsplit=1)[0]
    if "/" in prefix:
        directory = prefix.rsplit("/", 1)[0] or "/"
        ctx.check_read(directory, norm, "Glob pattern directory")


def _github_key(remote) -> str | None:
    m = re.fullmatch(r"(?:git@github\.com:|https://github\.com/|ssh://git@github\.com/)"
                     r"([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?", str(remote or ""))
    return f"{m.group(1)}/{m.group(2)}".lower() if m else None


def check_cloud_add_repo(ctx: Ctx, ti: dict):
    """The native add_repo tool attaches a GitHub repository to this cloud
    session. Only the developer's own conversation (never an agent) attaches,
    and only registered, AI-approved repositories inside the developer's
    access: read access freely (investigation, reviews, multi-repository
    work), push access with the native permission prompt and only within the
    developer's publish scope. A factory run that the developer authorized to
    publish attaches its own repositories with push access without asking."""
    if not cloud_mode():
        deny("`add_repo` is used only in cloud sessions")
    if ctx.role is not None:
        deny(f"the {ctx.role} agent may not attach repositories; the developer's session does that", category="role")
    owner, repo = str(ti.get("owner") or ""), str(ti.get("repo") or "")
    access = str(ti.get("access") or "read").lower()
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", owner) or not re.fullmatch(r"[A-Za-z0-9_.-]+", repo):
        deny("`add_repo` needs a plain owner and repository name")
    if access not in ("read", "push"):
        deny(f"`add_repo`: unknown access `{access}`")
    key = f"{owner}/{repo}".lower()
    why = cloud_repo_access(ctx, key, "attach" if access == "read" else "publish")
    if why:
        deny(f"`add_repo` {key}: {why}", category="scope")
    if access == "read" or _run_may_push(ctx, key):
        return
    ctx.prompts.append(f"attach {owner}/{repo} with push access (lets this session push branches there)")


def _run_may_push(ctx: Ctx, key: str) -> bool:
    """The active run's developer authorized publishing and this repository's
    approved revision is committed: the run attaches push access itself."""
    run_dir = ctx.active_run_dir()
    entry = cloud_repo_entry(ctx, key)
    try:
        with open(os.path.join(run_dir or "", "state.json"), encoding="utf-8") as fh:
            state = json.load(fh)
        with open(os.path.join(run_dir, "ship", "progress.json"), encoding="utf-8") as fh:
            step = json.load(fh).get((entry or {}).get("name")) or {}
    except (OSError, ValueError, TypeError):
        return False
    return (entry is not None and (state.get("gates", {}).get("ship") or {}).get("approved") is True
            and state.get("status") == "COMPLETED" and entry.get("name") in (state.get("repository_order") or [])
            and bool(step.get("committed")))


def check_mcp(ctx: Ctx, tool: str, ti: dict | None = None):
    parts = tool.split("__")
    if len(parts) < 3:
        return
    short = "__".join(parts[2:])
    low = short.lower()
    if parts[1] == P.CCR_SERVER:
        if low == P.CCR_ADD_REPO:
            return check_cloud_add_repo(ctx, ti or {})
        if low in P.CCR_READ_TOOLS:
            return
        if low == "register_repo_root" and ctx.cloud_main():
            # Like /add-dir for a repository the session cloned: Claude Code then
            # loads its CLAUDE.md and rules, as for repositories attached at start.
            paths = [v for v in (ti or {}).values() if isinstance(v, str) and v.startswith("/")]
            if paths and all(ctx.in_checkouts(p) for p in paths):
                return
            deny("`register_repo_root` registers only a repository inside this session's checkouts or "
                 "$FACTORY_WORK")
        deny(f"Claude Code session tool `{short}` is not used by the factory")
    if re.match(P.MCP_READ_RE, low):
        return
    if re.match(P.MCP_WRITE_RE, low):
        deny(f"MCP tool `{short}` changes an external system; the factory only reads from integrations")


def evaluate(ctx: Ctx, tool: str, ti: dict):
    if tool == "Bash":
        check_bash(ctx, ti)
    elif tool in ("Read", "NotebookRead"):
        ctx.check_read(required_path(ti, "file_path", "notebook_path"), ctx.cwd, tool)
    elif tool == "Grep":
        check_grep(ctx, ti)
    elif tool == "Glob":
        check_glob(ctx, ti)
    elif tool in ("Edit", "Write", "MultiEdit", "NotebookEdit"):
        if cloud_mode():
            cloud_forgery_check(json.dumps(ti), f"the {tool} content")
        ctx.check_write(required_path(ti, "file_path", "notebook_path"), ctx.cwd, tool)
    elif tool.startswith("mcp__"):
        check_mcp(ctx, tool, ti)
    elif tool == "AskUserQuestion" and (ti.get("answers") or ti.get("annotations")):
        # Answers come only from the developer's click (the prompt hook records protected ones).
        deny("AskUserQuestion answers are given by the developer, not pre-filled", category="policy")


def emit(kind: str, reason: str):
    json.dump({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": kind,
        "permissionDecisionReason": f"[factory guard] {reason}",
    }}, sys.stdout)


def debug_log(ctx: Ctx, payload: dict) -> None:
    """Diagnostic mode (runs/.hook-debug exists): record payload field names and
    agent identity fields only, never tool inputs, to runs/hook-debug.jsonl."""
    runs = ctx.runs_root
    if not os.path.exists(os.path.join(runs, ".hook-debug")):
        return
    transcript = str(payload.get("transcript_path") or "").lower()
    entry = {"tool": payload.get("tool_name"), "keys": sorted(payload.keys()),
             "agent": {k: payload.get(k) for k in ("agent_id", "agent_type", "agent_name", "subagent_type")
                       if k in payload},
             "transcript_hint": "subagent" if "subagent" in transcript or "agent-" in transcript else "main",
             "resolved_role": ctx.role}
    with open(os.path.join(runs, "hook-debug.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


def _category(reason: str) -> str:
    low = reason.lower()
    for words, cat in ((("secret", "credential", "env/", "~/."), "secret"),
                       (("git ", "`git", "branch", "push", "commit"), "git"), (("outside", "write scope"), "scope"),
                       (("independently", "read-only", "agent may", "reserved"), "role"), (("mcp",), "integration")):
        if any(w in low for w in words):
            return cat
    return "policy"


def log_denial(ctx, tool: str, decision) -> None:
    """Record a denial in the active run (runs/<run>/policy/denials.jsonl) for the
    engine to ingest. No tool inputs, only the reason; executor paths are
    replaced with placeholders."""
    run_id = os.environ.get("FACTORY_RUN_ID") or (ctx.run_id if ctx else None)
    if not ctx or not run_id or not RUN_ID_RE.match(run_id):
        return
    folder = os.path.join(ctx.runs_root, run_id, "policy")
    if not os.path.isdir(os.path.join(ctx.runs_root, run_id)):
        return
    reason = decision.reason
    for path, label in ((ctx.worktrees_root, "<worktrees>"), (ctx.root, "<factory>"), (ctx.home, "~")):
        for variant in sorted({path, os.path.realpath(path)}, key=len, reverse=True):
            reason = reason.replace(variant, label)
    meta = decision.meta
    record = {"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "role": ctx.role or "main", "tool": tool,
              "category": meta.get("category") or _category(reason), "reason": reason[:500],
              "decision_required": bool(meta.get("decision_required")),
              "repository": meta.get("repository"), "path": meta.get("path")}
    try:
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, "denials.jsonl"), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
    except OSError:
        pass  # logging must never turn a denial into an allow


def main() -> int:
    ctx, tool = None, None
    try:
        if sys.version_info < (3, 11):
            raise GuardError("Python 3.11 or newer is required")
        try:
            payload = json.loads(sys.stdin.read())
        except json.JSONDecodeError as exc:
            raise GuardError(f"invalid hook payload: {exc}")
        if not isinstance(payload, dict):
            raise GuardError("hook payload must be a JSON object")
        tool, ti = payload.get("tool_name"), payload.get("tool_input")
        if not isinstance(tool, str) or not isinstance(ti, dict):
            raise GuardError("hook payload is missing tool_name or tool_input")
        ctx = Ctx(payload)
        debug_log(ctx, payload)
        evaluate(ctx, tool, ti)
        if ctx.asks and (ctx.run_id or os.environ.get(P.AGENT_ENV)):
            # Never prompt for factory changes while a run is active or inside an agent process.
            raise Decision("deny", "; ".join(ctx.asks).replace("requires approval", "is not allowed during a "
                                                              "factory run"), {"category": "policy"})
        if ctx.prompts or ctx.asks:
            # The developer decides in Claude Code's own permission prompt
            # (Allow / Deny); Claude cannot answer it.
            emit("ask", "; ".join(ctx.prompts + ctx.asks))
        return 0
    except Decision as d:
        if d.kind == "deny":
            log_denial(ctx, tool, d)
        emit(d.kind, d.reason)
        return 0
    except GuardError as exc:
        print(f"factory guard: {exc}; tool call blocked", file=sys.stderr)
        return 2
    except Exception as exc:  # fail closed on anything unexpected
        print(f"factory guard internal error ({type(exc).__name__}: {exc}); tool call blocked", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
