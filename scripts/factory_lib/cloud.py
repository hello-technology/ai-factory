"""Factory inside a self-hosted Claude Code cloud session (FACTORY_MODE=cloud).

The runner image (cloud/runner/) starts each session in a fresh, per-session
container. Inside it:

- identity: the session creator, verified from the Anthropic-signed session
  token (sessionid.py), never from environment variables or chat text;
- authorization: the administrator's developer policy
  (/etc/ai-factory/developers.toml, mounted read-only into the container):
  which environments, work types and repositories each developer may use, and
  whether they may publish draft PRs. A chat message or UI choice can never
  grant more than that scope;
- approvals: a decision or publish is recorded only from a prompt the
  developer typed in their own session (UserPromptSubmit hook,
  cloud_prompt.py): a plain reply to the one confirmation presented just
  before in that conversation (bound to the exact digest), or a phrase with
  the confirmation code. Claude's own tool calls cannot produce a user prompt; the
  session transcript on claude.ai is the authoritative record of it, and the
  approval evidence carries the session URL and the prompt's digest;
- checkouts: the runner clones the session's repositories (Anthropic git
  proxy, the developer's own GitHub authorization); the factory finds them by
  their origin and never changes them; run worktrees live on the developer's
  own state volume (/factory-state), which survives container loss.

Limits (CLOUD.md "Security model"): everything inside one session runs under
one OS account, so in-session controls (guard hooks, this module) are
governance that keeps agents on their rails; the boundaries are outside the
container: per-session containers, default-deny egress, the developer's own
GitHub permissions and branch protection, draft PRs only.
"""
from __future__ import annotations

import hashlib
import os
import re
import tomllib
from pathlib import Path

from . import sessionid
from .common import Factory, FactoryError, git, now_iso
from .registry import ENVIRONMENTS

MODE_ENV = "FACTORY_MODE"
_HANDLE_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}$")
_COMMIT_NAME_RE = re.compile(r"^[^<>\x00-\x1f]{1,100}$")
_COMMIT_EMAIL_RE = re.compile(r"^[^@\s<>]{1,64}@[^@\s<>]+\.[^@\s<>]{2,}$")


def enabled() -> bool:
    return os.environ.get(MODE_ENV, "") == "cloud"


ENVIRONMENT_ID_RE = re.compile(r"^ccpool_[A-Za-z0-9_-]{4,100}$")


def read_environment_id(path: Path) -> str:
    """The environment id from the administrator's environment.toml."""
    try:
        with open(path, "rb") as fh:
            value = str(tomllib.load(fh).get("environment_id", "")).strip()
    except FileNotFoundError:
        raise FactoryError(f"{path} is missing: the administrator has not configured the environment id") from None
    except tomllib.TOMLDecodeError as exc:
        raise FactoryError(f"{path} is invalid: {exc}") from None
    if not ENVIRONMENT_ID_RE.match(value):
        raise FactoryError(f"{path}: environment_id must look like ccpool_...")
    return value


def config(factory: Factory) -> dict:
    c = dict(getattr(factory, "cloud_config", {}) or {})
    if not c.get("environment_id"):
        c["environment_id"] = read_environment_id(
            Path(c.get("environment_file", "/etc/ai-factory/policy/environment.toml")))
    if not ENVIRONMENT_ID_RE.match(c["environment_id"]):
        raise FactoryError("the cloud environment id must look like ccpool_...")
    return c


# ------------------------------------------------------------------ policy

def load_policy(path: Path) -> dict:
    """Administrator-defined developer scope, keyed by the verified `act.sub`."""
    try:
        with open(path, "rb") as fh:
            raw = tomllib.load(fh)
    except FileNotFoundError:
        raise FactoryError(f"developer policy {path} is missing; ask the factory administrator") from None
    except tomllib.TOMLDecodeError as exc:
        raise FactoryError(f"developer policy {path} is invalid: {exc}") from None
    from . import access
    team_areas = access.teams(raw)
    out = {}
    for d in raw.get("developer", []):
        sub, handle = d.get("sub"), d.get("handle")
        if not isinstance(sub, str) or not re.match(r"^user:[A-Za-z0-9_-]{4,80}$", sub):
            raise FactoryError(f"developer policy: invalid sub {sub!r} (user:<id> from the session token)")
        if not isinstance(handle, str) or not _HANDLE_RE.match(handle):
            raise FactoryError(f"developer policy: {sub} needs a handle (lowercase, 2-31 chars)")
        envs = d.get("environments", [])
        if not isinstance(envs, list) or not set(envs) <= set(ENVIRONMENTS):
            raise FactoryError(f"developer policy: {handle}.environments must be a subset of {list(ENVIRONMENTS)}")
        repos = d.get("repositories", [])
        if not isinstance(repos, list) or not all(isinstance(r, str) for r in repos):
            raise FactoryError(f"developer policy: {handle}.repositories must be a list of registry names")
        types = d.get("work_types", ["regular", "hotfix"])
        if not isinstance(types, list) or not set(types) <= {"regular", "hotfix"}:
            raise FactoryError(f"developer policy: {handle}.work_types must be a subset of regular, hotfix")
        team = d.get("team")
        if team is not None and team not in team_areas:
            raise FactoryError(f"developer policy: {handle}.team must be one of {sorted(team_areas)}")
        exclude = d.get("exclude", [])
        if not isinstance(exclude, list) or not all(isinstance(r, str) for r in exclude):
            raise FactoryError(f"developer policy: {handle}.exclude must be a list of registry names")
        github = d.get("github")
        if github is not None and (not isinstance(github, str) or not re.match(r"^[A-Za-z0-9-]{1,39}$", github)):
            raise FactoryError(f"developer policy: {handle}.github must be a GitHub login")
        commit_name, commit_email = d.get("commit_name"), d.get("commit_email")
        if (commit_name is None) != (commit_email is None):
            raise FactoryError(f"developer policy: {handle} needs both commit_name and commit_email, or neither")
        if commit_name is not None and not (isinstance(commit_name, str) and commit_name.strip()
                                            and _COMMIT_NAME_RE.match(commit_name)):
            raise FactoryError(f"developer policy: {handle}.commit_name must be a plain name")
        if commit_email is not None and not (isinstance(commit_email, str) and _COMMIT_EMAIL_RE.match(commit_email)):
            raise FactoryError(f"developer policy: {handle}.commit_email must be an email address")
        if not isinstance(d.get("administrator", False), bool):
            raise FactoryError(f"developer policy: {handle}.administrator must be true or false")
        if sub in out or any(o["handle"] == handle for o in out.values()):
            raise FactoryError(f"developer policy: duplicate developer {handle}")
        out[sub] = {"sub": sub, "handle": handle, "name": str(d.get("name", handle)),
                    "environments": list(envs), "work_types": list(types), "repositories": list(repos),
                    "team": team, "exclude": list(exclude), "administrator": d.get("administrator") is True,
                    "github": github,
                    "commit_identity": ({"name": commit_name.strip(), "email": commit_email}
                                        if commit_name is not None else None),
                    "publish": d.get("publish") is True, "enabled": d.get("enabled", True) is True}
    return out


def commit_env(entry: dict) -> dict:
    """Author and committer of the developer's publish commit: the identity the
    administrator recorded for them in the developer policy (commit_name,
    commit_email). Never guessed, and never written to any git configuration;
    the runner has no global git identity."""
    ident = entry.get("commit_identity")
    if not ident:
        raise FactoryError(f"no commit identity for {entry['handle']}: the factory administrator sets "
                           "commit_name and commit_email in the developer policy; nothing was committed")
    return {"GIT_AUTHOR_NAME": ident["name"], "GIT_AUTHOR_EMAIL": ident["email"],
            "GIT_COMMITTER_NAME": ident["name"], "GIT_COMMITTER_EMAIL": ident["email"]}


def developer(factory: Factory, ident: dict | None = None) -> tuple:
    """(verified identity, policy entry) of this session's creator, or refuse."""
    c = config(factory)
    ident = ident or sessionid.current(c["environment_id"])
    policy = load_policy(Path(c.get("developers_file", "/etc/ai-factory/developers.toml")))
    entry = policy.get(ident["sub"])
    if not entry or not entry["enabled"]:
        raise FactoryError("this Claude account is not enabled for the AI Software Factory; ask the factory "
                           "administrator to add it to the developer policy")
    return ident, entry


def scope_problems(entry: dict, environment: str | None = None, work_type: str | None = None,
                   repositories=(), publish: bool = False, factory: Factory | None = None, issues=()) -> list:
    """Environment, work type and publish right; with `factory`, also effective
    repository access (team, personal entries, grants; see access.py) for
    implementing, or for publishing when `publish`."""
    out = []
    if environment and environment not in entry["environments"]:
        out.append(f"{entry['handle']} may not target the {environment} environment "
                   f"(allowed: {', '.join(entry['environments']) or 'none'})")
    if work_type and work_type not in entry["work_types"]:
        out.append(f"{entry['handle']} may not start {work_type} work")
    if repositories and factory is not None:
        from . import access
        for op in (("implement", "publish") if publish else ("implement",)):
            out += access.problems(factory, entry, repositories, issues=issues, environment=environment,
                                   operation=op)
    elif repositories:
        extra = [r for r in repositories if r not in entry["repositories"]]
        if extra:
            out.append(f"{entry['handle']} is not authorized for {', '.join(extra)}")
    if publish and not entry["publish"]:
        out.append(f"{entry['handle']} may not publish draft PRs")
    return out


def require_scope(factory: Factory, state: dict | None = None, *, environment=None, work_type=None,
                  repositories=(), publish=False) -> tuple:
    ident, entry = developer(factory)
    issues = ()
    if state is not None:
        if state.get("owner_sub") and state["owner_sub"] != ident["sub"]:
            raise FactoryError(f"run {state['run_id']} belongs to another developer")
        environment = environment or state.get("environment")
        work_type = work_type or state.get("work_type")
        repositories = list(repositories) or list(state.get("repository_order") or [])
        issues = tuple(state["work_package"]["order"])
    problems = scope_problems(entry, environment, work_type, repositories, publish, factory=factory, issues=issues)
    if problems:
        raise FactoryError("outside the administrator-defined scope: " + "; ".join(problems))
    return ident, entry


# ------------------------------------------------------------------ checkouts

def _repo_key(url: str) -> str:
    """owner/repo of any remote form (git@, https, the Anthropic git proxy URL)."""
    path = re.sub(r"^[a-z+]+://[^/]+/", "", url.strip())
    path = re.sub(r"^[^@/]+@[^:/]+:", "", path)
    parts = [p for p in path.removesuffix(".git").strip("/").split("/") if p]
    return "/".join(parts[-2:]).lower()


def same_repository(url_a: str, url_b: str) -> bool:
    return _repo_key(url_a) == _repo_key(url_b) and _repo_key(url_a).count("/") == 1


def find_checkout(factory: Factory, repo) -> Path:
    """The runner's checkout of a registered repository in this session.
    Only repositories attached to the session exist (and only those are
    served by the git proxy); the folder is <owner>-<repo>."""
    root = factory.repos_root
    candidates = []
    if root.is_dir():
        for depth1 in sorted(root.iterdir()):
            if depth1.name.startswith(("_", ".")) or not depth1.is_dir():
                continue
            for cand in [depth1, *sorted(p for p in depth1.iterdir() if p.is_dir() and not p.name.startswith("."))]:
                if (cand / ".git").exists():
                    candidates.append(cand)
    for cand in candidates:
        proc = git(["remote", "get-url", "origin"], cand, check=False)
        if proc.returncode == 0 and same_repository(proc.stdout.strip(), repo.remote):
            return cand
    raise FactoryError(f"{repo.name} is not attached to this session; the factory attaches "
                       f"{_repo_key(repo.remote)} with add_repo when the run selects it")


def clone_url(key: str) -> str:
    """github.com URL of owner/repo; the session's git config sends it through
    the Anthropic git proxy, which serves only repositories of this session."""
    return f"https://github.com/{key}"


def clone_attached(factory: Factory, repo, base_branch: str | None, run_id: str | None = None) -> Path | None:
    """Clone a repository that the factory session attached with the native
    `add_repo` tool, through the session's git proxy, into
    <repos_root>/<owner>/<repo> (where find_checkout looks). None when the
    proxy does not serve it (not attached yet); nothing else is tried."""
    import shutil
    key = _repo_key(repo.remote)
    if key.count("/") != 1 or not base_branch:
        return None
    dest = factory.repos_root / key
    if (dest / ".git").exists():
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / f".{dest.name}.cloning"
    shutil.rmtree(tmp, ignore_errors=True)
    proc = git(["clone", "-q", "--no-tags", "--depth=1", "--single-branch", "--branch", base_branch,
                clone_url(key), str(tmp)], dest.parent, check=False, timeout=1800)
    if proc.returncode != 0:
        shutil.rmtree(tmp, ignore_errors=True)
        return None
    tmp.rename(dest)
    if run_id:
        from . import events
        events.emit(factory, run_id, "workspace.attached", {"repository": repo.name, "base_branch": base_branch})
    return dest


def reattach_worktree(checkout: Path, wt: Path, branch: str, base_sha: str) -> bool:
    """A run's worktree lives on the developer's state volume, but its git
    metadata (and the run branch) lived in the previous session's checkout of
    the attached repository, which a new session clones afresh (shallow). Here
    the same folder is registered again as a worktree of this session's
    checkout, on factory/<run> at the recorded base; the working files are not
    touched (publishing re-checks their tree against the approved one).
    Returns False when the worktree already works."""
    import shutil
    top = git(["rev-parse", "--show-toplevel"], wt, check=False)
    if top.returncode == 0 and os.path.realpath(top.stdout.strip()) == os.path.realpath(wt):
        return False
    if not wt.is_dir() or not (wt / ".git").is_file():
        raise FactoryError(f"run worktree {wt} is missing; nothing was changed")
    if git(["cat-file", "-e", f"{base_sha}^{{commit}}"], checkout, check=False).returncode != 0:
        # Shallow clone of a base that moved since: fetch exactly the recorded commit.
        git(["fetch", "-q", "--no-tags", "--depth=1", "origin", base_sha], checkout, timeout=600)
    if git(["rev-parse", "--verify", "-q", f"refs/heads/{branch}"], checkout, check=False).returncode == 0:
        raise FactoryError(f"branch {branch} already exists in this session's checkout; publishing needs a person")
    hold = wt.parent / f".{wt.name}.reattach"
    shutil.rmtree(hold, ignore_errors=True)
    git(["worktree", "add", "-q", "--no-checkout", "-b", branch, str(hold), base_sha], checkout)
    link = (hold / ".git").read_text(encoding="utf-8").strip()           # "gitdir: <checkout>/.git/worktrees/<x>"
    meta = Path(link.split(":", 1)[1].strip())
    (meta / "gitdir").write_text(str(wt / ".git") + "\n", encoding="utf-8")
    (wt / ".git").write_text(link + "\n", encoding="utf-8")
    shutil.rmtree(hold)
    git(["reset", "-q"], wt)            # index from the base commit; working files unchanged
    return True


# ------------------------------------------------------------------ approvals from prompts

PHRASE_RE = re.compile(
    r"^\s*(?P<option>approve|revise|reject|answer|set|allow|accept|recheck|publish|select)\s+"
    r"(?P<run>[A-Za-z0-9][A-Za-z0-9._-]{3,79})\s+(?:(?P<decision>D\d{1,3})\s+)?(?P<code>[0-9a-f]{8})\b(?P<rest>.*)$",
    re.S)


def parse_phrase(text: str):
    m = PHRASE_RE.match(text or "")
    if not m:
        return None
    out = m.groupdict()
    out["rest"] = (out.get("rest") or "").strip()
    if out["option"] == "publish" and out["decision"]:
        return None
    if not out["decision"] and out["option"] != "publish" \
            and not re.match(r"^[A-Z][A-Z0-9]{1,9}-[1-9][0-9]{0,6}$", out["run"]):
        return None     # without a decision id, the run must be named by its Jira key
    return out          # a missing decision id then means "the one open decision that accepts this option"


class PromptAuthority:
    """Approval authority for one prompt the developer typed in their own
    session: the verified session creator, inside the administrator scope,
    who typed the confirmation code of exactly this subject."""

    def __init__(self, factory: Factory, prompt: str, ident: dict, entry: dict, publish: bool = False,
                 require_code: bool = True, offer: dict | None = None, channel: str = "claude-session-prompt"):
        self.factory, self.prompt, self.ident, self.entry, self.publish = factory, prompt, ident, entry, publish
        self.require_code, self.offer, self.channel = require_code, offer, channel

    def authorize(self, run_id, gate, actor, subject_sha=None, summary=None) -> dict:
        from . import approvals, state as st
        if actor.kind != "human":
            raise FactoryError("approvals are human only")
        if os.environ.get(approvals.AGENT_ENV):
            raise FactoryError("approvals cannot be recorded from inside an agent process")
        s = st.require_owner(self.factory, run_id, "approve")
        if s.get("owner_sub") != self.ident["sub"]:
            raise FactoryError("only the developer who started the run may approve it")
        problems = scope_problems(self.entry, s.get("environment"), s.get("work_type"),
                                  s.get("repository_order") or [], publish=self.publish or gate == "ship",
                                  factory=self.factory, issues=tuple(s["work_package"]["order"]))
        if problems:
            raise FactoryError("outside the administrator-defined scope: " + "; ".join(problems))
        if not subject_sha:
            raise FactoryError("an approval needs the digest of what is approved")
        base = {"channel": self.channel, "developer": self.entry["handle"], "sub": self.ident["sub"],
                "email": self.ident.get("email"), "session_id": self.ident["session_id"],
                "session_url": self.ident.get("session_url"),
                "prompt_sha256": hashlib.sha256(self.prompt.encode()).hexdigest(), "at": now_iso()}
        if not self.require_code:
            # Only a scope choice (which components to implement) is taken from a
            # plain reply; every protected decision still needs its code.
            from .choice import CHOICE_KINDS
            m = re.match(r"^decision (D\d+)$", gate or "")
            d = next((x for x in s.get("decisions", []) if m and x["id"] == m.group(1)), None)
            if not d or d["kind"] not in CHOICE_KINDS:
                raise FactoryError("this decision needs the typed confirmation code")
            return {**base, "kind": "choice", "subject_sha256": subject_sha}
        if self.offer is not None:
            # A plain reply ("yes", "publish") to the one confirmation the factory
            # presented in this conversation just before: valid only for exactly
            # the digest that was presented (see make_offer / take_offer).
            if self.offer.get("subject") != subject_sha or self.offer.get("run_id") != run_id:
                raise FactoryError("what is being approved changed after it was presented; nothing was approved")
            return {**base, "confirmed": "reply to the presented confirmation", "offered_at": self.offer.get("at"),
                    "subject_sha256": subject_sha}
        code = approvals.confirmation_code(subject_sha)
        phrase = parse_phrase(self.prompt)
        if phrase and phrase["run"] != run_id:
            from .choice import resolve_run
            try:
                phrase["run"] = resolve_run(self.factory, phrase["run"])
            except FactoryError:
                pass
        if not phrase or phrase["code"] != code or phrase["run"] != run_id:
            raise FactoryError(f"the typed confirmation code does not match what is being approved ({code})")
        return {**base, "confirmed_code": code}


def _read_proc(pid: int):
    """(ppid, argv, starttime) of a Linux process from /proc (readable even for
    the non-dumpable Claude Code processes of the runner image). starttime is
    clock ticks since boot: it cannot be changed by the process."""
    with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as fh:
        stat = fh.read()
    fields = stat[stat.rindex(")") + 2:].split()
    with open(f"/proc/{pid}/cmdline", "rb") as fh:
        argv = [a.decode(errors="replace") for a in fh.read().split(b"\0") if a]
    return int(fields[1]), argv, int(fields[19])


def _list_pids():
    return [int(n) for n in os.listdir("/proc") if n.isdigit()]


def _is_claude(argv) -> bool:
    return bool(argv) and os.path.basename(argv[0]) == "claude"


def prompt_origin_problem(payload: dict, start_pid: int | None = None, read_proc=_read_proc,
                          list_pids=_list_pids) -> str | None:
    """Why this UserPromptSubmit event must not count as the developer's own
    prompt, or None. Accepted only from the session's top-level Claude Code
    process: the first Claude Code ancestor of this hook must be a direct
    child of the container's runner, which is the first process started after
    PID 1 (start times cannot be forged, unlike a process's arguments). A
    `claude -p` started by an agent, under a fake "runner" or re-parented to
    PID 1, and subagent prompts all fail."""
    if any(payload.get(k) for k in ("agent_id", "agent_type", "subagent_type")):
        return "the prompt came from a subagent"
    pid = start_pid or os.getppid()
    try:
        for _ in range(64):
            if pid <= 1:
                return "no Claude Code session process above this hook"
            ppid, argv, _st = read_proc(pid)
            if _is_claude(argv) and "self-hosted-runner" not in argv:
                if ppid <= 1:
                    return "the prompt did not come from the session's own Claude Code process"
                rppid, rargv, rstart = read_proc(ppid)
                if not (_is_claude(rargv) and "self-hosted-runner" in rargv and rppid == 1):
                    return "the prompt did not come from the session's own Claude Code process"
                for other in list_pids():
                    if other in (1, ppid):
                        continue
                    try:
                        if read_proc(other)[2] < rstart:
                            return "the prompt did not come from the session's own Claude Code process"
                    except OSError:
                        continue      # exited meanwhile
                return None
            pid = ppid
    except (OSError, ValueError, IndexError):
        return "the hook's process ancestry could not be verified"
    return "the hook's process ancestry is too deep"


def parse_answers(rest: str) -> dict:
    """`Q1=text; Q2=text` (or one per line)."""
    out = {}
    for part in re.split(r"[;\n]", rest or ""):
        m = re.match(r"^\s*(Q\d{1,3})\s*[=:]\s*(.+?)\s*$", part)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def act_on_prompt(factory: Factory, prompt: str, ident: dict | None = None) -> dict | None:
    """Run the decision or publish a typed phrase confirms. None when the
    prompt is not an approval phrase (ordinary chat)."""
    from . import approvals, decisions, ship, state as st
    phrase = parse_phrase(prompt)
    if not phrase:
        return None
    if phrase["decision"] is None and phrase["option"] != "publish" and not st.STORY_KEY_RE.match(phrase["run"]):
        return None
    ident, entry = developer(factory, ident)
    from .choice import resolve_run
    run_id = resolve_run(factory, phrase["run"])
    if phrase["option"] != "publish" and not phrase["decision"]:
        s = st.load(factory, run_id)
        fits = [d["id"] for d in s.get("decisions", []) if d["status"] == "open"
                and phrase["option"] in decisions.OPTIONS.get(d["kind"], ())]
        if len(fits) != 1:
            raise FactoryError(f"{'no' if not fits else 'more than one'} open decision accepts "
                               f"'{phrase['option']}' here; use the exact phrase the factory showed")
        phrase["decision"] = fits[0]
    authority = PromptAuthority(factory, prompt, ident, entry, publish=phrase["option"] == "publish")
    return _carry_out(factory, run_id, phrase["decision"], phrase["option"], phrase["rest"], authority,
                      ident, entry, "typed in the developer's session")


def _carry_out(factory: Factory, run_id: str, decision: str | None, option: str, rest: str,
               authority: PromptAuthority, ident: dict, entry: dict, note: str) -> dict:
    from . import decisions, ship
    previous = getattr(factory, "approval_authority", None)
    factory.approval_authority = authority
    try:
        if option == "publish":
            result = ship.publish(factory, run_id, by=entry["name"], note=note)
            return {"kind": "published", "run_id": run_id, "result": result}
        kwargs = {}
        if option == "answer":
            kwargs["answers"] = parse_answers(rest)
        elif option == "set":
            kwargs["reviewer"] = rest.split()[0] if rest else None
        elif option == "select":
            kwargs["repositories"] = [x for x in re.split(r"[\s,]+", rest) if x]
        else:
            kwargs["note"] = rest
        out = decisions.resolve(factory, run_id, decision, option, by=entry["name"], **kwargs)
        from . import engine, events
        events.emit(factory, run_id, "cloud.prompt_decision",
                    {"decision": decision, "option": option, "developer": entry["handle"],
                     "session": ident.get("session_id")})
        open_ = [d["id"] for d in out.get("decisions", []) if d["status"] == "open"]
        if not open_ and out["status"] == "BLOCKED":
            out = engine.resume(factory, run_id, f"resumed after {decision} {option} by {entry['handle']}")
        return {"kind": "decided", "run_id": run_id, "decision": decision, "option": option,
                "status": out["status"], "open_decisions": open_}
    finally:
        if previous is None:
            factory.__dict__.pop("approval_authority", None)
        else:
            factory.approval_authority = previous


# ------------------------------------------------------------------ plain-language confirmations
# Claude presents one protected confirmation with `factory cloud ask` (it records
# the exact digest, bound to this conversation); the developer's very next
# message decides it. Every prompt consumes the pending confirmation, so a
# "yes" can only ever answer the question asked immediately before it, never
# an older or unrelated one, and never in another conversation or account.

OFFER_TTL_S = 3600
_NEGATIVE_RE = re.compile(r"\b(no|nope|not|don'?t|do not|never|wait|stop|hold|cancel|reject\w*|deny|later|"
                          r"instead|but|except|unless|change|revise)\b|\?")
_AFFIRMATIVE_RE = re.compile(r"\b(yes|yep|yeah|ok|okay|sure|approve[ds]?|go ahead|go for it|proceed|confirm(ed)?|"
                             r"publish|ship it|lgtm|looks good|do it|please do|sounds good|agreed|update the pr|"
                             r"push( it)?|correct|accept(ed)?|allow(ed)?|right)\b")
# The developer confirms the option that was presented; "reject"/"revise" offers
# are confirmed the same way ("yes"), never inferred from a negative reply.


def is_affirmative(prompt: str) -> bool:
    text = " ".join((prompt or "").lower().replace("’", "'").split())
    if not text or len(text) > 120:
        return False
    return bool(_AFFIRMATIVE_RE.search(text)) and not _NEGATIVE_RE.search(text)


def _offer_path(factory: Factory, key: str) -> Path:
    return factory.runs_dir / ".offers" / f"{key}.json"


def make_offer(factory: Factory, ref: str, option: str, decision: str | None = None, text: str = "") -> dict:
    """Record the one confirmation Claude is about to ask the developer for in
    this conversation (replacing any earlier one) and describe it."""
    import time
    from . import approvals, decisions, state as st
    from .choice import CHOICE_KINDS, resolve_run, story_label
    from .common import cloud_session_key, write_json_atomic
    key = cloud_session_key()
    if not key:
        raise FactoryError("no cloud conversation to ask in")
    ident, entry = developer(factory)
    run_id = resolve_run(factory, ref)
    s = st.require_owner(factory, run_id, "see")
    if s.get("owner_sub") != ident["sub"]:
        raise FactoryError("only the developer who started the run can confirm it")
    label = story_label(s)
    if option == "publish":
        if s["status"] != "COMPLETED" or s["gates"]["ship"].get("approved"):
            raise FactoryError(f"{label} has nothing to publish now (status {s['status']})")
        sha = approvals.subject(factory, s, "ship")["sha256"]
        info = s.get("repositories") or {}
        repos = ", ".join(f"{n} into {(info.get(n) or {}).get('pr_target') or (info.get(n) or {}).get('base_branch')}"
                          for n in s.get("repository_order") or [])
        did, asking = "ship", (f"publish {label}: commit the reviewed changes, push {s.get('branch')} and open "
                               f"draft PRs ({repos})")
    else:
        fits = [d for d in s.get("decisions", []) if d["status"] == "open" and d["kind"] not in CHOICE_KINDS
                and option in decisions.OPTIONS.get(d["kind"], ()) and (not decision or d["id"] == decision)]
        if len(fits) != 1:
            raise FactoryError(f"{'no' if not fits else 'more than one'} open decision of {label} accepts "
                               f"'{option}'" + ("; name it with --decision" if fits else ""))
        d = fits[0]
        if option in ("revise", "set", "select", "answer") and not text.strip():
            raise FactoryError(f"'{option}' needs the developer's own words as --text")
        if option == "answer" and not parse_answers(text):
            raise FactoryError("answers go in --text as `Q1=...; Q2=...`")
        sha = decisions.option_subject(run_id, d, option)
        did, asking = d["id"], f"{option} for {label}: {d['summary']}" + (f" ({text.strip()})" if text.strip() else "")
    confirm, cancel = CLICK_LABELS.get(option, ("Confirm", "Cancel"))
    write_json_atomic(_offer_path(factory, key), {"run_id": run_id, "decision": did, "option": option,
                                                  "text": text.strip(), "subject": sha, "sub": ident["sub"],
                                                  "at": now_iso(), "epoch": time.time(), "asking": asking,
                                                  "confirm": confirm})
    return {"story": label, "asking": asking,
            "ask_with": {"question": f"{asking}?", "header": label[:12], "multiSelect": False,
                         "options": [{"label": confirm, "description": "records your decision"},
                                     {"label": cancel, "description": "nothing is approved"}]},
            "how": "ask with the AskUserQuestion tool exactly as `ask_with` gives it (the developer clicks); or ask "
                   "in plain words: their next message decides (yes / approve / publish confirms only this)"}


CLICK_LABELS = {"approve": ("Approve", "Request changes"), "publish": ("Publish", "Cancel"),
                "reject": ("Reject", "Keep it"), "revise": ("Send back with these changes", "Cancel"),
                "allow": ("Allow", "Reject"), "accept": ("Accept", "Reject")}


def peek_offer(factory: Factory) -> dict | None:
    """The confirmation presented in this conversation, left in place."""
    from .common import cloud_session_key, read_json
    key = cloud_session_key()
    path = _offer_path(factory, key) if key else None
    if not path or not path.is_file():
        return None
    try:
        offer = read_json(path)
    except (OSError, ValueError, FactoryError):
        return None
    return offer if isinstance(offer, dict) else None


def take_offer(factory: Factory) -> dict | None:
    """The confirmation presented in this conversation, removed: every prompt
    consumes it, whatever the prompt says."""
    from .common import cloud_session_key, read_json
    key = cloud_session_key()
    if not key:
        return None
    path = _offer_path(factory, key)
    if not path.is_file():
        return None
    try:
        offer = read_json(path)
    except (OSError, ValueError, FactoryError):
        offer = None
    try:
        path.unlink()
    except OSError:
        return None             # someone else consumed it
    return offer if isinstance(offer, dict) else None


def act_on_reply(factory: Factory, prompt: str, offer: dict, ident: dict | None = None,
                 channel: str = "claude-session-prompt") -> dict:
    """Carry out a presented confirmation the developer's own reply (or click) accepted."""
    import time
    if time.time() - float(offer.get("epoch") or 0) > OFFER_TTL_S:
        raise FactoryError("the confirmation was presented more than an hour ago; ask again")
    ident, entry = developer(factory, ident)
    if offer.get("sub") != ident["sub"]:
        raise FactoryError("the confirmation was presented to another account")
    authority = PromptAuthority(factory, prompt, ident, entry, publish=offer["option"] == "publish", offer=offer,
                                channel=channel)
    return _carry_out(factory, offer["run_id"], None if offer["decision"] == "ship" else offer["decision"],
                      offer["option"], offer.get("text") or "", authority, ident, entry,
                      "confirmed in the developer's session")


def confirmation_phrases(factory: Factory, run_id: str) -> list:
    """What the developer types in chat for each open decision (and publish)."""
    from . import approvals, decisions, state as st
    from .choice import CHOICE_KINDS, resolve_run
    s = st.load(factory, run_id)
    out = []
    ref = run_id
    key = s["work_package"]["order"][0]
    try:
        if resolve_run(factory, key) == run_id:
            ref = key                  # developers type the Jira key, not the run id
    except FactoryError:
        pass
    open_ = [d for d in s.get("decisions", []) if d.get("status") == "open"]
    for d in open_:
        if d["kind"] in CHOICE_KINDS:
            continue                   # chosen with a plain reply (see choice.describe), no code
        for option in decisions.OPTIONS.get(d["kind"], ()):
            code = approvals.confirmation_code(decisions.option_subject(run_id, d, option))
            unique = sum(option in decisions.OPTIONS.get(x["kind"], ()) for x in open_) == 1
            target = f"{ref}" if (unique and ref != run_id) else f"{run_id} {d['id']}"
            extra = {"revise": " <what the plan must change>", "set": " @reviewer-handle",
                     "select": " " + " ".join(c["repository"] for c in d.get("details", {}).get("candidates", [])
                                               if c.get("selectable")),
                     "answer": " " + "; ".join(f"{q['id']}=<answer>" for q in d.get("details", {}).get("questions", []))
                     }.get(option, "")
            out.append({"decision": d["id"], "kind": d["kind"], "option": option,
                        "type": f"{option} {target} {code}{extra}"})
    if s["status"] == "COMPLETED" and not s["gates"]["ship"].get("approved"):
        try:
            subj = approvals.subject(factory, s, "ship")
            out.append({"decision": "ship", "kind": "publish", "option": "publish",
                        "type": f"publish {ref} {approvals.confirmation_code(subj['sha256'])}"})
        except FactoryError:
            pass
    return out
