"""Version-controlled registry of authorized repositories (registry/repositories.toml)."""
from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .common import REPO_NAME_RE, Factory, FactoryError, expand_path

ENVIRONMENTS = ("development", "test", "staging", "production")
STACKS = {"spring-gradle", "gradle-library", "nx-web", "flutter-fvm", "infra", "sandbox"}
# Areas a developer-selected scope covers without a scope-expansion approval.
SCOPE_AREAS = {"backend": {"backend", "shared"}, "frontend": {"frontend", "shared"},
               "mobile": {"mobile", "shared"}, "full": None, "auto": None}
AREAS = {"backend", "frontend", "mobile", "shared", "ops"}
# Check commands run without a shell. argv[0] is a repository wrapper
# (./gradlew) or one of these tools.
CHECK_TOOLS = {"yarn", "npm", "fvm", "flutter", "dart", "docker"}
_WRAPPER_RE = re.compile(r"^\./[A-Za-z0-9._-]+$")
_SHELL_CHARS = set(";|&`$<>\n\r")
_BRANCH_RE = re.compile(r"^(?!-)(?!.*\.\.)(?!.*//)[A-Za-z0-9._/-]{1,200}(?<![/.])$")


@dataclass(frozen=True)
class Check:
    name: str
    argv: tuple
    timeout_s: int


@dataclass(frozen=True)
class Repo:
    name: str
    remote: str
    path: str
    base_branch: str
    stack: str
    area: str
    depends_on: tuple = ()
    checks: tuple = ()
    compose_file: str | None = None
    checks_env: bool = False       # start the compose environment (env broker) before controller checks
    checks_docker: bool = False    # let checks reach the Docker daemon (Testcontainers); weakens isolation
    ai_policy: dict = field(default_factory=dict, hash=False, compare=False)
    sandbox: bool = False
    # Target environment -> this repository's branch for it (its base and PR
    # target). Explicit per repository; without a table only development maps
    # (to base_branch). Never a fallback to another environment.
    environments: dict = field(default_factory=dict, hash=False, compare=False)
    # Repository discovery evidence curated by the administrator (version-controlled):
    # summary, owns (domain concepts, APIs), jira_components. Never inferred.
    discovery: dict = field(default_factory=dict, hash=False, compare=False)

    @property
    def ai_approved(self) -> bool:
        return self.ai_policy.get("approved") is True

    def ai_approved_for(self, environment: str | None) -> bool:
        """Owner-approved AI use for this environment (ai_policy.environments limits it)."""
        envs = self.ai_policy.get("environments")
        return self.ai_approved and (envs is None or environment in envs)

    @property
    def infrastructure(self) -> bool:
        return self.ai_policy.get("change_class") == "infrastructure"

    def branch_for(self, environment: str) -> str:
        branch = self.environments.get(environment)
        if not branch:
            have = ", ".join(f"{e}={b}" for e, b in sorted(self.environments.items())) or "none"
            raise FactoryError(f"{self.name} has no branch for the {environment} environment "
                               f"(configured: {have}); it cannot take part in a {environment} run")
        return branch


def normalize_remote(url: str) -> str:
    """host/owner/repo for network remotes, real path for local ones. Drops credentials."""
    url = url.strip()
    if os.path.isabs(url):
        return os.path.realpath(url).rstrip("/").removesuffix(".git")
    m = re.match(r"^(?:[^@/]+@)?([^:/]+):(?!//)(.+)$", url)  # scp-like git@host:owner/repo
    if m and "://" not in url:
        host, path = m.group(1), m.group(2)
    else:
        parts = urlsplit(url)
        if not parts.scheme or not parts.hostname:
            raise FactoryError("unrecognized remote URL format")
        host, path = parts.hostname, parts.path
        if parts.scheme == "file":
            return os.path.realpath(path).rstrip("/").removesuffix(".git")
    path = path.strip("/").removesuffix(".git")
    return f"{host.lower()}/{path}"


def _has_credentials(url: str) -> bool:
    if "://" in url:
        netloc = urlsplit(url).netloc
        return "@" in netloc and (":" in netloc.split("@")[0] or len(netloc.split("@")[0]) > 15)
    return False


class Registry:
    def __init__(self, factory: Factory, repos: dict):
        self.factory = factory
        self.repos = repos

    def get(self, name: str) -> Repo:
        try:
            return self.repos[name]
        except KeyError:
            raise FactoryError(f"repository {name!r} is not in the registry")

    def local_path(self, repo: Repo) -> Path:
        if getattr(self.factory, "cloud_mode", False) and not repo.sandbox:
            from . import cloud
            return cloud.find_checkout(self.factory, repo)
        if repo.path.startswith("~") or os.path.isabs(repo.path):
            return expand_path(repo.path, f"{repo.name}.path")
        return Path(os.path.normpath(self.factory.repos_root / repo.path))

    def order(self, names) -> list:
        """Dependency order (dependencies first) of the given repositories."""
        names = list(dict.fromkeys(names))
        for n in names:
            self.get(n)
        selected, done, out = set(names), set(), []

        def visit(n, stack):
            if n in done:
                return
            if n in stack:
                raise FactoryError(f"dependency cycle: {' -> '.join(stack + [n])}")
            for dep in self.repos[n].depends_on:
                if dep in selected:
                    visit(dep, stack + [n])
            done.add(n)
            out.append(n)

        for n in names:
            visit(n, [])
        return out

    def missing_dependencies(self, names) -> dict:
        """Registry dependencies of the selection that are not selected."""
        sel = set(names)
        return {n: [d for d in self.repos[n].depends_on if d not in sel] for n in names
                if any(d not in sel for d in self.repos[n].depends_on)}


def _check_list(name, raw) -> tuple:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise FactoryError(f"{name}.checks must be an array of tables")
    checks, seen = [], set()
    for i, item in enumerate(raw):
        where = f"{name}.checks[{i}]"
        if not isinstance(item, dict):
            raise FactoryError(f"{where} must be a table")
        cname, argv, timeout = item.get("name"), item.get("argv"), item.get("timeout_s", 1800)
        if not isinstance(cname, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,40}", cname or ""):
            raise FactoryError(f"{where}.name must be a short lowercase identifier")
        if cname in seen:
            raise FactoryError(f"{where}.name {cname!r} is duplicated")
        seen.add(cname)
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a for a in argv):
            raise FactoryError(f"{where}.argv must be a non-empty array of strings")
        if not (argv[0] in CHECK_TOOLS or _WRAPPER_RE.match(argv[0])):
            raise FactoryError(f"{where}.argv[0] {argv[0]!r} must be a repository wrapper (./x) "
                               f"or one of {sorted(CHECK_TOOLS)}")
        if any(_SHELL_CHARS & set(a) for a in argv):
            raise FactoryError(f"{where}.argv contains shell metacharacters")
        low = " ".join(argv).lower()
        if "publish" in low or "dev_db_test" in low or "--init-script" in low:
            raise FactoryError(f"{where}.argv uses a blocked option")
        if not isinstance(timeout, int) or not 1 <= timeout <= 7200:
            raise FactoryError(f"{where}.timeout_s must be 1..7200")
        checks.append(Check(cname, tuple(argv), timeout))
    return tuple(checks)


def _read_toml(path: Path) -> list:
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    except FileNotFoundError:
        raise FactoryError(f"missing registry: {path}")
    except tomllib.TOMLDecodeError as exc:
        raise FactoryError(f"invalid registry {path}: {exc}")
    if data.get("schema_version") != 1:
        raise FactoryError(f"{path.name}: schema_version must be 1")
    raw = data.get("repository", [])
    if not isinstance(raw, list):
        raise FactoryError(f"{path.name}: [[repository]] entries expected")
    return raw


def _sandbox_entries(factory: Factory) -> list:
    """Synthetic repositories for local smoke tests. Remote and path must both
    live under workspace.sandbox_root, so the overlay cannot authorize (or
    approve) a real repository."""
    path = factory.sandbox_registry_path
    if not path.exists():
        return []
    if not factory.sandbox_root:
        raise FactoryError("registry/sandbox.toml exists but workspace.sandbox_root is not configured")
    raw = _read_toml(path)
    root = os.path.realpath(factory.sandbox_root)
    for item in raw:
        name = item.get("name", "?")
        if item.get("sandbox") is not True:
            raise FactoryError(f"sandbox entry {name} must set sandbox = true")
        for key in ("remote", "path"):
            value = item.get(key)
            if not isinstance(value, str) or not os.path.isabs(value) or \
                    not (os.path.realpath(value) + os.sep).startswith(root + os.sep):
                raise FactoryError(f"sandbox entry {name}: {key} must be an absolute path under sandbox_root")
    return raw


def load_registry(factory: Factory) -> Registry:
    raw = _read_toml(factory.registry_path)
    if not raw:
        raise FactoryError("registry must define at least one [[repository]]")
    raw = raw + _sandbox_entries(factory)
    repos = {}
    for item in raw:
        name = item.get("name")
        if not isinstance(name, str) or not REPO_NAME_RE.match(name):
            raise FactoryError(f"invalid repository name: {name!r}")
        if name in repos:
            raise FactoryError(f"duplicate repository: {name}")
        remote = item.get("remote")
        if not isinstance(remote, str) or not remote:
            raise FactoryError(f"{name}.remote is required")
        if _has_credentials(remote):
            raise FactoryError(f"{name}.remote must not contain credentials")
        normalize_remote(remote)
        for key in ("path", "base_branch", "stack", "area"):
            if not isinstance(item.get(key), str) or not item[key]:
                raise FactoryError(f"{name}.{key} is required")
        if not _BRANCH_RE.match(item["base_branch"]):
            raise FactoryError(f"{name}.base_branch is not a valid branch name")
        if item["stack"] not in STACKS:
            raise FactoryError(f"{name}.stack must be one of {sorted(STACKS)}")
        if item["area"] not in AREAS:
            raise FactoryError(f"{name}.area must be one of {sorted(AREAS)}")
        deps = item.get("depends_on", [])
        if not isinstance(deps, list) or not all(isinstance(d, str) for d in deps):
            raise FactoryError(f"{name}.depends_on must be an array of names")
        policy = item.get("ai_policy", {})
        if not isinstance(policy, dict):
            raise FactoryError(f"{name}.ai_policy must be a table")
        if "environments" in policy and (not isinstance(policy["environments"], list)
                                         or not set(policy["environments"]) <= set(ENVIRONMENTS)):
            raise FactoryError(f"{name}.ai_policy.environments must be a subset of {list(ENVIRONMENTS)}")
        if policy.get("change_class") not in (None, "infrastructure"):
            raise FactoryError(f"{name}.ai_policy.change_class must be \"infrastructure\" when set")
        for key in ("secret_paths", "protected_paths"):
            vals = policy.get(key, [])
            if not isinstance(vals, list) or not all(isinstance(v, str) and v and not v.startswith("/")
                                                     and ".." not in v for v in vals):
                raise FactoryError(f"{name}.ai_policy.{key} must be relative paths inside the repository")
        compose = item.get("compose_file")
        if compose is not None and (not isinstance(compose, str) or ".." in compose or compose.startswith("/")):
            raise FactoryError(f"{name}.compose_file must be a relative path inside the repository")
        for flag in ("checks_env", "checks_docker"):
            if not isinstance(item.get(flag, False), bool):
                raise FactoryError(f"{name}.{flag} must be true or false")
        if item.get("checks_env") and not compose:
            raise FactoryError(f"{name}.checks_env needs compose_file")
        envs = item.get("environments", {"development": item["base_branch"]})
        if not isinstance(envs, dict) or not envs:
            raise FactoryError(f"{name}.environments must be a table of environment = branch")
        for env, branch in envs.items():
            if env not in ENVIRONMENTS:
                raise FactoryError(f"{name}.environments: unknown environment {env!r} "
                                   f"(allowed: {', '.join(ENVIRONMENTS)})")
            if not isinstance(branch, str) or not _BRANCH_RE.match(branch) or branch.startswith("factory/"):
                raise FactoryError(f"{name}.environments.{env} is not a valid branch name")
        if len(set(envs.values())) != len(envs):
            raise FactoryError(f"{name}.environments maps two environments to the same branch")
        disc = item.get("discovery", {})
        if not isinstance(disc, dict) or set(disc) - {"summary", "owns", "jira_components"}:
            raise FactoryError(f"{name}.discovery may only set summary, owns, jira_components")
        if not isinstance(disc.get("summary", ""), str) or any(
                not isinstance(disc.get(k, []), list) or not all(isinstance(x, str) for x in disc.get(k, []))
                for k in ("owns", "jira_components")):
            raise FactoryError(f"{name}.discovery: summary is text, owns and jira_components are lists of text")
        repos[name] = Repo(name=name, remote=remote, path=item["path"], base_branch=item["base_branch"],
                           stack=item["stack"], area=item["area"], depends_on=tuple(deps),
                           checks=_check_list(name, item.get("checks")), compose_file=compose,
                           checks_env=item.get("checks_env", False), checks_docker=item.get("checks_docker", False),
                           ai_policy=policy, sandbox=item.get("sandbox") is True, environments=dict(envs),
                           discovery=dict(disc))
    for repo in repos.values():
        for dep in repo.depends_on:
            if dep not in repos:
                raise FactoryError(f"{repo.name}.depends_on references unknown repository {dep!r}")
            if dep == repo.name:
                raise FactoryError(f"{repo.name} depends on itself")
    registry = Registry(factory, repos)
    registry.order(list(repos))  # rejects cycles
    return registry
