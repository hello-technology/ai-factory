"""OS-level isolation shared by agents and controller checks.

One home for what the factory isolates at the operating-system level:

- CREDENTIALS: never readable by sandboxed processes (SSH keys, cloud and
  cluster configs, GitHub CLI, Docker client config, password stores, the
  Claude login). Build-tool registry credentials (BUILD_CREDENTIALS) stay
  readable so private dependencies install, unless
  [isolation].hide_build_credentials is set; agents still cannot open them
  directly (guard) and logs are redacted.
- Writes: only the run's worktrees, build caches and temporary directories.
- Docker: the daemon socket is unreachable, so code under test cannot start,
  inspect or mount anything through Docker. The environment broker (env.py)
  is the only way to containers. A repository may opt in with
  `checks_docker = true` for Testcontainers-style tests.
- Network: open. Agents reach it through the factory egress proxy
  (egress.py), which applies [isolation].blocked_hosts.

Agents' Bash runs in Claude Code's sandbox (Seatbelt on macOS) configured from
these lists (local.py); the controller's own checks run under `sandbox-exec`
with the profile below.
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

SANDBOX_EXEC = "/usr/bin/sandbox-exec"

# Relative to $HOME. Never readable inside the sandbox.
CREDENTIALS = (".ssh", ".aws", ".azure", ".gnupg", ".kube", ".docker", ".config/gh", ".config/gcloud",
               ".config/op", ".password-store", ".netrc", ".git-credentials", ".config/git/credentials",
               ".pypirc", ".vault-token", ".terraform.d", ".claude.json", ".claude/.credentials.json",
               "Library/Keychains", "Library/Cookies",
               # The factory host's environment secret, developer policy and backups.
               "Library/Application Support/ai-factory")
# Package-registry credentials that dependency installs may need.
BUILD_CREDENTIALS = (".npmrc", ".yarnrc", ".yarnrc.yml", ".gradle/gradle.properties", ".m2/settings.xml",
                     ".m2/settings-security.xml", ".pub-cache/credentials.json")
# Long-lived build daemons started outside the sandbox. A sandboxed client
# that finds one in its registry hands it the build, which then runs
# unsandboxed (verified with Gradle). Their registries are unreadable and
# unwritable inside the sandbox, so a sandboxed build starts its own daemon or
# none (and GRADLE_OPTS disables the shared daemon for ordinary builds).
SHARED_DAEMONS = (".gradle/daemon",)
NO_SHARED_DAEMON_OPTS = "-Dorg.gradle.daemon=false"
# Writable build caches, relative to $HOME.
CACHES = (".gradle", ".m2/repository", ".npm", ".yarn", ".pnpm-store", ".local/share/pnpm", ".bun",
          ".cache", ".pub-cache", ".nx", "Library/Caches", ".android", ".dartServer", ".flutter-devtools",
          ".fvm", ".nvm/.cache")
SYSTEM_WRITE = ("/private/tmp", "/private/var/folders", "/dev", "/tmp")
DOCKER_SOCKETS = ("/var/run/docker.sock", "~/.docker/run/docker.sock", "~/.colima/default/docker.sock",
                  "~/.rd/docker.sock", "~/.orbstack/run/docker.sock")

# Environment variables never passed to agents or checks.
SECRET_ENV_RE = re.compile(r"(TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_KEY|API_KEY|ACCESS_KEY|AUTH)",
                           re.IGNORECASE)
SECRET_ENV_PREFIXES = ("AWS_", "AZURE_", "GOOGLE_", "GCLOUD_", "GH_", "GITHUB_", "NPM_CONFIG__AUTH", "SSH_AUTH",
                       "DOCKER_", "KUBECONFIG", "VAULT_", "OP_", "TF_VAR_", "SENTRY_", "SLACK_", "JIRA_",
                       "ATLASSIAN_")
# Needed by the agent process itself (Claude Code authentication), if set.
AGENT_AUTH_ENV = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL")


def home_paths(rel_paths, home: str | None = None) -> list:
    home = home or os.environ.get("HOME", "")
    return [str(Path(home) / p) for p in rel_paths]


def no_shared_daemons(env: dict, daemon_dir=None) -> dict:
    """Build environment that never joins a daemon started outside the sandbox:
    no shared daemon, and (given `daemon_dir`, inside the run's own folder) a
    private daemon registry instead of ~/.gradle/daemon, which the sandbox
    makes unreadable and unwritable."""
    opts = env.get("GRADLE_OPTS", "")
    add = [NO_SHARED_DAEMON_OPTS]
    if daemon_dir:
        Path(daemon_dir).mkdir(parents=True, exist_ok=True)
        add.append(f"-Dorg.gradle.daemon.registry.base={daemon_dir}")
    for opt in add:
        if opt not in opts:
            opts = (opts + " " + opt).strip()
    env["GRADLE_OPTS"] = opts
    return env


def egress_env(env: dict, port: int) -> dict:
    """Route a build through the factory egress proxy (curl, npm, pip, the JVM)."""
    url = f"http://127.0.0.1:{port}"
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env[k] = url
    env["NO_PROXY"] = env["no_proxy"] = "localhost,127.0.0.1,::1"
    return jvm_proxy_env(env, port)


def jvm_proxy_env(env: dict, port: int) -> dict:
    """JVMs (Gradle, its daemon and test workers) ignore HTTP(S)_PROXY."""
    jvm = (f"-Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort={port} -Dhttps.proxyHost=127.0.0.1 "
           f"-Dhttps.proxyPort={port} -Dhttp.nonProxyHosts=localhost|127.0.0.1|::1 "
           # IPv4 sockets: the sandbox's loopback rule does not match IPv4-mapped
           # IPv6 (::ffff:127.0.0.1), which dual-stack JVM sockets use.
           "-Djava.net.preferIPv4Stack=true")
    for k in ("JAVA_TOOL_OPTIONS", "GRADLE_OPTS"):
        env[k] = (env.get(k, "") + " " + jvm).strip()
    return env


def denied_reads(isolation: dict | None = None, home: str | None = None) -> list:
    rel = list(CREDENTIALS) + list(SHARED_DAEMONS)
    if (isolation or {}).get("hide_build_credentials"):
        rel += list(BUILD_CREDENTIALS)
    return home_paths(rel, home)


def safe_env(env: dict, keep=()) -> dict:
    """Environment without credentials: secret-looking variables are dropped."""
    out = {}
    for k, v in env.items():
        if k in keep:
            out[k] = v
        elif SECRET_ENV_RE.search(k) or k.startswith(SECRET_ENV_PREFIXES):
            continue
        else:
            out[k] = v
    return out


def available() -> bool:
    return sys.platform == "darwin" and os.path.exists(SANDBOX_EXEC)


def _q(path) -> str:
    return '"' + str(path).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _variants(path) -> set:
    return {str(path), os.path.realpath(path)}


def profile(writable, home: str | None = None, docker: bool = False, isolation: dict | None = None,
            egress_only: bool = False) -> str:
    home = home or os.environ.get("HOME", "")
    allow_write = [Path(p) for p in writable] + [Path(home) / p for p in CACHES] + [Path(p) for p in SYSTEM_WRITE]
    rules = ["(version 1)", "(allow default)"]
    reads = " ".join(f"(subpath {_q(v)})" for p in denied_reads(isolation, home) for v in _variants(p))
    rules.append(f"(deny file-read* {reads})")
    keep = " ".join(f"(require-not (subpath {_q(v)}))" for p in allow_write for v in _variants(p))
    rules.append(f"(deny file-write* (require-all {keep}))")
    daemons = " ".join(f"(subpath {_q(v)})" for p in home_paths(SHARED_DAEMONS, home) for v in _variants(p))
    rules.append(f"(deny file-write* {daemons})")
    if egress_only:
        # Only loopback: the factory egress proxy (blocked_hosts) and local services.
        rules.append('(deny network-outbound (remote ip "*:*"))')
        rules.append('(allow network-outbound (remote ip "localhost:*"))')
    if not docker:
        socks = [s.replace("~", home, 1) if s.startswith("~") else s for s in DOCKER_SOCKETS]
        lits = " ".join(f"(remote unix-socket (path-literal {_q(v)}))" for s in socks for v in _variants(s))
        rules.append(f"(deny network-outbound {lits})")
    return "\n".join(rules)


def wrap(argv, writable, home: str | None = None, docker: bool = False, isolation: dict | None = None,
         egress_only: bool = False) -> list:
    """argv run under the Seatbelt profile (macOS); unchanged elsewhere."""
    if not available():
        return list(argv)
    return [SANDBOX_EXEC, "-p", profile(writable, home, docker, isolation, egress_only), *argv]


def describe() -> str:
    return "seatbelt (sandbox-exec)" if available() else "none (sandbox-exec unavailable)"
