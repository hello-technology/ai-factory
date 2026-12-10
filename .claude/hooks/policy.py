"""Policy data for the factory PreToolUse guard (guard.py).

All patterns are matched case-insensitively against lower-cased paths, because
the default macOS file system is case-insensitive.

Changing anything here changes what agents can do: add a test case to
tests/hooks/test_guard.py for every new allow or deny path.
"""

# Fallback when config/factory.toml has no [workspace].worktrees_root.
DEFAULT_WORKTREES_ROOT = "~/.factory/worktrees"

# Hook payload fields that identify the calling subagent. Verified in Phase C
# (Claude Code 2.1.326): subagent tool calls carry `agent_id` and `agent_type`
# (the agent's name); main-session calls carry neither. A call with an
# `agent_id` but no recognizable type is treated as an unknown, read-only agent.
AGENT_FIELDS = ("agent_type", "agent_name", "subagent_type")
AGENT_ID_FIELD = "agent_id"
# Set by the factory's programmatic executor (claude -p) on each agent process.
AGENT_ENV = "FACTORY_AGENT_ROLE"
FACTORY_ROLES = ("analyst", "implementer", "qa", "reviewer")

# Run files QA and the reviewer may not read (relative to runs/<run>/), so
# they never see the plan, implementer reasoning or each other's work.
ISOLATED_ROLE_HIDDEN = {
    "qa": ("analyst/plan*", "analyst/analysis*", "analyst/archive/*", "implementer/*", "reviewer/*",
           "iter-*/fix-request.json", "handoffs/*", "agents/*", "plan-feedback.md", "interrupted/*"),
    "reviewer": ("analyst/plan*", "analyst/analysis*", "analyst/archive/*", "implementer/*", "qa/*",
                 "iter-*/fix-request.json", "handoffs/*", "agents/*", "plan-feedback.md", "interrupted/*"),
}

# --- Secret material -------------------------------------------------------

# Paths relative to $HOME that hold credentials.
HOME_SECRET_PATHS = (
    ".ssh", ".aws", ".azure", ".gnupg", ".kube", ".docker", ".terraform.d",
    ".password-store", ".config/gh", ".config/gcloud", ".config/op",
    ".config/git/credentials", ".local/share/keyrings",
    ".git-credentials", ".netrc", ".npmrc", ".yarnrc", ".yarnrc.yml", ".pypirc",
    ".vault-token", ".gradle/gradle.properties", ".m2/settings.xml",
    ".m2/settings-security.xml", ".pub-cache/credentials.json", ".claude.json", ".claude/.credentials.json",
    "library/keychains", "library/cookies",
    # The factory host's environment secret, developer policy and backups.
    "library/application support/ai-factory",
)

# Directory names that hold credentials wherever they appear.
SECRET_DIR_NAMES = {
    ".ssh", ".aws", ".azure", ".gnupg", ".kube", ".password-store",
    "secrets", "credentials", "certificates", "certs", "keychains",
}

# A directory literally named `env` holds secrets (customer_app convention),
# except the typed accessors under lib/src/env.
ENV_DIR_EXCEPTIONS = ("/lib/src/env",)

# Basename patterns (fnmatch, lower case).
SECRET_BASENAMES = (
    ".env", ".env.*", "*.env", ".envrc",
    "*.pem", "*.key", "*.p12", "*.pfx", "*.p8", "*.jks", "*.keystore",
    "*.der", "*.cer", "*.crt", "*.mobileprovision", "*.certsigningrequest",
    "*.ppk", "*.ovpn", "*.kdbx",
    "id_rsa*", "id_dsa*", "id_ecdsa*", "id_ed25519*",
    "key.properties", "gradle.properties", "local.properties",
    "google-services.json", "googleservice-info.plist",
    "*service-account*.json", "*serviceaccount*.json", "firebase_options*.dart",
    "credentials", "credentials.*", "credentials*.json",
    ".git-credentials", ".netrc", "_netrc", ".npmrc", ".yarnrc", ".yarnrc.yml",
    ".pypirc", "kubeconfig", ".dockercfg", "matchfile",
    "*.tfvars", "*.tfstate", "*.tfstate.*",
    "secrets.*", "*.secret", "*.secrets", ".*_history",
    # Spring profiles other than the committed defaults carry environment
    # credentials (see each service's CLAUDE.md).
    "application-local.*", "application-dev.*", "application-development.*",
    "application-staging.*", "application-stg.*", "application-production.*",
    "application-prod.*", "application-test.*", "application-tst.*",
)

# Committed templates that only name variables.
SECRET_BASENAME_EXCEPTIONS = (".env.example", ".env.sample", ".env.template")

# Build files that currently embed a GitHub Packages credential in HelloApp
# service repositories. Direct reads are blocked (defense in depth, not
# remediation); changes need a decision. `factory.py safe-view` shows them redacted.
CREDENTIAL_BUILD_FILES = {
    "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts",
}

# Names used to test whether a Grep glob could reach protected files.
PROTECTED_SAMPLE_NAMES = (
    ".env", ".env.local", "prod.env", "id_rsa", "server.pem", "server.key",
    "app.p12", "release.jks", "release.keystore", "key.properties",
    "gradle.properties",
    "application-local.yml", "application-production.yaml",
    "application-test.properties", "google-services.json",
    "googleservice-info.plist", "firebase_options.dart", "credentials.json",
    ".npmrc", ".yarnrc.yml", "terraform.tfvars", "secrets.yaml",
)

# ripgrep types whose files are never secret-bearing by the patterns above.
GREP_SAFE_TYPES = {
    "java", "ts", "js", "py", "md", "markdown", "css", "scss", "sass", "less",
    "html", "sql", "swift", "go", "rust", "c", "cpp", "objc", "ruby", "groovy",
}

HARMLESS_SINKS = {"/dev/null", "/dev/stdout", "/dev/stderr"}

# --- Write policy inside worktrees -------------------------------------------

# Never writable by the factory: repository agent configuration.
REPO_AGENT_CONFIG = {"claude.md", ".claudeignore", ".mcp.json", "agents.md"}

# Governed files: changing them needs a human decision (the run stops BLOCKED
# with a `governed_change` decision). Kept deliberately small: CI and git
# hooks, database migrations, the Gradle wrapper and the Gradle build files
# (CREDENTIAL_BUILD_FILES; readable like any file). Dependency manifests, lockfiles,
# Dockerfiles and compose files are ordinary files.
GOVERNED_DIRS = {".github", ".githooks", ".gitlab", ".circleci", "fastlane"}
GOVERNED_PATH_FRAGMENTS = ("db/changelog/", "db/migration/")
GOVERNED_BASENAMES = {"gradlew", "gradlew.bat", "gradle-wrapper.properties", "jenkinsfile", "codeowners"}

# QA owns acceptance tests; the implementer may not edit them.
TEST_DIR_NAMES = {
    "test", "tests", "__tests__", "integration_test", "test_driver", "e2e",
    "cypress", "androidtest",
}
ACCEPTANCE_NAME_PATTERNS = (
    "*acceptancetest*", "*acceptance_test*", "*acceptanceit*", "*.acceptance.*",
)

# --- Bash policy ---------------------------------------------------------------
#
# Bash is open by default: interpreters, pipes, variables, dependency installs,
# network clients and builds all run. Agents' commands execute inside the OS
# sandbox, which is the boundary for files, credentials and Docker, and their
# network goes through the factory egress proxy. The guard only refuses, with
# an actionable reason, operations that cross a boundary the factory keeps:
# publishing, git history and branch control, production and cloud tooling,
# container runtimes outside the environment broker, credential stores, shared
# environments and human-only commands. Text matching is best effort; the
# sandbox, the absence of credentials and the controller's audits are the
# enforcement behind it.

_PUBLISH = "publishing happens only through `bin/factory publish RUN --by NAME`, which a person runs"
_PROD = "production and cloud infrastructure are outside the factory's reach"
_REMOTE = "remote shells and copies to other machines are not available to factory runs"
_CONTAINER = ("containers are managed by the factory environment broker: run exactly "
              "`factory-env up|ps|logs|down <repo>` as its own command "
              "(an isolated `factory-<run>-<repo>` compose project)")
_CRED = "credential stores and credential helpers are never used by factory runs"
_SYSTEM = ("changing the machine (system packages, services, privileges, other applications) is outside "
           "the run; report a missing tool in your report")

DENIED_COMMANDS = {
    **{c: ("production", _PROD) for c in (
        "kubectl", "helm", "terraform", "terragrunt", "pulumi", "aws", "gcloud", "gsutil", "bq", "az",
        "eksctl", "doctl", "heroku", "flyctl", "fly", "vercel", "netlify", "firebase", "serverless", "sls",
        "cdk", "sam", "ansible", "ansible-playbook", "eb", "oc")},
    **{c: ("remote", _REMOTE) for c in ("ssh", "scp", "sftp", "mosh", "telnet", "ftp")},
    **{c: ("container", _CONTAINER) for c in (
        "docker", "docker-compose", "podman", "podman-compose", "nerdctl", "colima", "lima", "limactl",
        "kind", "minikube", "k3d", "ctr")},
    **{c: ("secret", _CRED) for c in ("security", "op", "pass", "vault", "bw", "lpass")},
    **{c: ("system", _SYSTEM) for c in (
        "sudo", "su", "doas", "launchctl", "crontab", "osascript", "open", "brew", "port",
        "softwareupdate", "mas", "systemsetup", "networksetup", "scutil", "pfctl", "dscl", "diskutil",
        "csrutil", "spctl", "tccutil")},
    **{c: ("publish", _PUBLISH) for c in ("twine", "fastlane")},
}

# Subcommands that publish (any of the first non-flag words).
PUBLISH_SUBCOMMANDS = {
    "npm": {"publish", "unpublish", "deprecate", "dist-tag", "owner", "access", "token", "login", "adduser",
            "logout", "team", "org", "hook"},
    "pnpm": {"publish"}, "bun": {"publish"}, "yarn": {"publish"},
    "cargo": {"publish", "login", "owner", "yank"}, "gem": {"push", "owner", "yank"},
    "poetry": {"publish"}, "uv": {"publish"}, "hatch": {"publish"}, "flit": {"publish"},
    "mvn": {"deploy", "release:prepare", "release:perform"}, "mvnw": {"deploy", "release:prepare", "release:perform"},
    "flutter": {"publish"}, "dart": {"publish"},
}
GH_READ = {("pr", "view"), ("pr", "list"), ("pr", "status"), ("pr", "checks"), ("pr", "diff"),
           ("issue", "view"), ("issue", "list"), ("repo", "view"), ("run", "view"), ("run", "list"),
           ("release", "view"), ("release", "list"), ("auth", "status")}

# Build tools the reviewer and analyst do not run (the controller runs checks).
BUILD_TOOLS = {"gradlew", "gradle", "mvn", "mvnw", "npm", "npx", "pnpm", "yarn", "bun", "nx", "flutter",
               "dart", "fvm"}

SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
# Wrappers that run the command that follows them.
WRAPPERS = {"time", "nohup", "nice", "command", "builtin", "exec", "stdbuf", "caffeinate", "unbuffer",
            "setsid", "chronic"}

# Spring profiles that point at shared environments: their configuration holds
# that environment's credentials. Runs use `local` with their compose environment.
SHARED_ENV_PROFILES = {"dev", "development", "staging", "stg", "stage", "uat", "preprod", "prod",
                       "production", "live", "test", "tst"}
# Substrings (lower case) that block a command wherever they appear.
BLOCKED_MARKERS = {
    "dev_db_test": "tests gated by DEV_DB_TEST use a shared development database; use the run's compose environment",
}

_GIT_SYNC = "remote synchronization is done by factory scripts (`ws fetch`)"
_GIT_REWRITE = "history-rewriting and destructive git operations are not allowed; use `git restore <paths>`"
_GIT_CONFIG = "git configuration, remotes and credentials must not change"
GIT_DENY = {
    "push": ("publish", _PUBLISH),
    "commit": ("publish", "the controller commits the approved tree when a person publishes; leave changes "
                          "uncommitted in the worktree"),
    "fetch": ("git", _GIT_SYNC), "pull": ("git", _GIT_SYNC),
    "reset": ("git", _GIT_REWRITE), "clean": ("git", _GIT_REWRITE), "rebase": ("git", _GIT_REWRITE),
    "merge": ("git", _GIT_REWRITE), "cherry-pick": ("git", _GIT_REWRITE), "revert": ("git", _GIT_REWRITE),
    "am": ("git", _GIT_REWRITE), "filter-branch": ("git", _GIT_REWRITE), "filter-repo": ("git", _GIT_REWRITE),
    "update-ref": ("git", _GIT_REWRITE), "symbolic-ref": ("git", _GIT_REWRITE), "replace": ("git", _GIT_REWRITE),
    "gc": ("git", _GIT_REWRITE), "prune": ("git", _GIT_REWRITE),
    "switch": ("git", "factory worktrees stay on their factory branch"),
    "config": ("git", _GIT_CONFIG), "remote": ("git", _GIT_CONFIG), "credential": ("secret", _CRED),
    "submodule": ("git", _GIT_CONFIG), "send-email": ("publish", _PUBLISH), "request-pull": ("publish", _PUBLISH),
    "daemon": ("git", "it exposes the repository"),
}
GIT_BRANCH_LIST_FLAGS = {
    "--show-current", "--list", "-l", "-a", "--all", "-r", "--remotes", "-v",
    "-vv", "--verbose", "--contains", "--no-contains", "--merged",
    "--no-merged", "--points-at", "--sort", "--format", "--column",
    "--no-column", "--color", "--no-color",
}
# Git subcommands that change the working tree or index: only inside the
# active run's worktrees (or the factory folder when no run is active).
GIT_LOCAL_MUTATE = {"add", "restore", "checkout", "rm", "mv", "apply"}

# scripts/factory.py: subcommands agents may run; everything else is controller-only.
FACTORY_CLI_AGENT = {("findings", "validate"), ("analysis", "validate"), ("safe-view",), ("registry", "list"),
                     ("registry", "show")}
# The environment broker: agents use `factory-env ...` (bin/factory-env, first
# on their PATH), implementer and QA only, as a standalone command: Claude Code
# runs it outside the sandbox to reach Docker, so nothing may be chained to it.
ENV_BROKER_COMMAND = "factory-env"
FACTORY_CLI_ENV = {("env",)}
ENV_ROLES = {"implementer", "qa"}
# Subcommands that record a human decision or authorization (or remove work).
# Denied to every Claude Code caller without prompting; a person runs them in
# a terminal via bin/factory.
FACTORY_CLI_HUMAN_ONLY = {("run", "approve"), ("decide",), ("publish",), ("ship", "publish"), ("ship", "record"),
                          ("ws", "remove"), ("access", "grant"), ("access", "revoke"), ("registry", "ai-approve")}
BIN_FACTORY_HUMAN_ONLY = {"decide", "publish", "approve", "access"}
# Subcommands whose arguments may name credential-bearing build files
# (the script serves them redacted).
FACTORY_CLI_BUILD_FILE_ARGS = {("safe-view",)}
# Factory code and data that need approval to change while no run is active.
FACTORY_GOVERNED_DIRS = {".claude", "config", "scripts", "registry", "schemas", "bin"}

# --- MCP ---------------------------------------------------------------------

MCP_READ_RE = r"^(get|search|list|lookup|fetch|read|query|atlassianuserinfo|whoami)"
MCP_WRITE_RE = (
    r"^(create|edit|update|delete|remove|transition|add|assign|move|post|send|"
    r"upload|publish|merge|close|set|share|unshare|write|put|patch|submit|archive|"
    r"link|unlink|rename|reply|invite|approve|reject|comment|import|trigger|run|"
    r"execute|deploy|cancel|restore|resolve|reopen|certify|uncertify)"
)
# Claude Code's built-in session server in cloud sessions. Allowlist: add_repo
# only through the factory's attach rule (guard.check_cloud_add_repo); the
# other tools that may run only look things up. Everything else it offers
# (sessions, triggers, environments, webhooks, trust prompts) is refused.
CCR_SERVER = "claude-code-remote"
CCR_ADD_REPO = "add_repo"
CCR_READ_TOOLS = {"check_repo_access", "list_repos", "get_session", "list_sessions", "get_event", "list_events",
                  "get_environment", "list_environments", "get_trigger", "list_triggers"}


# --- Self-hosted cloud sessions (FACTORY_MODE=cloud) -----------------------
# Inside a runner container every process shares one OS account and there is
# no OS sandbox, so the guard also covers what the macOS sandbox covered
# locally. These rules are governance: the boundaries are outside the
# container (CLOUD.md section 3).
# Words that reach the factory's approval internals instead of its CLI.
CLOUD_FORGERY_MARKERS = ("factory_lib", "/opt/ai-factory/scripts", "approval_authority", "promptauthority",
                         "act_on_prompt", "cloud_prompt", "_record_approval", "decisions.resolve",
                         "ship.publish", "self-hosted-runner")
# Commands whose path arguments are write targets.
CLOUD_WRITE_COMMANDS = {"tee", "cp", "mv", "install", "ln", "rm", "rmdir", "truncate", "touch", "dd", "sed",
                        "chmod", "chown", "mkdir", "rsync", "tar", "unzip", "patch", "perl", "awk", "split"}

# --- Cloud sessions: ordinary development in the developer's own session ----
# The main session works like Claude Code locally: in the session's own
# checkouts (repos_root) and /tmp it edits, builds, commits and fetches freely.
# Publishing (push, PR writes) prompts the developer natively and is limited to
# their publish scope; environment branches, force and deletion stay closed.
CLOUD_PROTECTED_BRANCHES = {"main", "master", "develop", "development", "test", "staging", "stage",
                            "production", "prod", "release"}
CLOUD_PROTECTED_PREFIXES = ("release/", "factory/")
CLOUD_GIT_LOCAL = {"commit", "fetch", "pull", "switch", "merge", "rebase", "cherry-pick", "revert", "reset",
                   "stash", "am", "checkout", "branch"} | GIT_LOCAL_MUTATE
CLOUD_PUSH_FLAGS = {"-u", "--set-upstream", "-q", "--quiet", "-v", "--verbose", "--no-verify", "--porcelain",
                    "-n", "--dry-run", "--progress", "--no-progress"}
# GitHub writes the developer may allow with the native permission prompt
# (method, endpoint pattern with {r} = owner/repo, what it does). Every other
# GitHub write (merges, deletions, refs, file contents, releases, workflows,
# settings, approvals) is refused.
CLOUD_GH_API_ASK = (
    ("POST", r"repos/{r}/pulls", "open a draft pull request"),
    ("PATCH", r"repos/{r}/pulls/\d+", "update a pull request"),
    ("POST", r"repos/{r}/(?:issues|pulls)/\d+/comments", "comment on a pull request"),
    ("POST", r"repos/{r}/pulls/\d+/comments/\d+/replies", "reply to a review comment"),
    ("PATCH", r"repos/{r}/(?:issues|pulls)/comments/\d+", "edit a comment"),
    ("POST", r"repos/{r}/pulls/\d+/reviews", "submit a pull request review"),
    ("POST", r"repos/{r}/pulls/\d+/requested_reviewers", "request reviewers"),
    ("POST", r"repos/{r}/actions/runs/\d+/(?:rerun|rerun-failed-jobs)", "re-run CI"),
    ("POST", r"repos/{r}/actions/jobs/\d+/rerun", "re-run a CI job"),
)
CLOUD_GH_ASK = {("pr", "create"), ("pr", "comment"), ("pr", "edit"), ("pr", "review"), ("run", "rerun")}
