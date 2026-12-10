# AI Software Factory: self-hosted Claude Code runner image.
#
# One container per session (spawned by cloud/orchestrator/hooks/spawn-runner,
# --capacity 1, removed when the runner exits). Build context: the factory
# repository root (see cloud/runner/build.sh, which also pins the versions).
#
#   runner         sessions: claude, git, JDK 21 + Gradle 8.5 (HelloApp backend
#                  services), Node.js 24.12.0 + Yarn 1.22.22 (admin-panel),
#                  python3 (factory controller and guard), jq.
#                  No GitHub CLI: Anthropic-managed git provides `gh api` to
#                  sessions; no credentials of any kind.
#   orchestrator   holds the environment secret, never runs sessions; adds the
#                  Docker CLI for the spawn-runner hook.

# Pinned by digest (multi-arch index, pulled 2026-12-02); update deliberately.
ARG BASE_IMAGE=eclipse-temurin:21-jdk-noble@sha256:a6f73619f3c753f282c0c407c5b9b97ca0885745153883fe9aa3aa1c0ee5b22b
# Frontend toolchain (admin-panel): Node.js 24.12.0, the version its CI pins
# (devops web_code-check.yml; the repository's .nvmrc still says 20.8.0), and
# Yarn classic 1.22.22 (yarn.lock v1). Nx and every other tool come from the
# repository's own lockfile, never from a global install. Copied from the
# official image, which verifies the release signatures when it is built.
# Multi-arch index digest, pulled 2026-12-04; update deliberately.
ARG NODE_IMAGE=node:24.12.0-bookworm-slim@sha256:7326fb2dbdce998edd72140946851be64ef4a643e8715e138ca467e8e9d92c99

FROM ${NODE_IMAGE} AS node

FROM ${BASE_IMAGE} AS runner
ARG CLAUDE_CODE_VERSION
ARG CLAUDE_CODE_SHA256_AMD64
ARG CLAUDE_CODE_SHA256_ARM64
# 0711 (see below); 0755 only as a fallback if a live check shows Claude Code
# must read its own binary.
ARG CLAUDE_BINARY_MODE=0711
ARG GRADLE_VERSION=8.5
ARG GRADLE_SHA256=9d926787066a081739e8200858338b4a69e837c3a821a33aca9db09dd4a41026
ARG TARGETARCH

RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates curl jq python3 openssl unzip procps tini ripgrep \
 && rm -rf /var/lib/apt/lists/*

# Claude Code, pinned and checked against the release manifest's checksum.
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) plat=linux-x64;   sum="$CLAUDE_CODE_SHA256_AMD64" ;; \
      arm64) plat=linux-arm64; sum="$CLAUDE_CODE_SHA256_ARM64" ;; \
      *) echo "unsupported architecture $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    : "${CLAUDE_CODE_VERSION:?set with --build-arg CLAUDE_CODE_VERSION}"; \
    : "${sum:?set the release manifest checksum for $plat}"; \
    curl -fsSL "https://downloads.claude.ai/claude-code-releases/${CLAUDE_CODE_VERSION}/${plat}/claude" -o /usr/local/bin/claude; \
    echo "${sum}  /usr/local/bin/claude" | sha256sum -c -; \
    chmod "${CLAUDE_BINARY_MODE}" /usr/local/bin/claude
# Execute-only (0711): Linux marks every process started from a binary its user
# cannot read as non-dumpable, so session code (same OS account) cannot read
# the runner's or the session's /proc/<pid>/environ or open their file
# descriptors (no reading the work order, no injecting into the session's
# stdin). Verified on 2.1.331; ripgrep from the distribution replaces the
# embedded one (USE_BUILTIN_RIPGREP=0).

# Non-root runner account. Sessions run as this account; everything that
# governs them (factory code, hooks, managed settings, host config, policy) is
# root-owned and read-only to it.
RUN useradd --create-home --uid 10001 --shell /bin/bash runner \
 && mkdir -p /workspace /factory-state /etc/ai-factory/policy \
 && chown runner:runner /workspace /factory-state \
 && install -d -o runner -g runner -m 0700 /home/runner/.cache /home/runner/.cache/nx-native

# Gradle distribution for the services' wrapper (gradle-8.5-bin), pre-seeded in
# the wrapper cache so builds need no services.gradle.org/github.com egress.
RUN set -eu; \
    url="https://services.gradle.org/distributions/gradle-${GRADLE_VERSION}-bin.zip"; \
    hash=$(python3 -c "import hashlib,sys;d='0123456789abcdefghijklmnopqrstuvwxyz';f=lambda n:(f(n//36)+d[n%36]) if n else '';print(f(int(hashlib.md5(sys.argv[1].encode()).hexdigest(),16)))" "$url"); \
    dir="/home/runner/.gradle/wrapper/dists/gradle-${GRADLE_VERSION}-bin/${hash}"; \
    mkdir -p "$dir"; \
    curl -fsSL "$url" -o "$dir/gradle-${GRADLE_VERSION}-bin.zip"; \
    echo "${GRADLE_SHA256}  $dir/gradle-${GRADLE_VERSION}-bin.zip" | sha256sum -c -; \
    unzip -q "$dir/gradle-${GRADLE_VERSION}-bin.zip" -d "$dir"; \
    touch "$dir/gradle-${GRADLE_VERSION}-bin.zip.ok"; \
    chown -R runner:runner /home/runner/.gradle

# Node.js + npm + Yarn classic (no corepack: it would fetch package managers
# at run time). Root-owned, read-only to the runner account.
COPY --from=node --chown=root:root /usr/local/bin/node /usr/local/bin/node
COPY --from=node --chown=root:root /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
COPY --from=node --chown=root:root /opt/yarn-v1.22.22 /opt/yarn-v1.22.22
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
 && ln -s /opt/yarn-v1.22.22/bin/yarn /usr/local/bin/yarn \
 && ln -s /opt/yarn-v1.22.22/bin/yarnpkg /usr/local/bin/yarnpkg \
 && node --version && npm --version && yarn --version

# Non-secret git settings in the system config (the git proxy replaces the
# global one). Commits are made only by the publish step, under the developer.
RUN git config --system --add safe.directory '*' \
 && git config --system init.defaultBranch main \
 && git config --system advice.detachedHead false

# The factory: code, config, registry, agents, hooks (read-only).
COPY --chown=root:root . /opt/ai-factory
RUN chmod -R a+rX,go-w /opt/ai-factory \
 && rm -f /opt/ai-factory/config/factory.local.toml /opt/ai-factory/registry/sandbox.toml \
 && rm -rf /opt/ai-factory/runs/* \
 && install -d -m 0755 /etc/claude-code /etc/ai-factory/claude-home \
 && cp /opt/ai-factory/cloud/runner/managed-settings.json /etc/claude-code/managed-settings.json \
 && cp -R /opt/ai-factory/cloud/runner/claude-home/. /etc/ai-factory/claude-home/ \
 && mkdir -p /etc/ai-factory/claude-home/agents \
 && cp /opt/ai-factory/.claude/agents/*.md /etc/ai-factory/claude-home/agents/ \
 && chmod -R a+rX,go-w /etc/claude-code /etc/ai-factory \
 && chmod 0755 /opt/ai-factory/cloud/runner/session-wrapper.sh /opt/ai-factory/cloud/runner/hooks/*

ENV PATH=/opt/ai-factory/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/java/openjdk/bin \
    SELF_HOSTED_RUNNER_HOST_CONFIG_DIR=/etc/ai-factory/claude-home \
    FACTORY_ROOT=/opt/ai-factory \
    GRADLE_USER_HOME=/home/runner/.gradle \
    CLAUDE_CODE_DISABLE_ARTIFACT=1 \
    USE_BUILTIN_RIPGREP=0 \
    DISABLE_ERROR_REPORTING=1 \
    HUSKY=0 \
    CYPRESS_INSTALL_BINARY=0 \
    SENTRYCLI_SKIP_DOWNLOAD=1 \
    NX_NO_CLOUD=true \
    NX_DAEMON=false \
    NX_TUI=false \
    NX_NATIVE_FILE_CACHE_DIRECTORY=/home/runner/.cache/nx-native \
    NEXT_TELEMETRY_DISABLED=1 \
    DO_NOT_TRACK=1 \
    YARN_DISABLE_SELF_UPDATE_CHECK=true \
    npm_config_update_notifier=false \
    npm_config_fund=false \
    npm_config_audit=false \
    NODE_OPTIONS=--max-old-space-size=4096
# Frontend install/build switches. Install-time downloads outside the npm
# registry are turned off: no Cypress binary (download.cypress.io), no Sentry
# CLI fallback download (its platform package comes from npm), no husky git
# hooks written into run worktrees. Nx Cloud, the Nx daemon, Next.js
# telemetry and update checks are off; NODE_OPTIONS matches CI.
# Nx copies its native binary to a cache folder and loads it from there; the
# default (/tmp) is a noexec tmpfs in runner containers, where the load fails
# and Nx spins forever (verified 2026-12-04), so it goes to the runner's home.
# /tmp stays noexec.

USER runner
WORKDIR /home/runner
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/claude"]
CMD ["self-hosted-runner", "--help"]


FROM runner AS orchestrator
ARG DOCKER_CLI_VERSION=27.3.1
USER root
RUN set -eu; \
    case "$TARGETARCH" in amd64) a=x86_64 ;; arm64) a=aarch64 ;; *) exit 1 ;; esac; \
    curl -fsSL "https://download.docker.com/linux/static/stable/${a}/docker-${DOCKER_CLI_VERSION}.tgz" \
      | tar -xz -C /usr/local/bin --strip-components=1 docker/docker; \
    docker --version
# The orchestrator runs as root inside its container only to reach the Docker
# socket; it never runs sessions or model-directed code.
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/claude"]
CMD ["self-hosted-runner", "orchestrator", "--help"]
