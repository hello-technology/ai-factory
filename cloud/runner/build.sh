#!/bin/bash
# Build the runner and orchestrator images.
#
# The build context is `git archive` of a commit (default HEAD): only committed
# files, which passed the factory's pre-commit secret scan, can enter an image;
# untracked or ignored files in the folder (run state, local config, editor
# files) never do. The image is labelled with the commit. FACTORY_BUILD_FROM=tree
# builds the working folder instead (development only; refused for tagged use
# unless FACTORY_ALLOW_DIRTY=1).
#
# Versions are pinned here; checksums come from the Claude Code release
# manifest (https://downloads.claude.ai/claude-code-releases/<v>/manifest.json).
set -euo pipefail
cd "$(dirname "$0")/../.."
CLAUDE_CODE_VERSION="${CLAUDE_CODE_VERSION:-2.1.331}"
SHA_AMD64="${CLAUDE_CODE_SHA256_AMD64:-4c00839cf46beb2b38ec310105f2d538f7f9321fe46c636299b74bcab94626b1}"
SHA_ARM64="${CLAUDE_CODE_SHA256_ARM64:-3e5afea76cf6ed53f42076d8b175c4ee3d9ab34cd9b90452da115d21ad0d5d31}"
PLATFORM="${PLATFORM:-}"            # e.g. linux/amd64 for an x86 host; default: this machine
FROM="${FACTORY_BUILD_FROM:-HEAD}"

if [ "$FROM" = tree ]; then
  [ -z "$(git status --porcelain)" ] || [ "${FACTORY_ALLOW_DIRTY:-0}" = 1 ] \
    || { echo "build.sh: the working folder has uncommitted changes; commit them or set FACTORY_ALLOW_DIRTY=1" >&2; exit 1; }
  CONTEXT=.; REV="$(git rev-parse HEAD)-tree"
else
  REV=$(git rev-parse --verify "$FROM^{commit}")
  CONTEXT=$(mktemp -d); trap 'rm -rf "$CONTEXT"' EXIT
  git archive --format=tar "$REV" | tar -x -C "$CONTEXT"
  cp .dockerignore "$CONTEXT/.dockerignore" 2>/dev/null || true
fi
args=(--build-arg "CLAUDE_CODE_VERSION=${CLAUDE_CODE_VERSION}"
      --build-arg "CLAUDE_CODE_SHA256_AMD64=${SHA_AMD64}"
      --build-arg "CLAUDE_CODE_SHA256_ARM64=${SHA_ARM64}"
      --label "org.opencontainers.image.revision=${REV}"
      --label "org.opencontainers.image.version=${CLAUDE_CODE_VERSION}"
      -f "$CONTEXT/cloud/runner/Dockerfile")
[ -n "$PLATFORM" ] && args+=(--platform "$PLATFORM")
docker build "${args[@]}" --target runner -t "ai-factory/runner:${CLAUDE_CODE_VERSION}" "$CONTEXT"
docker build "${args[@]}" --target orchestrator -t "ai-factory/orchestrator:${CLAUDE_CODE_VERSION}" "$CONTEXT"
echo "built ai-factory/runner:${CLAUDE_CODE_VERSION} ai-factory/orchestrator:${CLAUDE_CODE_VERSION} from ${REV}"
