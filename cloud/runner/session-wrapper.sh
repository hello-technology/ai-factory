#!/bin/bash
# Session wrapper (--exec-path): runs before every session start or resume,
# inside the per-session container, then execs the runner's own Claude Code.
#
# 1. Verify who created the session: `decode-token` checks the Anthropic
#    signature and expiry of the session JWT; verify_session.py then checks
#    issuer, audience (this environment), role, a human creator (act.sub
#    user:...), that this container was spawned for that same account, and the
#    administrator's developer policy. Any failure refuses the session.
# 2. Export the factory's cloud mode. Nothing here grants credentials: git and
#    `gh api` go through Anthropic-managed git with the creator's own GitHub
#    authorization.
set -euo pipefail

die() { echo "ai-factory: $*" >&2; exit 1; }

: "${CLAUDE_RUNNER_CLAUDE_BIN:?runner binary not set}"
claims=$("$CLAUDE_RUNNER_CLAUDE_BIN" self-hosted-runner decode-token) \
  || die "session token verification failed (signature or expiry)"

handle=$(printf '%s' "$claims" | python3 -I /opt/ai-factory/cloud/runner/verify_session.py) \
  || die "session refused: $(printf '%s' "$claims" | python3 -I /opt/ai-factory/cloud/runner/verify_session.py --reason 2>&1 | tail -1)"

# Commits made in the session are the developer's: the identity the
# administrator recorded for them (commit_name, commit_email), never invented.
commit_id=$(printf '%s' "$claims" | python3 -I /opt/ai-factory/cloud/runner/verify_session.py --commit) || commit_id=""
if [ -n "$commit_id" ]; then
  IFS=$'\t' read -r commit_name commit_email <<<"$commit_id"
  export GIT_AUTHOR_NAME="$commit_name" GIT_COMMITTER_NAME="$commit_name"
  export GIT_AUTHOR_EMAIL="$commit_email" GIT_COMMITTER_EMAIL="$commit_email"
fi

# The conversation's own folder on the developer's state volume: work kept
# there survives the runner's idle release and a resume in a new container.
sid=$(printf '%s' "$claims" | python3 -I -c 'import json,re,sys; s=str(json.load(sys.stdin).get("ccr:session_id","")); print(s if re.fullmatch(r"[A-Za-z0-9_-]{1,100}", s) else "")') || sid=""
if [ -n "$sid" ]; then
  export FACTORY_WORK="/factory-state/work/$sid"
  mkdir -p "$FACTORY_WORK"
fi

export FACTORY_MODE=cloud
export FACTORY_ROOT=/opt/ai-factory
export FACTORY_DEVELOPER_HINT="$handle"     # display only; every factory command re-verifies the token
export PATH="/opt/ai-factory/bin:${PATH}"
mkdir -p /factory-state/runs /factory-state/worktrees

exec "$CLAUDE_RUNNER_CLAUDE_BIN" "$@"
