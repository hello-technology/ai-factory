#!/bin/bash
# AI Software Factory: deployment of the self-hosted cloud environment on a
# Linux host with Docker. Administrator tool; run as root (or with sudo).
#
#   cloud/deploy.sh preflight              check the host, images, policy, secret file, environment id
#   cloud/deploy.sh configure ccpool_...   write the environment id (single source) to the policy folder
#   cloud/deploy.sh resources 12g 1        per-session runner memory and most runners at once (.env)
#   cloud/deploy.sh concurrency 60 0       idle release (s), per-developer limit, [queue wait (s)] (.env)
#   cloud/deploy.sh install-secret         paste the environment secret at a hidden prompt (Terminal only)
#   cloud/deploy.sh access show [--developer H]                  effective repository permissions
#   cloud/deploy.sh access grant --by ADMIN --developer H --repos a,b --reason "..."
#                   [--issues HMP-1] [--environments development] [--operations implement,publish]
#                   [--expires 2026-12-31T18:00:00Z | --days 7]   administrator, at a terminal
#   cloud/deploy.sh access revoke GRANT_ID --by ADMIN --reason "..."
#   cloud/deploy.sh access audit-verify                          check the hash-chained access log
#   cloud/deploy.sh ai-approve REPO... --by HANDLE --github LOGIN --basis "..." [--environments development]
#                   repository-owner approval of AI-assisted work, at a terminal (typed code)
#   cloud/deploy.sh build                  build the pinned runner and orchestrator images
#   cloud/deploy.sh up                     preflight, then start orchestrator + egress gateway
#   cloud/deploy.sh status                 services, orchestrator health, live runners, refused egress
#   cloud/deploy.sh down                   stop the services (running session containers finish on their own)
#
# Never prints the environment secret; it checks only that the file exists, is
# non-empty and readable by its owner alone (root on Linux).
#
# Interim host: macOS with Docker Desktop is accepted for a pilot (the
# containers run in Docker Desktop's Linux VM). There the secret and policy
# live under ~/Library/Application Support/ai-factory/cloud (owner-only; the
# factory's agent sandboxes can never read that folder) and are owned by the
# signed-in user, because Docker Desktop reads bind-mount sources as that user.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/.." && pwd)
ENV_FILE="${FACTORY_DEPLOY_ENV:-$HERE/orchestrator/.env}"
COMPOSE=(docker compose -f "$HERE/orchestrator/docker-compose.yml" --env-file "$ENV_FILE")
ID_RE='^ccpool_[A-Za-z0-9_-]{4,100}$'

OS=$(uname -s)
fmode()  { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
fowner() { stat -c %U "$1" 2>/dev/null || stat -f %Su "$1"; }
ok()   { printf '  ok    %s\n' "$*"; }
bad()  { printf '  FAIL  %s\n' "$*"; FAILED=1; }
warn() { printf '  warn  %s\n' "$*"; }

envval() {  # value of KEY in the .env file (no shell evaluation)
  [ -f "$ENV_FILE" ] || return 0
  sed -n "s/^$1=//p" "$ENV_FILE" | tail -1 | sed 's/^"\(.*\)"$/\1/' 
}

policy_dir() { local d; d=$(envval FACTORY_POLICY_HOST_DIR); echo "${d:-/etc/ai-factory/policy}"; }

to_mb() {  # docker --memory value (e.g. 12g, 8192m) in MiB; empty if unreadable
  case "$1" in
    *[0-9][gG]) echo $(( ${1%[gG]} * 1024 )) ;;
    *[0-9][mM]) echo "${1%[mM]}" ;;
    *) echo "" ;;
  esac
}

# Frontend sessions (admin-panel) measured 2026-12-04: one install needs ~8 GB
# of disk; a production build with CI's 8 GB Node heap needs a 12g runner.
FRONTEND_DISK_MB=15360
FRONTEND_CHECKS_MB=8192
FRONTEND_BUILD_MB=12288

runner_resources() {
  echo "Runner resources (per session container)"
  local mem cpus max per_dev idle mem_mb vm_mb img orch free_mb need_mb
  mem=$(envval FACTORY_MEMORY); mem=${mem:-8g}
  cpus=$(envval FACTORY_CPUS); cpus=${cpus:-4}
  max=$(envval FACTORY_MAX_RUNNERS); max=${max:-0}
  mem_mb=$(to_mb "$mem")
  vm_mb=$(( $(docker info --format '{{.MemTotal}}' 2>/dev/null || echo 0) / 1048576 ))
  if [ -z "$mem_mb" ]; then bad "FACTORY_MEMORY=$mem is not a size like 12g or 8192m"; return; fi
  ok "memory $mem, CPUs $cpus; Docker host memory $(( vm_mb / 1024 )) GiB"
  if [ "$mem_mb" -ge "$FRONTEND_BUILD_MB" ]; then ok "frontend checks and production builds fit (verified at 12g)"
  elif [ "$mem_mb" -ge "$FRONTEND_CHECKS_MB" ]; then warn "FACTORY_MEMORY=$mem: frontend checks fit (verified at 8g); production builds need 12g"
  else warn "FACTORY_MEMORY=$mem: below the 8g at which frontend typecheck was verified (peak 6.3 GB); production builds need 12g"; fi
  case "$max" in
    ''|*[!0-9]*) bad "FACTORY_MAX_RUNNERS=$max must be a whole number (0 = no limit)" ;;
    0) warn "no runner limit (FACTORY_MAX_RUNNERS=0): concurrent sessions share $(( vm_mb / 1024 )) GiB" ;;
    *) if [ $(( max * mem_mb )) -le "$vm_mb" ]; then
         ok "at most $max runner(s) at a time: $max x $mem within the Docker host memory"
       else bad "$max runner(s) x $mem exceeds the Docker host memory ($(( vm_mb / 1024 )) GiB): lower FACTORY_MAX_RUNNERS or FACTORY_MEMORY"; fi ;;
  esac
  per_dev=$(envval FACTORY_MAX_RUNNERS_PER_DEVELOPER); per_dev=${per_dev:-0}
  case "$per_dev" in
    ''|*[!0-9]*) bad "FACTORY_MAX_RUNNERS_PER_DEVELOPER=$per_dev must be a whole number (0 = no limit)" ;;
    0) warn "no per-developer limit (FACTORY_MAX_RUNNERS_PER_DEVELOPER=0): one developer can take every runner" ;;
    *) ok "at most $per_dev runner(s) per developer" ;;
  esac
  orch=$(envval FACTORY_ORCHESTRATOR_IMAGE)
  if [ "$max" != 0 ] && [ -n "$orch" ] && docker image inspect "$orch" >/dev/null 2>&1; then
    docker run --rm --network none --entrypoint grep "$orch" -q FACTORY_MAX_RUNNERS /opt/ai-factory/cloud/orchestrator/hooks/spawn-runner \
      && ok "orchestrator image $orch enforces the runner limit" \
      || bad "orchestrator image $orch predates FACTORY_MAX_RUNNERS (the limit would be ignored): $0 build"
  fi
  idle=$(envval FACTORY_IDLE_RELEASE_SEC)
  case "$idle" in
    '') warn "FACTORY_IDLE_RELEASE_SEC not set: idle sessions keep their runner $(envval FACTORY_IDLE_RELEASE_MIN || true) min (default 120)" ;;
    *[!0-9]*) bad "FACTORY_IDLE_RELEASE_SEC=$idle must be a whole number of seconds" ;;
    *) ok "idle sessions give their runner back after ${idle}s" ;;
  esac
  if [ "$max" != 0 ] && [ -n "$orch" ] && docker image inspect "$orch" >/dev/null 2>&1; then
    docker run --rm --network none --entrypoint grep "$orch" -q FACTORY_QUEUE_WAIT_SEC /opt/ai-factory/cloud/orchestrator/hooks/spawn-runner \
      && ok "orchestrator image $orch queues sessions while the host is full" \
      || warn "orchestrator image $orch refuses sessions while the host is full (no queue): $0 build"
  fi
  if [ "$per_dev" != 0 ] && [ -n "$orch" ] && docker image inspect "$orch" >/dev/null 2>&1; then
    docker run --rm --network none --entrypoint grep "$orch" -q FACTORY_MAX_RUNNERS_PER_DEVELOPER /opt/ai-factory/cloud/orchestrator/hooks/spawn-runner \
      && ok "orchestrator image $orch enforces the per-developer limit" \
      || bad "orchestrator image $orch predates FACTORY_MAX_RUNNERS_PER_DEVELOPER (the limit would be ignored): $0 build"
  fi
  img=$(envval FACTORY_RUNNER_IMAGE)
  if [ -n "$img" ] && docker image inspect "$img" >/dev/null 2>&1; then
    node=$(docker run --rm --network none --entrypoint node "$img" --version 2>/dev/null) \
      && ok "runner image $img has Node.js $node (frontend toolchain)" \
      || warn "runner image $img has no Node.js: frontend repositories cannot be built ($0 build)"
    free_mb=$(docker run --rm --network none --entrypoint df "$img" -Pk / 2>/dev/null | awk 'NR==2 {print int($4 / 1024)}')
    need_mb=$(( FRONTEND_DISK_MB * (max > 0 ? max : 1) ))
    if [ -n "$free_mb" ]; then
      [ "$free_mb" -ge "$need_mb" ] && ok "Docker disk free $(( free_mb / 1024 )) GiB (frontend sessions need ~15 GiB each)" \
        || bad "Docker disk free $(( free_mb / 1024 )) GiB: frontend sessions need ~15 GiB each ($(( need_mb / 1024 )) GiB for this limit); enlarge the Docker disk or free space"
    else warn "Docker disk space not measured"; fi
  fi
}

resources() {  # set the per-session runner memory and the runner limit; no other .env line changes
  local mem="${1:-}" max="${2:-}"
  [ -n "$(to_mb "$mem")" ] || { echo "usage: $0 resources MEMORY MAX_RUNNERS   (for example: 12g 1)" >&2; exit 2; }
  case "$max" in ''|*[!0-9]*) echo "MAX_RUNNERS must be a whole number (0 = no limit)" >&2; exit 2 ;; esac
  write_env "FACTORY_MEMORY=$mem" "FACTORY_MAX_RUNNERS=$max"
  echo "FACTORY_MEMORY=$mem FACTORY_MAX_RUNNERS=$max written to $ENV_FILE (other lines unchanged)."
  echo "Takes effect when the orchestrator is recreated with an image that enforces the limit; check with: $0 preflight"
}

concurrency() {  # idle release, per-developer limit and queue wait; no other .env line changes
  local idle="${1:-}" per_dev="${2:-}" wait="${3:-40}"
  for v in "$idle" "$per_dev" "$wait"; do
    case "$v" in ''|*[!0-9]*) echo "usage: $0 concurrency IDLE_RELEASE_SEC PER_DEVELOPER [QUEUE_WAIT_SEC]   (for example: 60 0 40)" >&2; exit 2 ;; esac
  done
  [ "$idle" -ge 15 ] || { echo "IDLE_RELEASE_SEC must be at least 15" >&2; exit 2; }
  write_env "FACTORY_IDLE_RELEASE_SEC=$idle" "FACTORY_MAX_RUNNERS_PER_DEVELOPER=$per_dev" "FACTORY_QUEUE_WAIT_SEC=$wait"
  echo "FACTORY_IDLE_RELEASE_SEC=$idle FACTORY_MAX_RUNNERS_PER_DEVELOPER=$per_dev FACTORY_QUEUE_WAIT_SEC=$wait written to $ENV_FILE (other lines unchanged)."
  echo "Takes effect when the orchestrator is recreated; check with: $0 preflight"
}

write_env() {  # KEY=VALUE ...: replace or append exactly these keys; other lines are kept as they are, unread
  [ -f "$ENV_FILE" ] || { echo ".env missing: $ENV_FILE" >&2; exit 1; }
  python3 -I - "$ENV_FILE" "$@" <<'PY'
import os, sys, tempfile
path = sys.argv[1]
want = dict(a.split("=", 1) for a in sys.argv[2:])
out, seen = [], set()
for line in open(path).read().splitlines():
    key = line.split("=", 1)[0].strip()
    if key in want and "=" in line:
        if key not in seen:
            out.append(key + "=" + want[key]); seen.add(key)
        continue
    out.append(line)
out += [k + "=" + v for k, v in want.items() if k not in seen]
mode = os.stat(path).st_mode & 0o777
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".", prefix=".env.")
with os.fdopen(fd, "w") as fh:
    fh.write("\n".join(out) + "\n")
os.chmod(tmp, mode)
os.replace(tmp, path)
PY
}

preflight() {
  FAILED=0
  echo "Host"
  if command -v docker >/dev/null && docker info >/dev/null 2>&1; then
    ok "Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null)"
  else bad "Docker is not installed or not running"; fi
  case "$OS" in
    Linux) ok "Linux $(uname -r) $(uname -m)" ;;
    Darwin)
      if [ "$(docker info --format '{{.OperatingSystem}}' 2>/dev/null)" = "Docker Desktop" ]; then
        warn "interim host: macOS $(sw_vers -productVersion) with Docker Desktop ($(uname -m)); use a Linux host for production"
      else bad "macOS is supported only with Docker Desktop"; fi ;;
    *) bad "unsupported host ($OS)" ;;
  esac
  docker compose version >/dev/null 2>&1 && ok "Docker Compose v2" || bad "docker compose (v2 plugin) is missing"

  echo "Configuration ($ENV_FILE)"
  if [ -f "$ENV_FILE" ]; then ok ".env present"; else bad ".env missing: cp $HERE/orchestrator/env.example $ENV_FILE"; fi
  for key in FACTORY_RUNNER_IMAGE FACTORY_ORCHESTRATOR_IMAGE FACTORY_ENVIRONMENT_SECRET_FILE FACTORY_POLICY_HOST_DIR; do
    [ -n "$(envval "$key")" ] && ok "$key set" || bad "$key is not set in .env"
  done
  for key in FACTORY_RUNNER_IMAGE FACTORY_ORCHESTRATOR_IMAGE; do
    img=$(envval "$key")
    [ -n "$img" ] && { docker image inspect "$img" >/dev/null 2>&1 && ok "image $img" || bad "image $img not built ($0 build)"; }
  done

  echo "Environment secret"
  secret=$(envval FACTORY_ENVIRONMENT_SECRET_FILE)
  if [ -n "$secret" ] && [ -f "$secret" ]; then
    mode=$(fmode "$secret"); owner=$(fowner "$secret")
    want=root; [ "$OS" = Darwin ] && want=$(id -un)
    [ -s "$secret" ] && ok "file present and non-empty (contents not shown)" || bad "$secret is empty"
    case "$mode" in 400|600) ok "mode $mode";; *) bad "$secret mode $mode: must be 0400 or 0600";; esac
    [ "$owner" = "$want" ] && ok "owned by $want" || bad "$secret must be owned by $want (is $owner)"
    case "$(fmode "$(dirname "$secret")")" in
      700|500) ok "folder private to its owner" ;;
      *) [ "$OS" = Darwin ] && bad "$(dirname "$secret") must be mode 0700" || ok "folder $(dirname "$secret")" ;;
    esac
    case "$(readlink -f "$secret")" in "$REPO"/*) bad "$secret is inside the factory repository";; *) ok "outside the repository";; esac
  else bad "environment secret file missing (${secret:-unset}); the Owner creates it on claude.ai"; fi

  echo "Policy ($(policy_dir))"
  pd=$(policy_dir)
  if [ -f "$pd/environment.toml" ]; then
    id=$(sed -n 's/^environment_id *= *"\(.*\)"/\1/p' "$pd/environment.toml" | tail -1)
    [[ "$id" =~ $ID_RE ]] && ok "environment id $id" || bad "environment.toml has no valid environment_id ($0 configure ccpool_...)"
  else bad "environment.toml missing ($0 configure ccpool_...)"; fi
  if [ -f "$pd/developers.toml" ]; then
    if img=$(envval FACTORY_RUNNER_IMAGE) && docker image inspect "$img" >/dev/null 2>&1; then
      out=$(docker run --rm --network none --mount "type=bind,source=$pd,target=/etc/ai-factory/policy,readonly" \
              --entrypoint python3 "$img" -I -c '
import sys; sys.path.insert(0, "/opt/ai-factory/scripts")
from pathlib import Path
from factory_lib import cloud
from factory_lib.registry import load_registry
from factory_lib.common import Factory
pol = cloud.load_policy(Path("/etc/ai-factory/policy/developers.toml"))
reg = load_registry(Factory("/opt/ai-factory"))
unknown = sorted({r for d in pol.values() for r in d["repositories"] if r not in reg.repos})
unapproved = sorted({r for d in pol.values() for r in d["repositories"] if r in reg.repos and not reg.get(r).ai_approved})
if unknown: print("UNKNOWN repositories: " + ", ".join(unknown)); sys.exit(1)
names = ", ".join(unapproved)
note = f"; not AI-policy approved yet (runs refused): {names}" if unapproved else ""
from factory_lib import access
pd = Path("/etc/ai-factory/policy")
grants = access.load_grants(pd / "grants.json")
active = [g for g in grants if access.grant_state(g) == "active"]
audit = access.verify_audit(pd)
if not audit["ok"]: print("access audit log is broken at entry " + str(audit["broken_at"])); sys.exit(1)
admins = [d["handle"] for d in pol.values() if d.get("administrator")]
entries = audit["entries"]
from factory_lib import aipolicy
ailog = aipolicy.verify_log(Factory("/opt/ai-factory"))
if not ailog["ok"]: print("registry ai-approvals.jsonl is broken at entry " + str(ailog["broken_at"])); sys.exit(1)
approved = sorted(n for n, r in reg.repos.items() if r.ai_approved and not r.sandbox)
print(f"{len(pol)} developer(s), administrators: {admins or None}, grants: {len(active)} active of {len(grants)}, audit entries: {entries}; AI use approved: {approved or None}{note}")
' 2>&1) && ok "developers.toml valid: $out" || bad "developers.toml: $out"
    else warn "developers.toml not validated (runner image missing)"; fi
    [ "$(fmode "$pd/developers.toml")" -le 644 ] && ok "developers.toml not writable by others" \
      || bad "developers.toml permissions too open"
  else bad "developers.toml missing (copy cloud/policy/developers.example.toml)"; fi

  runner_resources

  echo "Egress"
  [ -s "$REPO/cloud/egress/allowlist.txt" ] && ok "allowlist $(grep -Ecv '^[[:space:]]*(#|$)' "$REPO/cloud/egress/allowlist.txt") hosts" \
    || bad "allowlist missing"
  [ -n "$(envval FACTORY_BLOCKED_HOSTS)" ] && ok "blocked production hosts: $(envval FACTORY_BLOCKED_HOSTS)" \
    || warn "FACTORY_BLOCKED_HOSTS is empty (production hosts are still unreachable: not on the allowlist)"

  [ "$FAILED" = 0 ] && echo "preflight: OK" || { echo "preflight: FAILED"; return 1; }
}

configure() {
  local id="${1:-}"
  [[ "$id" =~ $ID_RE ]] || { echo "usage: $0 configure ccpool_... (the id from the environment's detail dialog)" >&2; exit 2; }
  local pd; pd=$(policy_dir)
  install -d -m 0755 "$pd"
  local tmp; tmp=$(mktemp "$pd/.environment.XXXXXX")
  printf '# Written by cloud/deploy.sh configure on %s. Single source of the environment id.\nenvironment_id = "%s"\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$id" > "$tmp"
  chmod 0644 "$tmp"; mv -f "$tmp" "$pd/environment.toml"
  echo "environment id $id written to $pd/environment.toml (new sessions use it; no restart needed)"
}

install_secret() {
  # Interactive only: the secret is typed/pasted at a hidden prompt by the
  # administrator, never passed as an argument, echoed, logged or shown.
  local f; f=$(envval FACTORY_ENVIRONMENT_SECRET_FILE)
  [ -n "$f" ] || { echo "set FACTORY_ENVIRONMENT_SECRET_FILE in $ENV_FILE first" >&2; exit 2; }
  [ -t 0 ] || { echo "run this in a Terminal: the secret is read from a hidden prompt only" >&2; exit 2; }
  case "$(cd "$(dirname "$f")" 2>/dev/null && pwd -P)/" in "$REPO"/*) echo "$f is inside the factory repository" >&2; exit 2;; esac
  install -d -m 0700 "$(dirname "$f")"
  local value
  printf 'Paste the environment secret (input hidden), then press Enter: ' >&2
  IFS= read -rs value; echo >&2
  [ -n "$value" ] || { echo "nothing entered; no file written" >&2; exit 2; }
  ( umask 077; tmp=$(mktemp "$(dirname "$f")/.secret.XXXXXX")
    printf '%s' "$value" > "$tmp" && chmod 0400 "$tmp" && mv -f "$tmp" "$f" )
  value=""
  echo "environment secret written to $f (mode 0400, contents not shown)"
}

status() {
  "${COMPOSE[@]}" ps
  echo "--- orchestrator /healthz"
  "${COMPOSE[@]}" exec -T orchestrator curl -fsS http://127.0.0.1:8080/healthz 2>/dev/null || echo "(not healthy or not running)"
  echo; echo "--- session runner containers"
  docker ps --filter label=ai-factory.role=session-runner --format '{{.Names}}  {{.Status}}'
  echo "--- refused egress (last 24h)"
  "${COMPOSE[@]}" logs --since 24h egress 2>/dev/null | grep '"allowed": false' | tail -20 || true
}

case "${1:-}" in
  preflight) preflight ;;
  configure) configure "${2:-}" ;;
  resources) resources "${2:-}" "${3:-}" ;;
  concurrency) concurrency "${2:-}" "${3:-}" "${4:-}" ;;
  install-secret) install_secret ;;
  access) shift; FACTORY_POLICY_HOST_DIR="$(policy_dir)" exec python3 -I "$REPO/scripts/factory.py" access "$@" ;;
  ai-approve) shift; exec python3 -I "$REPO/scripts/factory.py" registry ai-approve "$@" ;;
  build) "$REPO/cloud/runner/build.sh" ;;
  up) preflight && "${COMPOSE[@]}" up -d && sleep 5 && status ;;
  status) status ;;
  down) "${COMPOSE[@]}" down ;;
  *) sed -n '2,23p' "$0"; exit 2 ;;
esac
