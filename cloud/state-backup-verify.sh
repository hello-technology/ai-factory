#!/bin/bash
# Back up one developer's factory state volume and verify the backup by restoring
# it into a NEW scratch volume. Never writes to the live volume (mounted :ro).
# Excludes credential-bearing tracked files (restored from git at the recorded
# base SHA; the factory never changes them) and regenerable build caches.
set -euo pipefail
VOL="${1:?usage: state-backup-verify.sh <state-volume>}"
IMG="${FACTORY_RUNNER_IMAGE:-ai-factory/runner:2.1.331}"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
DEST="$HOME/Library/Application Support/ai-factory/backups/state"
umask 077; mkdir -p "$DEST"; chmod 700 "$DEST"
docker volume inspect "$VOL" >/dev/null

# 0. Quiesce: no session runner may be writing the volume.
if [ -n "$(docker ps -q --filter label=ai-factory.role=session-runner)" ]; then
  echo "refused: a session runner is running; end the session first" >&2; exit 1; fi

EXCL=( --exclude='./worktrees/*/*/build.gradle' --exclude='./worktrees/*/*/settings.gradle'
       --exclude='./worktrees/*/*/gradle.properties' --exclude='./worktrees/*/*/src/main/resources/application-production.yml'
       --exclude='./worktrees/*/*/.env*' --exclude='*.pem' --exclude='*.key' --exclude='*.p12' --exclude='*.jks'
       --exclude='./worktrees/*/*/build' --exclude='./worktrees/*/*/.gradle' --exclude='./worktrees/*/*/node_modules' )

# 1. Backup (read-only mount), with a manifest of content hashes and ownership.
docker run --rm --network none -u 0 --entrypoint bash -v "$VOL:/s:ro" -v "$DEST:/b" "$IMG" -c '
set -euo pipefail; cd /s; S="'"$STAMP"'"
tar --numeric-owner '"$(printf "%q " "${EXCL[@]}")"' -cf /tmp/s.tar .
tar -tf /tmp/s.tar | grep -v "/$" | sort > /tmp/list
# refuse to store token-shaped text (repositories own .githooks secret scanners hold patterns, not secrets)
mkdir /tmp/x && tar -xf /tmp/s.tar -C /tmp/x
if grep -rlE --exclude-dir=.githooks"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_|sk-ant-|xox[bp]-|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY" /tmp/x >/tmp/hits; then
  echo "refused: token-shaped text in $(wc -l </tmp/hits) file(s) (names only):"; sed "s#/tmp/x/##" /tmp/hits; exit 3; fi
(cd /tmp/x && find . -type f -print0 | sort -z | xargs -0 sha256sum) > /b/$S.content.sha256
(cd /tmp/x && find . -printf "%U %G %m %y %p\n" | sort -k5) > /b/$S.owners
gzip -c /tmp/s.tar > /b/$S.tar.gz
(cd /b && sha256sum $S.tar.gz > $S.tar.gz.sha256)
echo "backup: $(wc -l </tmp/list) files, $(du -h /b/$S.tar.gz | cut -f1)"
echo "excluded (names only):"; find /s \( -name build.gradle -o -name settings.gradle -o -name gradle.properties -o -name application-production.yml \) -path "*/worktrees/*" -type f | sed "s#^/s/#  #"'

# 2. Restore into a new scratch volume and compare.
RV="ai-factory-restore-test-$STAMP"
docker volume create "$RV" >/dev/null
docker run --rm --network none -u 0 --entrypoint bash -v "$RV:/r" -v "$DEST:/b:ro" "$IMG" -c '
set -euo pipefail; S="'"$STAMP"'"; cd /b
sha256sum -c --quiet $S.tar.gz.sha256 && echo "archive checksum: OK"
tar --numeric-owner -xzpf $S.tar.gz -C /r
(cd /r && find . -type f -print0 | sort -z | xargs -0 sha256sum) > /tmp/c
(cd /r && find . -printf "%U %G %m %y %p\n" | sort -k5) > /tmp/o
cmp -s /tmp/c /b/$S.content.sha256 && echo "content of $(wc -l </tmp/c) files: IDENTICAL" || { echo "content: DIFFERENT"; diff /tmp/c /b/$S.content.sha256 | head; exit 4; }
cmp -s /tmp/o /b/$S.owners && echo "ownership and modes: IDENTICAL" || { echo "ownership: DIFFERENT"; diff /tmp/o /b/$S.owners | head; exit 4; }'

# 3. Compare the restored copy with the live volume (both read-only), excluding the same paths.
docker run --rm --network none -u 0 --entrypoint bash -v "$VOL:/s:ro" -v "$RV:/r:ro" "$IMG" -c '
set -euo pipefail
cd /s; find . \( -path "./worktrees/*/*/build" -o -path "./worktrees/*/*/.gradle" -o -path "./worktrees/*/*/node_modules" \) -prune -o -type f \
  ! -path "./worktrees/*/*/build.gradle" ! -path "./worktrees/*/*/settings.gradle" ! -path "./worktrees/*/*/gradle.properties" \
  ! -path "./worktrees/*/*/src/main/resources/application-production.yml" ! -name "*.pem" ! -name "*.key" ! -name ".env*" -print0 | sort -z | xargs -0 sha256sum > /tmp/live
cd /r; find . -type f -print0 | sort -z | xargs -0 sha256sum > /tmp/rest
cmp -s /tmp/live /tmp/rest && echo "restored copy vs live volume: IDENTICAL ($(wc -l </tmp/live) files)" || { echo "restored vs live: DIFFERENT"; diff /tmp/live /tmp/rest | head; exit 5; }'

chmod 600 "$DEST"/"$STAMP".*
# 4. The scratch volume was created here; remove it (the backup stays in $DEST).
docker volume rm "$RV" >/dev/null
echo "verified backup $STAMP in $DEST (scratch volume $RV removed)"
