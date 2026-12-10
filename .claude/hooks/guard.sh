#!/bin/sh
# Factory PreToolUse hook entry point. Fails closed: any outcome other than a
# clean guard decision exits 2, which blocks the tool call.
case "$0" in
  */*) HOOK_DIR=${0%/*} ;;
  *) HOOK_DIR=. ;;
esac
if ! command -v python3 >/dev/null 2>&1; then
  echo "factory guard: python3 not found; tool call blocked" >&2
  exit 2
fi
# -I: ignore PYTHON* variables, user site-packages and the current directory.
python3 -I "$HOOK_DIR/guard.py" "$@"
status=$?
case $status in
  0|2) exit $status ;;
esac
echo "factory guard: unexpected exit $status; tool call blocked" >&2
exit 2
