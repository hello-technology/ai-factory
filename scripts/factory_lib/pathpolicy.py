"""Classification of repository-relative paths, reusing the guard's policy data.

One home per fact: patterns live in .claude/hooks/policy.py.
"""
from __future__ import annotations

import fnmatch
import importlib.util

from .common import CODE_ROOT

_spec = importlib.util.spec_from_file_location(
    "factory_hook_policy", CODE_ROOT / ".claude" / "hooks" / "policy.py")
P = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(P)

_TEST_NAME_PATTERNS = ("*test.java", "*tests.java", "*it.java", "*test.kt", "*_test.dart",
                       "*.spec.ts", "*.spec.tsx", "*.test.ts", "*.test.tsx", "*.spec.js", "*.test.js")


def _parts(rel: str):
    return [p for p in rel.lower().replace("\\", "/").split("/") if p]


def is_acceptance_test(rel: str) -> bool:
    parts = _parts(rel)
    if not parts:
        return False
    if any(fnmatch.fnmatchcase(parts[-1], p) for p in P.ACCEPTANCE_NAME_PATTERNS):
        return True
    dirs = parts[:-1]
    return "acceptance" in dirs and any(d in P.TEST_DIR_NAMES for d in dirs)


def is_test(rel: str) -> bool:
    parts = _parts(rel)
    if not parts:
        return False
    return (any(d in P.TEST_DIR_NAMES for d in parts[:-1])
            or any(fnmatch.fnmatchcase(parts[-1], p) for p in _TEST_NAME_PATTERNS))


def is_secret(rel: str) -> bool:
    parts = _parts(rel)
    if not parts:
        return False
    base = parts[-1]
    if any(c in P.SECRET_DIR_NAMES for c in parts):
        return True
    if any(fnmatch.fnmatchcase(base, p) for p in P.SECRET_BASENAME_EXCEPTIONS):
        return False
    return any(fnmatch.fnmatchcase(base, p) for p in P.SECRET_BASENAMES)


def classify(rel: str) -> str:
    """One of: secret, agent-config, governed, acceptance-test, test, source."""
    parts = _parts(rel)
    base = parts[-1] if parts else ""
    joined = "/".join(parts) + "/"
    if is_secret(rel):
        return "secret"
    if ".claude" in parts or base in P.REPO_AGENT_CONFIG:
        return "agent-config"
    if (base in P.CREDENTIAL_BUILD_FILES or base in P.GOVERNED_BASENAMES
            or any(c in P.GOVERNED_DIRS for c in parts) or any(f in joined for f in P.GOVERNED_PATH_FRAGMENTS)):
        return "governed"
    if is_acceptance_test(rel):
        return "acceptance-test"
    if is_test(rel):
        return "test"
    return "source"
