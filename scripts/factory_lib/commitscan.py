"""Pre-commit scan for the factory's own repository.

Refuses a commit that stages run state or artifacts, personal Claude Code
settings, the generated sandbox registry, credential-like files, or text that
matches a credential pattern. Wired by `.githooks/pre-commit`
(`git config core.hooksPath .githooks` in the factory clone). Test fixtures
that deliberately contain fake secrets are listed in ALLOWED_FIXTURES.
"""
from __future__ import annotations

import fnmatch
import subprocess

from .redact import _PATTERNS

# High-confidence credential formats only (private keys, GitHub/AWS/Slack/
# Google tokens, JWTs, user:password in URLs). The redaction module's generic
# "secret = value" rule is for logs; in code it matches the factory's own
# security rules and would make the gate useless.
STRICT = _PATTERNS[:7]

BLOCKED_PATHS = [
    ("runs/*", "run state and artifacts stay local"),
    (".claude/settings.local.json", "personal Claude Code settings are never shared"),
    ("registry/sandbox.toml", "generated per developer (factory.py sandbox create)"),
    ("*.env", "environment files can hold credentials"), (".env*", "environment files can hold credentials"),
    ("*/.env*", "environment files can hold credentials"),
    ("*.pem", "key material"), ("*.key", "key material"), ("*.p12", "key material"), ("*.pfx", "key material"),
    ("*.jks", "key material"), ("*.keystore", "key material"), ("*id_rsa*", "key material"),
    ("*id_ed25519*", "key material"), ("*.netrc", "credentials"), ("*.npmrc", "registry credentials"),
    ("*gradle.properties", "build credentials"), ("*credentials*", "credentials"), ("*.local.*", "personal settings"),
]
ALLOWED = {"runs/.gitkeep"}
# Tests contain fake, documented secrets on purpose (guard and redaction
# tests); their content is not scanned, their file names still are.
ALLOWED_FIXTURES = ("tests/",)


def _git(args, cwd):
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=True).stdout


def path_problem(path: str):
    if path in ALLOWED:
        return None
    for pattern, why in BLOCKED_PATHS:
        if fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(path.rsplit("/", 1)[-1], pattern):
            return why
    return None


def content_problems(text: str) -> list:
    hits = []
    for pattern, _ in STRICT:
        for m in pattern.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            hits.append(line)
    return sorted(set(hits))


def scan(root, paths=None) -> list:
    """Problems in the staged files (or the given paths): [(path, reason)]."""
    if paths is None:
        out = _git(["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"], root)
        paths = [p for p in out.split("\0") if p]
        read = lambda p: _git(["show", f":{p}"], root)          # noqa: E731  the staged content
    else:
        read = lambda p: (root / p).read_text(encoding="utf-8", errors="replace")   # noqa: E731
    problems = []
    for p in paths:
        why = path_problem(p)
        if why:
            problems.append((p, why))
            continue
        if p.startswith(ALLOWED_FIXTURES):
            continue
        try:
            text = read(p)
        except (subprocess.CalledProcessError, OSError, UnicodeDecodeError):
            continue
        lines = content_problems(text)
        if lines:
            problems.append((p, f"possible credential on line(s) {', '.join(map(str, lines[:5]))}"))
    return problems

