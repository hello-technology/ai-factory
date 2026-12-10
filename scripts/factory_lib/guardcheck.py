"""Controller-side check that the PreToolUse guard is actually in force.

Claude Code honours `"disableAllHooks": true` in any settings layer, which
silently removes the guard. The controller refuses to dispatch agents (and
doctor fails) when that is the case, so a local setting cannot quietly
disable the factory's security layer.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from .common import Factory, FactoryError

GUARDED_TOOLS = ("Bash", "Read", "Grep", "Glob", "Edit", "Write", "mcp__")


def _settings_files(factory: Factory, sources=("project", "local", "user")) -> list:
    home = Path(os.environ.get("HOME", "~")).expanduser()
    files = {"project": [factory.root / ".claude" / "settings.json"],
             "local": [factory.root / ".claude" / "settings.local.json"],
             "user": [home / ".claude" / "settings.json", home / ".claude" / "settings.local.json"]}
    return [p for s in sources for p in files[s]]


MANAGED_SETTINGS = Path("/etc/claude-code/managed-settings.json")


def cloud_problems(factory: Factory) -> list:
    """Self-hosted cloud sessions: the guard and the prompt-confirmation hook
    live in the runner image's managed settings (highest precedence, read-only
    to sessions); repository and user hooks are off (allowManagedHooksOnly)."""
    out = []
    path = getattr(factory, "managed_settings_path", None) or MANAGED_SETTINGS
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return [f"{path} is missing or not valid JSON"]
    if data.get("disableAllHooks") is True:
        out.append(f"{path} sets disableAllHooks")
    if data.get("allowManagedHooksOnly") is not True:
        out.append(f"{path} does not restrict hooks to managed hooks")
    if (data.get("permissions") or {}).get("disableBypassPermissionsMode") != "disable":
        out.append(f"{path} does not disable bypass-permissions mode")
    try:
        entries = data["hooks"]["PreToolUse"]
        matchers = " ".join(e.get("matcher", "") for e in entries)
        commands = " ".join(h.get("command", "") for e in entries for h in e.get("hooks", []))
        if not all(t in matchers for t in GUARDED_TOOLS) or "guard.sh" not in commands:
            out.append("the guard is not wired for all sensitive tools in the managed settings")
        prompts = " ".join(h.get("command", "") for e in data["hooks"].get("UserPromptSubmit", [])
                           for h in e.get("hooks", []))
        if "cloud_prompt.py" not in prompts:
            out.append("the prompt-confirmation hook is not wired in the managed settings")
    except (KeyError, TypeError, AttributeError):
        out.append("the guard is not wired in the managed settings")
    if not (factory.root / ".claude" / "hooks" / "guard.py").is_file():
        out.append("the guard script is missing")
    return out


def problems(factory: Factory, sources=("project", "local", "user")) -> list:
    """Settings layers that would disable the guard. Unattended agent runs load
    only the project layer (--setting-sources project), so they check only that."""
    if getattr(factory, "cloud_mode", False):
        return cloud_problems(factory)
    out = []
    for path in _settings_files(factory, sources):
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            out.append(f"{path} is not valid JSON")
            continue
        if isinstance(data, dict) and data.get("disableAllHooks") is True:
            out.append(f"{path} sets disableAllHooks")
    project = factory.root / ".claude" / "settings.json"
    try:
        entries = json.loads(project.read_text(encoding="utf-8"))["hooks"]["PreToolUse"]
        matchers = " ".join(e.get("matcher", "") for e in entries)
        commands = " ".join(h.get("command", "") for e in entries for h in e.get("hooks", []))
        if not all(t in matchers for t in GUARDED_TOOLS) or "guard.sh" not in commands:
            out.append("the guard is not wired for all sensitive tools in .claude/settings.json")
    except (OSError, ValueError, KeyError, TypeError):
        out.append("the guard is not wired in .claude/settings.json")
    if not (factory.root / ".claude" / "hooks" / "guard.py").is_file():
        out.append("the guard script is missing")
    return out


def require(factory: Factory, sources=("project", "local", "user")) -> None:
    if not sources or not factory.executor_config.get("require_guard", True):
        return
    found = problems(factory, sources)
    if found:
        raise FactoryError("the factory guard is not in force (" + "; ".join(found) +
                           "); agents will not be dispatched until it is restored")

