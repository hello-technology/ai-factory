"""Redacted view of Gradle build files, which may embed repository credentials.

The guard blocks direct reads of build.gradle / settings.gradle; this is the
sanctioned way to see dependencies and plugins. It only serves those file
names inside the active run's worktrees, and in a cloud session also inside
the session's own checkouts (repos_root and the conversation's work folder).
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from .common import Factory, FactoryError, is_within
from .pathpolicy import P
from .redact import MASK, redact

_BLOCK_START = re.compile(r"\b(credentials|authentication)\s*(\([^)]*\))?\s*\{")


def _mask_blocks(lines):
    """Replace the body of credentials/authentication blocks, keeping line numbers."""
    out, depth = [], 0
    for line in lines:
        indent = re.match(r"\s*", line).group(0)
        if depth == 0:
            m = _BLOCK_START.search(line)
            if not m:
                out.append(line)
                continue
            rest = line[m.end():]
            depth = 1 + rest.count("{") - rest.count("}")
            if depth <= 0:
                out.append(line[:m.end()] + f" {MASK} }}")
                depth = 0
            else:
                out.append(line[:m.end()])
        else:
            depth += line.count("{") - line.count("}")
            if depth <= 0:
                out.append(indent + "}")
                depth = 0
            else:
                out.append(indent + MASK)
    return out


def view(factory: Factory, file: str) -> str:
    path = Path(os.path.realpath(file))
    if path.name.lower() not in P.CREDENTIAL_BUILD_FILES:
        raise FactoryError(f"safe-view only serves {sorted(P.CREDENTIAL_BUILD_FILES)}")
    run_id = factory.current_run()
    roots = [factory.worktrees_root / run_id] if run_id else []
    if getattr(factory, "cloud_mode", False):
        from .common import cloud_session_key
        key = cloud_session_key()
        roots += [Path(factory.repos_root)] if str(factory.repos_root or "") else []
        roots += [factory.runs_dir.parent / "work" / key] if key else []
    if not any(is_within(path, Path(os.path.realpath(r))) for r in roots):
        raise FactoryError("safe-view only serves files inside the current run's worktrees or this cloud "
                           "session's checkouts")
    if not path.is_file():
        raise FactoryError(f"not found: {file}")
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    masked = _mask_blocks(lines)
    return "\n".join(f"{i + 1:5}  {redact(l)}" for i, l in enumerate(masked))
