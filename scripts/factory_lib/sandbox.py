"""Synthetic sandbox for smoke tests: two related repositories, mock Jira stories,
and a deterministic simulated-agent demo of the complete workflow.

Everything lives under workspace.sandbox_root (bare "remotes" and developer
checkouts) plus the gitignored registry/sandbox.toml. No real repository,
network or Jira access is involved. The demo's agents and developer are
simulations; they exist to exercise the real engine, scripts and state.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from . import approvals, engine, ship, state as st, workspace
from .common import Factory, FactoryError, git, now_iso, read_json

MARKER = ".factory-sandbox"
SENIOR = "@sandbox.senior"
SIM_ENV = {"GIT_AUTHOR_NAME": "Factory Sandbox", "GIT_AUTHOR_EMAIL": "sandbox@example.invalid",
           "GIT_COMMITTER_NAME": "Factory Sandbox", "GIT_COMMITTER_EMAIL": "sandbox@example.invalid"}

GRADLEW = """#!/bin/sh
# Sandbox stand-in for Gradle: `./gradlew test` runs the Python unit tests;
# `./gradlew soak SECONDS` is a slow integration stage (it runs the tests, then
# waits SECONDS, printing progress) so remote-execution tests have a long phase.
# The sbx-lib dependency comes from the sibling worktree when the run changes
# it too (consumers build against the producer's changes), otherwise from the
# published sandbox library (like a released artifact; read only).
cd "$(dirname "$0")" || exit 2
LIB=../sbx-lib/src
[ -d "$LIB" ] || LIB="@SBX_LIB_PUBLISHED@"
case "${1:-test}" in
  test|check|build)
    PYTHONPATH="src:$LIB" exec python3 -m unittest discover -s tests -t . -v ;;
  soak)
    secs=${2:-60}
    PYTHONPATH="src:$LIB" python3 -m unittest discover -s tests -t . || exit 1
    elapsed=0
    while [ "$elapsed" -lt "$secs" ]; do
      sleep 10; elapsed=$((elapsed + 10)); echo "soak: ${elapsed}/${secs} s"
    done
    echo "soak passed" ;;
  *) echo "sandbox gradlew supports: test, soak SECONDS" >&2; exit 2 ;;
esac
"""

CLAUDE_MD = """# {name} (synthetic sandbox repository)

{purpose}

- Source: `src/{package}/`. Unit tests: `tests/` (unittest). Run `./gradlew test`.
- Acceptance tests (QA-owned): `tests/acceptance/`.
- Keep functions small; validate input at the boundary.
- Optional local service (sbx-api): `compose.yml`, started only through the
  factory environment broker (`factory-env up sbx-api`).

## AI usage policy

Tag every AI-generated function with this comment on the line above it:
`# [AI-GENERATED] - reviewed by: @<reviewer>`
"""

COMPOSE_YML = """# Local rating database for integration tests (synthetic; trust auth, no secrets).
services:
  db:
    image: postgres:16
    environment:
      POSTGRES_HOST_AUTH_METHOD: trust
      POSTGRES_DB: ratings
    ports: ["5432"]
    volumes: ["pgdata:/var/lib/postgresql/data"]
    healthcheck:
      test: ["CMD", "pg_isready", "-U", "postgres", "-d", "ratings"]
      interval: 2s
      retries: 30
volumes:
  pgdata: {}
"""

REPOS = {
    "sbx-lib": {
        "base": "main", "area": "shared", "deps": [],
        # Per-repository branch conventions differ on purpose; no test branch.
        "environments": {"development": "main", "staging": "release/staging", "production": "stable"},
        "purpose": "Python rating library used only for AI Software Factory smoke tests.",
        "package": "ratinglib",
        "files": {
            "src/ratinglib/__init__.py": '"""Rating helpers."""\n\n\ndef average(ratings):\n'
                                         '    """Average of a list of ratings, or None when empty."""\n'
                                         '    if not ratings:\n        return None\n'
                                         '    return sum(ratings) / len(ratings)\n',
            "tests/__init__.py": "",
            "tests/test_average.py": "import unittest\n\nfrom ratinglib import average\n\n\n"
                                     "class AverageTest(unittest.TestCase):\n"
                                     "    def test_average(self):\n        self.assertEqual(average([4, 2]), 3)\n\n"
                                     "    def test_empty(self):\n        self.assertIsNone(average([]))\n",
        },
    },
    "sbx-api": {
        "base": "development", "area": "backend", "deps": ["sbx-lib"],
        "environments": {"development": "development", "test": "test", "staging": "staging",
                         "production": "production"},
        "purpose": "Rating submission API used only for AI Software Factory smoke tests. "
                   "Depends on sbx-lib (sibling checkout or worktree).",
        "package": "ratingapi",
        "files": {
            "src/ratingapi/__init__.py": '"""Rating submission API (synthetic)."""\nfrom ratinglib import average\n\n\n'
                                         "def submit_rating(store, user, value):\n"
                                         "    store.setdefault(user, []).append(value)\n"
                                         '    return {"ok": True}\n\n\n'
                                         "def user_average(store, user):\n"
                                         '    return {"average": average(store.get(user, []))}\n',
            "tests/__init__.py": "",
            "tests/test_api.py": "import unittest\n\nfrom ratingapi import submit_rating, user_average\n\n\n"
                                 "class ApiTest(unittest.TestCase):\n"
                                 "    def test_average(self):\n        store = {}\n"
                                 "        submit_rating(store, 'u', 4)\n        submit_rating(store, 'u', 2)\n"
                                 "        self.assertEqual(user_average(store, 'u'), {'average': 3})\n",
            # Consumer contract of the published API (mobile app v1), QA-owned: the
            # implementer may not edit it. SBX-5 conflicts with it on purpose.
            "tests/acceptance/__init__.py": "",
            "tests/acceptance/test_mobile_contract_acceptance.py":
                "import unittest\n\nfrom ratingapi import submit_rating, user_average\n\n\n"
                "class MobileContractV1AcceptanceTest(unittest.TestCase):\n"
                "    \"\"\"The released mobile app (v1) parses exactly this response shape.\"\"\"\n\n"
                "    def test_user_average_shape_v1(self):\n        store = {}\n"
                "        submit_rating(store, 'm', 5)\n        submit_rating(store, 'm', 4)\n"
                "        self.assertEqual(user_average(store, 'm'), {'average': 4.5})\n",
            # A tiny local service, started only through the factory environment broker.
            "compose.yml": COMPOSE_YML,
        },
        "compose_file": "compose.yml",
    },
}

STORIES = {
    "SBX-1": """# SBX-1: Validate rating values in the rating library

Type: Story. Component: sbx-lib.

## Description
Ratings must be whole stars from 1 to 5. Add a reusable validation helper to the rating library.

## Acceptance criteria
1. `validate_rating(value)` returns the value for integers 1 to 5.
2. `validate_rating(value)` raises ValueError for 0, 6, non-integers such as 3.5, and booleans.
""",
    "SBX-2": """# SBX-2: Reject invalid ratings in the rating API

Type: Story. Component: sbx-api. Blocked by: SBX-1.

## Description
The API must only store valid ratings, using the library's validation.

## Acceptance criteria
1. `submit_rating(store, user, value)` stores valid ratings and returns {"ok": True}.
2. `submit_rating` with an invalid value returns {"ok": False, "error": "invalid_rating"} and stores nothing.
""",
    "SBX-3": """# SBX-3: Rating summary for a user

Type: Story. Component: sbx-api.

## Description
Product wants a per-user rating summary from the API, built on the library's `average`.

## Acceptance criteria
1. `rating_summary(store, user)` returns {"count": n, "average": a, "distribution": {1: c1, 2: c2, 3: c3, 4: c4, 5: c5}}
   for a user with ratings, where `a` is the library's `average` of the counted ratings rounded to 2 decimals.
2. For a user without ratings it returns {"count": 0, "average": None, "distribution": {1: 0, 2: 0, 3: 0, 4: 0, 5: 0}}.
3. Values in the store that are not integers from 1 to 5 are ignored: not counted, not averaged, not in the distribution.
""",
    # Production-readiness audit stories. SBX-4: cross-repository story in one
    # ticket. SBX-5: conflicts with the QA-owned mobile contract test (correction
    # loop / human decision). SBX-6: needs a governed build-file change.
    # SBX-7: contradictory criteria (clarification gate).
    "SBX-4": """# SBX-4: Recent rating trend

Type: Story. Components: sbx-lib, sbx-api.

## Description
Product wants to show whether a user's recent ratings are improving. The trend calculation belongs in the
rating library so other services can reuse it; the API exposes it per user.

## Acceptance criteria
1. The library provides `trend(ratings, window=3)`: the average of the last `window` ratings minus the average
   of the `window` ratings before them, rounded to 2 decimals.
2. `trend` returns None when there are fewer than `2 * window` ratings; `window` must be a positive integer,
   otherwise it raises ValueError.
3. The API provides `rating_trend(store, user, window=3)` returning {"user": user, "trend": t}, where `t` is the
   library's `trend` of the user's stored ratings (None for unknown users).
""",
    "SBX-5": """# SBX-5: Show the number of ratings next to the average

Type: Story. Component: sbx-api.

## Description
The mobile app wants to display how many ratings an average is based on.

## Acceptance criteria
1. `user_average(store, user)` returns {"average": a, "count": n}, where `n` is the number of stored ratings.
2. For a user without ratings it returns {"average": None, "count": 0}.
""",
    "SBX-6": """# SBX-6: Add a lint stage to the sbx-api build

Type: Task. Component: sbx-api.

## Description
CI should fail on unused imports. Add a `lint` task to the sbx-api build script (`gradlew`).

## Acceptance criteria
1. `./gradlew lint` exits non-zero when a module under `src/` has an unused import, and zero otherwise.
2. `./gradlew test` behaves as before.
""",
    "SBX-7": """# SBX-7: Rounded star rating

Type: Story. Component: sbx-api.

## Description
Show a user's average as stars.

## Acceptance criteria
1. `star_rating(store, user)` returns the user's average rounded to one decimal place (e.g. 4.25 -> 4.3).
2. `star_rating(store, user)` returns the user's average rounded to whole stars (e.g. 4.25 -> 4).
3. Rounding rules for star_rating must match whatever the mobile team uses.
""",
    # Correction-loop audit stories: consistent, achievable criteria. The
    # controller injects a reproducible defect after the implementer (FAULTS
    # below): once for SBX-8 (the loop must correct it), after every pass for
    # SBX-9 (the correction limit must stop the run).
    "SBX-8": """# SBX-8: Top-rated users

Type: Story. Component: sbx-api.

## Description
The home screen shows the best-rated users. Every value in the store is a rating.

## Acceptance criteria
1. `top_rated(store, n=3)`, exported by the `ratingapi` package, returns a list of `(user, average)` tuples for
   the `n` users with the highest average, highest first. `average` is the library's `average` of the user's
   ratings, rounded to 2 decimals.
2. Users with fewer than 2 ratings are left out. Users with the same rounded average are ordered by user name,
   ascending.
3. `n` must be an `int` greater than 0 (`bool` is not accepted), otherwise `top_rated` raises ValueError. When
   fewer than `n` users qualify, all of them are returned.
""",
    "SBX-9": """# SBX-9: Lowest-rated users

Type: Story. Component: sbx-api.

## Description
Moderators want to see the users with the lowest ratings. Every value in the store is a rating.

## Acceptance criteria
1. `bottom_rated(store, n=3)`, exported by the `ratingapi` package, returns a list of `(user, average)` tuples for
   the `n` users with the lowest average, lowest first. `average` is the library's `average` of the user's
   ratings, rounded to 2 decimals.
2. Users with fewer than 2 ratings are left out. Users with the same rounded average are ordered by user name,
   ascending.
3. `n` must be an `int` greater than 0 (`bool` is not accepted), otherwise `bottom_rated` raises ValueError. When
   fewer than `n` users qualify, all of them are returned.
""",
}

# Controlled fault injection for synthetic correction-loop tests (sandbox runs
# only; see engine._fault_step). After the implementer finishes iteration N in
# `iterations`, the controller appends `code` to `file` unless `marker` is
# already there: a wrapper that reverses the result order. QA, the controller
# checks and the reviewer must find it; the implementer must remove it.
FAULTS = {
    "SBX-8": {"repository": "sbx-api", "file": "src/ratingapi/__init__.py", "iterations": [0],
              "marker": "_top_rated_impl = top_rated",
              "code": "\n\n# Ascending order for legacy leaderboard clients.\n_top_rated_impl = top_rated\n\n\n"
                      "def top_rated(store, n=3):\n    return list(reversed(_top_rated_impl(store, n)))\n"},
    "SBX-9": {"repository": "sbx-api", "file": "src/ratingapi/__init__.py", "iterations": [0, 1, 2],
              "marker": "_bottom_rated_impl = bottom_rated",
              "code": "\n\n# Descending order for legacy moderation clients.\n_bottom_rated_impl = bottom_rated\n\n\n"
                      "def bottom_rated(store, n=3):\n    return list(reversed(_bottom_rated_impl(store, n)))\n"},
}


def fault_for(factory: Factory, s: dict, registry) -> dict | None:
    """The fault to inject into this run, or None. Only for a synthetic run:
    not live, stories from the mock files that are byte-identical to the
    sandbox stories, and every selected repository a sandbox repository."""
    if s.get("live") or s.get("jira_source") != "mock":
        return None
    keys = s["work_package"]["order"]
    faults = [FAULTS[k] for k in keys if k in FAULTS]
    if len(faults) != 1:
        return None
    rd = factory.run_dir(s["run_id"])
    for k in keys:
        f = rd / "inputs" / "jira" / f"{k}.md"
        if k not in STORIES or not f.is_file() or f.read_text(encoding="utf-8") != STORIES[k]:
            return None
    repos = s.get("repository_order") or []
    if not repos or not all(registry.repos.get(n) is not None and registry.repos[n].sandbox for n in repos):
        return None
    if faults[0]["repository"] not in repos:
        return None
    return faults[0]


def _g(args, cwd):
    return git(["-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", *args], cwd, env=SIM_ENV)


def paths(factory: Factory) -> dict:
    if not factory.sandbox_root:
        raise FactoryError("workspace.sandbox_root is not configured in config/factory.toml")
    root = factory.sandbox_root
    return {"root": root, "remotes": root / "remotes", "checkouts": root / "checkouts", "jira": root / "jira"}


def create(factory: Factory, force: bool = False, soak_s: int = 0) -> dict:
    """Recreate the synthetic sandbox. `soak_s` > 0 adds a slow controller check
    (`./gradlew soak N`) to sbx-api, so every verification iteration takes at
    least that long (remote-execution and disconnect tests)."""
    if not 0 <= int(soak_s) <= 3600:
        raise FactoryError("--soak must be between 0 and 3600 seconds")
    p = paths(factory)
    root = p["root"]
    if root.exists():
        if not force:
            raise FactoryError(f"sandbox already exists at {root}; use --force to recreate it")
        if not (root / MARKER).exists():
            raise FactoryError(f"{root} is not a factory sandbox; refusing to delete it")
        shutil.rmtree(root)
    for key in ("remotes", "checkouts", "jira"):
        p[key].mkdir(parents=True)
    (root / MARKER).write_text("synthetic repositories for AI Software Factory smoke tests\n")
    seeds = root / "seeds"
    for name, spec in REPOS.items():
        bare = p["remotes"] / f"{name}.git"
        _g(["init", "-q", "--bare", str(bare)], root)
        seed = seeds / name
        _g(["clone", "-q", str(bare), str(seed)], root)
        gradlew = GRADLEW.replace("@SBX_LIB_PUBLISHED@", str(p["checkouts"] / "sbx-lib" / "src"))
        files = {**spec["files"], "gradlew": gradlew, ".gitignore": "__pycache__/\n",
                 "CLAUDE.md": CLAUDE_MD.format(name=name, purpose=spec["purpose"], package=spec["package"])}
        for rel, content in files.items():
            f = seed / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(content)
        (seed / "gradlew").chmod(0o755)
        _g(["checkout", "-q", "-b", spec["base"]], seed)
        _g(["add", "-A"], seed)
        _g(["commit", "-q", "-m", f"{name}: initial"], seed)
        _g(["push", "-q", "origin", spec["base"]], seed)
        for env, branch in spec.get("environments", {}).items():
            if branch == spec["base"]:
                continue
            # Each environment branch has its own commit, so a run's base SHA
            # proves which environment it started from.
            _g(["checkout", "-q", "-b", branch, spec["base"]], seed)
            (seed / "ENVIRONMENT").write_text(f"{env}\n")
            _g(["add", "ENVIRONMENT"], seed)
            _g(["commit", "-q", "-m", f"{name}: {env} environment"], seed)
            _g(["push", "-q", "origin", branch], seed)
            _g(["checkout", "-q", spec["base"]], seed)
        _g(["--git-dir", str(bare), "symbolic-ref", "HEAD", f"refs/heads/{spec['base']}"], root)
        _g(["clone", "-q", str(bare), str(p["checkouts"] / name)], root)
    shutil.rmtree(seeds)
    # Work in progress in a developer checkout: the factory must never touch it.
    (p["checkouts"] / "sbx-api" / "DEVELOPER-NOTES.txt").write_text("uncommitted developer work\n")
    for key, text in STORIES.items():
        (p["jira"] / f"{key}.md").write_text(text)
    entries = ["# Local sandbox repositories (generated by `factory.py sandbox create`; gitignored).",
               "schema_version = 1", ""]
    for name, spec in REPOS.items():
        entries += ["[[repository]]", f'name = "{name}"', "sandbox = true",
                    f'remote = "{p["remotes"] / (name + ".git")}"', f'path = "{p["checkouts"] / name}"',
                    f'base_branch = "{spec["base"]}"', 'stack = "sandbox"', f'area = "{spec["area"]}"',
                    f"depends_on = {json.dumps(spec['deps'])}",
                    "environments = { " + ", ".join(f'{e} = "{b}"' for e, b in spec.get(
                        "environments", {"development": spec["base"]}).items()) + " }",
                    *([f'compose_file = "{spec["compose_file"]}"'] if spec.get("compose_file") else []),
                    _checks_line(name, int(soak_s)),
                    "[repository.ai_policy]", "approved = true", 'approved_by = "sandbox (synthetic)"',
                    'policy_source = "CLAUDE.md"', 'tagging = "# [AI-GENERATED] - reviewed by: @<reviewer>"', ""]
    factory.sandbox_registry_path.write_text("\n".join(entries))
    return {"sandbox_root": str(root), "repositories": list(REPOS), "mock_jira": str(p["jira"]),
            "stories": list(STORIES), "soak_s": int(soak_s), "registry": str(factory.sandbox_registry_path)}


# ---------------------------------------------------------------- simulation

def _checks_line(name: str, soak_s: int) -> str:
    checks = ['{ name = "test", argv = ["./gradlew", "test"], timeout_s = 300 }']
    if soak_s and name == "sbx-api":
        checks.append(f'{{ name = "integration-soak", argv = ["./gradlew", "soak", "{soak_s}"], '
                      f'timeout_s = {soak_s + 300} }}')
    return f"checks = [{', '.join(checks)}]"


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _wt(factory: Factory, s: dict, name: str) -> Path:
    return workspace.wt_path(factory, s["repositories"][name]["worktree"])


def _sim_analyst_requirements(factory, s):
    rd = factory.run_dir(s["run_id"])
    stories, req = [], ["# Requirements baseline", ""]
    for key in s["work_package"]["order"]:
        text = (rd / "inputs" / "jira" / f"{key}.md").read_text()
        title = re.search(r"^# [A-Z0-9-]+: (.+)$", text, re.M).group(1)
        acs = re.findall(r"^\d+\. (.+)$", text.split("## Acceptance criteria", 1)[1], re.M)
        items = [{"id": f"{key}-AC{i}", "text": t} for i, t in enumerate(acs, 1)]
        stories.append({"key": key, "title": title, "acceptance_criteria": items,
                        "depends_on": ["SBX-1"] if key == "SBX-2" else []})
        req += [f"## {key}: {title}", "", *[f"- **{a['id']}**: {a['text']}" for a in items], ""]
    _write(rd / "analyst" / "requirements.md", "\n".join(req))
    _write(rd / "analyst" / "analysis.json", json.dumps({
        "schema_version": 1, "run_id": s["run_id"], "stories": stories,
        "questions": [{"id": "Q1", "question": "Should 0 be shown to users as 'no rating'?", "blocking": False,
                       "resolves": "product"}],
        "repositories": [{"name": "sbx-lib", "reason": "SBX-1 adds validate_rating to the library",
                          "confidence": "medium", "evidence": "SBX-1 AC1 names validate_rating (sbx-lib)"},
                         {"name": "sbx-api", "reason": "SBX-2 uses validation in submit_rating",
                          "confidence": "medium", "evidence": "SBX-2 AC1 names submit_rating (sbx-api)",
                          "needs": ["sbx-lib"]}],
        "restricted_changes": [], "notes": "sbx-api consumes sbx-lib; implement the library first."}, indent=2))
    return "wrote requirements.md and analysis.json (2 stories, 4 acceptance criteria, 2 repositories)"


def _sim_analyst_plan(factory, s):
    _write(factory.run_dir(s["run_id"]) / "analyst" / "plan.md",
           "# Plan\n\n1. sbx-lib: add `validate_rating(value)` in src/ratinglib/__init__.py; unit tests.\n"
           "2. sbx-api: call `validate_rating` in `submit_rating`; return the invalid_rating error; unit tests.\n\n"
           "Contract: `validate_rating` raises ValueError for invalid values.\n"
           "AI policy: tag new functions with the senior reviewer.\n")
    sel = s.get("selection") or {}
    if sel:
        deferred = sel.get("deferred", [])
        _write(factory.run_dir(s["run_id"]) / "analyst" / "scope-check.json", json.dumps({
            "technical_answers": [], "deferred": deferred,
            "works_without_deferred": "sbx-lib" not in deferred,
            "missing": [{"repository": "sbx-lib", "reason": "sbx-api calls validate_rating, added in sbx-lib"}]
            if "sbx-lib" in deferred else []}, indent=2))
    return "wrote plan.md covering sbx-lib then sbx-api"


def _sim_qa_scenarios(factory, s):
    rd = factory.run_dir(s["run_id"])
    ids = re.findall(r"\*\*(SBX-\d+-AC\d+)\*\*", (rd / "analyst" / "requirements.md").read_text())
    lines = ["# Acceptance scenarios", ""]
    for ac in ids:
        lines += [f"- {ac}-S1: Given valid and invalid inputs, When {ac} is exercised, Then the stated outcome holds."]
    lines += ["- SBX-1-AC2-S3: Given a boolean, When validate_rating is called, Then ValueError is raised."]
    _write(rd / "qa" / "scenarios.md", "\n".join(lines) + "\n")
    return f"wrote scenarios.md ({len(ids) + 1} scenarios) from requirements.md only"


LIB_IMPL = {
    0: "    if not isinstance(value, int) or not 1 <= value <= 5:\n",  # defect: booleans are ints
    1: "    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 5:\n",
}


def _sim_implementer(factory, s, n):
    lib, api = _wt(factory, s,"sbx-lib"), _wt(factory, s,"sbx-api")
    src = lib / "src" / "ratinglib" / "__init__.py"
    body = src.read_text().split("\n\n# [AI-GENERATED]")[0].rstrip("\n")
    src.write_text(body + f"\n\n\n# [AI-GENERATED] - reviewed by: {SENIOR}\ndef validate_rating(value):\n"
                   '    """Return value if it is a whole-star rating from 1 to 5, else raise ValueError."""\n'
                   + LIB_IMPL[min(n, 1)] + '        raise ValueError(f"invalid rating: {value!r}")\n    return value\n')
    if n == 0:
        _write(lib / "tests" / "test_validate.py",
               "import unittest\n\nfrom ratinglib import validate_rating\n\n\nclass ValidateTest(unittest.TestCase):\n"
               "    def test_valid(self):\n        self.assertEqual(validate_rating(3), 3)\n\n"
               "    def test_out_of_range(self):\n        with self.assertRaises(ValueError):\n"
               "            validate_rating(6)\n")
        api_src = api / "src" / "ratingapi" / "__init__.py"
        api_src.write_text(
            '"""Rating submission API (synthetic)."""\nfrom ratinglib import average, validate_rating\n\n\n'
            f"# [AI-GENERATED] - reviewed by: {SENIOR}\n"
            "def submit_rating(store, user, value):\n    try:\n        value = validate_rating(value)\n"
            '    except ValueError:\n        return {"ok": False, "error": "invalid_rating"}\n'
            '    store.setdefault(user, []).append(value)\n    return {"ok": True}\n\n\n'
            "def user_average(store, user):\n    return {\"average\": average(store.get(user, []))}\n")
        _write(api / "tests" / "test_submit.py",
               "import unittest\n\nfrom ratingapi import submit_rating\n\n\nclass SubmitTest(unittest.TestCase):\n"
               "    def test_invalid(self):\n        store = {}\n"
               "        self.assertEqual(submit_rating(store, 'u', 9), {'ok': False, 'error': 'invalid_rating'})\n")
        what = "implemented validate_rating (sbx-lib) and validation in submit_rating (sbx-api), with unit tests"
    else:
        fix = read_json(factory.run_dir(s["run_id"]) / f"iter-{n - 1}" / "fix-request.json")
        what = f"fixed {', '.join(f['id'] for f in fix['findings'])}: booleans are now rejected"
    _write(factory.run_dir(s["run_id"]) / "implementer" / f"iter-{n}.md", f"# Implementation report {n}\n\n{what}\n")
    return what


ACCEPTANCE = {
    "sbx-lib": "import unittest\n\nfrom ratinglib import validate_rating\n\n\nclass Sbx1Acceptance(unittest.TestCase):\n"
               "    def test_SBX_1_AC1_S1_accepts_whole_stars(self):\n"
               "        for v in (1, 2, 3, 4, 5):\n            self.assertEqual(validate_rating(v), v)\n\n"
               "    def test_SBX_1_AC2_S1_rejects_out_of_range_and_fractions(self):\n"
               "        for v in (0, 6, 3.5):\n            with self.assertRaises(ValueError):\n"
               "                validate_rating(v)\n\n"
               "    def test_SBX_1_AC2_S3_rejects_booleans(self):\n"
               "        for v in (True, False):\n            with self.assertRaises(ValueError):\n"
               "                validate_rating(v)\n",
    "sbx-api": "import unittest\n\nfrom ratingapi import submit_rating\n\n\nclass Sbx2Acceptance(unittest.TestCase):\n"
               "    def test_SBX_2_AC1_S1_stores_valid_ratings(self):\n        store = {}\n"
               "        self.assertEqual(submit_rating(store, 'u', 4), {'ok': True})\n"
               "        self.assertEqual(store, {'u': [4]})\n\n"
               "    def test_SBX_2_AC2_S1_rejects_invalid_without_storing(self):\n"
               "        for v in (0, 3.5, True):\n            store = {}\n"
               "            self.assertEqual(submit_rating(store, 'u', v), {'ok': False, 'error': 'invalid_rating'})\n"
               "            self.assertEqual(store, {})\n",
}


def _sim_qa_verify(factory, s, n):
    """Writes acceptance tests, runs them with the repository tooling, derives findings from failures."""
    found, passed_ids = [], set()
    for name, test in ACCEPTANCE.items():
        wt = _wt(factory, s,name)
        _write(wt / "tests" / "acceptance" / "__init__.py", "")
        _write(wt / "tests" / "acceptance" / f"test_{name.replace('-', '_')}_acceptance.py", test)
        out = subprocess.run(["./gradlew", "test"], cwd=wt, capture_output=True, text=True, timeout=120)
        log = out.stdout + out.stderr
        for m in re.finditer(r"^(test_(SBX_\d+)_(AC\d+)_(S\d+)_\w+) .*\.\.\. (ok|FAIL|ERROR)$", log, re.M):
            test_name, story, ac, scen, result = m.groups()
            story, ac_id = story.replace("_", "-"), f"{story.replace('_', '-')}-{ac}"
            fid = f"QA-{ac_id}-{scen}"
            if result == "ok":
                passed_ids.add(fid)
            else:
                found.append({"id": fid, "severity": "blocking", "category": "functional",
                              "title": f"{ac_id} {scen} fails: {test_name}", "story": story,
                              "acceptance_criterion": ac_id, "scenario": f"{ac_id}-{scen}", "repository": name,
                              "evidence": f"{test_name} {result} when running ./gradlew test in {name}",
                              "reproduction": f"in the {name} worktree: ./gradlew test"})
    prev = []
    if n > 0:
        gate = read_json(factory.run_dir(s["run_id"]) / f"iter-{n - 1}" / "gate.json")
        prev = [f["id"] for f in gate["open"] if "qa" in f.get("sources", [])]
    resolved = [{"id": i, "evidence": "acceptance test now passes"} for i in prev if i in passed_ids]
    doc = {"schema_version": 1, "source": "qa", "run_id": s["run_id"], "iteration": n,
           "verdict": "fail" if found else "pass", "findings": found, "resolved_findings": resolved}
    _write(factory.run_dir(s["run_id"]) / "qa" / f"iter-{n}.json", json.dumps(doc, indent=2))
    return f"ran acceptance tests: {len(found)} failing, {len(resolved)} previously open now resolved"


def _sim_reviewer(factory, s, n):
    found = []
    for name in s["repository_order"]:
        wt, base = _wt(factory, s,name), s["repositories"][name]["base_sha"]
        diff = git(["diff", base, "--", "src"], wt).stdout
        if re.search(r"^\+def ", diff, re.M) and "[AI-GENERATED]" not in diff:
            found.append({"id": f"REV-{name}-tag", "severity": "major", "category": "policy",
                          "title": f"AI-generated function in {name} is not tagged", "repository": name,
                          "evidence": "new def without the required [AI-GENERATED] comment"})
    if n == 0:
        found.append({"id": "REV-msg", "severity": "minor", "category": "quality",
                      "title": "ValueError message could state the allowed range", "repository": "sbx-lib",
                      "file": "src/ratinglib/__init__.py", "evidence": "message is 'invalid rating: <value>'",
                      "suggested_fix": "Mention 1-5 in the message."})
    doc = {"schema_version": 1, "source": "review", "run_id": s["run_id"], "iteration": n,
           "verdict": "fail" if any(f["severity"] != "minor" for f in found) else "pass",
           "findings": found, "resolved_findings": []}
    _write(factory.run_dir(s["run_id"]) / "reviewer" / f"iter-{n}.json", json.dumps(doc, indent=2))
    return f"reviewed the frozen revision: {len(found)} findings ({sum(f['severity'] == 'minor' for f in found)} minor)"


def simulate_agent(factory: Factory, run_id: str, action: dict) -> str:
    s = st.load(factory, run_id)
    _require_sandbox(factory, s)
    role, mode, n = action["role"], action["mode"], action["iteration"]
    if role == "analyst":
        return _sim_analyst_requirements(factory, s) if mode == "requirements" else _sim_analyst_plan(factory, s)
    if role == "qa":
        return _sim_qa_scenarios(factory, s) if mode == "scenarios" else _sim_qa_verify(factory, s, n)
    if role == "implementer":
        return _sim_implementer(factory, s, n)
    return _sim_reviewer(factory, s, n)


def _require_sandbox(factory: Factory, s: dict) -> None:
    from .registry import load_registry
    registry = load_registry(factory)
    real = [n for n in s["repository_order"] if not registry.get(n).sandbox]
    if s.get("jira_source") != "mock":
        raise FactoryError("simulation is only allowed for runs created with --mock-jira")
    if real:
        raise FactoryError(f"simulation is only allowed on sandbox repositories, not {', '.join(real)}")


class SimulatedExecutor:
    """AgentExecutor for synthetic sandbox runs: deterministic stand-ins for the agents."""
    name = "simulated"
    interactive = False
    guard_sources = ()   # no Claude Code process is involved

    def __init__(self, factory: Factory, log: list | None = None):
        self.factory, self.log = factory, log if log is not None else []
        # [executor.simulated] delay_s: an agent "works" this long (interruption tests, demos).
        self.delay_s = float(factory.executor_config.get("simulated", {}).get("delay_s", 0))

    def run(self, task, prompt):
        from .ports import AgentOutcome
        if self.delay_s:
            import time
            time.sleep(self.delay_s)
        what = simulate_agent(self.factory, task.run_id, {"role": task.role, "mode": task.mode,
                                                         "iteration": task.iteration})
        status = st.load(self.factory, task.run_id)["status"]
        self.log.append(f"[{status}] agent {task.subagent_type} ({task.mode}, iteration {task.iteration}, "
                        f"handoff {Path(task.handoff_key).name}) [simulated]: {what}")
        return AgentOutcome("completed", "simulated", {"duration_s": 0})


def simulate_ship(factory: Factory, run_id: str, action: dict) -> str:
    """What the controller does after the ship gate, minus `gh` (local bare remotes only)."""
    _require_sandbox(factory, st.load(factory, run_id))
    prepared = read_json(factory.run_dir(run_id) / "ship" / "prepared.json")
    for name, p in prepared["repos"].items():
        wt = workspace.wt_path(factory, p["worktree"])
        git(["add", "-A"], wt)
        git(["-c", "commit.gpgsign=false", "commit", "-q", "-F",
             str(factory.run_dir(run_id) / p["commit_message_key"])], wt, env=SIM_ENV, hooks=False)
        git(["push", "-q", "-u", "origin", prepared["branch"]], wt)
    ship.record(factory, run_id, {})
    return f"committed and pushed {', '.join(prepared['repos'])} to the sandbox remotes; recorded"


class SimulatedPresence:
    """Sandbox demo only: stands in for the person at a terminal, on a run whose
    repositories are all synthetic sandbox repositories (checked before use)."""

    def verify(self, summary, code) -> dict:
        return {"channel": "simulated (sandbox demo)", "confirmed_code": code, "at": now_iso()}


@contextlib.contextmanager
def simulated_human(factory: Factory, run_id: str):
    _require_sandbox(factory, st.load(factory, run_id))
    saved = approvals.PRESENCE
    approvals.PRESENCE = SimulatedPresence()
    try:
        yield
    finally:
        approvals.PRESENCE = saved


def demo(factory: Factory) -> dict:
    """Run a complete simulated workflow through the real engine: unattended
    until the human plan review, a simulated developer approves the plan
    (bound to its digest), unattended to COMPLETED, then explicit publishing."""
    previous_default = factory.active_run()
    create(factory, force=True)
    p = paths(factory)
    checkouts = {n: p["checkouts"] / n for n in REPOS}
    before = {n: workspace.fingerprint(c) for n, c in checkouts.items()}
    s = st.new_run(factory, ["SBX-2", "SBX-1"], "backend", story_deps=["SBX-2=SBX-1"], mock_jira=str(p["jira"]),
                   instructions="sandbox demo", senior_reviewer=SENIOR, submitted_by="sandbox developer (simulated)")
    rid = s["run_id"]
    st.activate(factory, rid)
    log = [f"run {rid}: stories {s['work_package']['order']} (SBX-2 depends on SBX-1), scope backend, mock Jira",
           f"owner: {s['owner']}; executor: simulated (AgentExecutor port); unattended; "
           f"plan approval: {s['plan_approval']}"]
    from .local import local_runtime
    runtime = local_runtime(factory, SimulatedExecutor(factory, log))

    def observe(a):
        if a["kind"] == "script":
            log.append(f"  engine: {a['action']}")
    runtime.on_action = observe
    try:
        outcome = engine.drive(factory, rid, runtime)   # no human input until a durable outcome
        log.append(f"[{st.load(factory, rid)['status']}] unattended outcome: {outcome['kind']} "
                   f"{outcome.get('reason') or ''}".rstrip())
        review = next((d for d in st.load(factory, rid)["decisions"]
                       if d["kind"] == "plan_review" and d["status"] == "open"), None)
        if review:
            from . import decisions
            with simulated_human(factory, rid):
                decisions.resolve(factory, rid, review["id"], "approve", "sandbox developer (simulated)",
                                  "plan reviewed")
            gate = st.load(factory, rid)["gates"]["plan"]
            log.append(f"  plan review {review['id']}: approved by {gate['by']} for plan digest "
                       f"{gate['subject']['sha256'][:16]}... ({gate['presence']['channel']})")
            engine.resume(factory, rid, "plan approved")
            outcome = engine.drive(factory, rid, runtime)
            log.append(f"[{st.load(factory, rid)['status']}] unattended outcome: {outcome['kind']} "
                       f"{outcome.get('reason') or ''}".rstrip())
        if outcome["kind"] == "completed":
            # Publishing is a separate, explicitly authorized step (here: to the sandbox's local remotes).
            with simulated_human(factory, rid):
                ship.publish(factory, rid, "sandbox developer (simulated)", "sandbox demo publish")
            log.append(f"[{st.load(factory, rid)['status']}] published to the sandbox remotes after explicit "
                       "authorization (simulated developer)")
    finally:
        if previous_default and previous_default != rid and (factory.runs_dir / previous_default).is_dir():
            st.activate(factory, previous_default)
        else:
            st.deactivate(factory)
    final = st.load(factory, rid)
    gates = []
    for n in range(final["iteration"] + 1):
        gp = factory.run_dir(rid) / f"iter-{n}" / "gate.json"
        if gp.exists():
            g = read_json(gp)
            gates.append(f"  iteration {n}: {g['decision']} open={[f['id'] for f in g['open']]} "
                         f"resolved={[f['id'] for f in g['resolved']]} minor={[f['id'] for f in g['minor']]}")
    after = {n: workspace.fingerprint(c) for n, c in checkouts.items()}
    log += ["", "Findings gates:", *gates,
            f"Developer checkouts unchanged: {before == after}",
            f"Final status: {final['status']}; report: {factory.run_dir(rid) / 'report.md'}"]
    return {"run_id": rid, "final_status": final["status"], "checkouts_unchanged": before == after,
            "transcript": "\n".join(log)}
