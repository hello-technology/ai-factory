"""Plain-language choices in cloud sessions.

Developers refer to work by its Jira key ("Continue HMP-12353") and choose
the components to implement with an ordinary reply such as "Backend +
Frontend only", "backend only", "1 and 3", "recommended" or "everything
except mobile". No run id, decision id or code is needed for that choice,
because choosing the scope approves nothing:

- it is recorded only from the developer's own typed message (the
  UserPromptSubmit hook, after the prompt-origin check), with their verified
  session identity and the prompt's SHA-256; Claude's tool calls and agents
  cannot produce it;
- every chosen repository is checked against the developer's effective
  access at that moment, and nothing unchosen is ever included;
- the protected decisions that follow (the implementation plan, publishing,
  policy exceptions) still need the digest-bound confirmation code.

The parser is deliberately strict: a message counts as a choice only when
every word in it is a component word, a number from the list, a repository
name, a default word or filler ("only", "and", "please"). Anything else
("show me the backend plan") is ordinary chat and is left alone.
"""
from __future__ import annotations

import re

from . import state as st
from .common import Factory, FactoryError

CHOICE_KINDS = {"repository_selection"}
AREA_WORDS = {
    "backend": "backend", "back-end": "backend", "be": "backend", "server": "backend", "api": "backend",
    "frontend": "frontend", "front-end": "frontend", "fe": "frontend", "web": "frontend", "ui": "frontend",
    "admin": "frontend",
    "mobile": "mobile", "ios": "mobile", "android": "mobile", "flutter": "mobile",
    "shared": "shared", "library": "shared", "libraries": "shared", "lib": "shared",
    "ops": "ops", "devops": "ops", "infra": "ops",
}
AREA_LABEL = {"backend": "Backend", "frontend": "Frontend", "mobile": "Mobile", "shared": "Shared library",
              "ops": "Ops"}
DEFAULT_WORDS = {"recommended", "default", "defaults", "suggested", "proposed"}
ALL_WORDS = {"all", "everything", "both"}
NEGATIONS = {"without", "except", "excluding", "exclude", "no", "not", "skip", "but"}
FILLER = {"only", "and", "plus", "please", "just", "the", "parts", "part", "components", "component", "go",
          "with", "implement", "select", "choose", "use", "take", "ok", "okay", "yes", "as", "for", "now", "of",
          "side", "sides", "one", "ones", "change", "changes", "work", "do", "let's", "lets", "we", "i", "want",
          "need", "to"}
_KEY_RE = re.compile(r"\b([A-Z][A-Z0-9]{1,9}-[1-9][0-9]{0,6})\b")


# ------------------------------------------------------------------ runs by Jira key

def _mine(factory: Factory, s: dict) -> bool:
    if getattr(factory, "cloud_mode", False):
        from . import cloud
        try:
            return s.get("owner_sub") == cloud.developer(factory)[0]["sub"]
        except FactoryError:
            return False
    import os
    return s.get("owner_uid") in (None, os.getuid())


def runs_for_key(factory: Factory, key: str) -> list:
    """This developer's runs for a Jira key, newest first."""
    out = []
    if not factory.runs_dir.is_dir():
        return out
    for d in sorted(factory.runs_dir.iterdir(), reverse=True):
        if not (d / "state.json").is_file():
            continue
        try:
            s = st.load(factory, d.name)
        except (FactoryError, ValueError, OSError):
            continue
        if key in s.get("work_package", {}).get("order", []) and _mine(factory, s):
            out.append(s)
    return out


def resolve_run(factory: Factory, ref: str) -> str:
    """A run id, or a Jira key standing for this developer's run of that issue
    (the one still in progress; otherwise the newest)."""
    if not ref or (factory.runs_dir / ref / "state.json").is_file():
        return ref
    if not st.STORY_KEY_RE.match(ref):
        return ref
    runs = runs_for_key(factory, ref)
    if not runs:
        raise FactoryError(f"you have no factory run for {ref}")
    active = [s for s in runs if s["status"] not in ("SHIPPED", "FAILED")]
    if len(active) > 1:
        raise FactoryError(f"several runs are in progress for {ref}: {', '.join(s['run_id'] for s in active)}")
    return (active or runs)[0]["run_id"]


def story_label(s: dict) -> str:
    return ", ".join(s["work_package"]["order"])


# ------------------------------------------------------------------ component choices

def candidates(d: dict) -> list:
    return list(d.get("details", {}).get("candidates", []))


def defaults(d: dict) -> list:
    return [c["repository"] for c in candidates(d) if c.get("default", c.get("selectable"))]


def parse(text: str, cands: list):
    """Repository names chosen by a plain reply, or None when the message is
    not a component choice. Raises FactoryError for a recognisable choice
    that cannot be satisfied (e.g. no frontend component was discovered)."""
    if not text or "?" in text or len(text) > 300:
        return None
    body = _KEY_RE.sub(" ", text).lower()
    tokens = [t for t in re.split(r"[\s,+&/;:.!()]+", body) if t]
    if not tokens:
        return None
    names = [c["repository"] for c in cands]
    selectable = [c["repository"] for c in cands if c.get("selectable")]
    include, exclude, mode, recognised = [], [], "in", False

    def add(group):
        (exclude if mode == "out" else include).extend(group)

    for t in tokens:
        if t in NEGATIONS:
            mode, recognised = "out", True
            continue
        if t in FILLER:
            continue
        if t.isdigit():
            i = int(t)
            if not 1 <= i <= len(cands):
                raise FactoryError(f"choose numbers from 1 to {len(cands)}")
            add([names[i - 1]])
        elif t in names:
            add([t])
        elif t in AREA_WORDS:
            area = AREA_WORDS[t]
            group = [c["repository"] for c in cands if c.get("area") == area]
            if not group:
                raise FactoryError(f"no {AREA_LABEL[area].lower()} component was discovered for this story")
            add(group)
        elif t in DEFAULT_WORDS:
            add(defaults({"details": {"candidates": cands}}))
        elif t in ALL_WORDS:
            add(selectable)
        else:
            return None                      # an ordinary sentence, not a choice
        recognised = True
    if not recognised:
        return None
    base = include if include else (defaults({"details": {"candidates": cands}}) if exclude else [])
    chosen = [n for n in dict.fromkeys(base) if n not in exclude]
    if not chosen:
        raise FactoryError("that leaves no component to implement")
    return chosen


def open_choices(factory: Factory) -> list:
    """(state, decision) of this developer's runs waiting for a component choice."""
    out = []
    if not factory.runs_dir.is_dir():
        return out
    for d in sorted(factory.runs_dir.iterdir(), reverse=True):
        try:
            s = st.load(factory, d.name)
        except (FactoryError, ValueError, OSError):
            continue
        if s.get("status") != "BLOCKED" or not _mine(factory, s):
            continue
        for dec in s.get("decisions", []):
            if dec["status"] == "open" and dec["kind"] in CHOICE_KINDS:
                out.append((s, dec))
    return out


def looks_like_choice(text: str) -> bool:
    """Cheap pre-check before any identity work (the hook runs on every prompt)."""
    if not text or "?" in text or len(text) > 300:
        return False
    words = set(re.split(r"[\s,+&/;:.!()]+", text.lower()))
    return bool(words & (set(AREA_WORDS) | DEFAULT_WORDS | ALL_WORDS)) or any(w.isdigit() for w in words) \
        or bool(re.search(r"[a-z0-9]+-(service|app|panel)\b", text.lower()))


def act_on_choice(factory: Factory, prompt: str, ident: dict | None = None) -> dict | None:
    """Record a developer's plain component choice. None if the prompt is not one."""
    from . import cloud, decisions, engine
    waiting = open_choices(factory)
    if not waiting:
        return None
    keys = set(_KEY_RE.findall(prompt or ""))
    if keys:
        waiting = [(s, d) for s, d in waiting if keys & set(s["work_package"]["order"])]
    if not waiting:
        return None
    parsed = [(s, d, parse(prompt, candidates(d))) for s, d in waiting]
    parsed = [x for x in parsed if x[2] is not None]
    if not parsed:
        return None
    if len(parsed) > 1:
        raise FactoryError("several stories are waiting for your choice ("
                           + "; ".join(story_label(s) for s, _d, _n in parsed)
                           + "); start your message with the Jira key")
    s, d, names = parsed[0]
    ident, entry = cloud.developer(factory, ident)
    previous = getattr(factory, "approval_authority", None)
    factory.approval_authority = cloud.PromptAuthority(factory, prompt, ident, entry, require_code=False)
    try:
        out = decisions.resolve(factory, s["run_id"], d["id"], "select", by=entry["name"], repositories=names)
    finally:
        if previous is None:
            factory.__dict__.pop("approval_authority", None)
        else:
            factory.approval_authority = previous
    if not any(x["status"] == "open" for x in out.get("decisions", [])) and out["status"] == "BLOCKED":
        out = engine.resume(factory, s["run_id"], f"components chosen by {entry['handle']}: {', '.join(names)}")
    sel = st.load(factory, s["run_id"]).get("selection", {})
    return {"kind": "components_chosen", "story": story_label(s), "implement": names,
            "deferred": sel.get("deferred", []), "warnings": sel.get("warnings", []), "status": out["status"]}


def describe(d: dict, story: str) -> str:
    """The developer-facing choice: numbered components, defaults, reply examples."""
    cands = candidates(d)
    lines = [f"Components for {story}:"]
    for i, c in enumerate(cands, 1):
        label = AREA_LABEL.get(c.get("area"), c.get("area") or "Component")
        tag = "recommended" if c.get("default", c.get("selectable")) else (
            "not available to you" if not c.get("selectable") else "optional")
        line = f"{i}. {label}: {c['repository']} ({tag}) - {c.get('reason') or ''}".rstrip(" -")
        if not c.get("selectable") and c.get("unavailable"):
            line += f" [unavailable: {c['unavailable']}]"
        for need in c.get("needs") or []:
            line += f" [needs {need}]"
        lines.append(line)
    possible = d.get("details", {}).get("checked_in_planning") or []
    if possible:
        lines.append("Possibly affected, checked during planning: "
                     + "; ".join(f"{p['repository']} ({p['reason']})" for p in possible))
    default = [AREA_LABEL.get(c.get("area"), c["repository"]) for c in cands if c.get("default", c.get("selectable"))]
    examples = []
    if default:
        examples.append(f"\"{' + '.join(dict.fromkeys(default))}\" (recommended)")
    for c in cands:
        if c.get("selectable"):
            examples.append(f"\"{AREA_LABEL.get(c.get('area'), c['repository'])} only\"")
    lines.append("Reply with what to implement, e.g. " + ", ".join(dict.fromkeys(examples))
                 + ", or the numbers. Components you do not choose are deferred, not changed.")
    return "\n".join(lines)
