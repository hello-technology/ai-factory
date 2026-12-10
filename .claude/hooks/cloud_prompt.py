#!/usr/bin/env python3
"""UserPromptSubmit hook for self-hosted cloud sessions (FACTORY_MODE=cloud).

A decision or publish is recorded only here, from a prompt the developer
typed in their own session: a plain reply ("yes", "approve", "publish") to the
one confirmation Claude presented just before in this conversation
(`factory cloud ask`, bound to the exact digest; every prompt consumes it), or
a phrase with the confirmation code (`approve <RUN> D2 1a2b3c4d`). The
verified session creator, the administrator scope and the digest are checked
(cloud.act_on_reply / act_on_prompt). Claude's tool calls cannot produce a
user prompt. Every other prompt passes through untouched. The hook never
blocks a prompt; it adds the outcome as context.

As a PostToolUse hook on AskUserQuestion it records the developer's click the
same way: the answer comes from the tool result, which Claude Code fills from
the developer's own choice in the UI (answers Claude puts in its input are
ignored by the tool and refused by the guard).
"""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))


def main() -> int:
    if os.environ.get("FACTORY_MODE") != "cloud":
        return 0
    try:
        payload = json.load(sys.stdin)
    except ValueError:
        return 0
    if payload.get("hook_event_name") == "PostToolUse":
        return clicked(payload)
    prompt = payload.get("prompt") or ""
    from factory_lib import choice, cloud
    offer = pending_offer()
    if not cloud.parse_phrase(prompt):
        if offer is not None:
            return reply_to_offer(payload, prompt, offer)
        if choice.looks_like_choice(prompt):
            return component_choice(payload, prompt)
        return 0
    from factory_lib.common import Factory, FactoryError
    problem = cloud.prompt_origin_problem(payload)
    if problem:
        text = (f"AI Software Factory: this confirmation was not accepted ({problem}). Nothing was approved. "
                "Only the developer's own message in this session can confirm a decision.")
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": text}}))
        return 0
    try:
        result = cloud.act_on_prompt(Factory(), prompt)
        text = ("AI Software Factory: the developer's typed confirmation was recorded with their verified "
                f"session identity: {json.dumps(result, default=str)}. Report this outcome. If the run is no "
                "longer BLOCKED, continue it with the /factory:run procedure.")
    except FactoryError as exc:
        text = (f"AI Software Factory refused the confirmation: {exc}. Nothing was approved. Tell the developer "
                "exactly this; do not retry it yourself.")
    except Exception as exc:  # never break the developer's prompt
        text = f"AI Software Factory: the confirmation could not be processed ({type(exc).__name__}); nothing was approved."
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": text}}))
    return 0


def pending_offer():
    """The confirmation presented in this conversation, consumed by this prompt."""
    try:
        from factory_lib import cloud
        from factory_lib.common import Factory
        return cloud.take_offer(Factory())
    except Exception:       # no factory state: ordinary chat
        return None


def say(text: str, event: str = "UserPromptSubmit") -> int:
    print(json.dumps({"hookSpecificOutput": {"hookEventName": event, "additionalContext": text}}))
    return 0


def clicked(payload: dict) -> int:
    """The developer answered an AskUserQuestion: a presented confirmation
    (exactly the factory's question, exactly its confirming option) or a
    component choice for a story waiting for one. Anything else is ordinary."""
    if payload.get("tool_name") != "AskUserQuestion" or any(
            payload.get(k) for k in ("agent_id", "agent_type", "subagent_type")):
        return 0
    resp = payload.get("tool_response")
    answers = resp.get("answers") if isinstance(resp, dict) else None
    if not isinstance(answers, dict) or not answers:
        return 0
    from factory_lib import choice, cloud
    from factory_lib.common import Factory, FactoryError
    post = "PostToolUse"
    try:
        f = Factory()
        offer = cloud.peek_offer(f)
    except Exception:       # no factory state: an ordinary question
        return 0
    # Multi-select answers may arrive as a list of labels.
    answers = {q: ", ".join(map(str, a)) if isinstance(a, list) else str(a) for q, a in answers.items()}
    hit = [(q, a) for q, a in answers.items() if offer and offer.get("asking") and offer["asking"] in str(q)]
    if hit:
        cloud.take_offer(f)
        asked, label = offer["asking"], str(hit[0][1]).strip()
        if label != offer.get("confirm"):
            return say(f"AI Software Factory: the developer chose \"{label}\" for \"{asked}\"; nothing was "
                       "approved and the question is closed. Ask what they want instead.", post)
        problem = cloud.prompt_origin_problem(payload)
        if problem:
            return say(f"AI Software Factory: this answer was not accepted ({problem}). Nothing was approved.", post)
        try:
            result = cloud.act_on_reply(f, f"[clicked] {label}", offer, channel="claude-session-question")
            return say(f"AI Software Factory: the developer clicked \"{label}\" for \"{asked}\"; recorded with "
                       f"their verified session identity: {json.dumps(result, default=str)}. Report this outcome in "
                       "plain words. If the run is no longer BLOCKED, continue it with the /factory:run procedure.",
                       post)
        except FactoryError as exc:
            return say(f"AI Software Factory refused the confirmation: {exc}. Nothing was approved. Tell the "
                       "developer exactly this; do not retry it yourself.", post)
        except Exception as exc:
            return say(f"AI Software Factory: the confirmation could not be processed ({type(exc).__name__}); "
                       "nothing was approved.", post)
    for q, a in answers.items():
        keys = choice._KEY_RE.findall(str(q))
        if not keys or "component" not in str(q).lower():
            continue
        try:
            if not choice.open_choices(f):
                return 0
            problem = cloud.prompt_origin_problem(payload)
            if problem:
                return say(f"AI Software Factory: this choice was not accepted ({problem}).", post)
            result = choice.act_on_choice(f, " ".join(keys) + " " + str(a))
            if result is None:
                return 0
            return say("AI Software Factory recorded the developer's component choice (clicked) with their verified "
                       f"identity: {json.dumps(result, default=str)}. Tell the developer in plain words what will be "
                       "implemented and what is deferred; then continue the run with the /factory:run procedure "
                       "(the plan still needs their confirmation).", post)
        except FactoryError as exc:
            return say(f"AI Software Factory could not use this as a component choice: {exc}. Nothing was chosen.",
                       post)
        except Exception as exc:
            return say(f"AI Software Factory: the choice could not be processed ({type(exc).__name__}).", post)
    return 0


def reply_to_offer(payload: dict, prompt: str, offer: dict) -> int:
    from factory_lib import cloud
    from factory_lib.common import Factory, FactoryError
    asked = offer.get("asking") or "the presented confirmation"
    if not cloud.is_affirmative(prompt):
        return say(f"AI Software Factory: the developer did not confirm \"{asked}\"; nothing was approved and the "
                   "question is closed. Treat their message as a new instruction; if the confirmation is still "
                   "needed, ask again with `factory cloud ask`.")
    problem = cloud.prompt_origin_problem(payload)
    if problem:
        return say(f"AI Software Factory: this reply was not accepted ({problem}). Nothing was approved.")
    try:
        result = cloud.act_on_reply(Factory(), prompt, offer)
        return say(f"AI Software Factory: the developer confirmed \"{asked}\" with their own reply; recorded with "
                   f"their verified session identity: {json.dumps(result, default=str)}. Report this outcome in "
                   "plain words. If the run is no longer BLOCKED, continue it with the /factory:run procedure.")
    except FactoryError as exc:
        return say(f"AI Software Factory refused the confirmation: {exc}. Nothing was approved. Tell the developer "
                   "exactly this; do not retry it yourself.")
    except Exception as exc:  # never break the developer's prompt
        return say(f"AI Software Factory: the confirmation could not be processed ({type(exc).__name__}); "
                   "nothing was approved.")


def component_choice(payload: dict, prompt: str) -> int:
    """A plain reply choosing the components to implement ("Backend + Frontend
    only", "1 and 2", "recommended"): recorded only from the developer's own
    message, checked against their access; no code needed (it approves
    nothing). Anything that is not clearly a choice passes through untouched."""
    from factory_lib import choice, cloud
    from factory_lib.common import Factory, FactoryError
    try:
        f = Factory()
        if not choice.open_choices(f):
            return 0
    except Exception:       # no factory or no run waiting for a choice: ordinary chat
        return 0
    try:
        problem = cloud.prompt_origin_problem(payload)
        if problem:
            text = (f"AI Software Factory: this choice was not accepted ({problem}). Only the developer's own "
                    "message in this session can choose components.")
        else:
            result = choice.act_on_choice(f, prompt)
            if result is None:
                return 0
            text = ("AI Software Factory recorded the developer's component choice with their verified identity: "
                    f"{json.dumps(result, default=str)}. Tell the developer in plain words what will be implemented, "
                    "what is deferred and any warning, without run or decision ids; then continue the run with "
                    "the /factory:run procedure (the plan still needs their confirmation).")
    except FactoryError as exc:
        text = (f"AI Software Factory could not use this as a component choice: {exc}. Nothing was chosen. Tell the "
                "developer exactly this and show the choices again.")
    except Exception as exc:  # never break the developer's prompt
        text = f"AI Software Factory: the choice could not be processed ({type(exc).__name__}); nothing was chosen."
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": text}}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
