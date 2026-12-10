#!/usr/bin/env python3
"""Session admission for the runner wrapper (cloud/runner/session-wrapper.sh).

stdin: the claims JSON printed by `claude self-hosted-runner decode-token`,
which has already verified the signature and expiry. Checked here, as the
identity documentation requires: iss, aud (this environment), ccr:role, a
human creator, the account this container was spawned for, and the
administrator's developer policy. Prints the developer handle, or exits 1
(with --reason: the reason on stderr). With --commit: the developer's commit
identity from the policy (commit_name TAB commit_email), or nothing.
"""
import json
import os
import re
import sys
import tomllib

POLICY_DIR = "/etc/ai-factory/policy"     # administrator-owned, mounted read-only
POLICY = os.environ.get("FACTORY_POLICY_FILE", f"{POLICY_DIR}/developers.toml")
ENVIRONMENT = os.environ.get("FACTORY_ENVIRONMENT_FILE", f"{POLICY_DIR}/environment.toml")


def environment_id() -> str:
    try:
        with open(ENVIRONMENT, "rb") as fh:
            return str(tomllib.load(fh).get("environment_id", "")).strip()
    except (OSError, tomllib.TOMLDecodeError):
        return ""


NAME_RE = re.compile(r"^[^<>\x00-\x1f]{1,100}$")
EMAIL_RE = re.compile(r"^[^@\s<>]{1,64}@[^@\s<>]+\.[^@\s<>]{2,}$")


def check(claims: dict) -> dict:
    pool = environment_id()
    if not pool.startswith("ccpool_"):
        raise ValueError("the factory environment id (ccpool_...) is not configured on this runner")
    if claims.get("iss") != "ccr":
        raise ValueError("wrong token issuer")
    if pool not in (claims.get("aud") or []) or claims.get("ccr:pool_id") != pool:
        raise ValueError("token was issued for another environment")
    if claims.get("ccr:role") != "session_worker":
        raise ValueError("not a session token")
    act = claims.get("act") or {}
    sub = str(act.get("sub", ""))
    if not sub.startswith("user:"):
        raise ValueError("sessions must be created by a person (act.sub user:...)")
    assigned = os.environ.get("FACTORY_ASSIGNED_ACCOUNT", "").strip()
    account = str(claims.get("ccr:account_id") or sub.removeprefix("user:"))
    if not assigned or assigned != account:
        raise ValueError("this container was started for a different account")
    try:
        with open(POLICY, "rb") as fh:
            devs = tomllib.load(fh).get("developer", [])
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"developer policy unavailable ({type(exc).__name__})")
    for d in devs:
        if d.get("sub") == sub and d.get("enabled", True) is True and isinstance(d.get("handle"), str):
            return d
    raise ValueError("this Claude account is not enabled for the AI Software Factory")


def main() -> int:
    reason = "--reason" in sys.argv[1:]
    try:
        claims = json.load(sys.stdin)
        dev = check(claims if isinstance(claims, dict) else {})
    except (ValueError, json.JSONDecodeError) as exc:
        if reason:
            print(str(exc), file=sys.stderr)
        return 1
    if "--commit" in sys.argv[1:]:
        name, email = str(dev.get("commit_name") or "").strip(), str(dev.get("commit_email") or "")
        if NAME_RE.match(name) and EMAIL_RE.match(email):
            print(f"{name}\t{email}")
    elif not reason:
        print(dev["handle"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
