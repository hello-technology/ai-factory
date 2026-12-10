"""Verified identity of a self-hosted Claude Code cloud session.

Every session in a self-hosted environment carries a JWT signed by Anthropic
(CLAUDE_CODE_SESSION_ACCESS_TOKEN, prefix `sk-ant-cc-`). The factory never
trusts the variable's claims as such: it verifies the ES256 signature against
Anthropic's published JWKS, then the issuer, the audience (this environment's
`ccpool_...` id), the role and the expiry, exactly as
https://code.claude.com/docs/en/self-hosted-environments-identity.md lists.
Only then is `act.sub` (`user:<id>`) the session creator.

What it proves: Anthropic issued the token for a session in this environment,
created by that user. What it does not prove: which process presents it (any
code in the session can read it). So it identifies the developer who owns the
session; it is not a proof of human presence.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

from .common import FactoryError

PREFIX = "sk-ant-cc-"
ISSUER = "ccr"
ROLE = "session_worker"
JWKS_URL = "https://api.anthropic.com/v1/code/.well-known/jwks.json"
JWKS_TTL_S = 300
TOKEN_ENV = "CLAUDE_CODE_SESSION_ACCESS_TOKEN"
CLOCK_SKEW_S = 60
# DER SubjectPublicKeyInfo prefix of an uncompressed P-256 public key.
P256_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")


def verify_es256(public_key_pem: str, message: bytes, signature_der: bytes) -> bool:
    """ECDSA P-256/SHA-256 check with the system's openssl (no third-party package)."""
    with tempfile.TemporaryDirectory() as tmp:
        paths = {n: os.path.join(tmp, n) for n in ("pub.pem", "msg", "sig")}
        for name, content in (("pub.pem", public_key_pem.encode()), ("msg", message), ("sig", signature_der)):
            with open(paths[name], "wb") as fh:
                fh.write(content)
        p = subprocess.run(["openssl", "dgst", "-sha256", "-verify", paths["pub.pem"], "-signature",
                            paths["sig"], paths["msg"]], capture_output=True, text=True, timeout=30)
        return p.returncode == 0 and "Verified OK" in p.stdout


def _b64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _der_int(b: bytes) -> bytes:
    b = b.lstrip(b"\x00") or b"\x00"
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def raw_sig_to_der(sig: bytes) -> bytes:
    """JWS ES256 signatures are r||s (64 bytes); openssl wants ASN.1 DER."""
    if len(sig) != 64:
        raise FactoryError("ES256 signature must be 64 bytes")
    body = _der_int(sig[:32]) + _der_int(sig[32:])
    return b"\x30" + bytes([len(body)]) + body


def jwk_to_pem(jwk: dict) -> str:
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise FactoryError("JWKS key is not an EC P-256 key")
    x, y = _b64u(jwk.get("x", "")), _b64u(jwk.get("y", ""))
    if len(x) != 32 or len(y) != 32:
        raise FactoryError("malformed JWKS EC key")
    der = P256_SPKI_PREFIX + b"\x04" + x + y
    body = base64.encodebytes(der).decode().replace("\n", "")
    return ("-----BEGIN PUBLIC KEY-----\n" + "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
            + "\n-----END PUBLIC KEY-----\n")


class JWKSCache:
    """Anthropic's key set, cached for five minutes (Cache-Control max-age=300),
    refetched once when a token names an unknown key id (key rotation)."""

    def __init__(self, url: str = JWKS_URL, cache_file: Path | None = None, fetch=None):
        self.url = url
        self.cache_file = cache_file or Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") \
            / "ai-factory" / "jwks.json"
        self._fetch = fetch or self._http_fetch

    def _http_fetch(self) -> dict:
        req = urllib.request.Request(self.url, headers={"User-Agent": "ai-software-factory"})
        with urllib.request.urlopen(req, timeout=15) as resp:  # honours HTTPS_PROXY (egress gateway)
            return json.loads(resp.read().decode())

    def _load(self, force: bool) -> dict:
        try:
            if not force and time.time() - self.cache_file.stat().st_mtime < JWKS_TTL_S:
                return json.loads(self.cache_file.read_text())
        except (OSError, ValueError):
            pass
        try:
            keys = self._fetch()
        except Exception as exc:
            raise FactoryError(f"cannot fetch the session-token keys from {self.url}: {exc}") from None
        if not isinstance(keys, dict) or not isinstance(keys.get("keys"), list):
            raise FactoryError("the session-token key set is malformed")
        try:
            self.cache_file.parent.mkdir(parents=True, exist_ok=True)
            self.cache_file.write_text(json.dumps(keys))
        except OSError:
            pass
        return keys

    def key(self, kid: str) -> dict:
        for force in (False, True):
            for k in self._load(force).get("keys", []):
                if k.get("kid") == kid:
                    return k
        raise FactoryError("the session token was signed with an unknown key")


def verify_token(raw: str, pool_id: str, jwks: JWKSCache | None = None, now: float | None = None) -> dict:
    """All seven checks from the identity documentation; returns the claims."""
    if not pool_id or not pool_id.startswith("ccpool_"):
        raise FactoryError("[cloud].environment_id (ccpool_...) is not configured")
    raw = (raw or "").strip()
    if not raw.startswith(PREFIX):
        raise FactoryError("no self-hosted session token (expected sk-ant-cc-...)")
    parts = raw[len(PREFIX):].split(".")
    if len(parts) != 3:
        raise FactoryError("the session token is not a compact JWT")
    try:
        header = json.loads(_b64u(parts[0]))
        claims = json.loads(_b64u(parts[1]))
        sig = _b64u(parts[2])
    except (ValueError, json.JSONDecodeError):
        raise FactoryError("the session token cannot be decoded") from None
    if header.get("alg") != "ES256" or not header.get("kid"):
        raise FactoryError("the session token must be ES256 with a key id")
    pem = jwk_to_pem((jwks or JWKSCache()).key(header["kid"]))
    if not verify_es256(pem, f"{parts[0]}.{parts[1]}".encode(), raw_sig_to_der(sig)):
        raise FactoryError("the session token signature is invalid")
    if claims.get("iss") != ISSUER:
        raise FactoryError("the session token has the wrong issuer")
    aud = claims.get("aud")
    if not isinstance(aud, list) or pool_id not in aud:
        raise FactoryError("the session token was issued for another environment")
    if claims.get("ccr:role") != ROLE:
        raise FactoryError("not a session token (ccr:role)")
    t = time.time() if now is None else now
    if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] + CLOCK_SKEW_S < t:
        raise FactoryError("the session token has expired")
    act = claims.get("act") or {}
    if not isinstance(act, dict) or not str(act.get("sub", "")).startswith("user:"):
        raise FactoryError("the session was not created by a user (act.sub)")
    return claims


def identity(claims: dict) -> dict:
    act = claims.get("act") or {}
    session = str(claims.get("ccr:session_id", ""))
    return {"sub": act["sub"], "account_id": claims.get("ccr:account_id") or act["sub"].removeprefix("user:"),
            "email": act.get("email"), "session_id": session, "pool_id": claims.get("ccr:pool_id"),
            "session_url": ("https://claude.ai/code/" + session.replace("cse_", "session_", 1)) if session else None}


_CACHE: dict = {}


def current(pool_id: str, jwks: JWKSCache | None = None) -> dict:
    """The verified creator of the session this process runs in."""
    raw = os.environ.get(TOKEN_ENV, "")
    key = (raw, pool_id)
    hit = _CACHE.get(key)
    if hit and hit[0] > time.time():
        return hit[1]
    claims = verify_token(raw, pool_id, jwks)
    ident = identity(claims)
    _CACHE.clear()
    _CACHE[key] = (min(claims["exp"], time.time() + JWKS_TTL_S), ident)
    return ident
