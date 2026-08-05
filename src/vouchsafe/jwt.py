from __future__ import annotations

import json
import time
from typing import Any

import jwt as pyjwt

from .crypto import load_private_key, load_public_key
from .urn import verify_urn_matches_key
from .utils import b64url_decode


def _strip_none(payload: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in payload.items() if v is not None}


def create_jwt(
    issuer: str,
    issuer_key: str,
    private_key: str,
    claims: dict | None = None,
    options: dict | None = None,
    *,
    exclude_iss_key: bool = False,
) -> str:
    claims = dict(claims or {})
    options = dict(options or {})
    if not verify_urn_matches_key(issuer, issuer_key):
        raise ValueError("Provided issuer_key does not match issuer URN")

    now = int(time.time())
    iat = claims.get("iat", now)
    nbf = claims.get("nbf", now)

    payload = dict(claims)
    payload["iss"] = issuer
    payload["iss_key"] = issuer_key
    payload["iat"] = iat
    payload["nbf"] = nbf
    if options.get("exclude_iss_key") or exclude_iss_key:
        payload.pop("iss_key", None)

    return pyjwt.encode(
        _strip_none(payload),
        load_private_key(private_key),
        algorithm="EdDSA",
        headers={"alg": "EdDSA"},
    )


def verify_jwt(token: str, *, public_key_override: str | None = None, verify_issuer_key: bool = True) -> dict:
    unverified = pyjwt.decode(token, options={"verify_signature": False})
    if not unverified or not unverified.get("iss"):
        raise ValueError("Invalid JWT payload")
    public_key = public_key_override or unverified.get("iss_key")
    if not public_key:
        raise ValueError("Missing iss_key for verification")
    payload = pyjwt.decode(token, load_public_key(public_key), algorithms=["EdDSA"])
    if verify_issuer_key and payload.get("iss_key"):
        if not verify_urn_matches_key(payload.get("iss"), payload.get("iss_key")):
            raise ValueError("iss_key does not match iss URN")
    return payload


def decode_jwt(token: str, *, full: bool = False) -> dict:
    payload = pyjwt.decode(token, options={"verify_signature": False})
    if not full:
        return payload
    header_b64 = token.split(".", 1)[0]
    header = json.loads(b64url_decode(header_b64).decode("utf-8"))
    return {"payload": payload, "header": header}


def get_app_claims(decoded_token: dict | None) -> dict:
    if not isinstance(decoded_token, dict):
        return {}
    reserved = {
        "iss", "iss_key", "jti", "sub", "kind", "iat", "exp", "nbf",
        "vch_iss", "vch_sum", "revokes", "purpose", "burns",
    }
    return {key: value for key, value in decoded_token.items() if key not in reserved}
