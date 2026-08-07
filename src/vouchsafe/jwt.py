from __future__ import annotations

import json
import time
from typing import Any

import jwt as pyjwt

from .crypto import load_private_key, load_public_key
from .urn import verify_urn_matches_key
from .utils import b64url_decode


def _strip_none(payload: dict[str, Any]) -> dict[str, Any]:
    """Remove claims with `None` values before JWT serialization."""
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
    """Create a signed EdDSA JWT in the Vouchsafe issuer format.

    Args:
        issuer: Issuer URN.
        issuer_key: Issuer public key in serialized form.
        private_key: Issuer private key in serialized form.
        claims: Optional application or token claims.
        options: Optional behavior flags.
        exclude_iss_key: When True, omit `iss_key` from the payload.

    Returns:
        Signed JWT string.

    Raises:
        ValueError: If the issuer key does not match the issuer URN.
    """
    claims = dict(claims or {})
    options = dict(options or {})
    if not verify_urn_matches_key(issuer, issuer_key):
        raise ValueError("Provided issuer_key does not match issuer URN")

    now = int(time.time())
    iat = claims.get("iat", now)
    nbf = claims.get("nbf", now)

    payload = dict(claims)
    # These claims are part of the Vouchsafe envelope, so caller-provided values
    # are normalized here even if the input claims dict omitted them.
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
    """Verify a signed JWT and return its decoded payload.

    Args:
        token: JWT to verify.
        public_key_override: Optional public key to use instead of `iss_key`.
        verify_issuer_key: When True, ensure `iss_key` matches the issuer URN.

    Returns:
        Decoded payload dictionary.

    Raises:
        ValueError: If required issuer claims are missing or inconsistent.
    """
    # Read the payload once without signature verification so we can discover the
    # issuer key to use for the real verification step.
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
    """Decode a JWT without verifying its signature.

    Args:
        token: JWT to decode.
        full: When True, include both header and payload.

    Returns:
        The payload dictionary, or a dictionary with `header` and `payload`.
    """
    payload = pyjwt.decode(token, options={"verify_signature": False})
    if not full:
        return payload
    header_b64 = token.split(".", 1)[0]
    header = json.loads(b64url_decode(header_b64).decode("utf-8"))
    return {"payload": payload, "header": header}


def get_app_claims(decoded_token: dict | None) -> dict:
    """Extract non-reserved application claims from a decoded token.

    Args:
        decoded_token: Decoded JWT payload.

    Returns:
        Dictionary containing only application-defined claims.
    """
    if not isinstance(decoded_token, dict):
        return {}
    # Vouchsafe reserves transport and trust-model claims; everything else is
    # treated as application-defined data.
    reserved = {
        "iss", "iss_key", "jti", "sub", "kind", "iat", "exp", "nbf",
        "vch_iss", "vch_sum", "revokes", "purpose", "burns",
    }
    return {key: value for key, value in decoded_token.items() if key not in reserved}
