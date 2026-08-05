from __future__ import annotations

import re
import time
import uuid

from .crypto import sha256_hex
from .jwt import create_jwt, decode_jwt, verify_jwt
from .urn import validate_issuer_string, verify_urn_matches_key
from .utils import is_valid_uuid

VOUCH_KINDS = {"vch:attest", "vch:vouch", "vch:revoke", "vch:burn"}
VCH_SUM_RE = re.compile(r"^[0-9a-f]{64}$")
PURPOSE_RE = re.compile(r"^[a-z0-9\-_: ]+$")


def hash_jwt(token: str) -> str:
    return sha256_hex(token.encode("utf-8"))


def _uuid() -> str:
    return str(uuid.uuid4())


def create_attestation(issuer: str, issuer_keypair: dict, claims: dict | None = None) -> str:
    claims = dict(claims or {})
    jti = claims.get("jti") or _uuid()
    claims.update({"kind": "vch:attest", "jti": jti, "sub": jti})
    return create_jwt(issuer, issuer_keypair["publicKey"], issuer_keypair["privateKey"], claims)


def create_vouch_token(subject_jwt: str, issuer: str, issuer_keypair: dict, claims: dict | None = None) -> str:
    claims = dict(claims or {})
    subject = validate_vouch_token(subject_jwt)
    if subject.get("kind") not in {"vch:attest", "vch:vouch"}:
        raise ValueError("Vouch tokens may only reference Vouchsafe attestations or vouches")
    claims.update({
        "kind": "vch:vouch",
        "sub": subject["jti"],
        "vch_iss": subject["iss"],
        "vch_sum": hash_jwt(subject_jwt),
        "jti": claims.get("jti") or _uuid(),
    })
    return create_jwt(issuer, issuer_keypair["publicKey"], issuer_keypair["privateKey"], claims)


def revoke_vouch_token(token: str | dict, issuer_keypair: dict, claims: dict | None = None) -> str:
    claims = dict(claims or {})
    decoded = decode_jwt(token) if isinstance(token, str) else dict(token)
    claims.update({
        "jti": claims.get("jti") or _uuid(),
        "sub": decoded["sub"],
        "revokes": claims.get("revokes") or decoded["jti"],
    })
    if decoded.get("kind") == "vch:vouch":
        claims["vch_sum"] = decoded["vch_sum"]
        claims["vch_iss"] = decoded["vch_iss"]
    elif decoded.get("kind") == "vch:attest":
        if not isinstance(token, str):
            raise ValueError("Attestation revocation requires original token string")
        claims["vch_sum"] = hash_jwt(token)
        claims["vch_iss"] = decoded["iss"]
    return create_revoke_token(claims, decoded["iss"], issuer_keypair)


def create_revoke_token(claims: dict, issuer: str, issuer_keypair: dict) -> str:
    claims = dict(claims or {})
    for field in ("sub", "vch_sum", "vch_iss", "revokes"):
        if not isinstance(claims.get(field), str):
            raise ValueError(f"No {field} provided for revoke token")
    if claims.get("purpose") is not None:
        raise ValueError("Revocation tokens must not include purpose")
    if claims.get("exp") is not None:
        raise ValueError("Revocation tokens must not include exp")
    if claims["revokes"] != "all" and not is_valid_uuid(claims["revokes"]):
        raise ValueError('revokes must be "all" or a valid UUID')
    claims.update({"iss": issuer, "kind": "vch:revoke", "jti": claims.get("jti") or _uuid(), "iat": claims.get("iat") or int(time.time())})
    return create_jwt(issuer, issuer_keypair["publicKey"], issuer_keypair["privateKey"], claims)


def create_burn_token(issuer: str, issuer_keypair: dict, claims: dict | None = None) -> str:
    claims = dict(claims or {})
    jti = claims.get("jti") or _uuid()
    claims.update({"kind": "vch:burn", "jti": jti, "sub": jti, "burns": issuer})
    return create_jwt(issuer, issuer_keypair["publicKey"], issuer_keypair["privateKey"], claims)


def validate_vouch_token(token: str) -> dict:
    decoded = verify_jwt(token)
    if decoded.get("kind") not in VOUCH_KINDS:
        raise ValueError("Invalid or missing `kind` claim")
    if not decoded.get("iss_key"):
        raise ValueError("Missing required iss_key in Vouchsafe token")
    if not is_valid_uuid(decoded.get("jti")):
        raise ValueError("Missing or invalid jti")
    if not isinstance(decoded.get("sub"), str):
        raise ValueError("Missing or invalid sub")
    if not isinstance(decoded.get("iat"), int):
        raise ValueError("Missing or invalid iat")
    if not validate_issuer_string(decoded.get("iss")):
        raise ValueError("Invalid token: Iss does not contain a valid Vouchsafe ID")
    if not verify_urn_matches_key(decoded["iss"], decoded["iss_key"]):
        raise ValueError("iss_key does not match URN in iss")

    kind = decoded["kind"]
    if kind == "vch:attest":
        if decoded["sub"] != decoded["jti"]:
            raise ValueError("Attestations must reference themselves")
        for field in ("vch_iss", "vch_sum", "revokes", "burns"):
            if field in decoded:
                raise ValueError(f"Attestations may not have {field}")
        _validate_purpose(decoded, "Attestation")
    elif kind == "vch:vouch":
        if not isinstance(decoded.get("vch_iss"), str):
            raise ValueError("Vouch tokens must include vch_iss")
        if not VCH_SUM_RE.fullmatch(str(decoded.get("vch_sum", ""))):
            raise ValueError("Invalid or missing vch_sum")
        if "revokes" in decoded:
            raise ValueError("Vouch tokens may not have revokes")
        _validate_purpose(decoded, "Vouch token")
    elif kind == "vch:burn":
        if decoded["sub"] != decoded["jti"]:
            raise ValueError("Burn tokens must reference themselves")
        for field in ("vch_sum", "vch_iss", "revokes", "exp"):
            if field in decoded:
                raise ValueError(f"Burn tokens may not have {field}")
        if decoded.get("burns") != decoded.get("iss"):
            raise ValueError("Burn tokens may not reference a different issuer")
    elif kind == "vch:revoke":
        if not validate_issuer_string(decoded.get("vch_iss")):
            raise ValueError("Invalid vch_iss")
        if not VCH_SUM_RE.fullmatch(str(decoded.get("vch_sum", ""))):
            raise ValueError("Invalid or missing vch_sum")
        if "purpose" in decoded:
            raise ValueError("Vouch token may not have both revokes and purpose")
        if "exp" in decoded:
            raise ValueError("Revocation tokens must not include exp")
        if decoded.get("revokes") != "all" and not is_valid_uuid(decoded.get("revokes")):
            raise ValueError('revokes field must be "all" or a UUID')
    return decoded


def _validate_purpose(decoded: dict, label: str) -> None:
    if "purpose" not in decoded:
        return
    purpose = decoded["purpose"]
    if not isinstance(purpose, str) or not PURPOSE_RE.fullmatch(purpose):
        raise ValueError(f"{label} purpose must be a valid string")


def verify_vouch_token(vouch_jwt: str, subject_jwt: str) -> dict:
    vouch_payload = validate_vouch_token(vouch_jwt)
    subject_payload = validate_vouch_token(subject_jwt)
    if vouch_payload.get("sub") != subject_payload.get("jti"):
        raise ValueError("Vouch token sub does not match subject token jti")
    if vouch_payload.get("vch_iss") != subject_payload.get("iss"):
        raise ValueError("Vouch token vch_iss does not match subject token iss")
    if vouch_payload.get("vch_sum") != hash_jwt(subject_jwt):
        raise ValueError("vch_sum does not match actual hash of subject token")
    return {"valid": True, "vouch_payload": vouch_payload, "subject_payload": subject_payload}


def is_burn_token(token: dict) -> bool:
    if token.get("kind") != "vch:burn":
        return False
    if token.get("burns") != token.get("iss"):
        raise ValueError("Invalid Burn token, burns is defined but does not match issuer")
    return True


def is_revocation_token(token: dict) -> bool:
    if token.get("kind") != "vch:revoke":
        return False
    if not isinstance(token.get("revokes"), str):
        raise ValueError("Invalid Revoke token, no valid revoke target")
    return True
