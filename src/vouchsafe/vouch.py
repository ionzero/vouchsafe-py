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
    """Return the SHA-256 hex digest of a JWT string."""
    return sha256_hex(token.encode("utf-8"))


def _uuid() -> str:
    """Generate a random UUID string for token identifiers."""
    return str(uuid.uuid4())


def create_attestation(issuer: str, issuer_keypair: dict, claims: dict | None = None) -> str:
    """Create a self-referential Vouchsafe attestation token.

    Args:
        issuer: Issuer URN.
        issuer_keypair: Issuer keypair dictionary.
        claims: Optional additional JWT claims.

    Returns:
        Signed attestation token.
    """
    claims = dict(claims or {})
    jti = claims.get("jti") or _uuid()
    # Attestations are self-describing roots, so they point `sub` back at their
    # own JTI rather than at another token.
    claims.update({"kind": "vch:attest", "jti": jti, "sub": jti})
    return create_jwt(issuer, issuer_keypair["publicKey"], issuer_keypair["privateKey"], claims)


def create_vouch_token(subject_jwt: str, issuer: str, issuer_keypair: dict, claims: dict | None = None) -> str:
    """Create a Vouchsafe vouch token for another token.

    Args:
        subject_jwt: Token being vouched for.
        issuer: Issuer URN.
        issuer_keypair: Issuer keypair dictionary.
        claims: Optional additional JWT claims.

    Returns:
        Signed vouch token.

    Raises:
        ValueError: If the subject token is not an attestation or vouch token.
    """
    claims = dict(claims or {})
    subject = validate_vouch_token(subject_jwt)
    if subject.get("kind") not in {"vch:attest", "vch:vouch"}:
        raise ValueError("Vouch tokens may only reference Vouchsafe attestations or vouches")
    # A vouch embeds both the referenced issuer and a hash of the exact subject
    # token so later verification can detect substitution or replay.
    claims.update({
        "kind": "vch:vouch",
        "sub": subject["jti"],
        "vch_iss": subject["iss"],
        "vch_sum": hash_jwt(subject_jwt),
        "jti": claims.get("jti") or _uuid(),
    })
    return create_jwt(issuer, issuer_keypair["publicKey"], issuer_keypair["privateKey"], claims)


def revoke_vouch_token(token: str | dict, issuer_keypair: dict, claims: dict | None = None) -> str:
    """Create a revocation token for an existing token.

    Args:
        token: Token string or decoded token data to revoke.
        issuer_keypair: Keypair used to sign the revocation.
        claims: Optional additional revocation claims.

    Returns:
        Signed revocation token.

    Raises:
        ValueError: If revoking an attestation without the original token string.
    """
    claims = dict(claims or {})
    decoded = decode_jwt(token) if isinstance(token, str) else dict(token)
    claims.update({
        "jti": claims.get("jti") or _uuid(),
        "sub": decoded["sub"],
        "revokes": claims.get("revokes") or decoded["jti"],
    })
    if decoded.get("kind") == "vch:vouch":
        # Revoking a vouch keeps the original subject binding so the revocation
        # can target only that vouch relationship.
        claims["vch_sum"] = decoded["vch_sum"]
        claims["vch_iss"] = decoded["vch_iss"]
    elif decoded.get("kind") == "vch:attest":
        if not isinstance(token, str):
            raise ValueError("Attestation revocation requires original token string")
        claims["vch_sum"] = hash_jwt(token)
        claims["vch_iss"] = decoded["iss"]
    return create_revoke_token(claims, decoded["iss"], issuer_keypair)


def create_revoke_token(claims: dict, issuer: str, issuer_keypair: dict) -> str:
    """Create a low-level Vouchsafe revocation token.

    Args:
        claims: Revocation claims including subject linkage fields.
        issuer: Issuer URN.
        issuer_keypair: Issuer keypair dictionary.

    Returns:
        Signed revocation token.

    Raises:
        ValueError: If required claims are missing or invalid.
    """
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
    """Create a token that burns an issuer identity.

    Args:
        issuer: Issuer URN.
        issuer_keypair: Issuer keypair dictionary.
        claims: Optional additional JWT claims.

    Returns:
        Signed burn token.
    """
    claims = dict(claims or {})
    jti = claims.get("jti") or _uuid()
    claims.update({"kind": "vch:burn", "jti": jti, "sub": jti, "burns": issuer})
    return create_jwt(issuer, issuer_keypair["publicKey"], issuer_keypair["privateKey"], claims)


def validate_vouch_token(token: str) -> dict:
    """Validate a Vouchsafe token and enforce kind-specific claim rules.

    Args:
        token: Token string to validate.

    Returns:
        Decoded token payload.

    Raises:
        ValueError: If the token is malformed or violates Vouchsafe rules.
    """
    decoded = verify_jwt(token)
    # Validation is layered: first verify the JWT signature, then enforce the
    # extra claim rules that distinguish Vouchsafe token kinds from generic JWTs.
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
        # Burn tokens permanently invalidate an issuer identity, so they must be
        # tightly self-referential and cannot carry time-limited semantics.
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
    """Validate a purpose claim against the allowed wire format."""
    if "purpose" not in decoded:
        return
    purpose = decoded["purpose"]
    if not isinstance(purpose, str) or not PURPOSE_RE.fullmatch(purpose):
        raise ValueError(f"{label} purpose must be a valid string")


def verify_vouch_token(vouch_jwt: str, subject_jwt: str) -> dict:
    """Verify that a vouch token correctly references a subject token.

    Args:
        vouch_jwt: Candidate vouch token.
        subject_jwt: Subject token that should be referenced.

    Returns:
        Verification result with both decoded payloads.

    Raises:
        ValueError: If the relationship between the tokens is invalid.
    """
    vouch_payload = validate_vouch_token(vouch_jwt)
    subject_payload = validate_vouch_token(subject_jwt)
    # The relationship is valid only if the linked JTI, issuer, and token hash
    # all agree with the subject token we were given.
    if vouch_payload.get("sub") != subject_payload.get("jti"):
        raise ValueError("Vouch token sub does not match subject token jti")
    if vouch_payload.get("vch_iss") != subject_payload.get("iss"):
        raise ValueError("Vouch token vch_iss does not match subject token iss")
    if vouch_payload.get("vch_sum") != hash_jwt(subject_jwt):
        raise ValueError("vch_sum does not match actual hash of subject token")
    return {"valid": True, "vouch_payload": vouch_payload, "subject_payload": subject_payload}


def is_burn_token(token: dict) -> bool:
    """Return whether a decoded token is a valid burn token.

    Args:
        token: Decoded token payload.

    Returns:
        True if the token is a burn token.

    Raises:
        ValueError: If the token claims to be a burn token but is inconsistent.
    """
    if token.get("kind") != "vch:burn":
        return False
    if token.get("burns") != token.get("iss"):
        raise ValueError("Invalid Burn token, burns is defined but does not match issuer")
    return True


def is_revocation_token(token: dict) -> bool:
    """Return whether a decoded token is a valid revocation token.

    Args:
        token: Decoded token payload.

    Returns:
        True if the token is a revocation token.

    Raises:
        ValueError: If the token claims to be a revocation but is inconsistent.
    """
    if token.get("kind") != "vch:revoke":
        return False
    if not isinstance(token.get("revokes"), str):
        raise ValueError("Invalid Revoke token, no valid revoke target")
    return True
