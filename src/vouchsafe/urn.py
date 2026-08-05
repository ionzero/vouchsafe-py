from __future__ import annotations

import re

from .crypto import (
    generate_keypair,
    private_key_matches_public_key,
    raw_public_key_bytes,
    sha256,
    validate_private_key,
)
from .utils import base32_decode, base32_encode
from .version import VOUCHSAFE_SPEC_VERSION

LABEL_RE = re.compile(r"^[A-Za-z0-9_\-%+]{3,32}$")
URN_RE = re.compile(r"^urn:vouchsafe:([A-Za-z0-9_\-%+]{3,32})\.([a-z2-7]{52})$")


def create_vouchsafe_identity(label: str) -> dict:
    if not isinstance(label, str) or not LABEL_RE.fullmatch(label):
        raise ValueError("Invalid label. Must be 3-32 characters (a-z, A-Z, 0-9, -, _, %, +).")
    keypair = generate_keypair()
    public_hash = base32_encode(sha256(raw_public_key_bytes(keypair.public_key)))
    return {
        "urn": f"urn:vouchsafe:{label}.{public_hash}",
        "keypair": keypair.to_dict(),
        "publicKeyHash": public_hash,
        "version": VOUCHSAFE_SPEC_VERSION,
    }


def create_vouchsafe_identity_from_keypair(label: str, keypair: dict) -> dict:
    if not isinstance(label, str) or not LABEL_RE.fullmatch(label):
        raise ValueError("Invalid label. Must be 3-32 characters (a-z, A-Z, 0-9, -, _, %, +).")
    if not isinstance(keypair, dict) or not keypair.get("publicKey") or not keypair.get("privateKey"):
        raise ValueError("Keypair must include base64-encoded publicKey and privateKey.")
    raw = raw_public_key_bytes(keypair["publicKey"])
    validate_private_key(keypair["privateKey"])
    if not private_key_matches_public_key(keypair["publicKey"], keypair["privateKey"]):
        raise ValueError("Private key does not match public key.")
    public_hash = base32_encode(sha256(raw))
    return {
        "urn": f"urn:vouchsafe:{label}.{public_hash}",
        "keypair": {"publicKey": keypair["publicKey"], "privateKey": keypair["privateKey"]},
        "publicKeyHash": public_hash,
        "version": VOUCHSAFE_SPEC_VERSION,
    }


def validate_issuer_string(issuer: str) -> bool:
    if not isinstance(issuer, str):
        return False
    match = URN_RE.fullmatch(issuer)
    if not match:
        return False
    try:
        decoded = base32_decode(match.group(2))
    except Exception:
        return False
    return len(decoded) > 0


def verify_urn_matches_key(urn: str, public_key: str) -> bool:
    match = URN_RE.fullmatch(urn or "")
    if not match:
        return False
    try:
        expected_hash = match.group(2)
        actual_hash = base32_encode(sha256(raw_public_key_bytes(public_key)))
    except Exception:
        return False
    return actual_hash == expected_hash
