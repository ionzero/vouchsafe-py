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
    """Create a new identity document with a generated keypair.

    Args:
        label: Human-readable identity label embedded in the URN.

    Returns:
        A JSON-serializable identity dictionary.

    Raises:
        ValueError: If the label does not match the Vouchsafe format rules.
    """
    if not isinstance(label, str) or not LABEL_RE.fullmatch(label):
        raise ValueError("Invalid label. Must be 3-32 characters (a-z, A-Z, 0-9, -, _, %, +).")
    keypair = generate_keypair()
    # The URN binds the human-readable label to a hash of the raw Ed25519 public
    # key. That lets verifiers confirm the URN really names the presented key.
    public_hash = base32_encode(sha256(raw_public_key_bytes(keypair.public_key)))
    return {
        "urn": f"urn:vouchsafe:{label}.{public_hash}",
        "keypair": keypair.to_dict(),
        "publicKeyHash": public_hash,
        "version": VOUCHSAFE_SPEC_VERSION,
    }


def create_vouchsafe_identity_from_keypair(label: str, keypair: dict) -> dict:
    """Create an identity document from an existing keypair.

    Args:
        label: Human-readable identity label embedded in the URN.
        keypair: Dictionary containing `publicKey` and `privateKey` fields.

    Returns:
        A JSON-serializable identity dictionary.

    Raises:
        ValueError: If the label or keypair is invalid.
    """
    if not isinstance(label, str) or not LABEL_RE.fullmatch(label):
        raise ValueError("Invalid label. Must be 3-32 characters (a-z, A-Z, 0-9, -, _, %, +).")
    if not isinstance(keypair, dict) or not keypair.get("publicKey") or not keypair.get("privateKey"):
        raise ValueError("Keypair must include base64-encoded publicKey and privateKey.")
    raw = raw_public_key_bytes(keypair["publicKey"])
    validate_private_key(keypair["privateKey"])
    # Reject mismatched keys before deriving the URN so persisted identity files
    # never claim a public key that the bundled private key cannot sign for.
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
    """Check whether a string is a syntactically valid Vouchsafe URN.

    Args:
        issuer: Candidate issuer string.

    Returns:
        True if the string matches the Vouchsafe URN format.
    """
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
    """Verify that a URN fingerprint matches the supplied public key.

    Args:
        urn: Vouchsafe URN to validate.
        public_key: Public key material to compare against the URN hash.

    Returns:
        True if the key fingerprint matches the URN suffix.
    """
    match = URN_RE.fullmatch(urn or "")
    if not match:
        return False
    try:
        expected_hash = match.group(2)
        # Recompute the public-key fingerprint from the supplied key material and
        # compare it to the suffix embedded in the URN.
        actual_hash = base32_encode(sha256(raw_public_key_bytes(public_key)))
    except Exception:
        return False
    return actual_hash == expected_hash
