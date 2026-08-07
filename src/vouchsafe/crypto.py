from __future__ import annotations

import hashlib
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .utils import from_base64, to_base64


@dataclass(frozen=True)
class Keypair:
    """Container for a Vouchsafe Ed25519 keypair.

    Attributes:
        public_key: Base64-encoded DER public key.
        private_key: Base64-encoded DER private key.
    """

    public_key: str
    private_key: str

    def to_dict(self) -> dict[str, str]:
        """Return the keypair in the JSON field names used by the public API."""
        return {"publicKey": self.public_key, "privateKey": self.private_key}


def generate_keypair() -> Keypair:
    """Generate a new Ed25519 keypair in Vouchsafe's serialized format.

    Returns:
        A keypair with base64-encoded DER key material.
    """
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    # The public API stores keys as base64-encoded DER so they can move cleanly
    # through JSON without losing the exact binary key material.
    public_der = public.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    private_der = private.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return Keypair(to_base64(public_der), to_base64(private_der))


def load_public_key(public_key: str | bytes) -> Ed25519PublicKey:
    """Load a public key from base64 DER, PEM text, or raw bytes.

    Args:
        public_key: Public key material in one of the supported encodings.

    Returns:
        A cryptography Ed25519 public key object.

    Raises:
        ValueError: If the key is not an Ed25519 public key.
    """
    # Callers may provide either the library's base64-encoded DER form or a PEM
    # string copied from a file; normalize both into a cryptography key object.
    data = from_base64(public_key) if isinstance(public_key, str) and "BEGIN" not in public_key else public_key
    if isinstance(data, str):
        data = data.encode("ascii")
        key = serialization.load_pem_public_key(data)
    else:
        key = serialization.load_der_public_key(data)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Public key must be Ed25519")
    return key


def load_private_key(private_key: str | bytes) -> Ed25519PrivateKey:
    """Load a private key from base64 DER, PEM text, or raw bytes.

    Args:
        private_key: Private key material in one of the supported encodings.

    Returns:
        A cryptography Ed25519 private key object.

    Raises:
        ValueError: If the key is not an Ed25519 private key.
    """
    # Private keys use the same normalization path as public keys so CLI helpers
    # and library callers can pass JSON values or PEM text interchangeably.
    data = from_base64(private_key) if isinstance(private_key, str) and "BEGIN" not in private_key else private_key
    if isinstance(data, str):
        data = data.encode("ascii")
        key = serialization.load_pem_private_key(data, password=None)
    else:
        key = serialization.load_der_private_key(data, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Private key must be Ed25519")
    return key


def raw_public_key_bytes(public_key: str | bytes) -> bytes:
    """Return the raw 32-byte Ed25519 public key representation.

    Args:
        public_key: Public key material in any supported encoding.

    Returns:
        The raw public key bytes.
    """
    key = load_public_key(public_key)
    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def validate_private_key(private_key: str | bytes) -> None:
    """Validate that the supplied value is a supported Ed25519 private key.

    Args:
        private_key: Private key material to validate.

    Raises:
        ValueError: If the key is invalid or not Ed25519.
    """
    load_private_key(private_key)


def private_key_matches_public_key(public_key: str | bytes, private_key: str | bytes) -> bool:
    """Check whether the private key derives the supplied public key.

    Args:
        public_key: Public key material in any supported encoding.
        private_key: Private key material in any supported encoding.

    Returns:
        True if both keys belong to the same Ed25519 keypair.
    """
    try:
        # Compare the derived raw public key bytes instead of serialized PEM/DER
        # output so formatting differences do not affect the match check.
        derived_public_key = load_private_key(private_key).public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return derived_public_key == raw_public_key_bytes(public_key)
    except (TypeError, ValueError):
        return False


def sha256(data: bytes) -> bytes:
    """Return the SHA-256 digest for raw bytes."""
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    """Return the SHA-256 digest for raw bytes as a hex string."""
    return hashlib.sha256(data).hexdigest()
