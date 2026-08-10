from __future__ import annotations

from .crypto import private_key_matches_public_key
from .identity_file import (
    VOUCHSAFE_IDENTITY_FILE_VERSION,
    load_identity,
    serialize_identity,
)
from .urn import create_vouchsafe_identity, create_vouchsafe_identity_from_keypair
from .vouch import (
    create_attestation,
    create_vouch_token,
    revoke_vouch_token,
    validate_vouch_token,
)


def _normalize_purpose(value):
    """Normalize a purpose claim into the JWT wire format."""
    if not value:
        return None
    if isinstance(value, list):
        return " ".join(value)
    return value


class Identity:
    """Convenience wrapper around a Vouchsafe identity document.

    The class keeps identity data in the same structure used by the JSON API
    while exposing helpers for common token operations.
    """

    def __init__(self, init: dict):
        """Initialize an identity from validated key material.

        Args:
            init: Identity dictionary with `urn` and `keypair` fields.

        Raises:
            TypeError: If `init` is not a dictionary.
            ValueError: If the identity structure or keypair is invalid.
        """
        if not isinstance(init, dict):
            raise TypeError("Identity expects {'urn', 'keypair'}")
        if (
            not init.get("urn")
            or not isinstance(init.get("keypair"), dict)
            or not init["keypair"].get("publicKey")
            or not init["keypair"].get("privateKey")
        ):
            raise ValueError(
                "Identity requires a valid "
                "{'urn', 'keypair': {'publicKey', 'privateKey'}}"
            )
        if not private_key_matches_public_key(
            init["keypair"]["publicKey"], init["keypair"]["privateKey"]
        ):
            raise ValueError("Identity private key does not match public key")
        # Store the original JSON-compatible structure so library consumers can
        # round-trip identities without extra serialization logic.
        self.urn = init["urn"]
        self.keypair = init["keypair"]
        self.public_key_hash = init.get("publicKeyHash", self.urn.rsplit(".", 1)[-1])
        self.version = init.get("version", VOUCHSAFE_IDENTITY_FILE_VERSION)

    @classmethod
    def create(cls, label: str) -> Identity:
        """Create a new identity with a generated keypair.

        Args:
            label: Human-readable identity label.

        Returns:
            A new `Identity` instance.
        """
        data = create_vouchsafe_identity(label)
        return cls(data)

    @classmethod
    def from_data(
        cls, init: dict, *, verify: bool = True, passphrase: str | None = None
    ) -> Identity:
        """Build an identity from an existing data dictionary.

        Args:
            init: Identity dictionary with `urn` and `keypair` fields.
            verify: Retained for API compatibility. Identity-file validation is
                always performed.
            passphrase: Required for encrypted identity files.

        Returns:
            An `Identity` instance.

        Raises:
            ValueError: If the structure is invalid or URN verification fails.
        """
        del verify
        return cls(load_identity(init, passphrase=passphrase))

    @classmethod
    def from_keypair(cls, label: str, keypair: dict) -> Identity:
        """Build an identity from an existing keypair.

        Args:
            label: Human-readable identity label.
            keypair: Dictionary containing `publicKey` and `privateKey`.

        Returns:
            An `Identity` instance.
        """
        data = create_vouchsafe_identity_from_keypair(label, keypair)
        return cls(data)

    def attest(self, claims: dict | None = None) -> str:
        """Create an attestation token issued by this identity.

        Args:
            claims: Optional additional JWT claims.

        Returns:
            Signed Vouchsafe attestation token.
        """
        data = dict(claims or {})
        if "purpose" in data:
            # JWT payloads carry purpose as a space-delimited string even if the
            # caller supplied a Python list.
            data["purpose"] = _normalize_purpose(data["purpose"])
        return create_attestation(self.urn, self.keypair, data)

    def vouch(self, subject_token: str, options: dict | None = None) -> str:
        """Create a vouch token that delegates trust to a subject token.

        Args:
            subject_token: Token being vouched for.
            options: Optional additional JWT claims.

        Returns:
            Signed Vouchsafe vouch token.
        """
        data = dict(options or {})
        if "purpose" in data:
            data["purpose"] = _normalize_purpose(data["purpose"])
        return create_vouch_token(subject_token, self.urn, self.keypair, data)

    def revoke(self, token: str, options: dict | None = None) -> str:
        """Create a revocation token for an attestation or vouch token.

        Args:
            token: Token to revoke.
            options: Optional additional revocation claims.

        Returns:
            Signed Vouchsafe revocation token.
        """
        return revoke_vouch_token(token, self.keypair, options or {})

    def verify(self, token: str) -> dict:
        """Validate a Vouchsafe token.

        Args:
            token: Token to validate.

        Returns:
            Decoded token payload.
        """
        return validate_vouch_token(token)

    def to_dict(self) -> dict:
        """Serialize the identity into the public JSON structure.

        Returns:
            A JSON-serializable identity dictionary.
        """
        return {
            "urn": self.urn,
            "keypair": self.keypair,
            "publicKeyHash": self.public_key_hash,
            "version": VOUCHSAFE_IDENTITY_FILE_VERSION,
        }

    def to_identity_file(self, *, passphrase: str | None = None) -> dict:
        """Serialize this identity as an encrypted or unencrypted identity file."""
        return serialize_identity(self, passphrase=passphrase)
