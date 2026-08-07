from __future__ import annotations

from .crypto import private_key_matches_public_key
from .urn import create_vouchsafe_identity, create_vouchsafe_identity_from_keypair, verify_urn_matches_key
from .version import VOUCHSAFE_SPEC_VERSION
from .vouch import create_attestation, create_vouch_token, revoke_vouch_token, validate_vouch_token


def _normalize_purpose(value):
    if not value:
        return None
    if isinstance(value, list):
        return " ".join(value)
    return value


class Identity:
    def __init__(self, init: dict):
        if not isinstance(init, dict):
            raise TypeError("Identity expects {'urn', 'keypair'}")
        if (
            not init.get("urn")
            or not isinstance(init.get("keypair"), dict)
            or not init["keypair"].get("publicKey")
            or not init["keypair"].get("privateKey")
        ):
            raise ValueError("Identity requires a valid {'urn', 'keypair': {'publicKey', 'privateKey'}}")
        if not private_key_matches_public_key(init["keypair"]["publicKey"], init["keypair"]["privateKey"]):
            raise ValueError("Identity private key does not match public key")
        self.urn = init["urn"]
        self.keypair = init["keypair"]

    @classmethod
    def create(cls, label: str) -> "Identity":
        data = create_vouchsafe_identity(label)
        return cls({"urn": data["urn"], "keypair": data["keypair"]})

    @classmethod
    def from_data(cls, init: dict, *, verify: bool = True) -> "Identity":
        if not isinstance(init, dict) or not init.get("urn") or not isinstance(init.get("keypair"), dict):
            raise ValueError("Identity.from_data requires {'urn', 'keypair'}")
        if verify and not verify_urn_matches_key(init["urn"], init["keypair"]["publicKey"]):
            raise ValueError("Identity URN does not match public key")
        return cls(init)

    @classmethod
    def from_keypair(cls, label: str, keypair: dict) -> "Identity":
        data = create_vouchsafe_identity_from_keypair(label, keypair)
        return cls({"urn": data["urn"], "keypair": data["keypair"]})

    def attest(self, claims: dict | None = None) -> str:
        data = dict(claims or {})
        if "purpose" in data:
            data["purpose"] = _normalize_purpose(data["purpose"])
        return create_attestation(self.urn, self.keypair, data)

    def vouch(self, subject_token: str, options: dict | None = None) -> str:
        data = dict(options or {})
        if "purpose" in data:
            data["purpose"] = _normalize_purpose(data["purpose"])
        return create_vouch_token(subject_token, self.urn, self.keypair, data)

    def revoke(self, token: str, options: dict | None = None) -> str:
        return revoke_vouch_token(token, self.keypair, options or {})

    def verify(self, token: str) -> dict:
        return validate_vouch_token(token)

    def to_dict(self) -> dict:
        return {
            "urn": self.urn,
            "keypair": self.keypair,
            "publicKeyHash": self.urn.rsplit(".", 1)[1],
            "version": VOUCHSAFE_SPEC_VERSION,
        }
