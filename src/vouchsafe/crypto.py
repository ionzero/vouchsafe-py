from __future__ import annotations

import hashlib
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .utils import from_base64, to_base64


@dataclass(frozen=True)
class Keypair:
    public_key: str
    private_key: str

    def to_dict(self) -> dict[str, str]:
        return {"publicKey": self.public_key, "privateKey": self.private_key}


def generate_keypair() -> Keypair:
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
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
    key = load_public_key(public_key)
    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def validate_private_key(private_key: str | bytes) -> None:
    load_private_key(private_key)


def private_key_matches_public_key(public_key: str | bytes, private_key: str | bytes) -> bool:
    try:
        derived_public_key = load_private_key(private_key).public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return derived_public_key == raw_public_key_bytes(public_key)
    except (TypeError, ValueError):
        return False


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
