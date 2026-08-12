"""Read and write Vouchsafe 2.1.0 encrypted identity files."""

from __future__ import annotations

import base64
import os
import struct
import warnings
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .crypto import private_key_matches_public_key, raw_public_key_bytes, sha256
from .urn import verify_urn_matches_key
from .utils import base32_encode, to_base64

VOUCHSAFE_IDENTITY_FILE_VERSION = "2.1.0"

_PBKDF2_ITERATIONS = 600_000
_MAX_PBKDF2_ITERATIONS = 5_000_000
_MAX_FIELD_LENGTH = 1024 * 1024
_MAX_BLOB_LENGTH = 4 * _MAX_FIELD_LENGTH + 16
def _decode_base64(value: object, field: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"Invalid Base64 {field}")
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"Invalid Base64 {field}") from exc


def _encode_string(value: bytes) -> bytes:
    if len(value) > 0xFFFFFFFF:
        raise ValueError("Binary string is too large")
    return struct.pack(">I", len(value)) + value


def _read_string(data: bytes, offset: int) -> tuple[bytes, bytes, int]:
    if offset + 4 > len(data):
        raise ValueError("Invalid encrypted private-key blob")
    length = struct.unpack_from(">I", data, offset)[0]
    end = offset + 4 + length
    if length > _MAX_FIELD_LENGTH or end > len(data):
        raise ValueError("Invalid encrypted private-key blob")
    return data[offset + 4 : end], data[offset:end], end


def _read_uint32(data: bytes, offset: int) -> tuple[int, int]:
    if offset + 4 > len(data):
        raise ValueError("Invalid encrypted private-key blob")
    return struct.unpack_from(">I", data, offset)[0], offset + 4


def _derive_aes_key(passphrase: str, salt: bytes, iterations: int) -> bytes:
    return PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    ).derive(passphrase.encode("utf-8"))


def _parse_encrypted_blob(
    value: object,
) -> tuple[bytes, int, bytes, bytes, bytes, bytes]:
    blob = _decode_base64(value, "encryptedPrivateKey")
    if len(blob) > _MAX_BLOB_LENGTH:
        raise ValueError("Invalid encrypted private-key blob")

    ciphername, encoded_ciphername, offset = _read_string(blob, 0)
    kdfname, encoded_kdfname, offset = _read_string(blob, offset)
    kdfoptions, encoded_kdfoptions, offset = _read_string(blob, offset)
    encrypted, _, offset = _read_string(blob, offset)
    if offset != len(blob):
        raise ValueError("Invalid encrypted private-key blob")
    if ciphername != b"aes256-gcm" or kdfname != b"pbkdf2-sha256":
        raise ValueError("Unsupported encrypted identity-file algorithm")

    salt, _, kdf_offset = _read_string(kdfoptions, 0)
    iterations, kdf_offset = _read_uint32(kdfoptions, kdf_offset)
    if (
        kdf_offset != len(kdfoptions)
        or len(salt) < 16
        or not 0 < iterations <= _MAX_PBKDF2_ITERATIONS
    ):
        raise ValueError("Invalid encrypted identity-file KDF options")

    nonce, _, encrypted_offset = _read_string(encrypted, 0)
    ciphertext, _, encrypted_offset = _read_string(encrypted, encrypted_offset)
    tag, _, encrypted_offset = _read_string(encrypted, encrypted_offset)
    if (
        encrypted_offset != len(encrypted)
        or len(nonce) != 12
        or not ciphertext
        or len(tag) != 16
    ):
        raise ValueError("Invalid encrypted private-key blob")

    aad = encoded_ciphername + encoded_kdfname + encoded_kdfoptions
    return salt, iterations, nonce, ciphertext, tag, aad


def _encrypt_private_key(private_key: str, passphrase: str) -> str:
    private_key_der = _decode_base64(private_key, "privateKey")
    salt = os.urandom(16)
    nonce = os.urandom(12)
    ciphername = _encode_string(b"aes256-gcm")
    kdfname = _encode_string(b"pbkdf2-sha256")
    kdfoptions = _encode_string(
        _encode_string(salt) + struct.pack(">I", _PBKDF2_ITERATIONS)
    )
    aad = ciphername + kdfname + kdfoptions
    encrypted_with_tag = AESGCM(
        _derive_aes_key(passphrase, salt, _PBKDF2_ITERATIONS)
    ).encrypt(nonce, private_key_der, aad)
    ciphertext, tag = encrypted_with_tag[:-16], encrypted_with_tag[-16:]
    encrypted = _encode_string(
        _encode_string(nonce) + _encode_string(ciphertext) + _encode_string(tag)
    )
    return to_base64(ciphername + kdfname + kdfoptions + encrypted)


def _decrypt_private_key(encrypted_private_key: object, passphrase: str) -> str:
    try:
        salt, iterations, nonce, ciphertext, tag, aad = _parse_encrypted_blob(
            encrypted_private_key
        )
        plaintext = AESGCM(_derive_aes_key(passphrase, salt, iterations)).decrypt(
            nonce, ciphertext + tag, aad
        )
        return to_base64(plaintext)
    except ValueError as exc:
        if str(exc).startswith(("Unsupported", "Invalid encrypted identity-file")):
            raise
        raise ValueError("Unable to decrypt identity private key") from exc
    except (InvalidTag, TypeError) as exc:
        raise ValueError("Unable to decrypt identity private key") from exc


def _parse_identity_file(
    data: object,
) -> tuple[str, str, str | None, object | None, str]:
    if not isinstance(data, dict) or not isinstance(data.get("keypair"), dict):
        raise ValueError("Identity file must be a JSON object with a keypair")
    urn = data.get("urn")
    keypair = data["keypair"]
    public_key = keypair.get("publicKey")
    if not isinstance(urn, str) or not isinstance(public_key, str):
        raise ValueError("Identity file is missing urn or keypair.publicKey")
    private_key = keypair.get("privateKey")
    encrypted_private_key = keypair.get("encryptedPrivateKey")
    if isinstance(private_key, str) == isinstance(encrypted_private_key, str):
        raise ValueError("Identity file must contain exactly one private-key field")
    public_key_hash = data.get("publicKeyHash")
    version = data.get("version")
    if not isinstance(public_key_hash, str):
        raise ValueError("Identity file is missing publicKeyHash")
    if version != VOUCHSAFE_IDENTITY_FILE_VERSION:
        warnings.warn(
            f"Unknown Vouchsafe identity file version: {version!r}",
            UserWarning,
            stacklevel=2,
        )
    return urn, public_key, private_key, encrypted_private_key, public_key_hash


def _key_binding(
    urn: str, public_key: str, private_key: str | None, expected_hash: str
) -> str:
    _decode_base64(public_key, "publicKey")
    public_key_hash = base32_encode(sha256(raw_public_key_bytes(public_key)))
    if public_key_hash != expected_hash:
        raise ValueError("Identity publicKeyHash does not match publicKey")
    if not verify_urn_matches_key(urn, public_key):
        raise ValueError("Identity URN does not match publicKey")
    if private_key is not None:
        _decode_base64(private_key, "privateKey")
        if not private_key_matches_public_key(public_key, private_key):
            raise ValueError("Identity privateKey does not match publicKey")
    return public_key_hash


def load_identity(data: object, *, passphrase: str | None = None) -> dict[str, Any]:
    """Load and validate an unencrypted or encrypted Vouchsafe identity file.

    Args:
        data: Decoded JSON identity-file object.
        passphrase: Required when the file contains an encrypted private key.

    Returns:
        Validated identity material with an unencrypted private key.
    """
    urn, public_key, private_key, encrypted_private_key, public_key_hash = (
        _parse_identity_file(data)
    )
    _key_binding(urn, public_key, None, public_key_hash)
    if encrypted_private_key is not None:
        if not isinstance(passphrase, str):
            raise ValueError(
                "A passphrase is required to load this encrypted identity file"
            )
        private_key = _decrypt_private_key(encrypted_private_key, passphrase)
    try:
        _key_binding(urn, public_key, private_key, public_key_hash)
    except ValueError as exc:
        if encrypted_private_key is not None:
            raise ValueError("Unable to decrypt identity private key") from exc
        raise
    return {
        "urn": urn,
        "keypair": {"publicKey": public_key, "privateKey": private_key},
        "publicKeyHash": public_key_hash,
        "version": VOUCHSAFE_IDENTITY_FILE_VERSION,
    }


def serialize_identity(
    identity: object, *, passphrase: str | None = None
) -> dict[str, Any]:
    """Serialize an identity as a Vouchsafe 2.1.0 identity file.

    A non-empty passphrase encrypts the PKCS#8 private-key DER using the
    required PBKDF2-SHA-256 and AES-256-GCM algorithms.
    """
    if isinstance(identity, dict):
        source = identity
    else:
        source = {
            "urn": getattr(identity, "urn", None),
            "keypair": getattr(identity, "keypair", None),
            "publicKeyHash": getattr(identity, "public_key_hash", None),
            "version": VOUCHSAFE_IDENTITY_FILE_VERSION,
        }
    keypair = source.get("keypair") if isinstance(source, dict) else None
    normalized = load_identity(
        {
            "urn": source.get("urn") if isinstance(source, dict) else None,
            "keypair": keypair,
            "publicKeyHash": (
                source.get("publicKeyHash") if isinstance(source, dict) else None
            ),
            "version": VOUCHSAFE_IDENTITY_FILE_VERSION,
        }
    )
    output_keypair = {"publicKey": normalized["keypair"]["publicKey"]}
    if isinstance(passphrase, str) and passphrase:
        output_keypair["encryptedPrivateKey"] = _encrypt_private_key(
            normalized["keypair"]["privateKey"], passphrase
        )
    else:
        output_keypair["privateKey"] = normalized["keypair"]["privateKey"]
    return {
        "urn": normalized["urn"],
        "keypair": output_keypair,
        "publicKeyHash": normalized["publicKeyHash"],
        "version": VOUCHSAFE_IDENTITY_FILE_VERSION,
    }
