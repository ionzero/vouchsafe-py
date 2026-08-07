from __future__ import annotations

import base64
import re
from typing import Any

ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def base32_encode(data: bytes) -> str:
    """Encode bytes as lowercase base32 without padding."""
    return base64.b32encode(data).decode("ascii").rstrip("=").lower()


def base32_decode(value: str) -> bytes:
    """Decode a base32 string that may omit RFC padding characters."""
    clean = value.lower().rstrip("=")
    padding = "=" * ((8 - len(clean) % 8) % 8)
    return base64.b32decode((clean + padding).upper())


def to_base64(data: bytes | str) -> str:
    """Return a base64 string, passing through strings unchanged."""
    if isinstance(data, str):
        return data
    return base64.b64encode(data).decode("ascii")


def from_base64(value: str) -> bytes:
    """Decode a base64 string into raw bytes.

    Args:
        value: Base64-encoded string.

    Returns:
        Decoded bytes.

    Raises:
        TypeError: If `value` is not a string.
    """
    if not isinstance(value, str):
        raise TypeError("Expected base64-encoded string")
    return base64.b64decode(value)


def is_valid_uuid(value: Any) -> bool:
    """Return whether a value is a lowercase canonical UUID string."""
    return isinstance(value, str) and bool(UUID_RE.fullmatch(value))


def b64url_decode(value: str) -> bytes:
    """Decode a base64url string, adding any missing padding first."""
    padding = "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode(value + padding)
