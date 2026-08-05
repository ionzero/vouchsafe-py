from __future__ import annotations

import base64
import re
from typing import Any

ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def base32_encode(data: bytes) -> str:
    return base64.b32encode(data).decode("ascii").rstrip("=").lower()


def base32_decode(value: str) -> bytes:
    clean = value.lower().rstrip("=")
    padding = "=" * ((8 - len(clean) % 8) % 8)
    return base64.b32decode((clean + padding).upper())


def to_base64(data: bytes | str) -> str:
    if isinstance(data, str):
        return data
    return base64.b64encode(data).decode("ascii")


def from_base64(value: str) -> bytes:
    if not isinstance(value, str):
        raise TypeError("Expected base64-encoded string")
    return base64.b64decode(value)


def is_valid_uuid(value: Any) -> bool:
    return isinstance(value, str) and bool(UUID_RE.fullmatch(value))


def b64url_decode(value: str) -> bytes:
    padding = "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode(value + padding)
