import uuid

import pytest
from jwt.exceptions import InvalidSignatureError

from vouchsafe import (
    Identity,
    create_jwt,
    decode_jwt,
    get_app_claims,
    verify_jwt,
)
from vouchsafe.utils import (
    base32_decode,
    base32_encode,
    from_base64,
    is_valid_uuid,
    to_base64,
)


def test_jwt_helpers_cover_default_key_full_decode_and_falsey_claims():
    identity = Identity.create("jwt-utils")
    token = create_jwt(
        identity.urn,
        identity.keypair["publicKey"],
        identity.keypair["privateKey"],
        {"enabled": False, "count": 0, "note": "", "metadata": {"region": "eu"}},
    )

    full = decode_jwt(token, full=True)
    assert full["header"] == {"alg": "EdDSA", "typ": "JWT"}
    assert full["payload"]["iss_key"] == identity.keypair["publicKey"]
    assert verify_jwt(token)["iss"] == identity.urn
    assert get_app_claims(full["payload"]) == {
        "enabled": False,
        "count": 0,
        "note": "",
        "metadata": {"region": "eu"},
    }
    assert get_app_claims(None) == {}


def test_jwt_verification_requires_a_valid_issuer_key():
    identity = Identity.create("jwt-utils")
    other = Identity.create("jwt-other")
    token = create_jwt(
        identity.urn,
        identity.keypair["publicKey"],
        identity.keypair["privateKey"],
        options={"exclude_iss_key": True},
    )

    with pytest.raises(ValueError, match="Missing iss_key"):
        verify_jwt(token)
    assert (
        verify_jwt(token, public_key_override=identity.keypair["publicKey"])["iss"]
        == identity.urn
    )
    with pytest.raises(InvalidSignatureError):
        verify_jwt(token, public_key_override=other.keypair["publicKey"])


def test_binary_encoding_and_uuid_helpers_match_wire_rules():
    assert base32_decode(base32_encode(b"\xff\x00\x2a")) == b"\xff\x00\x2a"
    assert base32_decode("MY======") == b"f"
    with pytest.raises(ValueError, match="Non-base32 digit"):
        base32_decode("hello!")
    assert from_base64(to_base64(b"\x00\x01\xfe\xff")) == b"\x00\x01\xfe\xff"
    with pytest.raises(TypeError, match="base64-encoded string"):
        from_base64(b"")  # type: ignore[arg-type]
    assert is_valid_uuid(str(uuid.uuid4()))
    assert not is_valid_uuid("123E4567-E89B-12D3-A456-426614174000")
