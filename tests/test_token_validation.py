import base64
import json
import time
import uuid

import pytest
from jwt.exceptions import InvalidSignatureError

from vouchsafe import (
    Identity,
    create_jwt,
    create_revoke_token,
    is_burn_token,
    is_revocation_token,
    validate_vouch_token,
    verify_vouch_token,
)


def _sign(identity, claims):
    return create_jwt(
        identity.urn,
        identity.keypair["publicKey"],
        identity.keypair["privateKey"],
        claims,
    )


def test_attestation_validation_rejects_tampering_and_invalid_structure():
    identity = Identity.create("structure-issuer")
    token = identity.attest({"purpose": "email-confirmation"})
    header, payload, signature = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
    claims["email"] = "hacker@example.com"
    tampered_payload = (
        base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    )
    tampered = f"{header}.{tampered_payload}.{signature}"
    with pytest.raises(InvalidSignatureError):
        validate_vouch_token(tampered)

    jti = str(uuid.uuid4())
    for claims in (
        {"kind": "vch:attest", "jti": jti, "sub": str(uuid.uuid4())},
        {"kind": "vch:attest", "jti": jti, "sub": jti, "vch_iss": identity.urn},
        {"kind": "vch:attest", "jti": jti, "sub": jti, "purpose": "email!"},
    ):
        with pytest.raises(ValueError):
            validate_vouch_token(_sign(identity, claims))


def test_vouch_burn_and_revoke_validation_rules():
    issuer = Identity.create("structure-issuer")
    subject = Identity.create("structure-subject").attest(
        {"purpose": "email-confirmation"}
    )
    subject_payload = validate_vouch_token(subject)
    jti = str(uuid.uuid4())
    invalid_vouches = (
        {"kind": "vch:vouch", "jti": jti, "sub": jti, "vch_sum": "0" * 64},
        {
            "kind": "vch:vouch",
            "jti": jti,
            "sub": jti,
            "vch_iss": subject_payload["iss"],
        },
        {
            "kind": "vch:vouch",
            "jti": jti,
            "sub": jti,
            "vch_iss": subject_payload["iss"],
            "vch_sum": "0" * 64,
            "purpose": "email!",
        },
        {"kind": "vch:burn", "jti": jti, "sub": jti, "burns": subject_payload["iss"]},
    )
    for claims in invalid_vouches:
        with pytest.raises(ValueError):
            validate_vouch_token(_sign(issuer, claims))

    invalid_revoke = _sign(
        issuer,
        {
            "kind": "vch:revoke",
            "jti": str(uuid.uuid4()),
            "sub": jti,
            "vch_iss": subject_payload["iss"],
            "vch_sum": "0" * 64,
            "revokes": "not-a-uuid",
        },
    )
    with pytest.raises(ValueError, match="revokes"):
        validate_vouch_token(invalid_revoke)
    with pytest.raises(ValueError, match="purpose"):
        create_revoke_token(
            {
                "sub": jti,
                "vch_iss": subject_payload["iss"],
                "vch_sum": "0" * 64,
                "revokes": "all",
                "purpose": "email",
            },
            issuer.urn,
            issuer.keypair,
        )


def test_vouch_subject_binding_and_token_type_guards():
    issuer = Identity.create("structure-issuer")
    subject_owner = Identity.create("structure-subject")
    subject = subject_owner.attest({"purpose": "email-confirmation"})
    other_subject = subject_owner.attest({"purpose": "email-confirmation"})
    vouch = issuer.vouch(subject, {"purpose": "email-confirmation"})
    with pytest.raises(ValueError, match="does not match subject token"):
        verify_vouch_token(vouch, other_subject)
    assert is_burn_token({"kind": "vch:burn", "iss": issuer.urn, "burns": issuer.urn})
    assert is_revocation_token({"kind": "vch:revoke", "revokes": "all"})
    with pytest.raises(ValueError):
        is_burn_token(
            {"kind": "vch:burn", "iss": issuer.urn, "burns": subject_owner.urn}
        )
    with pytest.raises(ValueError):
        is_revocation_token({"kind": "vch:revoke"})


def test_burn_tokens_reject_expiration():
    identity = Identity.create("burner")
    jti = str(uuid.uuid4())
    token = _sign(
        identity,
        {
            "kind": "vch:burn",
            "jti": jti,
            "sub": jti,
            "burns": identity.urn,
            "exp": int(time.time()) + 60,
        },
    )
    with pytest.raises(ValueError, match="Burn tokens"):
        validate_vouch_token(token)
