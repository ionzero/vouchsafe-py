import time

import pytest

from vouchsafe import (
    Identity,
    TrustChainValidationError,
    create_attestation,
    create_burn_token,
    create_jwt,
    create_vouchsafe_identity,
    create_vouchsafe_identity_from_keypair,
    create_vouch_token,
    decode_jwt,
    get_app_claims,
    revoke_vouch_token,
    validate_trust_chain,
    validate_vouch_token,
    verify_jwt,
    verify_trust_chain,
    verify_urn_matches_key,
    verify_vouch_token,
    load_identity,
    serialize_identity,
)


def test_identity_create_from_keypair_and_round_trip():
    identity = Identity.create("alice")
    assert identity.urn.startswith("urn:vouchsafe:alice.")
    assert verify_urn_matches_key(identity.urn, identity.keypair["publicKey"])

    again = Identity.from_data(identity.to_dict())
    assert again.urn == identity.urn

    derived = Identity.from_keypair("alice", identity.keypair)
    assert derived.urn == identity.urn

    raw = create_vouchsafe_identity_from_keypair("alice", identity.keypair)
    assert raw["urn"] == identity.urn
    assert {
        key: value for key, value in identity.to_dict().items() if key != "version"
    } == {key: value for key, value in raw.items() if key != "version"}


def test_identity_rejects_mismatched_keypair():
    first = Identity.create("first")
    second = Identity.create("second")
    mismatched_keypair = {
        "publicKey": first.keypair["publicKey"],
        "privateKey": second.keypair["privateKey"],
    }

    with pytest.raises(ValueError, match="does not match"):
        Identity.from_data({**first.to_dict(), "keypair": mismatched_keypair})
    with pytest.raises(ValueError, match="does not match"):
        Identity({"urn": first.urn, "keypair": mismatched_keypair})
    with pytest.raises(ValueError, match="does not match"):
        create_vouchsafe_identity_from_keypair("first", mismatched_keypair)


def test_encrypted_identity_file_round_trip_and_rejects_wrong_passphrase():
    identity = Identity.create("encrypted-file")
    identity_file = serialize_identity(identity, passphrase="p@ssphrase")

    assert identity_file["version"] == "2.1.0"
    assert "encryptedPrivateKey" in identity_file["keypair"]
    assert "privateKey" not in identity_file["keypair"]
    with pytest.raises(ValueError, match="passphrase is required"):
        load_identity(identity_file)
    with pytest.raises(ValueError, match="Unable to decrypt"):
        load_identity(identity_file, passphrase="incorrect")

    hydrated = Identity.from_data(identity_file, passphrase="p@ssphrase")
    assert hydrated.to_dict() == identity.to_dict()
    assert hydrated.attest({"purpose": "encrypted-identity"})


def test_encrypted_identity_file_rejects_tampering_and_warns_on_unknown_versions():
    identity_file = Identity.create("tampered-file").to_identity_file(
        passphrase="p@ssphrase"
    )
    encrypted = identity_file["keypair"]["encryptedPrivateKey"]
    replacement = "A" if encrypted[0] != "A" else "B"
    tampered = {
        **identity_file,
        "keypair": {
            **identity_file["keypair"],
            "encryptedPrivateKey": replacement + encrypted[1:],
        },
    }

    with pytest.raises(ValueError):
        load_identity(tampered, passphrase="p@ssphrase")
    with pytest.warns(UserWarning, match="Unknown Vouchsafe identity file version"):
        loaded = load_identity(
            {**identity_file, "version": "1.3.0"}, passphrase="p@ssphrase"
        )
    assert loaded["urn"] == identity_file["urn"]


def test_jwt_create_verify_and_app_claims():
    identity = create_vouchsafe_identity("tester")
    token = create_jwt(
        identity["urn"],
        identity["keypair"]["publicKey"],
        identity["keypair"]["privateKey"],
        {"foo": "bar", "iat": None, "nbf": None},
        exclude_iss_key=True,
    )

    decoded = verify_jwt(token, public_key_override=identity["keypair"]["publicKey"])
    assert decoded["iss"] == identity["urn"]
    assert decoded["foo"] == "bar"
    assert "iss_key" not in decoded
    assert "iat" not in decoded
    assert "nbf" not in decoded
    assert get_app_claims(decoded) == {"foo": "bar"}


def test_attestation_validation_and_identity_facade():
    identity = Identity.create("attestor")
    token = identity.attest(
        {"purpose": ["msg-signing", "email-confirmation"], "email": "u@example.com"}
    )

    decoded = validate_vouch_token(token)
    assert decoded["kind"] == "vch:attest"
    assert decoded["sub"] == decoded["jti"]
    assert decoded["purpose"] == "msg-signing email-confirmation"
    assert decoded["email"] == "u@example.com"
    assert identity.verify(token)["iss"] == identity.urn


def test_single_hop_trust_chain():
    leaf = Identity.create("leaf")
    root = Identity.create("root")
    purpose = "msg-signing"
    leaf_token = leaf.attest({"purpose": purpose})
    root_vouch = root.vouch(leaf_token, {"purpose": purpose})

    result = validate_trust_chain(
        [leaf_token, root_vouch],
        leaf_token,
        {root.urn: [purpose]},
        [purpose],
    )

    assert result["valid"] is True
    assert result["chains"][0]["chain"][-1]["decoded"]["iss"] == root.urn
    assert result["effectivePurposes"] == [purpose]
    assert verify_vouch_token(root_vouch, leaf_token)["valid"] is True


def test_trust_chain_rejects_issuer_jti_collision():
    leaf = Identity.create("leaf")
    root = Identity.create("root")
    purpose = "msg-signing"
    reused_jti = "11111111-1111-1111-1111-111111111111"
    vouched_token = leaf.attest(
        {"jti": reused_jti, "purpose": purpose, "role": "reader"}
    )
    colliding_token = leaf.attest(
        {"jti": reused_jti, "purpose": purpose, "role": "admin"}
    )
    root_vouch = root.vouch(vouched_token, {"purpose": purpose})
    trusted = {root.urn: [purpose]}

    with pytest.raises(TrustChainValidationError, match="same issuer and jti"):
        validate_trust_chain(
            [vouched_token, colliding_token, root_vouch],
            colliding_token,
            trusted,
            [purpose],
        )
    with pytest.raises(TrustChainValidationError, match="same issuer and jti"):
        validate_trust_chain(
            [colliding_token, vouched_token, root_vouch],
            colliding_token,
            trusted,
            [purpose],
        )


def test_trust_chain_ignores_invalid_ancillary_token_and_reports_it():
    leaf = Identity.create("leaf")
    root = Identity.create("root")
    purpose = "msg-signing"
    leaf_token = leaf.attest({"purpose": purpose})
    root_vouch = root.vouch(leaf_token, {"purpose": purpose})

    result = validate_trust_chain(
        [leaf_token, "not-a-jwt", root_vouch],
        leaf_token,
        {root.urn: [purpose]},
        [purpose],
    )

    assert result["valid"] is True
    assert result["validation_errors"][0]["token"] == "not-a-jwt"
    assert result["validation_errors"][0]["type"]


def test_trust_chain_strict_mode_rejects_invalid_ancillary_token():
    leaf = Identity.create("leaf")
    root = Identity.create("root")
    purpose = "msg-signing"
    leaf_token = leaf.attest({"purpose": purpose})
    root_vouch = root.vouch(leaf_token, {"purpose": purpose})

    with pytest.raises(TrustChainValidationError) as raised:
        validate_trust_chain(
            [leaf_token, "not-a-jwt", root_vouch],
            leaf_token,
            {root.urn: [purpose]},
            [purpose],
            {"strict": True},
        )

    assert raised.value.token == "not-a-jwt"
    assert raised.value.cause


def test_trust_chain_rejects_malformed_start_token():
    with pytest.raises(TrustChainValidationError) as raised:
        validate_trust_chain([], "not-a-jwt", {}, [])

    assert raised.value.token == "not-a-jwt"


def test_trust_chain_deduplicates_identical_tokens():
    root = Identity.create("root")
    purpose = "msg-signing"
    token = root.attest({"purpose": purpose})

    result = validate_trust_chain(
        [token, token], token, {root.urn: [purpose]}, [purpose]
    )

    assert result["valid"] is True
    assert result["validation_errors"] == []


def test_omitted_purpose_is_unconstrained_for_trusted_root():
    root = Identity.create("root")
    token = root.attest({})
    result = validate_trust_chain(
        [token], token, {root.urn: ["msg-signing"]}, ["msg-signing"]
    )
    assert result["valid"] is True
    assert result["effectivePurposes"] == ["msg-signing"]


def test_purpose_attenuation_prevents_expansion():
    a = Identity.create("AAA")
    b = Identity.create("BBB")
    r = Identity.create("RRR")

    attest = a.attest({"purpose": "file-storage msg-signing"})
    v1 = b.vouch(attest, {"purpose": "msg-signing"})
    v2 = r.vouch(v1, {"purpose": "file-storage msg-signing"})
    tokens = [attest, v1, v2]
    trusted = {r.urn: ["file-storage", "msg-signing"]}

    assert (
        validate_trust_chain(tokens, attest, trusted, ["msg-signing"])["valid"] is True
    )
    assert (
        validate_trust_chain(tokens, attest, trusted, ["file-storage", "msg-signing"])[
            "valid"
        ]
        is False
    )


def test_revocation_invalidates_chain():
    leaf = Identity.create("leaf")
    root = Identity.create("root")
    purpose = "msg-signing"
    leaf_token = leaf.attest({"purpose": purpose})
    root_vouch = root.vouch(leaf_token, {"purpose": purpose})
    trusted = {root.urn: [purpose]}

    assert (
        validate_trust_chain([leaf_token, root_vouch], leaf_token, trusted, [purpose])[
            "valid"
        ]
        is True
    )

    revoke = root.revoke(root_vouch)
    result = validate_trust_chain(
        [leaf_token, root_vouch, revoke], leaf_token, trusted, [purpose]
    )
    assert result["valid"] is False
    assert result["validation_errors"] == []


def test_burn_invalidates_identity_in_evaluation_set():
    a = Identity.create("AAA")
    b = Identity.create("BBB")
    r = Identity.create("RRR")
    purpose = "msg-signing"
    attest = a.attest({"purpose": purpose})
    v1 = b.vouch(attest, {"purpose": purpose})
    v2 = r.vouch(v1, {"purpose": purpose})
    trusted = {r.urn: [purpose]}

    assert (
        validate_trust_chain([attest, v1, v2], attest, trusted, [purpose])["valid"]
        is True
    )
    burn = create_burn_token(b.urn, b.keypair)
    assert (
        validate_trust_chain([burn, attest, v1, v2], attest, trusted, [purpose])[
            "valid"
        ]
        is False
    )


def test_rejects_external_jwt_subject_for_vouch():
    external = Identity.create("ext")
    voucher = Identity.create("root")
    external_jwt = create_jwt(
        external.urn,
        external.keypair["publicKey"],
        external.keypair["privateKey"],
        {"jti": "11111111-1111-1111-1111-111111111111", "sub": "external"},
    )

    with pytest.raises(ValueError, match="kind"):
        voucher.vouch(external_jwt, {"purpose": "msg-signing"})


def test_legacy_verify_trust_chain_shape():
    leaf = Identity.create("leaf")
    root = Identity.create("root")
    purpose = "msg-signing"
    leaf_token = leaf.attest({"purpose": purpose})
    root_vouch = root.vouch(leaf_token, {"purpose": purpose})

    result = verify_trust_chain(
        leaf_token,
        {root.urn: [purpose]},
        {"tokens": [leaf_token, root_vouch], "purposes": [purpose]},
    )

    assert result["valid"] is True
    assert result["leaf"]["token"] == leaf_token
    assert result["trustRoot"]["decoded"]["iss"] == root.urn


def test_validate_rejects_revoke_with_exp():
    identity = Identity.create("issuer")
    attest = identity.attest({"purpose": "msg-signing"})
    decoded = decode_jwt(attest)
    bad_revoke = create_jwt(
        identity.urn,
        identity.keypair["publicKey"],
        identity.keypair["privateKey"],
        {
            "kind": "vch:revoke",
            "jti": "11111111-1111-1111-1111-111111111111",
            "sub": decoded["jti"],
            "revokes": decoded["jti"],
            "vch_iss": decoded["iss"],
            "vch_sum": "0" * 64,
            "exp": int(time.time()) + 60,
        },
    )
    with pytest.raises(ValueError, match="exp"):
        validate_vouch_token(bad_revoke)
