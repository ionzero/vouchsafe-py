import pytest

from vouchsafe import (
    Identity,
    create_burn_token,
    revoke_vouch_token,
    validate_trust_chain,
    verify_trust_chain,
)


def _three_hop_chain():
    leaf = Identity.create("chain-leaf")
    middle = Identity.create("chain-middle")
    root = Identity.create("chain-root")
    leaf_token = leaf.attest({"purpose": "msg-signing publish"})
    middle_vouch = middle.vouch(leaf_token, {"purpose": "msg-signing"})
    root_vouch = root.vouch(middle_vouch, {"purpose": "msg-signing publish"})
    return leaf, middle, root, leaf_token, middle_vouch, root_vouch


def test_trust_chain_failure_and_effective_purpose_cases():
    _, _, root, leaf_token, middle_vouch, root_vouch = _three_hop_chain()
    trusted = {root.urn: ["msg-signing", "publish"]}
    assert not validate_trust_chain(
        [leaf_token, middle_vouch], leaf_token, trusted, ["msg-signing"]
    )["valid"]
    assert not validate_trust_chain(
        [leaf_token, middle_vouch, root_vouch], leaf_token, trusted, ["publish"]
    )["valid"]
    result = validate_trust_chain(
        [leaf_token, middle_vouch, root_vouch],
        leaf_token,
        trusted,
        ["msg-signing"],
        {"return_all_valid_chains": True},
    )
    assert result["valid"]
    assert result["effectivePurposes"] == ["msg-signing"]
    assert len(result["chains"]) == 1


def test_trust_chain_applies_explicit_all_and_leaf_revocations():
    leaf, middle, root, leaf_token, middle_vouch, root_vouch = _three_hop_chain()
    trusted = {root.urn: ["msg-signing"]}
    tokens = [leaf_token, middle_vouch, root_vouch]
    assert validate_trust_chain(tokens, leaf_token, trusted, ["msg-signing"])["valid"]
    for revoke in (
        revoke_vouch_token(middle_vouch, middle.keypair),
        revoke_vouch_token(middle_vouch, middle.keypair, {"revokes": "all"}),
        revoke_vouch_token(leaf_token, leaf.keypair),
    ):
        assert not validate_trust_chain(
            [*tokens, revoke], leaf_token, trusted, ["msg-signing"]
        )["valid"]


@pytest.mark.parametrize("burned", ["leaf", "root"])
def test_burning_a_subject_or_trusted_root_invalidates_trust(burned):
    leaf, _, root, leaf_token, middle_vouch, root_vouch = _three_hop_chain()
    identities = {"leaf": leaf, "root": root}
    burn_identity = identities[burned]
    result = validate_trust_chain(
        [
            leaf_token,
            middle_vouch,
            root_vouch,
            create_burn_token(burn_identity.urn, burn_identity.keypair),
        ],
        leaf_token,
        {root.urn: ["msg-signing"]},
        ["msg-signing"],
    )
    assert not result["valid"]


def test_trust_chain_short_circuit_and_legacy_failures():
    _, _, root, leaf_token, middle_vouch, root_vouch = _three_hop_chain()
    missing_root = Identity.create("missing-root")
    result = validate_trust_chain(
        [leaf_token, middle_vouch],
        leaf_token,
        {missing_root.urn: ["msg-signing"]},
        ["msg-signing"],
    )
    assert result["valid"] is False
    assert result["chains"] == []
    assert result["effectivePurposes"] == []
    trusted = {root.urn: ["msg-signing"]}
    assert not verify_trust_chain(
        leaf_token,
        trusted,
        {"tokens": [leaf_token, middle_vouch, root_vouch], "purposes": ["publish"]},
    )["valid"]
    assert not verify_trust_chain(
        leaf_token,
        {missing_root.urn: ["msg-signing"]},
        {"tokens": [leaf_token, middle_vouch, root_vouch], "purposes": ["msg-signing"]},
    )["valid"]


def test_trust_chain_input_and_depth_boundary_cases():
    _, _, root, leaf_token, middle_vouch, root_vouch = _three_hop_chain()
    trusted = {root.urn: ["msg-signing"]}
    with pytest.raises(TypeError, match="tokens"):
        validate_trust_chain(leaf_token, leaf_token, trusted, ["msg-signing"])  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="max_depth"):
        validate_trust_chain(
            [leaf_token], leaf_token, trusted, ["msg-signing"], {"max_depth": -1}
        )
    assert not validate_trust_chain(
        [leaf_token, middle_vouch, root_vouch],
        leaf_token,
        trusted,
        ["msg-signing"],
        {"max_depth": 1},
    )["valid"]
    direct = root.attest({"purpose": "msg-signing"})
    assert validate_trust_chain([], direct, trusted, ["msg-signing"], {"max_depth": 0})[
        "valid"
    ]
