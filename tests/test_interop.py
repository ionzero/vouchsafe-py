from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from helpers.interop_corpus import write_interop_corpus
from helpers.interop_validator import validate_interop_assets


def test_python_produced_asset_corpus_validates_locally() -> None:
    root_dir = Path(tempfile.mkdtemp(prefix="vouchsafe-py-interop-"))
    manifest = write_interop_corpus(root_dir, producer="py")["manifest"]
    protected_cases = [
        case
        for case in manifest["test_cases"]
        if case["type"] == "identity_encrypted_roundtrip"
    ]
    assert len(protected_cases) == 2
    for case in protected_cases:
        identity = json.loads((root_dir / case["assets"]["identity"]).read_text())
        assert "encryptedPrivateKey" in identity["keypair"]
        assert "privateKey" not in identity["keypair"]
    validate_interop_assets(root_dir)


def test_python_corpus_includes_js_protocol_boundary_cases() -> None:
    manifest = write_interop_corpus(producer="py")["manifest"]
    case_names = {case["name"] for case in manifest["test_cases"]}
    required_cases = {
        "identity_protected_wrong_passphrase_rejected",
        "identity_protected_malformed_ciphertext_rejected",
        "identity_rejected_ambiguous_private_key_fields",
        "trust_chain_valid_permuted_bundle",
        "trust_chain_valid_bundle_without_subject",
        "trust_chain_rejected_revoke_all",
        "trust_chain_rejected_leaf_revoked",
        "trust_chain_valid_forged_revoke_ignored",
        "trust_chain_rejected_root_burned",
        "trust_chain_rejected_leaf_burned",
        "trust_chain_valid_omitted_purpose",
        "token_rejected_expired",
        "token_rejected_not_yet_valid",
        "token_rejected_tampered_signature",
        "vouch_rejected_wrong_subject_linkage",
        "vouch_rejected_wrong_issuer_linkage",
    }
    assert required_cases <= case_names


def test_interop_validator_rejects_expired_manifests_before_asset_reads() -> None:
    root_dir = Path(tempfile.mkdtemp(prefix="vouchsafe-py-interop-"))
    manifest = write_interop_corpus(root_dir, producer="py")["manifest"]

    (root_dir / "manifest.json").write_text(
        json.dumps({**manifest, "expires_at": 0}), encoding="utf-8"
    )
    try:
        validate_interop_assets(root_dir)
    except ValueError as exc:
        assert "manifest has expired" in str(exc)
    else:
        raise AssertionError("Expected expired manifest to be rejected")



def test_interop_validator_warns_for_unfamiliar_versions() -> None:
    root_dir = Path(tempfile.mkdtemp(prefix="vouchsafe-py-interop-"))
    manifest = write_interop_corpus(root_dir, producer="py")["manifest"]
    (root_dir / "manifest.json").write_text(
        json.dumps({**manifest, "schema_version": 999, "spec_version": "999.0.0"}),
        encoding="utf-8",
    )

    with pytest.warns(UserWarning) as warnings:
        result = validate_interop_assets(root_dir)
    assert result["failed"] == 0
    messages = [str(warning.message) for warning in warnings]
    assert any("Unknown interoperability schema version" in message for message in messages)
    assert any("Unknown Vouchsafe specification version" in message for message in messages)


def test_interop_validator_rejects_unknown_test_types() -> None:
    root_dir = Path(tempfile.mkdtemp(prefix="vouchsafe-py-interop-"))
    manifest = write_interop_corpus(root_dir, producer="py")["manifest"]
    test_cases = json.loads(json.dumps(manifest["test_cases"]))
    test_cases[0]["type"] = "unknown_test_type"
    (root_dir / "manifest.json").write_text(
        json.dumps({**manifest, "test_cases": test_cases}), encoding="utf-8"
    )

    with pytest.raises(AssertionError, match="Unknown interoperability test type"):
        validate_interop_assets(root_dir)


def test_interop_validator_rejects_asset_paths_outside_corpus() -> None:
    root_dir = Path(tempfile.mkdtemp(prefix="vouchsafe-py-interop-"))
    manifest = write_interop_corpus(root_dir, producer="py")["manifest"]
    test_cases = json.loads(json.dumps(manifest["test_cases"]))
    test_cases[0]["assets"]["identity"] = "../outside.json"
    (root_dir / "manifest.json").write_text(
        json.dumps({**manifest, "test_cases": test_cases}), encoding="utf-8"
    )

    try:
        validate_interop_assets(root_dir)
    except AssertionError as exc:
        assert "asset path escapes corpus directory" in str(exc)
    else:
        raise AssertionError("Expected escaped asset path to be rejected")
