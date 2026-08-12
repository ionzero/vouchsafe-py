from __future__ import annotations

import json
import time
import warnings
from pathlib import Path

from vouchsafe import (
    Identity,
    VOUCHSAFE_SPEC_VERSION,
    validate_trust_chain,
    validate_vouch_token,
    verify_urn_matches_key,
    verify_vouch_token,
)
try:
    from helpers.interop_corpus import INTEROP_SCHEMA_VERSION
except ModuleNotFoundError:
    from interop_corpus import INTEROP_SCHEMA_VERSION


def _read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _read_token(path: Path) -> str:
    return path.read_text(encoding="utf-8").strip()


def _read_bundle(path: Path) -> list[str]:
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _resolve_asset(root_dir: Path, relative_path: str) -> Path:
    if not isinstance(relative_path, str) or not relative_path:
        raise ValueError("Interop asset path must be a non-empty relative path")
    if Path(relative_path).is_absolute():
        raise ValueError(f"Interop asset path escapes corpus directory: {relative_path}")
    resolved = (root_dir / relative_path).resolve()
    if root_dir not in resolved.parents:
        raise ValueError(f"Interop asset path escapes corpus directory: {relative_path}")
    if not resolved.exists():
        raise ValueError(f"Interop asset does not exist: {relative_path}")
    return resolved


def _validate_manifest(manifest: object) -> dict:
    if not isinstance(manifest, dict):
        raise ValueError("Interop manifest must be a JSON object")
    if manifest.get("schema_version") != INTEROP_SCHEMA_VERSION:
        warnings.warn(
            "Unknown interoperability schema version: "
            f"{manifest.get('schema_version')!r}; attempting validation",
            UserWarning,
            stacklevel=2,
        )
    if manifest.get("spec_version") != VOUCHSAFE_SPEC_VERSION:
        warnings.warn(
            "Unknown Vouchsafe specification version: "
            f"{manifest.get('spec_version')!r}; attempting validation",
            UserWarning,
            stacklevel=2,
        )
    expires_at = manifest.get("expires_at")
    if not isinstance(expires_at, (int, float)) or isinstance(expires_at, bool):
        raise ValueError("Interop manifest must include a numeric expires_at")
    if expires_at <= time.time():
        raise ValueError("Interop manifest has expired")
    test_cases = manifest.get("test_cases")
    if not isinstance(test_cases, list):
        raise ValueError("Interop manifest test_cases must be an array")
    names: set[str] = set()
    for test_case in test_cases:
        if not isinstance(test_case, dict):
            raise ValueError("Interop test case must be an object")
        name = test_case.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError("Interop test case must include a name")
        if name in names:
            raise ValueError(f"Duplicate interoperability test case name: {name}")
        names.add(name)
        if not isinstance(test_case.get("type"), str) or not test_case["type"]:
            raise ValueError(f"Interop test case {name} must include a type")
        if not isinstance(test_case.get("assets"), dict):
            raise ValueError(f"Interop test case {name} must include assets")
        if "expected" in test_case and not isinstance(test_case["expected"], dict):
            raise ValueError(f"Interop test case {name} has an invalid expected value")
    return manifest


def _run_identity_roundtrip(root_dir: Path, test_case: dict) -> None:
    identity_data = _read_json(
        _resolve_asset(root_dir, test_case["assets"]["identity"])
    )
    hydrated = Identity.from_data(identity_data)
    assert hydrated.urn == identity_data["urn"]
    assert verify_urn_matches_key(
        identity_data["urn"], identity_data["keypair"]["publicKey"]
    )


def _run_encrypted_identity_roundtrip(root_dir: Path, test_case: dict) -> None:
    identity_data = _read_json(
        _resolve_asset(root_dir, test_case["assets"]["identity"])
    )
    assert "encryptedPrivateKey" in identity_data["keypair"]
    assert "privateKey" not in identity_data["keypair"]
    hydrated = Identity.from_data(
        identity_data, passphrase=test_case["expected"]["passphrase"]
    )
    assert hydrated.urn == identity_data["urn"]
    assert (
        validate_vouch_token(
            hydrated.attest({"purpose": "interop-encrypted-identity"})
        )["iss"]
        == hydrated.urn
    )


def _run_identity_reject(root_dir: Path, test_case: dict) -> None:
    identity_data = _read_json(
        _resolve_asset(root_dir, test_case["assets"]["identity"])
    )
    try:
        Identity.from_data(identity_data, passphrase=test_case["expected"].get("passphrase"))
    except Exception:
        return
    raise AssertionError("Expected identity hydration to reject the identity")


def _run_token_validate(root_dir: Path, test_case: dict) -> None:
    token = _read_token(_resolve_asset(root_dir, test_case["assets"]["token"]))
    decoded = validate_vouch_token(token)
    if test_case["expected"].get("kind"):
        assert decoded["kind"] == test_case["expected"]["kind"]


def _run_vouch_validate(root_dir: Path, test_case: dict) -> None:
    _run_token_validate(root_dir, test_case)
    token = _read_token(_resolve_asset(root_dir, test_case["assets"]["token"]))
    subject_token = _read_token(
        _resolve_asset(root_dir, test_case["assets"]["subject_token"])
    )
    result = verify_vouch_token(token, subject_token)
    assert result["valid"] is True


def _run_trust_chain(root_dir: Path, test_case: dict, expected_valid: bool) -> None:
    tokens = _read_bundle(
        _resolve_asset(root_dir, test_case["assets"]["tokens_bundle"])
    )
    subject_token = _read_token(
        _resolve_asset(root_dir, test_case["assets"]["subject_token"])
    )
    trusted_issuers = _read_json(
        _resolve_asset(root_dir, test_case["assets"]["trusted_issuers"])
    )
    required_purposes = test_case["expected"].get("required_purposes", [])
    result = validate_trust_chain(
        tokens, subject_token, trusted_issuers, required_purposes
    )
    assert result["valid"] is expected_valid
    if expected_valid:
        for purpose in required_purposes:
            assert purpose in result["effectivePurposes"]


def _run_token_reject(root_dir: Path, test_case: dict) -> None:
    token = _read_token(_resolve_asset(root_dir, test_case["assets"]["token"]))
    try:
        validate_vouch_token(token)
    except Exception:
        return
    raise AssertionError("Expected validate_vouch_token to reject the token")


def _run_vouch_reject(root_dir: Path, test_case: dict) -> None:
    issuer = Identity.from_data(
        _read_json(_resolve_asset(root_dir, test_case["assets"]["issuer_identity"]))
    )
    subject_token = _read_token(
        _resolve_asset(root_dir, test_case["assets"]["subject_token"])
    )
    try:
        issuer.vouch(subject_token, {"purpose": test_case["expected"]["purpose"]})
    except ValueError:
        return
    raise AssertionError("Expected vouch creation to reject the subject token")


def _run_vouch_verify_reject(root_dir: Path, test_case: dict) -> None:
    token = _read_token(_resolve_asset(root_dir, test_case["assets"]["token"]))
    subject_token = _read_token(
        _resolve_asset(root_dir, test_case["assets"]["subject_token"])
    )
    try:
        verify_vouch_token(token, subject_token)
    except Exception:
        return
    raise AssertionError("Expected vouch verification to reject the linkage")


def validate_interop_assets(
    root_dir: str | Path,
    *,
    skip_unknown_types: bool = False,
    continue_on_failure: bool = False,
) -> dict:
    root = Path(root_dir).resolve()
    manifest = _validate_manifest(_read_json(root / "manifest.json"))
    results: list[dict[str, str]] = []

    for test_case in manifest.get("test_cases", []):
        case_type = str(test_case.get("type", ""))
        try:
            if case_type == "identity_roundtrip":
                _run_identity_roundtrip(root, test_case)
            elif case_type == "identity_encrypted_roundtrip":
                _run_encrypted_identity_roundtrip(root, test_case)
            elif case_type == "identity_reject":
                _run_identity_reject(root, test_case)
            elif case_type == "token_validate":
                _run_token_validate(root, test_case)
            elif case_type == "vouch_validate":
                _run_vouch_validate(root, test_case)
            elif case_type == "trust_chain_validate":
                _run_trust_chain(root, test_case, True)
            elif case_type == "trust_chain_reject":
                _run_trust_chain(root, test_case, False)
            elif case_type == "token_reject":
                _run_token_reject(root, test_case)
            elif case_type == "vouch_reject":
                _run_vouch_reject(root, test_case)
            elif case_type == "vouch_verify_reject":
                _run_vouch_verify_reject(root, test_case)
            elif skip_unknown_types:
                results.append(
                    {"name": test_case["name"], "type": case_type, "status": "skipped"}
                )
                continue
            else:
                raise ValueError(f"Unknown interoperability test type: {case_type}")
            results.append(
                {"name": test_case["name"], "type": case_type, "status": "passed"}
            )
        except Exception as exc:
            message = f"{test_case['name']}: {exc}"
            if not continue_on_failure:
                raise AssertionError(message) from exc
            results.append(
                {
                    "name": test_case["name"],
                    "type": case_type,
                    "status": "failed",
                    "error": message,
                }
            )

    return {
        "manifest": manifest,
        "results": results,
        "passed": sum(1 for result in results if result["status"] == "passed"),
        "failed": sum(1 for result in results if result["status"] == "failed"),
        "skipped": sum(1 for result in results if result["status"] == "skipped"),
    }
