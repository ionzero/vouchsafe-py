from __future__ import annotations

import json
import secrets
import tempfile
import time
import uuid
from pathlib import Path

from vouchsafe import (
    VOUCHSAFE_SPEC_VERSION,
    Identity,
    create_burn_token,
    create_jwt,
    decode_jwt,
)

INTEROP_SCHEMA_VERSION = 1


def _write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")


def _write_text(path: Path, value: str) -> None:
    path.write_text(value, encoding="utf-8")


def _bundle(root: Path, bundles_dir: Path, name: str, tokens: list[str]) -> str:
    bundle_path = bundles_dir / f"{name}.tokens"
    _write_text(bundle_path, "\n".join(tokens) + "\n")
    return bundle_path.relative_to(root).as_posix()


def _case(
    name: str, case_type: str, assets: dict[str, str], expected: dict | None = None
) -> dict:
    return {
        "name": name,
        "type": case_type,
        "assets": assets,
        "expected": expected or {},
    }


def create_interop_asset_directory(output_dir: str | Path | None = None) -> Path:
    if output_dir:
        root = Path(output_dir).resolve()
        root.mkdir(parents=True, exist_ok=True)
        return root
    return Path(tempfile.mkdtemp(prefix="vouchsafe-py-interop-")).resolve()


def write_interop_corpus(
    output_dir: str | Path | None = None, producer: str = "py"
) -> dict:
    root = create_interop_asset_directory(output_dir)
    identities_dir = root / "identities"
    tokens_dir = root / "tokens"
    bundles_dir = root / "bundles"
    trusted_dir = root / "trusted"

    for directory in (identities_dir, tokens_dir, bundles_dir, trusted_dir):
        directory.mkdir(parents=True, exist_ok=True)

    now = int(time.time())
    expiry = now + 300

    leaf = Identity.create("leaf")
    intermediate = Identity.create("intermediate")
    root_identity = Identity.create("root")
    external = Identity.create("external")
    protected_ascii = Identity.create("protected-ascii")
    protected_utf8 = Identity.create("protected-utf8")
    protected_ascii_passphrase = "".join(
        secrets.choice(
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+"
        )
        for _ in range(32)
    )
    protected_utf8_passphrase = "vouchsafe-{}-{}".format(
        "".join(secrets.choice("aeiou") for _ in range(8)),
        "".join(
            secrets.choice(["é", "ø", "漢", "字", "🔐", "🗝️", "कुंजी"])
            for _ in range(8)
        ),
    )

    valid_purpose = "msg-signing"
    broad_purpose = "file-storage msg-signing"

    leaf_attestation = leaf.attest({"purpose": valid_purpose, "exp": expiry})
    intermediate_vouch = intermediate.vouch(
        leaf_attestation, {"purpose": valid_purpose, "exp": expiry}
    )
    root_vouch = root_identity.vouch(
        intermediate_vouch, {"purpose": valid_purpose, "exp": expiry}
    )
    root_revoke = root_identity.revoke(root_vouch)
    intermediate_burn = create_burn_token(intermediate.urn, intermediate.keypair)

    broad_attestation = leaf.attest(
        {"purpose": broad_purpose, "exp": expiry, "jti": str(uuid.uuid4())}
    )
    attenuated_vouch = intermediate.vouch(
        broad_attestation, {"purpose": valid_purpose, "exp": expiry}
    )
    attenuated_root_vouch = root_identity.vouch(
        attenuated_vouch, {"purpose": broad_purpose, "exp": expiry}
    )

    leaf_decoded = decode_jwt(leaf_attestation)
    tampered_vouch = create_jwt(
        root_identity.urn,
        root_identity.keypair["publicKey"],
        root_identity.keypair["privateKey"],
        {
            "kind": "vch:vouch",
            "jti": str(uuid.uuid4()),
            "sub": leaf_decoded["jti"],
            "vch_iss": leaf_decoded["iss"],
            "vch_sum": "0" * 64,
            "purpose": valid_purpose,
            "exp": expiry,
        },
    )

    bad_revoke_with_exp = create_jwt(
        root_identity.urn,
        root_identity.keypair["publicKey"],
        root_identity.keypair["privateKey"],
        {
            "kind": "vch:revoke",
            "jti": str(uuid.uuid4()),
            "sub": leaf_decoded["jti"],
            "revokes": leaf_decoded["jti"],
            "vch_iss": leaf_decoded["iss"],
            "vch_sum": "0" * 64,
            "exp": expiry,
        },
    )

    external_jwt = create_jwt(
        external.urn,
        external.keypair["publicKey"],
        external.keypair["privateKey"],
        {
            "sub": "external-subject",
            "jti": str(uuid.uuid4()),
            "exp": expiry,
        },
    )

    identities = {
        "leaf": leaf.to_dict(),
        "intermediate": intermediate.to_dict(),
        "root": root_identity.to_dict(),
        "external": external.to_dict(),
        "protectedAscii": protected_ascii.to_identity_file(
            passphrase=protected_ascii_passphrase
        ),
        "protectedUtf8": protected_utf8.to_identity_file(
            passphrase=protected_utf8_passphrase
        ),
    }
    identity_paths: dict[str, str] = {}
    for name, identity in identities.items():
        file_path = identities_dir / f"{name}.json"
        _write_json(file_path, identity)
        identity_paths[name] = file_path.relative_to(root).as_posix()

    token_values = {
        "leafAttestation": leaf_attestation,
        "intermediateVouch": intermediate_vouch,
        "rootVouch": root_vouch,
        "rootRevoke": root_revoke,
        "intermediateBurn": intermediate_burn,
        "broadAttestation": broad_attestation,
        "attenuatedVouch": attenuated_vouch,
        "attenuatedRootVouch": attenuated_root_vouch,
        "tamperedVouch": tampered_vouch,
        "badRevokeWithExp": bad_revoke_with_exp,
        "externalJwt": external_jwt,
    }
    token_filenames = {
        "leafAttestation": "leaf-attestation.jwt",
        "intermediateVouch": "intermediate-vouch.jwt",
        "rootVouch": "root-vouch.jwt",
        "rootRevoke": "root-revoke.jwt",
        "intermediateBurn": "intermediate-burn.jwt",
        "broadAttestation": "broad-attestation.jwt",
        "attenuatedVouch": "attenuated-vouch.jwt",
        "attenuatedRootVouch": "attenuated-root-vouch.jwt",
        "tamperedVouch": "tampered-vouch.jwt",
        "badRevokeWithExp": "bad-revoke-with-exp.jwt",
        "externalJwt": "external-nonvouchsafe.jwt",
    }

    token_paths: dict[str, str] = {}
    for name, filename in token_filenames.items():
        file_path = tokens_dir / filename
        _write_text(file_path, token_values[name] + "\n")
        token_paths[name] = file_path.relative_to(root).as_posix()

    trusted_msg_path = trusted_dir / "msg-signing.json"
    trusted_broad_path = trusted_dir / "msg-and-storage.json"
    _write_json(trusted_msg_path, {root_identity.urn: [valid_purpose]})
    _write_json(
        trusted_broad_path, {root_identity.urn: ["msg-signing", "file-storage"]}
    )

    bundle_paths = {
        "valid": _bundle(
            root,
            bundles_dir,
            "valid",
            [leaf_attestation, intermediate_vouch, root_vouch],
        ),
        "revoked": _bundle(
            root,
            bundles_dir,
            "revoked",
            [leaf_attestation, intermediate_vouch, root_vouch, root_revoke],
        ),
        "burned": _bundle(
            root,
            bundles_dir,
            "burned",
            [leaf_attestation, intermediate_vouch, root_vouch, intermediate_burn],
        ),
        "tamperedVouchSum": _bundle(
            root, bundles_dir, "tampered-vouch-sum", [leaf_attestation, tampered_vouch]
        ),
        "purposeAttenuated": _bundle(
            root,
            bundles_dir,
            "purpose-attenuated",
            [broad_attestation, attenuated_vouch, attenuated_root_vouch],
        ),
    }

    manifest = {
        "schema_version": INTEROP_SCHEMA_VERSION,
        "producer": producer,
        "spec_version": VOUCHSAFE_SPEC_VERSION,
        "generated_at": now,
        "expires_at": expiry,
        "test_cases": [
            _case(
                "identity_leaf_roundtrip",
                "identity_roundtrip",
                {
                    "identity": identity_paths["leaf"],
                },
            ),
            _case(
                "identity_protected_ascii_roundtrip",
                "identity_encrypted_roundtrip",
                {
                    "identity": identity_paths["protectedAscii"],
                },
                {
                    "passphrase": protected_ascii_passphrase,
                },
            ),
            _case(
                "identity_protected_utf8_roundtrip",
                "identity_encrypted_roundtrip",
                {
                    "identity": identity_paths["protectedUtf8"],
                },
                {
                    "passphrase": protected_utf8_passphrase,
                },
            ),
            _case(
                "attestation_leaf_valid",
                "token_validate",
                {
                    "token": token_paths["leafAttestation"],
                },
                {
                    "kind": "vch:attest",
                },
            ),
            _case(
                "vouch_intermediate_over_leaf_valid",
                "vouch_validate",
                {
                    "token": token_paths["intermediateVouch"],
                    "subject_token": token_paths["leafAttestation"],
                },
                {
                    "kind": "vch:vouch",
                },
            ),
            _case(
                "vouch_root_over_intermediate_valid",
                "vouch_validate",
                {
                    "token": token_paths["rootVouch"],
                    "subject_token": token_paths["intermediateVouch"],
                },
                {
                    "kind": "vch:vouch",
                },
            ),
            _case(
                "trust_chain_valid_msg_signing",
                "trust_chain_validate",
                {
                    "tokens_bundle": bundle_paths["valid"],
                    "subject_token": token_paths["leafAttestation"],
                    "trusted_issuers": trusted_msg_path.relative_to(root).as_posix(),
                },
                {
                    "required_purposes": [valid_purpose],
                },
            ),
            _case(
                "trust_chain_rejected_revoked",
                "trust_chain_reject",
                {
                    "tokens_bundle": bundle_paths["revoked"],
                    "subject_token": token_paths["leafAttestation"],
                    "trusted_issuers": trusted_msg_path.relative_to(root).as_posix(),
                },
                {
                    "required_purposes": [valid_purpose],
                },
            ),
            _case(
                "trust_chain_rejected_burned",
                "trust_chain_reject",
                {
                    "tokens_bundle": bundle_paths["burned"],
                    "subject_token": token_paths["leafAttestation"],
                    "trusted_issuers": trusted_msg_path.relative_to(root).as_posix(),
                },
                {
                    "required_purposes": [valid_purpose],
                },
            ),
            _case(
                "trust_chain_rejected_tampered_vch_sum",
                "trust_chain_reject",
                {
                    "tokens_bundle": bundle_paths["tamperedVouchSum"],
                    "subject_token": token_paths["leafAttestation"],
                    "trusted_issuers": trusted_msg_path.relative_to(root).as_posix(),
                },
                {
                    "required_purposes": [valid_purpose],
                },
            ),
            _case(
                "trust_chain_valid_purpose_attenuated",
                "trust_chain_validate",
                {
                    "tokens_bundle": bundle_paths["purposeAttenuated"],
                    "subject_token": token_paths["broadAttestation"],
                    "trusted_issuers": trusted_broad_path.relative_to(root).as_posix(),
                },
                {
                    "required_purposes": [valid_purpose],
                },
            ),
            _case(
                "trust_chain_rejected_purpose_expansion",
                "trust_chain_reject",
                {
                    "tokens_bundle": bundle_paths["purposeAttenuated"],
                    "subject_token": token_paths["broadAttestation"],
                    "trusted_issuers": trusted_broad_path.relative_to(root).as_posix(),
                },
                {
                    "required_purposes": ["msg-signing", "file-storage"],
                },
            ),
            _case(
                "token_rejected_revoke_with_exp",
                "token_reject",
                {
                    "token": token_paths["badRevokeWithExp"],
                },
            ),
            _case(
                "token_rejected_external_non_vouchsafe",
                "token_reject",
                {
                    "token": token_paths["externalJwt"],
                },
            ),
            _case(
                "vouch_rejected_external_non_vouchsafe_subject",
                "vouch_reject",
                {
                    "issuer_identity": identity_paths["root"],
                    "subject_token": token_paths["externalJwt"],
                },
                {
                    "purpose": valid_purpose,
                },
            ),
        ],
    }

    _write_json(root / "manifest.json", manifest)
    return {"output_dir": str(root), "manifest": manifest}
