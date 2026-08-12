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
    hash_jwt,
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
    attacker = Identity.create("attacker")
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
    intermediate_revoke_all = intermediate.revoke(
        intermediate_vouch, {"revokes": "all"}
    )
    leaf_revoke = leaf.revoke(leaf_attestation)
    forged_revoke = create_jwt(
        attacker.urn,
        attacker.keypair["publicKey"],
        attacker.keypair["privateKey"],
        {
            "kind": "vch:revoke",
            "jti": str(uuid.uuid4()),
            "sub": decode_jwt(root_vouch)["sub"],
            "revokes": decode_jwt(root_vouch)["jti"],
            "vch_iss": decode_jwt(root_vouch)["vch_iss"],
            "vch_sum": decode_jwt(root_vouch)["vch_sum"],
        },
    )
    intermediate_burn = create_burn_token(intermediate.urn, intermediate.keypair)
    root_burn = create_burn_token(root_identity.urn, root_identity.keypair)
    leaf_burn = create_burn_token(leaf.urn, leaf.keypair)

    broad_attestation = leaf.attest(
        {"purpose": broad_purpose, "exp": expiry, "jti": str(uuid.uuid4())}
    )
    attenuated_vouch = intermediate.vouch(
        broad_attestation, {"purpose": valid_purpose, "exp": expiry}
    )
    attenuated_root_vouch = root_identity.vouch(
        attenuated_vouch, {"purpose": broad_purpose, "exp": expiry}
    )
    any_attestation = leaf.attest({"exp": expiry, "jti": str(uuid.uuid4())})
    any_intermediate_vouch = intermediate.vouch(any_attestation, {"exp": expiry})
    any_root_vouch = root_identity.vouch(any_intermediate_vouch, {"exp": expiry})

    expired_attestation = leaf.attest(
        {"purpose": valid_purpose, "exp": now - 1, "jti": str(uuid.uuid4())}
    )
    future_attestation = leaf.attest(
        {
            "purpose": valid_purpose,
            "nbf": now + 3600,
            "exp": now + 7200,
            "jti": str(uuid.uuid4()),
        }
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
    wrong_subject_vouch = create_jwt(
        root_identity.urn,
        root_identity.keypair["publicKey"],
        root_identity.keypair["privateKey"],
        {
            "kind": "vch:vouch",
            "jti": str(uuid.uuid4()),
            "sub": str(uuid.uuid4()),
            "vch_iss": leaf_decoded["iss"],
            "vch_sum": hash_jwt(leaf_attestation),
            "purpose": valid_purpose,
            "exp": expiry,
        },
    )
    wrong_issuer_vouch = create_jwt(
        root_identity.urn,
        root_identity.keypair["publicKey"],
        root_identity.keypair["privateKey"],
        {
            "kind": "vch:vouch",
            "jti": str(uuid.uuid4()),
            "sub": leaf_decoded["jti"],
            "vch_iss": external.urn,
            "vch_sum": hash_jwt(leaf_attestation),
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
    malformed_protected_identity = json.loads(json.dumps(identities["protectedAscii"]))
    malformed_protected_identity["keypair"]["encryptedPrivateKey"] = "not base64!"
    ambiguous_private_key_identity = json.loads(json.dumps(identities["protectedAscii"]))
    ambiguous_private_key_identity["keypair"]["privateKey"] = leaf.keypair["privateKey"]
    identity_paths: dict[str, str] = {}
    for name, identity in identities.items():
        file_path = identities_dir / f"{name}.json"
        _write_json(file_path, identity)
        identity_paths[name] = file_path.relative_to(root).as_posix()
    for name, identity in {
        "malformedProtected": malformed_protected_identity,
        "ambiguousPrivateKey": ambiguous_private_key_identity,
    }.items():
        file_path = identities_dir / f"{name}.json"
        _write_json(file_path, identity)
        identity_paths[name] = file_path.relative_to(root).as_posix()

    token_values = {
        "leafAttestation": leaf_attestation,
        "intermediateVouch": intermediate_vouch,
        "rootVouch": root_vouch,
        "rootRevoke": root_revoke,
        "intermediateRevokeAll": intermediate_revoke_all,
        "leafRevoke": leaf_revoke,
        "forgedRevoke": forged_revoke,
        "intermediateBurn": intermediate_burn,
        "rootBurn": root_burn,
        "leafBurn": leaf_burn,
        "broadAttestation": broad_attestation,
        "attenuatedVouch": attenuated_vouch,
        "attenuatedRootVouch": attenuated_root_vouch,
        "anyAttestation": any_attestation,
        "anyIntermediateVouch": any_intermediate_vouch,
        "anyRootVouch": any_root_vouch,
        "expiredAttestation": expired_attestation,
        "futureAttestation": future_attestation,
        "tamperedVouch": tampered_vouch,
        "wrongSubjectVouch": wrong_subject_vouch,
        "wrongIssuerVouch": wrong_issuer_vouch,
        "badRevokeWithExp": bad_revoke_with_exp,
        "externalJwt": external_jwt,
        "tamperedSignature": "{}.{}.{}{}".format(
            *leaf_attestation.split(".")[:2],
            "B" if leaf_attestation.split(".")[2][0] == "A" else "A",
            leaf_attestation.split(".")[2][1:],
        ),
    }
    token_filenames = {
        "leafAttestation": "leaf-attestation.jwt",
        "intermediateVouch": "intermediate-vouch.jwt",
        "rootVouch": "root-vouch.jwt",
        "rootRevoke": "root-revoke.jwt",
        "intermediateRevokeAll": "intermediate-revoke-all.jwt",
        "leafRevoke": "leaf-revoke.jwt",
        "forgedRevoke": "forged-revoke.jwt",
        "intermediateBurn": "intermediate-burn.jwt",
        "rootBurn": "root-burn.jwt",
        "leafBurn": "leaf-burn.jwt",
        "broadAttestation": "broad-attestation.jwt",
        "attenuatedVouch": "attenuated-vouch.jwt",
        "attenuatedRootVouch": "attenuated-root-vouch.jwt",
        "anyAttestation": "any-attestation.jwt",
        "anyIntermediateVouch": "any-intermediate-vouch.jwt",
        "anyRootVouch": "any-root-vouch.jwt",
        "expiredAttestation": "expired-attestation.jwt",
        "futureAttestation": "future-attestation.jwt",
        "tamperedVouch": "tampered-vouch.jwt",
        "wrongSubjectVouch": "wrong-subject-vouch.jwt",
        "wrongIssuerVouch": "wrong-issuer-vouch.jwt",
        "badRevokeWithExp": "bad-revoke-with-exp.jwt",
        "externalJwt": "external-nonvouchsafe.jwt",
        "tamperedSignature": "tampered-signature.jwt",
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
        "validPermuted": _bundle(
            root, bundles_dir, "valid-permuted", [root_vouch, leaf_attestation, intermediate_vouch]
        ),
        "validWithoutSubject": _bundle(
            root, bundles_dir, "valid-without-subject", [intermediate_vouch, root_vouch]
        ),
        "revoked": _bundle(
            root,
            bundles_dir,
            "revoked",
            [leaf_attestation, intermediate_vouch, root_vouch, root_revoke],
        ),
        "revokeAll": _bundle(
            root, bundles_dir, "revoke-all", [leaf_attestation, intermediate_vouch, root_vouch, intermediate_revoke_all]
        ),
        "leafRevoked": _bundle(
            root, bundles_dir, "leaf-revoked", [leaf_attestation, intermediate_vouch, root_vouch, leaf_revoke]
        ),
        "forgedRevoke": _bundle(
            root, bundles_dir, "forged-revoke", [leaf_attestation, intermediate_vouch, root_vouch, forged_revoke]
        ),
        "burned": _bundle(
            root,
            bundles_dir,
            "burned",
            [leaf_attestation, intermediate_vouch, root_vouch, intermediate_burn],
        ),
        "rootBurned": _bundle(
            root, bundles_dir, "root-burned", [leaf_attestation, intermediate_vouch, root_vouch, root_burn]
        ),
        "leafBurned": _bundle(
            root, bundles_dir, "leaf-burned", [leaf_attestation, intermediate_vouch, root_vouch, leaf_burn]
        ),
        "tamperedVouchSum": _bundle(
            root, bundles_dir, "tampered-vouch-sum", [leaf_attestation, tampered_vouch]
        ),
        "purposeAny": _bundle(
            root, bundles_dir, "purpose-any", [any_attestation, any_intermediate_vouch, any_root_vouch]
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
            _case("identity_protected_wrong_passphrase_rejected", "identity_reject", {"identity": identity_paths["protectedAscii"]}, {"passphrase": "wrong-passphrase"}),
            _case("identity_protected_malformed_ciphertext_rejected", "identity_reject", {"identity": identity_paths["malformedProtected"]}, {"passphrase": protected_ascii_passphrase}),
            _case("identity_rejected_ambiguous_private_key_fields", "identity_reject", {"identity": identity_paths["ambiguousPrivateKey"]}),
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
            _case("trust_chain_valid_permuted_bundle", "trust_chain_validate", {"tokens_bundle": bundle_paths["validPermuted"], "subject_token": token_paths["leafAttestation"], "trusted_issuers": trusted_msg_path.relative_to(root).as_posix()}, {"required_purposes": [valid_purpose]}),
            _case("trust_chain_valid_bundle_without_subject", "trust_chain_validate", {"tokens_bundle": bundle_paths["validWithoutSubject"], "subject_token": token_paths["leafAttestation"], "trusted_issuers": trusted_msg_path.relative_to(root).as_posix()}, {"required_purposes": [valid_purpose]}),
            _case("trust_chain_rejected_revoke_all", "trust_chain_reject", {"tokens_bundle": bundle_paths["revokeAll"], "subject_token": token_paths["leafAttestation"], "trusted_issuers": trusted_msg_path.relative_to(root).as_posix()}, {"required_purposes": [valid_purpose]}),
            _case("trust_chain_rejected_leaf_revoked", "trust_chain_reject", {"tokens_bundle": bundle_paths["leafRevoked"], "subject_token": token_paths["leafAttestation"], "trusted_issuers": trusted_msg_path.relative_to(root).as_posix()}, {"required_purposes": [valid_purpose]}),
            _case("trust_chain_valid_forged_revoke_ignored", "trust_chain_validate", {"tokens_bundle": bundle_paths["forgedRevoke"], "subject_token": token_paths["leafAttestation"], "trusted_issuers": trusted_msg_path.relative_to(root).as_posix()}, {"required_purposes": [valid_purpose]}),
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
            _case("trust_chain_rejected_root_burned", "trust_chain_reject", {"tokens_bundle": bundle_paths["rootBurned"], "subject_token": token_paths["leafAttestation"], "trusted_issuers": trusted_msg_path.relative_to(root).as_posix()}, {"required_purposes": [valid_purpose]}),
            _case("trust_chain_rejected_leaf_burned", "trust_chain_reject", {"tokens_bundle": bundle_paths["leafBurned"], "subject_token": token_paths["leafAttestation"], "trusted_issuers": trusted_msg_path.relative_to(root).as_posix()}, {"required_purposes": [valid_purpose]}),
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
            _case("trust_chain_valid_omitted_purpose", "trust_chain_validate", {"tokens_bundle": bundle_paths["purposeAny"], "subject_token": token_paths["anyAttestation"], "trusted_issuers": trusted_msg_path.relative_to(root).as_posix()}, {"required_purposes": [valid_purpose]}),
            _case("token_rejected_expired", "token_reject", {"token": token_paths["expiredAttestation"]}),
            _case("token_rejected_not_yet_valid", "token_reject", {"token": token_paths["futureAttestation"]}),
            _case("vouch_rejected_wrong_subject_linkage", "vouch_verify_reject", {"token": token_paths["wrongSubjectVouch"], "subject_token": token_paths["leafAttestation"]}),
            _case("vouch_rejected_wrong_issuer_linkage", "vouch_verify_reject", {"token": token_paths["wrongIssuerVouch"], "subject_token": token_paths["leafAttestation"]}),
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
            _case("token_rejected_tampered_signature", "token_reject", {"token": token_paths["tamperedSignature"]}),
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
