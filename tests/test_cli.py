import json
import os
import stat

import pytest

from vouchsafe import Identity, decode_jwt
from vouchsafe.cli import (
    _load_trusted,
    main_create_identity,
    main_create_token,
    main_verify_token,
)


def test_create_identity_cli_outputs_json(tmp_path, capsys):
    output = tmp_path / "alice.json"

    assert (
        main_create_identity(
            [
                "-l",
                "alice",
                "-o",
                str(output),
                "--create-unencrypted-identity-file",
                "-q",
            ]
        )
        == 0
    )

    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["urn"].startswith("urn:vouchsafe:alice.")
    assert "keypair" in data
    assert "Warning: creating an unencrypted" in capsys.readouterr().err
    assert stat.S_IMODE(output.stat().st_mode) == 0o600


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permissions required")
def test_create_identity_cli_protects_private_pem(tmp_path):
    output_prefix = tmp_path / "alice"

    assert (
        main_create_identity(
            [
                "-l",
                "alice",
                "-o",
                str(output_prefix),
                "--separate",
                "--create-unencrypted-identity-file",
                "-q",
            ]
        )
        == 0
    )

    assert stat.S_IMODE((tmp_path / "alice.private.pem").stat().st_mode) == 0o600


def test_create_and_verify_token_cli_round_trip(tmp_path, capsys):
    identity_path = tmp_path / "issuer.json"
    token_path = tmp_path / "token.jwt"

    assert (
        main_create_identity(
            [
                "-l",
                "issuer",
                "-o",
                str(identity_path),
                "--create-unencrypted-identity-file",
                "-q",
            ]
        )
        == 0
    )
    assert (
        main_create_token(
            [
                "-i",
                str(identity_path),
                "--attest",
                "-p",
                "msg-signing",
                "-c",
                'email="u@example.com"',
                "-o",
                str(token_path),
                "-q",
            ]
        )
        == 0
    )
    assert (
        main_verify_token(
            ["-T", token_path.read_text(encoding="utf-8").strip(), "-O", "json", "-q"]
        )
        == 0
    )

    out = json.loads(capsys.readouterr().out)
    assert out["kind"] == "vch:attest"
    assert out["purpose"] == "msg-signing"
    assert out["email"] == "u@example.com"


def test_cli_creates_and_uses_encrypted_identity_file(tmp_path, capsys):
    identity_path = tmp_path / "issuer.json"
    passphrase_path = tmp_path / "passphrase"
    token_path = tmp_path / "token.jwt"
    passphrase_path.write_text("correct horse battery staple\n", encoding="utf-8")

    assert (
        main_create_identity(
            [
                "-l",
                "issuer",
                "-o",
                str(identity_path),
                "--passphrase-file",
                str(passphrase_path),
                "-q",
            ]
        )
        == 0
    )
    identity_data = json.loads(identity_path.read_text(encoding="utf-8"))
    assert "encryptedPrivateKey" in identity_data["keypair"]
    assert "privateKey" not in identity_data["keypair"]

    assert (
        main_create_token(
            [
                "-i",
                str(identity_path),
                "--passphrase-file",
                str(passphrase_path),
                "-p",
                "msg-signing",
                "-o",
                str(token_path),
                "-q",
            ]
        )
        == 0
    )
    assert (
        main_verify_token(["-T", token_path.read_text(encoding="utf-8").strip(), "-q"])
        == 0
    )
    capsys.readouterr()


def test_load_trusted_accepts_colons_in_inline_purpose():
    identity = Identity.create("issuer")

    trusted = _load_trusted(None, [f"{identity.urn}=webhook:order_placed"])

    assert trusted == {identity.urn: ["webhook:order_placed"]}


def test_create_token_cli_protects_token_output_and_revoke_has_no_exp(tmp_path):
    identity_path = tmp_path / "issuer.json"
    vouch_path = tmp_path / "vouch.jwt"
    revoke_path = tmp_path / "revoke.jwt"
    issuer = Identity.create("issuer")
    subject = Identity.create("subject").attest({"purpose": "msg-signing"})
    vouch_path.write_text(
        issuer.vouch(subject, {"purpose": "msg-signing"}), encoding="utf-8"
    )
    identity_path.write_text(json.dumps(issuer.to_dict()), encoding="utf-8")

    assert (
        main_create_token(
            [
                "-i",
                str(identity_path),
                "--revoke",
                "-t",
                str(vouch_path),
                "-o",
                str(revoke_path),
                "-q",
            ]
        )
        == 0
    )
    assert "exp" not in decode_jwt(revoke_path.read_text().strip())
    assert stat.S_IMODE(revoke_path.stat().st_mode) == 0o600


def test_existing_identity_is_encrypted_when_a_passphrase_is_supplied(tmp_path):
    source_path = tmp_path / "source.json"
    output_path = tmp_path / "output.json"
    passphrase_path = tmp_path / "passphrase"
    passphrase_path.write_text("correct horse battery staple\n", encoding="utf-8")
    assert (
        main_create_identity(
            [
                "-l",
                "source",
                "-o",
                str(source_path),
                "--create-unencrypted-identity-file",
                "-q",
            ]
        )
        == 0
    )

    assert (
        main_create_identity(
            [
                "-e",
                str(source_path),
                "-o",
                str(output_path),
                "--passphrase-file",
                str(passphrase_path),
                "-q",
            ]
        )
        == 0
    )
    output = json.loads(output_path.read_text(encoding="utf-8"))
    assert "encryptedPrivateKey" in output["keypair"]
    assert "privateKey" not in output["keypair"]


def test_verify_cli_prints_requested_nested_and_missing_fields(capsys):
    identity = Identity.create("field-output")
    token = identity.attest({"metadata": {"region": "eu"}})
    assert (
        main_verify_token(["-T", token, "-f", "metadata.region", "-f", "missing"]) == 0
    )
    assert capsys.readouterr().out == "eu\n\n"
