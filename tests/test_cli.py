import json
import os
import stat

import pytest

from vouchsafe import Identity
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
