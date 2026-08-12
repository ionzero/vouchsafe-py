from __future__ import annotations

import argparse
import getpass
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from . import (
    Identity,
    create_vouchsafe_identity,
    create_vouchsafe_identity_from_keypair,
    load_identity,
    serialize_identity,
    validate_trust_chain,
    validate_vouch_token,
)
from .crypto import load_private_key, load_public_key


def _read_text(path: str) -> str:
    """Read a UTF-8 text file into memory."""
    return Path(path).read_text(encoding="utf-8")


def _write_text(
    target: str | None, data: str, *, permissions: int | None = None
) -> None:
    """Write UTF-8 text to stdout or a file, optionally with fixed permissions.

    Args:
        target: Output path, or `-`/None for stdout.
        data: Text payload to write.
        permissions: Optional file mode to apply when creating the file.
    """
    text = data if data.endswith("\n") else data + "\n"
    if not target or target == "-":
        sys.stdout.write(text)
        return
    if permissions is None:
        Path(target).write_text(text, encoding="utf-8")
        return
    # Identity files contain private key material, so callers can request a
    # restrictive mode before the file descriptor is exposed through Python IO.
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, permissions)
    try:
        os.fchmod(descriptor, permissions)
    except Exception:
        os.close(descriptor)
        raise
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        output.write(text)


def _read_json_object(path: str) -> dict:
    """Read a JSON file and require its root value to be an object.

    Args:
        path: Path to the JSON file.

    Returns:
        Parsed JSON object.

    Raises:
        ValueError: If the JSON root is not an object.
    """
    data = json.loads(_read_text(path))
    if not isinstance(data, dict):
        raise ValueError(f"JSON object required: {path}")
    return data


def _remove_trailing_line_ending(value: str) -> str:
    """Remove one conventional trailing line ending from a passphrase source."""
    if value.endswith("\r\n"):
        return value[:-2]
    if value.endswith("\n"):
        return value[:-1]
    return value


def _get_passphrase(passphrase_file: str | None, prompt: str) -> str:
    """Read a passphrase from a file, askpass program, or hidden terminal prompt."""
    if passphrase_file:
        return _remove_trailing_line_ending(_read_text(passphrase_file))
    askpass = os.environ.get("VOUCHSAFE_ASKPASS")
    if askpass:
        try:
            result = subprocess.run(
                [askpass, prompt], check=True, capture_output=True, text=True
            )
        except (OSError, subprocess.CalledProcessError) as exc:
            raise ValueError(
                "VOUCHSAFE_ASKPASS failed to provide a passphrase"
            ) from exc
        return _remove_trailing_line_ending(result.stdout)
    try:
        return getpass.getpass(prompt)
    except (EOFError, KeyboardInterrupt) as exc:
        raise ValueError(
            "A passphrase is required; use --passphrase-file or set VOUCHSAFE_ASKPASS"
        ) from exc


def _get_new_identity_passphrase(args: argparse.Namespace) -> str:
    """Get and confirm a new identity-file passphrase unless encryption is disabled."""
    if args.create_unencrypted_identity_file:
        if args.passphrase_file:
            raise ValueError(
                "--create-unencrypted-identity-file cannot be used with "
                "--passphrase-file"
            )
        return ""
    if args.passphrase_file:
        return _get_passphrase(args.passphrase_file, "")
    passphrase = _get_passphrase(
        None, "Enter passphrase for new identity (empty for no passphrase): "
    )
    confirmation = _get_passphrase(None, "Enter same passphrase again: ")
    if passphrase != confirmation:
        raise ValueError("Passphrases do not match")
    return passphrase


def _read_token_file(path: str) -> tuple[str | None, list[str]]:
    """Read a token file that may contain one or many token strings.

    Args:
        path: Path to the token file.

    Returns:
        Tuple of subject token and any additional supporting tokens.
    """
    lines = [line.strip() for line in _read_text(path).splitlines()]
    lines = [line for line in lines if line and not line.startswith("#")]
    # Single-line files may contain a space-delimited token bundle; multi-line
    # files are treated as one token per line.
    tokens = lines[0].split() if len(lines) == 1 else lines
    return (tokens[0] if tokens else None, tokens[1:] if len(tokens) > 1 else [])


def _collect_inline_claim(values: list[str] | None) -> dict:
    """Parse repeated CLI `key=value` claim arguments into a dictionary.

    Args:
        values: Raw `key=value` strings from the CLI.

    Returns:
        Parsed claims dictionary.

    Raises:
        ValueError: If an entry is not in `key=value` form.
    """
    claims: dict = {}
    for value in values or []:
        key, sep, raw = value.partition("=")
        if not sep or not key.strip():
            raise ValueError(f"Invalid claim: {value}. Expected key=value")
        try:
            claims[key.strip()] = json.loads(raw)
        except json.JSONDecodeError:
            claims[key.strip()] = raw
    return claims


def _read_pem_base64(path: str) -> str:
    """Read a PEM file and return only its base64 body."""
    return "".join(
        line.strip()
        for line in _read_text(path).splitlines()
        if line and not line.startswith("-----")
    )


def _to_public_pem(base64_key: str) -> str:
    """Convert a serialized public key into PEM text."""
    key = load_public_key(base64_key)
    return key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def _to_private_pem(base64_key: str) -> str:
    """Convert a serialized private key into PEM text."""
    key = load_private_key(base64_key)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def _normalize_purposes(value) -> list[str]:
    """Normalize trusted-purpose input into a list of strings."""
    if isinstance(value, list):
        return [str(item) for item in value if item]
    if isinstance(value, str):
        return [item for item in value.split() if item]
    return []


def _load_trusted(
    file_path: str | None, inline_pairs: list[str] | None
) -> dict[str, list[str]]:
    """Load trusted issuers from file and inline CLI arguments.

    Args:
        file_path: Optional path to a trust configuration file.
        inline_pairs: Optional repeated `issuer=purpose1,purpose2` values.

    Returns:
        Mapping of issuer URNs to allowed purposes.
    """
    trusted: dict[str, list[str]] = {}

    def add(urn: str, purposes: list[str]) -> None:
        if not urn or not purposes:
            return
        trusted.setdefault(urn, [])
        for purpose in purposes:
            if purpose not in trusted[urn]:
                trusted[urn].append(purpose)

    if file_path:
        text = _read_text(file_path).strip()
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            # JSON input is convenient for automation; plain text keeps the CLI
            # easy to use by hand.
            for urn, purposes in parsed.items():
                add(str(urn), _normalize_purposes(purposes))
        else:
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                add(parts[0], parts[1:])

    for pair in inline_pairs or []:
        urn, sep, purpose_csv = pair.rpartition("=")
        if not sep:
            continue
        add(
            urn.strip(),
            [item.strip() for item in purpose_csv.split(",") if item.strip()],
        )

    return trusted


def _get_by_path(obj, dotpath: str):
    """Read a nested field from a decoded payload using dot notation."""
    current = obj
    for segment in [part for part in str(dotpath).split(".") if part]:
        key = int(segment) if segment.isdigit() else segment
        if current is None:
            return None
        if isinstance(current, list):
            if not isinstance(key, int) or key >= len(current):
                return None
            current = current[key]
            continue
        if not isinstance(current, dict) or key not in current:
            return None
        current = current[key]
    return current


def _flatten(obj, prefix: str = "") -> dict[str, object]:
    """Flatten nested lists and dictionaries into dotted-key output."""
    out: dict[str, object] = {}

    def walk(value, current: str) -> None:
        if value is None or isinstance(value, (str, int, float, bool)):
            out[current or "value"] = value
            return
        if isinstance(value, list):
            for index, item in enumerate(value):
                walk(item, f"{current}.{index}" if current else str(index))
            return
        if isinstance(value, dict):
            if not value:
                out[current or "value"] = {}
                return
            for key, item in value.items():
                walk(item, f"{current}.{key}" if current else str(key))

    walk(obj, prefix)
    return out


def main_create_identity(argv: list[str] | None = None) -> int:
    """CLI entrypoint for identity creation.

    Args:
        argv: Optional argument vector without program name.

    Returns:
        Process exit code.

    Raises:
        ValueError: If the provided arguments are invalid.
    """
    parser = argparse.ArgumentParser(
        prog="create_vouchsafe_id.py",
        description="Create a new Vouchsafe identity with associated keypair.",
    )
    parser.add_argument(
        "-l", "--label", help="Identity label (required unless --existing is used)"
    )
    parser.add_argument(
        "-s",
        "--separate",
        action="store_true",
        help="Output URN and PEM files separately",
    )
    parser.add_argument(
        "-q", "--quiet", action="store_true", help="Suppress status output"
    )
    parser.add_argument("-e", "--existing", help="Load an existing identity JSON file")
    parser.add_argument("-o", "--output", help="Output filename or prefix")
    parser.add_argument(
        "--public", dest="public_file", help="Existing public key PEM file"
    )
    parser.add_argument(
        "--private", dest="private_file", help="Existing private key PEM file"
    )
    parser.add_argument(
        "--passphrase-file", help="Read the identity passphrase from a file"
    )
    parser.add_argument(
        "--create-unencrypted-identity-file",
        action="store_true",
        help="Create an unencrypted identity file (unsafe)",
    )
    args = parser.parse_args(argv)

    if args.label is None and not args.existing:
        raise ValueError("Identity label is required unless --existing is used")
    if args.label is not None and len(args.label) < 3:
        raise ValueError("Label must be at least 3 characters in length")
    label = str(args.label) if args.label is not None else ""

    passphrase: str | None = None
    encrypt = False
    if args.public_file and args.private_file:
        identity = create_vouchsafe_identity_from_keypair(
            label,
            {
                "publicKey": _read_pem_base64(args.public_file),
                "privateKey": _read_pem_base64(args.private_file),
            },
        )
        passphrase = _get_new_identity_passphrase(args)
        encrypt = bool(passphrase)
    elif args.existing:
        existing = _read_json_object(args.existing)
        source_is_encrypted = isinstance(
            existing.get("keypair", {}).get("encryptedPrivateKey"), str
        )
        if source_is_encrypted:
            passphrase = _get_passphrase(
                args.passphrase_file, "Enter passphrase for existing identity: "
            )
        elif args.passphrase_file:
            passphrase = _get_passphrase(args.passphrase_file, "")
        identity = load_identity(existing, passphrase=passphrase)
        encrypt = bool(passphrase) and not args.create_unencrypted_identity_file
    else:
        identity = create_vouchsafe_identity(label)
        passphrase = _get_new_identity_passphrase(args)
        encrypt = bool(passphrase)

    if args.separate and encrypt:
        raise ValueError(
            "--separate cannot be used for encrypted identity files; use "
            "--create-unencrypted-identity-file to opt in"
        )
    if not encrypt:
        print(
            "Warning: creating an unencrypted identity file exposes "
            "private-key material.",
            file=sys.stderr,
        )
    identity_file = serialize_identity(
        identity, passphrase=passphrase if encrypt else None
    )

    if not args.quiet:
        print(f"Created identity: {identity['urn']}", file=sys.stderr)

    if not args.separate:
        output = args.output or f"{args.label}.json"
        if args.existing and output == args.existing:
            raise ValueError("Stubbornly refusing to overwrite original identity file")
        _write_text(output, json.dumps(identity_file, indent=4), permissions=0o600)
        if output != "-" and not args.quiet:
            print(f"Saved to: {output}", file=sys.stderr)
        return 0

    prefix = args.output or args.label
    if prefix == "-":
        _write_text("-", identity_file["urn"])
        _write_text("-", _to_private_pem(identity_file["keypair"]["privateKey"]))
        _write_text("-", _to_public_pem(identity_file["keypair"]["publicKey"]))
        return 0
    urn_target = f"{prefix}.urn"
    public_target = f"{prefix}.public.pem"
    private_target = f"{prefix}.private.pem"
    _write_text(urn_target, identity_file["urn"])
    _write_text(public_target, _to_public_pem(identity_file["keypair"]["publicKey"]))
    _write_text(
        private_target,
        _to_private_pem(identity_file["keypair"]["privateKey"]),
        permissions=0o600,
    )
    if not args.quiet:
        print(
            f"Saved to: {urn_target}, {private_target} and {public_target}",
            file=sys.stderr,
        )
    return 0


def main_create_token(argv: list[str] | None = None) -> int:
    """CLI entrypoint for creating attestation, vouch, or revocation tokens.

    Args:
        argv: Optional argument vector without program name.

    Returns:
        Process exit code.

    Raises:
        ValueError: If the provided arguments are invalid.
    """
    parser = argparse.ArgumentParser(
        prog="create_vouchsafe_token.py",
        description="Create a Vouchsafe token from an identity file and claims.",
    )
    parser.add_argument(
        "-i", "--identity", required=True, help="Path to identity JSON file"
    )
    parser.add_argument(
        "--passphrase-file", help="Read the identity passphrase from a file"
    )
    parser.add_argument("-f", "--claims", help="Path to claims JSON file")
    parser.add_argument(
        "-c", "--claim", action="append", help="Additional claim key=value"
    )
    parser.add_argument(
        "-p", "--purpose", action="append", default=[], help="Purpose for the token"
    )
    parser.add_argument(
        "-e", "--expires", help="Expiration in seconds (default 86400, 0 = no exp)"
    )
    parser.add_argument(
        "-o", "--output", help="Write token to this file instead of stdout"
    )
    parser.add_argument(
        "-q", "--quiet", action="store_true", help="Suppress warnings and status output"
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true", help="Give extra status output"
    )
    parser.add_argument("-t", "--token-file", help="Subject token file")
    parser.add_argument("-T", "--token", help="Subject token string")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--attest", action="store_true", help="Create an attestation token"
    )
    mode.add_argument("--vouch", action="store_true", help="Create a vouch token")
    mode.add_argument("--revoke", action="store_true", help="Create a revoke token")
    args = parser.parse_args(argv)

    action = "vouch" if args.vouch else "revoke" if args.revoke else "attest"
    identity_data = _read_json_object(args.identity)
    passphrase = None
    if isinstance(identity_data.get("keypair", {}).get("encryptedPrivateKey"), str):
        passphrase = _get_passphrase(
            args.passphrase_file, "Enter passphrase for identity: "
        )
    identity = Identity.from_data(identity_data, passphrase=passphrase)
    claims = _read_json_object(args.claims) if args.claims else {}
    claims.update(_collect_inline_claim(args.claim))

    if action in {"attest", "vouch"}:
        if args.purpose:
            claims["purpose"] = (
                args.purpose[0] if len(args.purpose) == 1 else args.purpose
            )
        elif not args.quiet:
            print(
                "Warning: no purpose defined, which means all permissions granted",
                file=sys.stderr,
            )

    now = time.time()
    # The CLI fills in common JWT timing defaults so callers do not need to
    # manage them for the standard attest/vouch workflows.
    claims.setdefault("iat", int(now))
    expires = 86400 if args.expires is None else int(args.expires)
    if expires < 0:
        raise ValueError(
            f"Invalid expires value: {args.expires}. Use seconds (0 = no exp)."
        )
    if action != "revoke" and expires > 0:
        claims["exp"] = claims.get("iat", int(now)) + expires

    if action == "attest":
        token = identity.attest(claims)
    else:
        subject = args.token or (
            _read_text(args.token_file).strip() if args.token_file else None
        )
        if not subject:
            raise ValueError("Subject token required: use -t <file> or -T <token>")
        token = (
            identity.vouch(subject, claims)
            if action == "vouch"
            else identity.revoke(subject, claims)
        )

    _write_text(args.output, token, permissions=0o600)
    if args.output and args.output != "-" and args.verbose and not args.quiet:
        print(f"Saved token to: {args.output}", file=sys.stderr)
    return 0


def main_verify_token(argv: list[str] | None = None) -> int:
    """CLI entrypoint for token verification.

    Args:
        argv: Optional argument vector without program name.

    Returns:
        Process exit code.

    Raises:
        ValueError: If the provided arguments are invalid.
    """
    parser = argparse.ArgumentParser(
        prog="verify_vouchsafe_token.py", description="Verify a Vouchsafe token."
    )
    parser.add_argument(
        "-q", "--quiet", action="store_true", help="Suppress warnings and status output"
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true", help="Give extra status output"
    )
    parser.add_argument(
        "-t",
        "--token-file",
        action="append",
        default=[],
        help="File containing one or more tokens",
    )
    parser.add_argument(
        "-T", "--token", action="append", default=[], help="Token string"
    )
    parser.add_argument(
        "-O", "--output", choices=["json", "unix"], help="Output format"
    )
    parser.add_argument(
        "-f", "--field", action="append", default=[], help="Output only this field"
    )
    parser.add_argument(
        "-E", "--extended", action="store_true", help="Extended verification"
    )
    parser.add_argument("-P", "--prefix", default="vs_", help="Prefix for unix output")
    parser.add_argument("--trusted", help="Trusted issuers/purposes file")
    parser.add_argument(
        "--trusted-issuer",
        action="append",
        default=[],
        help="Inline trusted issuer=purpose[,purpose2...]",
    )
    parser.add_argument(
        "-p", "--purpose", action="append", default=[], help="Purpose to evaluate"
    )
    args = parser.parse_args(argv)

    all_tokens: list[str] = []
    for path in args.token_file:
        subject, extras = _read_token_file(path)
        if subject:
            all_tokens.append(subject)
        all_tokens.extend(extras)
    all_tokens.extend(token.strip() for token in args.token if token and token.strip())
    if not all_tokens:
        raise ValueError("No tokens provided. Use -t <file> and/or -T <tokenstring>.")

    subject = all_tokens[0]
    extras = list(dict.fromkeys(all_tokens[1:]))

    if args.extended:
        if not args.purpose:
            raise ValueError(
                "Extended verification (-E) requires at least one -p <purpose>."
            )
        # Extended mode upgrades simple signature validation into trust-chain
        # evaluation using the remaining tokens as supporting evidence.
        trusted = _load_trusted(args.trusted, args.trusted_issuer)
        result = validate_trust_chain(
            list(dict.fromkeys([subject, *extras])), subject, trusted, args.purpose
        )
        valid = bool(result.get("valid"))
        payload = (result.get("subjectToken") or {}).get("decoded")
    else:
        payload = validate_vouch_token(subject)
        valid = bool(payload)

    if not valid:
        if args.verbose and not args.quiet:
            print("Token is invalid", file=sys.stderr)
        return 1

    if args.field:
        for field in args.field:
            value = _get_by_path(payload, field)
            if value is None:
                sys.stdout.write("\n")
            elif isinstance(value, (dict, list)):
                sys.stdout.write(json.dumps(value) + "\n")
            else:
                sys.stdout.write(f"{value}\n")
        return 0

    if args.output == "json":
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    elif args.output == "unix":
        # Flatten nested JSON so shell scripts can consume verification output as
        # environment-style key/value pairs.
        for key, value in _flatten(payload).items():
            rendered = (
                json.dumps(value) if isinstance(value, (dict, list)) else str(value)
            )
            sys.stdout.write(f"{args.prefix}{key.replace('.', '_')}={rendered}\n")
    elif args.verbose and not args.quiet:
        print("Token is valid", file=sys.stderr)
    return 0


def _run(main, argv: list[str] | None = None) -> int:
    """Run a CLI main function and convert exceptions into exit codes."""
    try:
        return main(argv)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


def create_identity_entrypoint() -> None:
    """Console-script entrypoint for identity creation."""
    raise SystemExit(_run(main_create_identity))


def create_token_entrypoint() -> None:
    """Console-script entrypoint for token creation."""
    raise SystemExit(_run(main_create_token))


def verify_token_entrypoint() -> None:
    """Console-script entrypoint for token verification."""
    raise SystemExit(_run(main_verify_token))
