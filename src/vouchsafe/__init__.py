from .exceptions import TrustChainValidationError
from .identity import Identity
from .identity_file import (
    VOUCHSAFE_IDENTITY_FILE_VERSION,
    load_identity,
    serialize_identity,
)
from .jwt import create_jwt, decode_jwt, get_app_claims, verify_jwt
from .legacy import verify_trust_chain
from .trustchain import decode_token, validate_trust_chain
from .urn import (
    create_vouchsafe_identity,
    create_vouchsafe_identity_from_keypair,
    verify_urn_matches_key,
)
from .version import VOUCHSAFE_SPEC_VERSION
from .vouch import (
    create_attestation,
    create_burn_token,
    create_revoke_token,
    create_vouch_token,
    hash_jwt,
    is_burn_token,
    is_revocation_token,
    revoke_vouch_token,
    validate_vouch_token,
    verify_vouch_token,
)

__all__ = [
    "VOUCHSAFE_IDENTITY_FILE_VERSION",
    "VOUCHSAFE_SPEC_VERSION",
    "Identity",
    "TrustChainValidationError",
    "create_attestation",
    "create_burn_token",
    "create_jwt",
    "create_revoke_token",
    "create_vouch_token",
    "create_vouchsafe_identity",
    "create_vouchsafe_identity_from_keypair",
    "decode_jwt",
    "decode_token",
    "get_app_claims",
    "hash_jwt",
    "is_burn_token",
    "is_revocation_token",
    "load_identity",
    "revoke_vouch_token",
    "serialize_identity",
    "validate_trust_chain",
    "validate_vouch_token",
    "verify_jwt",
    "verify_trust_chain",
    "verify_urn_matches_key",
    "verify_vouch_token",
]
