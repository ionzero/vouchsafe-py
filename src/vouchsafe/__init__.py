from .identity import Identity
from .exceptions import TrustChainValidationError
from .jwt import create_jwt, decode_jwt, get_app_claims, verify_jwt
from .legacy import verify_trust_chain
from .trustchain import decode_token, validate_trust_chain
from .urn import create_vouchsafe_identity, create_vouchsafe_identity_from_keypair, verify_urn_matches_key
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
    "VOUCHSAFE_SPEC_VERSION",
    "Identity",
    "TrustChainValidationError",
    "create_vouchsafe_identity",
    "create_vouchsafe_identity_from_keypair",
    "verify_urn_matches_key",
    "create_jwt",
    "verify_jwt",
    "decode_jwt",
    "get_app_claims",
    "create_attestation",
    "create_vouch_token",
    "revoke_vouch_token",
    "create_revoke_token",
    "create_burn_token",
    "validate_vouch_token",
    "verify_vouch_token",
    "hash_jwt",
    "is_burn_token",
    "is_revocation_token",
    "decode_token",
    "validate_trust_chain",
    "verify_trust_chain",
]
