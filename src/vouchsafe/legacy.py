from __future__ import annotations

from .trustchain import validate_trust_chain


def verify_trust_chain(subject_token: str, trusted_issuers: dict, options: dict | None = None) -> dict:
    """Backward-compatible wrapper around the newer trust-chain validator.

    Args:
        subject_token: Token to evaluate.
        trusted_issuers: Trusted roots mapped to allowed purposes.
        options: Legacy evaluation options and supporting tokens.

    Returns:
        Result in the older response shape expected by legacy callers.
    """
    options = dict(options or {})
    # Preserve the older return shape while delegating all actual trust-chain
    # logic to the newer validator.
    tokens = [subject_token, *list(options.get("tokens") or [])]
    eval_options = {}
    if isinstance(options.get("max_depth"), int):
        eval_options["max_depth"] = options["max_depth"]
    if options.get("find_all") is True:
        eval_options["return_all_valid_chains"] = True
    result = validate_trust_chain(tokens, subject_token, trusted_issuers, options.get("purposes"), eval_options)
    if not result.get("valid"):
        return {"valid": False, "leaf": None, "trustRoot": None, "chain": [], "purposes": []}
    first = result["chains"][0]
    leaf = result.get("subjectToken")
    return {
        "valid": True,
        "leaf": {"token": leaf["token"], "payload": leaf["decoded"]} if leaf else None,
        "trustRoot": first["chain"][-1] if first["chain"] else None,
        "chain": first["chain"],
        "purposes": first["purposes"],
    }
