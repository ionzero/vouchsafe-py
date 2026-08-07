from __future__ import annotations

from collections import deque

from jwt.exceptions import PyJWTError

from .exceptions import TrustChainValidationError
from .vouch import hash_jwt, is_burn_token, is_revocation_token, validate_vouch_token


def _token_id(issuer: str, jti: str) -> str:
    """Build the unique graph key for a token from issuer and JTI."""
    if not isinstance(issuer, str) or len(issuer) < 70:
        raise ValueError("invalid issuer")
    if not isinstance(jti, str) or len(jti) != 36:
        raise ValueError("invalid jti")
    return f"{issuer}/{jti}"


def decode_token(raw_token: str) -> dict:
    """Decode and hash a token for trust-chain processing.

    Args:
        raw_token: Raw JWT string.

    Returns:
        Dictionary containing the token string, decoded payload, and hash.
    """
    return {"token": raw_token, "decoded": validate_vouch_token(raw_token), "hash": hash_jwt(raw_token)}


def _validation_error(token: str, error: Exception) -> dict[str, str]:
    """Render a token validation failure into the public error format."""
    return {"token": token, "error": str(error), "type": type(error).__name__}


def _prepare_tclean(raw_tokens: list[str], *, strict: bool) -> tuple[dict, list[dict[str, str]]]:
    """Normalize a token bundle into lookup tables used during evaluation.

    Args:
        raw_tokens: Raw token strings that may include duplicates or invalid data.
        strict: When True, stop on the first ancillary token validation error.

    Returns:
        A token graph plus any non-fatal validation errors.

    Raises:
        TrustChainValidationError: If strict validation fails or token identity
            conflicts are detected.
    """
    validated = []
    seen_hashes = {}
    burned = set()
    validation_errors = []

    for raw in raw_tokens:
        try:
            current = decode_token(raw)
        except (TypeError, ValueError, PyJWTError) as error:
            if strict:
                raise TrustChainValidationError(raw, error) from error
            validation_errors.append(_validation_error(raw, error))
            continue
        tid = _token_id(current["decoded"]["iss"], current["decoded"]["jti"])
        previous_hash = seen_hashes.get(tid)
        if previous_hash == current["hash"]:
            # Exact duplicates are harmless in token bundles and show up often
            # when callers concatenate files or CLI arguments.
            continue
        if previous_hash is not None:
            error = ValueError("Multiple tokens share the same issuer and jti")
            raise TrustChainValidationError(raw, error) from error
        seen_hashes[tid] = current["hash"]
        validated.append(current)
        if is_burn_token(current["decoded"]):
            burned.add(current["decoded"]["iss"])

    graph = {"by_iss_jti": {}, "by_subject": {}, "burned_identities": burned}
    revocations = []

    for token in validated:
        decoded = token["decoded"]
        burn = is_burn_token(decoded)
        if decoded["iss"] in burned and not burn:
            # Once an identity is burned, ignore every non-burn token it issued.
            continue
        if is_revocation_token(decoded):
            revocations.append(token)
            continue
        graph["by_iss_jti"][_token_id(decoded["iss"], decoded["jti"])] = token
        subject_iss = decoded.get("vch_iss") or decoded["iss"]
        subject_id = _token_id(subject_iss, decoded["sub"])
        if not burn and decoded["sub"] != decoded["jti"]:
            graph["by_subject"].setdefault(subject_id, []).append(token)

    for revoke in revocations:
        r = revoke["decoded"]
        # Revocations are applied after the first graph pass so they can remove
        # previously indexed attestations and vouches by subject linkage.
        target_id = _token_id(r["vch_iss"], r["sub"])
        candidates = list(graph["by_subject"].get(target_id, []))
        attest = graph["by_iss_jti"].get(target_id)
        if attest:
            candidates.append(attest)
        if not candidates:
            continue
        remaining = []
        for tok in candidates:
            c = tok["decoded"]
            if is_burn_token(c) or is_revocation_token(c):
                continue
            cid = _token_id(c["iss"], c["jti"])
            revoked = False
            if r["revokes"] == "all":
                revoked = c["iss"] == r["iss"] and c["sub"] == r["sub"] and c["kind"] == "vch:vouch" and r["vch_iss"] == c.get("vch_iss") and r["vch_sum"] == c.get("vch_sum")
            elif c["jti"] == r["revokes"] and c["iss"] == r["iss"] and c["sub"] == r["sub"]:
                revoked = (c["kind"] == "vch:vouch" and r["vch_iss"] == c.get("vch_iss") and r["vch_sum"] == c.get("vch_sum")) or (c["kind"] == "vch:attest" and r["vch_iss"] == c["iss"] and r["vch_sum"] == tok["hash"])
            if revoked:
                graph["by_iss_jti"].pop(cid, None)
            else:
                remaining.append(tok)
        graph["by_subject"][target_id] = remaining

    return graph, validation_errors


def _purpose_model(decoded: dict) -> dict:
    """Convert a decoded purpose claim into the internal evaluation model."""
    if "purpose" not in decoded:
        return {"mode": "any", "set": None}
    raw = decoded["purpose"]
    if isinstance(raw, str) and raw.strip() == "":
        return {"mode": "empty", "set": set()}
    return {"mode": "set", "set": set(raw.strip().split())}


def _attenuate(child: dict, parent: dict) -> dict:
    """Intersect child and parent purpose permissions for delegation."""
    # Purposes can only stay the same or narrow as trust moves up the chain.
    if parent["mode"] == "any":
        return {"mode": child["mode"], "set": None if child["set"] is None else set(child["set"])}
    if parent["mode"] == "empty":
        return {"mode": "empty", "set": set()}
    if child["mode"] == "any":
        return {"mode": "set", "set": set(parent["set"])}
    if child["mode"] == "empty":
        return {"mode": "empty", "set": set()}
    out = set(child["set"]).intersection(parent["set"])
    return {"mode": "set", "set": out} if out else {"mode": "empty", "set": set()}


def _visit_key(decoded: dict, model: dict) -> str:
    """Build a BFS visit key that includes token identity and purpose state."""
    if model["mode"] in {"any", "empty"}:
        suffix = model["mode"].upper()
    else:
        suffix = ",".join(sorted(model["set"]))
    return f'{decoded["iss"]}/{decoded["jti"]}|{suffix}'


def _evaluate(graph: dict, start_token: dict, trusted_issuers: dict[str, list[str]], required_purposes: list[str] | None, options: dict, validation_errors: list[dict[str, str]]) -> dict:
    """Search the token graph for a valid chain to a trusted issuer.

    Args:
        graph: Prepared token graph.
        start_token: Decoded subject token entry.
        trusted_issuers: Trusted roots mapped to allowed purposes.
        required_purposes: Purposes that must remain effective at the root.
        options: Evaluation options such as depth limits.
        validation_errors: Non-fatal token validation failures collected earlier.

    Returns:
        Trust evaluation result, including any valid chains that were found.
    """
    return_all = bool(options.get("return_all_valid_chains"))
    max_depth = options.get("max_depth")
    queue = deque([{"token": start_token, "purposes": _purpose_model(start_token["decoded"]), "chain": [start_token], "depth": 0}])
    visited = set()
    valid_chains = []

    while queue:
        frame = queue.popleft()
        current = frame["token"]
        decoded = current["decoded"]
        if decoded["iss"] in graph["burned_identities"]:
            continue

        if decoded["iss"] in trusted_issuers:
            # Reaching a configured trust root ends one successful path; the
            # effective purpose set is the intersection accumulated so far.
            allowed = set(trusted_issuers[decoded["iss"]])
            if frame["purposes"]["mode"] == "any":
                effective = set(allowed)
            elif frame["purposes"]["mode"] == "set":
                effective = set(frame["purposes"]["set"]).intersection(allowed)
            else:
                effective = set()
            if effective and (not required_purposes or all(p in effective for p in required_purposes)):
                chain = {"chain": list(frame["chain"]), "purposes": list(effective), "trustRoot": decoded["iss"]}
                if return_all:
                    valid_chains.append(chain)
                else:
                    return {"valid": True, "chains": [chain], "effectivePurposes": list(effective), "subjectToken": start_token, "trustRoot": decoded["iss"], "validation_errors": validation_errors}

        if isinstance(max_depth, int) and frame["depth"] >= max_depth:
            continue
        for parent in graph["by_subject"].get(_token_id(decoded["iss"], decoded["jti"]), []):
            pdecoded = parent["decoded"]
            if pdecoded["kind"] != "vch:vouch":
                continue
            if pdecoded.get("vch_iss") != decoded["iss"] or pdecoded.get("sub") != decoded["jti"] or pdecoded.get("vch_sum") != current["hash"]:
                continue
            # The visit key includes the attenuated purpose model because the
            # same token can be revisited with a different effective permission
            # set depending on which path reached it.
            next_purposes = _attenuate(frame["purposes"], _purpose_model(pdecoded))
            key = _visit_key(pdecoded, next_purposes)
            if key in visited:
                continue
            visited.add(key)
            queue.append({"token": parent, "purposes": next_purposes, "chain": frame["chain"] + [parent], "depth": frame["depth"] + 1})

    if not valid_chains:
        return {"valid": False, "chains": [], "effectivePurposes": [], "validation_errors": validation_errors}
    primary = valid_chains[0]
    return {"valid": True, "chains": valid_chains, "effectivePurposes": list(primary["purposes"]), "subjectToken": start_token, "trustRoot": primary["trustRoot"], "validation_errors": validation_errors}


def validate_trust_chain(tokens: list[str], start_token: str, trusted_issuers: dict[str, list[str]], purposes: list[str] | None = None, options: dict | None = None) -> dict:
    """Evaluate whether a token bundle establishes trust for a subject token.

    Args:
        tokens: Token bundle available as trust evidence.
        start_token: Subject token to evaluate.
        trusted_issuers: Trusted roots mapped to allowed purpose names.
        purposes: Optional purposes that must be effective in a valid chain.
        options: Optional evaluation settings.

    Returns:
        A dictionary describing whether trust was established and why.

    Invalid ancillary tokens are reported and ignored unless ``strict`` is set.
    A malformed subject token or conflicting issuer/JTI pair raises
    :class:`TrustChainValidationError` because evaluation is unsafe or impossible.

    Raises:
        TypeError: If an input type is invalid.
        ValueError: If an option value is invalid.
        TrustChainValidationError: If the subject token cannot be evaluated.
    """
    if not isinstance(tokens, list) or not all(isinstance(token, str) for token in tokens):
        raise TypeError("tokens must be a list of strings")
    if not isinstance(start_token, str):
        raise TypeError("start_token must be a string")
    if not isinstance(trusted_issuers, dict) or not all(
        isinstance(issuer, str) and isinstance(allowed, list) and all(isinstance(purpose, str) for purpose in allowed)
        for issuer, allowed in trusted_issuers.items()
    ):
        raise TypeError("trusted_issuers must map strings to lists of strings")
    if purposes is not None and (not isinstance(purposes, list) or not all(isinstance(purpose, str) for purpose in purposes)):
        raise TypeError("purposes must be a list of strings or None")
    if options is not None and not isinstance(options, dict):
        raise TypeError("options must be a dictionary or None")
    options = dict(options or {})
    if "strict" in options and not isinstance(options["strict"], bool):
        raise TypeError("options.strict must be a boolean")
    if "return_all_valid_chains" in options and not isinstance(options["return_all_valid_chains"], bool):
        raise TypeError("options.return_all_valid_chains must be a boolean")
    if "max_depth" in options and (isinstance(options["max_depth"], bool) or not isinstance(options["max_depth"], int) or options["max_depth"] < 0):
        raise ValueError("options.max_depth must be a non-negative integer")

    try:
        decoded_start = decode_token(start_token)
    except (TypeError, ValueError, PyJWTError) as error:
        raise TrustChainValidationError(start_token, error) from error

    token_set = list(tokens) if start_token in tokens else [*tokens, start_token]
    # Build an index over the whole token bundle once, then evaluate outward
    # from the subject token toward trusted issuers.
    graph, validation_errors = _prepare_tclean(token_set, strict=options.get("strict", False))
    found = graph["by_iss_jti"].get(_token_id(decoded_start["decoded"]["iss"], decoded_start["decoded"]["jti"]))
    if not found or found["hash"] != decoded_start["hash"]:
        return {"valid": False, "chains": [], "effectivePurposes": [], "validation_errors": validation_errors}
    return _evaluate(graph, found, trusted_issuers, purposes, options, validation_errors)
