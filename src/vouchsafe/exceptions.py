from __future__ import annotations


class TrustChainValidationError(ValueError):
    """Raised when trust-chain evaluation cannot safely continue.

    Attributes:
        token: Token material associated with the failure, when available.
        cause: The underlying validation exception.
    """

    def __init__(self, token: str | None, cause: Exception) -> None:
        self.token = token
        self.cause = cause
        super().__init__(str(cause))
