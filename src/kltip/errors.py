"""Exception hierarchy for kltip."""

from typing import Final

STATUS_REASONS: Final[dict[int, str]] = {
    400: "Bad request: check the request parameters",
    401: "Authentication failed: check the credentials (API token, TAXII token or certificate)",
    402: "License expired or quota exhausted",
    403: "Access denied: your license does not include this API",
    404: "Object not found",
    406: "Not acceptable: unsupported Accept header",
    409: "Conflict",
    413: "Payload too large",
    414: "Request URI too long (web addresses are limited to 2000 characters)",
    416: "Requested range not satisfiable",
    429: "Too many requests: rate limit exceeded",
    451: "Terms and Conditions not accepted: accept them in the TIP web interface",
    500: "Server error at the TIP API: retry later",
    502: "Bad gateway: the TIP API is unreachable, retry later",
    503: "Service unavailable: the TIP API is overloaded or in maintenance, retry later",
    504: "Gateway timeout: the TIP API did not answer in time, retry later",
}


class KLTipError(Exception):
    """Base class for every error raised by kltip. ``status`` is the HTTP status, if any."""

    status: int | None = None


class ConfigError(KLTipError):
    """Raised for invalid configuration or settings, or when credentials cannot be resolved."""


class ResponseError(KLTipError):
    """Raised when a successful response lacks the data the requested operation needs."""


class NetworkError(KLTipError):
    """Raised when a request cannot complete: connection, TLS, timeout or protocol failure."""


class APIError(KLTipError):
    """Raised when the TIP API answers with a non-success HTTP status."""

    def __init__(self, status: int, detail: str = "") -> None:
        self.status = status
        self.detail = detail
        reason = STATUS_REASONS.get(status, "Unexpected response")
        message = f"HTTP {status}: {reason}"
        super().__init__(f"{message} ({detail})" if detail else message)
