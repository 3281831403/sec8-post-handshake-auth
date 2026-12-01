"""Public interface for the sec8-post-handshake-auth exercise."""

from .auth import (
    LEGACY_SCHEMES,
    MAX_CONTEXT,
    MAX_SIGNATURE,
    encode_certificate_request,
    encode_certificate_verify,
    new_server_state,
    open_client_auth,
    parse_certificate_request,
    parse_certificate_verify,
    signature_scheme_allowed,
    validate_request_context,
)

__all__ = [
    "MAX_CONTEXT",
    "MAX_SIGNATURE",
    "LEGACY_SCHEMES",
    "new_server_state",
    "validate_request_context",
    "encode_certificate_request",
    "parse_certificate_request",
    "encode_certificate_verify",
    "parse_certificate_verify",
    "signature_scheme_allowed",
    "open_client_auth",
]