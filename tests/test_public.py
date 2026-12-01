"""Public smoke tests for TLS 1.3 post handshake client authentication."""

from __future__ import annotations

import pytest

from pha import (
    encode_certificate_request,
    encode_certificate_verify,
    new_server_state,
    open_client_auth,
    parse_certificate_request,
    parse_certificate_verify,
    signature_scheme_allowed,
    validate_request_context,
)

POLICY = (0x0403, 0x0804)


def request_raw(context=b"\x01\x02", extensions=b"", slack=b""):
    return (
        bytes([len(context)])
        + context
        + len(extensions).to_bytes(2, "big")
        + extensions
        + slack
    )


def verify_raw(scheme=0x0403, signature=b"\xaa" * 64, slack=b""):
    return (
        scheme.to_bytes(2, "big")
        + len(signature).to_bytes(2, "big")
        + signature
        + slack
    )


def test_request_framing_is_exact() -> None:
    encoded = encode_certificate_request(
        {"request_context": b"\x01\x02\x03", "extensions": b"\x00\x0a\x01\x02"}
    )
    parsed = parse_certificate_request(encoded)
    assert parsed == {"request_context": b"\x01\x02\x03", "extensions": b"\x00\x0a\x01\x02"}
    with pytest.raises(ValueError):
        parse_certificate_request(encoded + b"\x00")
    with pytest.raises(ValueError):
        parse_certificate_request(b"\x02\x01")


def test_context_must_be_short_and_non_empty() -> None:
    assert validate_request_context(b"a" * 32) == b"a" * 32
    assert validate_request_context("ctx-1") == b"ctx-1"
    for bad in (b"", b"a" * 33, b"ab\x00c", 7, None):
        with pytest.raises(ValueError):
            validate_request_context(bad)


def test_verify_framing_and_scheme_bytes() -> None:
    parsed = parse_certificate_verify(verify_raw(scheme=0x0503))
    assert parsed["scheme"] == 0x0503
    assert parsed["signature"] == b"\xaa" * 64
    with pytest.raises(ValueError):
        parse_certificate_verify(verify_raw(signature=b""))
    with pytest.raises(ValueError):
        parse_certificate_verify(verify_raw(signature=b"\xbb" * 513))
    with pytest.raises(ValueError):
        parse_certificate_verify(verify_raw() + b"\x00")
    assert encode_certificate_verify(parsed) == verify_raw(scheme=0x0503)


def test_scheme_policy_rejects_legacy_and_unknown() -> None:
    assert signature_scheme_allowed(0x0403, POLICY) is True
    assert signature_scheme_allowed(0x0899, POLICY) is False
    assert signature_scheme_allowed(0x0401, (0x0401,)) is False
    assert signature_scheme_allowed(0x0201, (0x0201,)) is False


def test_accept_then_replay_and_rollback() -> None:
    state = new_server_state()
    raw_request = request_raw(context=b"\xaa\xbb")
    raw_verify = verify_raw()
    first = open_client_auth(state, raw_request, raw_verify, POLICY)
    assert first["state"] == "accepted"
    assert first["stage"] == "settle"
    assert first["epoch"] == 1
    assert first["consumed_count"] == 1
    assert state["consumed"] == [b"\xaa\xbb"]
    again = open_client_auth(state, raw_request, raw_verify, POLICY)
    assert again["state"] == "rejected"
    assert again["stage"] == "consume"
    assert again["reason"] == "replayed"
    assert again["epoch"] == 1
    fresh = new_server_state()
    refused = open_client_auth(fresh, raw_request, verify_raw(scheme=0x0899), POLICY)
    assert refused["state"] == "rejected"
    assert refused["stage"] == "policy"
    assert refused["context"] is None
    assert fresh == new_server_state()