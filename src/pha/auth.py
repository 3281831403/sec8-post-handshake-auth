"""TLS 1.3 post handshake client authentication.

After the handshake the server may send a CertificateRequest carrying a request
context.  The client answers with a CertificateVerify whose signature scheme
must be one the policy names, and the request context may be spent only once.
Failures keep the session exactly as it was.
"""

from __future__ import annotations

MAX_CONTEXT = 32
MAX_SIGNATURE = 512
LEGACY_SCHEMES = frozenset((0x0201, 0x0203, 0x0401, 0x0501, 0x0601))
_ERROR = "invalid post handshake authentication"


def new_server_state():
    """Return a fresh server side session state."""
    return {"epoch": 0, "pending": None, "consumed": [], "authentications": 0}


def _u16(value):
    number = int(value)
    if not 0 <= number <= 0xFFFF:
        raise ValueError(_ERROR)
    return number.to_bytes(2, "big")


def _as_bytes(raw):
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return bytes(raw)
    raise ValueError(_ERROR)


def _scheme_number(value):
    """Return ``value`` as a scheme number, or None when it is not one."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if not 0 <= value <= 0xFFFF:
        return None
    return value


def validate_request_context(value):
    """Return the context bytes; a post handshake context is 1 to 32 bytes."""
    if isinstance(value, str):
        try:
            raw = value.encode("ascii")
        except UnicodeEncodeError:
            raise ValueError(_ERROR) from None
    elif isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    else:
        raise ValueError(_ERROR)
    if not 1 <= len(raw) <= MAX_CONTEXT:
        raise ValueError(_ERROR)
    if b"\x00" in raw:
        raise ValueError(_ERROR)
    return raw


def encode_certificate_request(request):
    """Encode a CertificateRequest: the context, then an extension block."""
    context = validate_request_context(request["request_context"])
    extensions = _as_bytes(request.get("extensions", b""))
    if len(extensions) > 0xFFFF:
        raise ValueError(_ERROR)
    return bytes([len(context)]) + context + _u16(len(extensions)) + extensions


def parse_certificate_request(raw):
    """Parse a CertificateRequest; the extension block must end the message."""
    data = _as_bytes(raw)
    if len(data) < 3:
        raise ValueError(_ERROR)
    length = data[0]
    if 1 + length + 2 > len(data):
        raise ValueError(_ERROR)
    context = data[1 : 1 + length]
    pos = 1 + length
    ext_len = int.from_bytes(data[pos : pos + 2], "big")
    pos += 2
    if pos + ext_len != len(data):
        raise ValueError(_ERROR)
    return {"request_context": context, "extensions": data[pos : pos + ext_len]}


def encode_certificate_verify(verify):
    """Encode a CertificateVerify: the scheme, then a length prefixed signature."""
    scheme = _scheme_number(verify["scheme"])
    if scheme is None:
        raise ValueError(_ERROR)
    signature = _as_bytes(verify["signature"])
    if not 1 <= len(signature) <= MAX_SIGNATURE:
        raise ValueError(_ERROR)
    return _u16(scheme) + _u16(len(signature)) + signature


def parse_certificate_verify(raw):
    """Parse a CertificateVerify; both lengths must agree with the bytes."""
    data = _as_bytes(raw)
    if len(data) < 4:
        raise ValueError(_ERROR)
    scheme = int.from_bytes(data[:2], "big")
    sig_len = int.from_bytes(data[2:4], "big")
    if not 1 <= sig_len <= MAX_SIGNATURE:
        raise ValueError(_ERROR)
    if 4 + sig_len != len(data):
        raise ValueError(_ERROR)
    return {"scheme": scheme, "signature": data[4:]}


def signature_scheme_allowed(scheme, policy):
    """Return True only for a non legacy scheme that the policy names."""
    if isinstance(scheme, bool) or not isinstance(scheme, int):
        raise ValueError(_ERROR)
    if not 0 <= scheme <= 0xFFFF:
        return False
    if scheme < 0x0400 or scheme in LEGACY_SCHEMES:
        return False
    if isinstance(policy, (str, bytes, bytearray)):
        return False
    try:
        items = list(policy)
    except TypeError:
        return False
    allowed = {
        item
        for item in items
        if isinstance(item, int) and not isinstance(item, bool) and 0 <= item <= 0xFFFF
    }
    return scheme in allowed


def open_client_auth(state, raw_request, raw_verify, policy):
    """Run parse, context, verify, policy, consume and settle in that order."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "malformed_request",
        "context": None,
        "epoch": int(state["epoch"]),
        "authentications": int(state["authentications"]),
        "consumed_count": len(state["consumed"]),
    }
    try:
        request = parse_certificate_request(raw_request)
    except (ValueError, TypeError):
        return result
    result["stage"] = "context"
    result["reason"] = "bad_context"
    try:
        context = validate_request_context(request["request_context"])
    except (ValueError, TypeError):
        return result
    result["stage"] = "verify"
    result["reason"] = "malformed_verify"
    try:
        verify = parse_certificate_verify(raw_verify)
    except (ValueError, TypeError):
        return result
    result["stage"] = "policy"
    result["reason"] = "scheme"
    try:
        allowed = signature_scheme_allowed(verify["scheme"], policy)
    except (ValueError, TypeError):
        allowed = False
    if not allowed:
        return result
    result["stage"] = "consume"
    result["reason"] = "replayed"
    if context in state["consumed"]:
        return result

    state["consumed"].append(context)
    state["epoch"] = int(state["epoch"]) + 1
    state["authentications"] = int(state["authentications"]) + 1
    result["state"] = "accepted"
    result["stage"] = "settle"
    result["reason"] = ""
    result["context"] = context
    result["epoch"] = int(state["epoch"])
    result["authentications"] = int(state["authentications"])
    result["consumed_count"] = len(state["consumed"])
    return result
