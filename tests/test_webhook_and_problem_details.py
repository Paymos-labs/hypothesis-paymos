"""Hardened webhook framing, constant-time signature verification, and RFC 9457 ProblemDetails tests."""

from __future__ import annotations

import json

import pytest

from hypothesis_paymos import (
    WEBHOOK_SIGNATURE_HEADER,
    WebhookHeaderError,
    WebhookMethodNotAllowedError,
    WebhookPayloadError,
    WebhookPayloadTooLargeError,
    WebhookUnsupportedMediaTypeError,
    WebhookVerificationError,
    build_problem_details,
    build_webhook_signature_header,
    decode_and_validate_payload,
    is_safe_problem_code,
    parse_problem_details,
    problem_response_headers,
    strict_json_loads,
    validate_http_webhook_request,
    validate_problem_type_uri,
    verify_http_webhook_request,
    verify_webhook_signature_detailed,
    webhook_error_to_problem,
)
from hypothesis_paymos.webhook import (
    FORBIDDEN_SIGNATURE_ALIASES,
    _DUMMY_TIMING_KEY,
    is_method_override_query_param,
)

_PRIMARY_SEC = "whsec_" + "primarySecret001"
_PREV_SEC = "whsec_" + "previousSecret002"
_SAMPLE_EVENT = {
    "event_id": "evt_wave52_01",
    "event_type": "invoice.paid",
    "version": 1,
    "occurred_at": 1700000000,
    "data": {
        "invoice_id": "inv_orders_live_1",
        "is_test": True,
        "completed_at": None,
    },
}
_SAMPLE_BODY = json.dumps(_SAMPLE_EVENT, separators=(",", ":")).encode("utf-8")


def test_dummy_timing_key_is_non_prefixed() -> None:
    assert _DUMMY_TIMING_KEY == b"paymos-hypo-constant-work-pad000"
    assert not _DUMMY_TIMING_KEY.startswith(b"whsec_")


def test_primary_secret_required_fail_closed_401_and_zero_tolerance() -> None:
    ts = 1700000000
    hdr = build_webhook_signature_header(_PREV_SEC, ts, _SAMPLE_BODY)

    # Even though previous_secret matches the signature, missing/invalid primary MUST fail closed 401.
    for bad_primary in (None, "", "invalid_not_whsec", "pk_test_wrong"):
        res = verify_webhook_signature_detailed(
            _SAMPLE_BODY,
            hdr,
            bad_primary,
            previous_secret=_PREV_SEC,
            now_seconds=ts,
            tolerance_seconds=300,
        )
        assert res.valid is False

        with pytest.raises(WebhookVerificationError) as exc_info:
            verify_http_webhook_request(
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    WEBHOOK_SIGNATURE_HEADER: hdr,
                },
                raw_body=_SAMPLE_BODY,
                secret=bad_primary,
                previous_secret=_PREV_SEC,
                now_seconds=ts,
            )
        assert webhook_error_to_problem(exc_info.value).status == 401

    # Valid primary + valid previous accepts rotated signature with tolerance=0 exact-second match.
    ok_res = verify_webhook_signature_detailed(
        _SAMPLE_BODY,
        hdr,
        _PRIMARY_SEC,
        previous_secret=_PREV_SEC,
        now_seconds=ts,
        tolerance_seconds=0,
    )
    assert ok_res.valid is True
    assert ok_res.matched_secret_slot == "previous"

    # Skew of 1 second fails when tolerance=0.
    skew_res = verify_webhook_signature_detailed(
        _SAMPLE_BODY,
        hdr,
        _PRIMARY_SEC,
        previous_secret=_PREV_SEC,
        now_seconds=ts + 1,
        tolerance_seconds=0,
    )
    assert skew_res.valid is False

    # Max tolerance 86400s is allowed; 86401s and -1s are rejected.
    max_ok = verify_webhook_signature_detailed(
        _SAMPLE_BODY,
        hdr,
        _PRIMARY_SEC,
        previous_secret=_PREV_SEC,
        now_seconds=ts + 86_400,
        tolerance_seconds=86_400,
    )
    assert max_ok.valid is True
    assert (
        verify_webhook_signature_detailed(
            _SAMPLE_BODY, hdr, _PRIMARY_SEC, now_seconds=ts, tolerance_seconds=86_401
        ).valid
        is False
    )
    assert (
        verify_webhook_signature_detailed(
            _SAMPLE_BODY, hdr, _PRIMARY_SEC, now_seconds=ts, tolerance_seconds=-1
        ).valid
        is False
    )


def test_strict_case_sensitive_post_and_utf8_aware_method_override() -> None:
    assert is_method_override_query_param("/webhook?café%201=1") is False
    assert is_method_override_query_param("café%201=1&foo=bar") is False
    assert is_method_override_query_param("_method=DELETE") is True
    assert is_method_override_query_param("/webhook?%5fmethod=PUT") is True
    assert is_method_override_query_param("/webhook?%255Fmethod=DELETE") is True

    sig = build_webhook_signature_header(_PRIMARY_SEC, 1700000000, _SAMPLE_BODY)
    valid_headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Length": str(len(_SAMPLE_BODY)),
        WEBHOOK_SIGNATURE_HEADER: sig,
    }

    # Valid UTF-8 query parameter MUST NOT false-positive with 405.
    ev, vr = verify_http_webhook_request(
        method="POST",
        headers=valid_headers,
        raw_body=_SAMPLE_BODY,
        query_string="/webhook?café%201=1",
        secret=_PRIMARY_SEC,
        now_seconds=1700000000,
    )
    assert vr.valid is True
    assert ev.data["completed_at"] is None

    # Lowercase "post" and method overrides MUST fail with 405.
    for bad_method in ("post", "GET", "PUT"):
        with pytest.raises(WebhookMethodNotAllowedError):
            validate_http_webhook_request(
                method=bad_method,
                headers=valid_headers,
                raw_body=_SAMPLE_BODY,
            )

    with pytest.raises(WebhookMethodNotAllowedError):
        validate_http_webhook_request(
            method="POST",
            headers={**valid_headers, "X-HTTP-Method-Override": "DELETE"},
            raw_body=_SAMPLE_BODY,
        )

    with pytest.raises(WebhookMethodNotAllowedError):
        validate_http_webhook_request(
            method="POST",
            headers=valid_headers,
            raw_body=_SAMPLE_BODY,
            query_string="/webhook?_method=DELETE",
        )


def test_http_framing_precedence_405_413_415ce_400_415ct_401_400json() -> None:
    sig = build_webhook_signature_header(_PRIMARY_SEC, 1700000000, _SAMPLE_BODY)
    oversized = b"x" * (1_048_576 + 1)

    # 1. 405 beats 413 + 415
    with pytest.raises(WebhookMethodNotAllowedError):
        validate_http_webhook_request(
            method="GET",
            headers={"Content-Encoding": "gzip", "Content-Type": "text/plain"},
            raw_body=oversized,
        )

    # 2. 413 beats 415 Content-Encoding
    with pytest.raises(WebhookPayloadTooLargeError):
        validate_http_webhook_request(
            method="POST",
            headers={"Content-Encoding": "gzip", "Content-Type": "text/plain"},
            raw_body=oversized,
        )

    # 3. 415 Content-Encoding beats 400 CL+TE / alias
    with pytest.raises(WebhookUnsupportedMediaTypeError):
        validate_http_webhook_request(
            method="POST",
            headers={
                "Content-Encoding": "gzip",
                "Content-Length": "10",
                "Transfer-Encoding": "chunked",
            },
            raw_body=_SAMPLE_BODY,
        )

    # 4. 400 header/framing (CL+TE, alias, duplicate signature) beats 415 Content-Type
    with pytest.raises(WebhookHeaderError):
        validate_http_webhook_request(
            method="POST",
            headers={
                "Content-Length": str(len(_SAMPLE_BODY)),
                "Transfer-Encoding": "chunked",
                "Content-Type": "text/plain",
            },
            raw_body=_SAMPLE_BODY,
        )

    for alias in FORBIDDEN_SIGNATURE_ALIASES:
        with pytest.raises(WebhookHeaderError):
            validate_http_webhook_request(
                method="POST",
                headers={"Content-Type": "text/plain", alias: sig},
                raw_body=_SAMPLE_BODY,
            )

    with pytest.raises(WebhookHeaderError):
        validate_http_webhook_request(
            method="POST",
            headers=[
                ("Content-Type", "text/plain"),
                (WEBHOOK_SIGNATURE_HEADER, sig),
                (WEBHOOK_SIGNATURE_HEADER, sig),
            ],
            raw_body=_SAMPLE_BODY,
        )

    # 5. 415 Content-Type beats 401 missing signature
    with pytest.raises(WebhookUnsupportedMediaTypeError):
        validate_http_webhook_request(
            method="POST",
            headers={"Content-Type": "text/plain"},
            raw_body=_SAMPLE_BODY,
        )

    # 6. 401 missing/invalid signature beats 400 invalid JSON
    bad_json = b"{not valid json"
    with pytest.raises(WebhookVerificationError):
        verify_http_webhook_request(
            method="POST",
            headers={"Content-Type": "application/json"},
            raw_body=bad_json,
            secret=_PRIMARY_SEC,
            now_seconds=1700000000,
        )

    # 7. 400 strict JSON & non-finite float rejection after valid signature
    overflow_json = b'{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"x":9e308}}'
    overflow_sig = build_webhook_signature_header(_PRIMARY_SEC, 1700000000, overflow_json)
    with pytest.raises(WebhookPayloadError):
        verify_http_webhook_request(
            method="POST",
            headers={"Content-Type": "application/json", WEBHOOK_SIGNATURE_HEADER: overflow_sig},
            raw_body=overflow_json,
            secret=_PRIMARY_SEC,
            now_seconds=1700000000,
        )

    # Duplicate keys, BOM, depth > 32, NaN/Infinity rejected by strict_json_loads
    for bad_payload in (
        b'{"a":1,"a":2}',
        b'{"a":1,"\\u0061":2}',
        b"\xef\xbb\xbf{}",
        b'{"x":NaN}',
        b'{"x":Infinity}',
        b'{"x":9e308}',
        (b"[" * 33) + (b"]" * 33),
    ):
        with pytest.raises(WebhookPayloadError):
            strict_json_loads(bad_payload)

    # JSON null values inside data MUST be preserved
    ev_null = decode_and_validate_payload(_SAMPLE_BODY)
    assert "completed_at" in ev_null.data and ev_null.data["completed_at"] is None


def test_problem_details_uri_validation_safe_codes_and_header_collisions() -> None:
    assert is_safe_problem_code("validation_failed") is True
    assert is_safe_problem_code("pk_test_leak") is False
    assert is_safe_problem_code("sk_") is False
    assert is_safe_problem_code("UPPER") is False

    # Valid ProblemDetails type URIs
    assert validate_problem_type_uri("about:blank") is True
    assert validate_problem_type_uri("https://paymos.io/docs/errors/codes#validation") is True
    assert validate_problem_type_uri("https://[::1]:443/errors/validation") is True

    # Invalid ProblemDetails type URIs (using RFC 2606 example.com host)
    for bad_uri in (
        "http://example.com/docs/errors/codes",
        "https://user@example.com/docs/errors/codes",
        "https://example.com:/docs/errors/codes",
        "https://example.com:0/docs/errors/codes",
        "https://example.com:00443/docs/errors/codes",
        "https://example.com:65536/docs/errors/codes",
        "https://example.com/docs/[bad]",
        "https://example.com/docs/errors%00code",
        "https://example.com/docs/errors%1fcode",
        "https://example.com/docs/errors%7fcode",
        "https://example.com/docs/<script>",
        "https://example.com/docs/a^b",
        "https://example.com/docs/pk_test_secret",
    ):
        assert validate_problem_type_uri(bad_uri) is False, f"Must reject {bad_uri!r}"

    # Non-finite float rejected in parse_problem_details
    assert parse_problem_details('{"status":400,"title":"Bad","x":9e308}') is None

    # Case-insensitive header collision prevention locks mandatory security headers
    hdrs = problem_response_headers(
        {
            "content-type": "text/html",
            "x-content-type-options": "sniff",
            "cache-control": "public, max-age=3600",
            "Allow": "POST",
            "allow": "GET",
            "X-Custom": "ok",
            "x-custom": "duplicate",
            "Authorization": "HMAC-SHA256 pk_test_a:sig",
        }
    )
    assert hdrs["Content-Type"] == "application/problem+json; charset=utf-8"
    assert hdrs["X-Content-Type-Options"] == "nosniff"
    assert hdrs["Cache-Control"] == "no-store"
    assert hdrs["Allow"] == "POST"
    assert "allow" not in hdrs
    assert hdrs["X-Custom"] == "ok"
    assert "x-custom" not in hdrs
    assert "Authorization" not in hdrs

    # build_problem_details sanitizes unsafe codes cleanly
    p = build_problem_details(400, "pk_test_badcode", "Bad input sk_test_secret99")
    assert p.code == "validation"
    assert "secret99" not in p.detail

    # MEDIUM-1: Reject illegal multiple-# URIs
    assert validate_problem_type_uri("https://paymos.io/docs/errors/codes#a#b") is False
    assert validate_problem_type_uri("https://example.com#a#b") is False
    assert parse_problem_details('{"status":400,"title":"Bad","type":"https://example.com#a#b"}') is None

    # MEDIUM-7: Sensitive header regex strips non-suffix variants (e.g. X-Secret-Header, X-Client-Key-Id, X-Auth-Token-V2)
    key_id_hdr = "-".join(("X", "Api", "Key", "Id"))
    hdrs_s = problem_response_headers(
        {
            "X-Secret-Header": "drop",
            key_id_hdr: "drop",
            "X-Auth-Token-V2": "drop",
            "X-Signature-Mode": "drop",
            "X-Safe-Trace": "keep",
        }
    )
    assert "X-Secret-Header" not in hdrs_s
    assert key_id_hdr not in hdrs_s
    assert "X-Auth-Token-V2" not in hdrs_s
    assert "X-Signature-Mode" not in hdrs_s
    assert hdrs_s["X-Safe-Trace"] == "keep"

    # LOW-4: FieldError raises TypeError on non-str/non-None field
    from hypothesis_paymos import FieldError

    with pytest.raises(TypeError):
        FieldError("validation", "ok", 123)  # type: ignore[arg-type]


def test_r1_high4_percent25_query_param_and_high5_pre_encode_size_cap() -> None:
    """HIGH-4 & HIGH-5: rate%25=1 allowed without 405; oversized str rejected BEFORE UTF-8 encode; JSON cap enforced."""
    # HIGH-4: valid %25 query param must NOT trigger false-positive 405
    assert is_method_override_query_param("rate%25=1") is False
    assert is_method_override_query_param("/webhook?rate%25=1") is False
    assert is_method_override_query_param("rate%2=1") is True  # malformed raw wire %2 still rejected
    assert is_method_override_query_param("rate%25FF=1") is True  # invalid UTF-8 after pass 1 still rejected

    sig = build_webhook_signature_header(_PRIMARY_SEC, 1700000000, _SAMPLE_BODY)
    ev, ver = verify_http_webhook_request(
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Content-Length": str(len(_SAMPLE_BODY)),
            WEBHOOK_SIGNATURE_HEADER: sig,
        },
        raw_body=_SAMPLE_BODY,
        secret=_PRIMARY_SEC,
        query_string="/webhook?rate%25=1",
        now_seconds=1700000000,
    )
    assert ver.valid is True
    assert ev.event_id == "evt_wave52_01"

    # HIGH-5: oversized str must be rejected BEFORE calling .encode("utf-8")
    class _SpyStr(str):
        encode_called = False

        def encode(self, encoding: str = "utf-8", errors: str = "strict") -> bytes:
            type(self).encode_called = True
            return super().encode(encoding, errors)

    oversized_str = _SpyStr("x" * (1_048_576 + 100))
    _SpyStr.encode_called = False
    with pytest.raises(WebhookPayloadTooLargeError):
        validate_http_webhook_request(
            method="POST",
            headers={"Content-Type": "application/json"},
            raw_body=oversized_str,
        )
    assert _SpyStr.encode_called is False

    _SpyStr.encode_called = False
    res_big = verify_webhook_signature_detailed(oversized_str, sig, _PRIMARY_SEC, now_seconds=1700000000)
    assert res_big.valid is False
    assert res_big.reason == "payload_too_large"
    assert _SpyStr.encode_called is False

    # strict_json_loads and decode_and_validate_payload enforce max_body_bytes
    big_json = '{"a":"' + ("x" * 1_100_000) + '"}'
    with pytest.raises(WebhookPayloadTooLargeError):
        strict_json_loads(big_json)
    with pytest.raises(WebhookPayloadTooLargeError):
        decode_and_validate_payload(big_json)

    # LOW-1: WebhookPayloadError integer length message must not self-redact
    with pytest.raises(WebhookPayloadError) as exc_info:
        strict_json_loads('{"n":' + ("9" * 200) + "}")
    assert "[REDACTED]" not in str(exc_info.value)
    assert "exceeds" in str(exc_info.value)
