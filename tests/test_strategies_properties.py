"""Genuine Hypothesis @given property tests, shrinking checks, and entry-point verification."""

from __future__ import annotations

import json
from decimal import Decimal

import pytest
from hypothesis import find, given, settings, strategies as st

import hypothesis_paymos
from hypothesis_paymos import (
    API_BASE_URL,
    CHECKOUT_HOSTS,
    CRYPTO_CURRENCIES,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES,
    FIAT_MINOR_UNITS,
    GOLD_BACKED_ASSETS,
    INVOICE_STATUSES,
    OPEN_INVOICE_STATUSES,
    PAYMENT_CHANNEL_NETWORKS,
    REDACTED,
    STABLECOINS,
    TERMINAL_INVOICE_STATUSES,
    WEBHOOK_EVENTS,
    WEBHOOK_SIGNATURE_HEADER,
    WITHDRAWAL_NETWORKS,
    FieldError,
    InvoiceStatus,
    PaymosWebhookEvent,
    ProblemDetails,
    RedactionAdversarialCase,
    SignedApiRequest,
    SignedWebhookRequest,
    can_transition_invoice_status,
    contains_anchored_secret_prefix,
    currency_minor_units,
    decode_and_validate_payload,
    is_valid_checkout_url,
    parse_problem_details,
    parse_webhook_event,
    paymos_amounts,
    paymos_checkout_urls,
    paymos_crypto_assets,
    paymos_currency_amounts,
    paymos_fiat_currencies,
    paymos_gold_assets,
    paymos_invalid_checkout_urls,
    paymos_invoice_status_transitions,
    paymos_invoice_statuses,
    paymos_networks,
    paymos_problem_details,
    paymos_resource_ids,
    paymos_secret_redaction_adversarial_inputs,
    paymos_signed_api_requests,
    paymos_signed_webhook_requests,
    paymos_stablecoins,
    paymos_webhook_event_types,
    paymos_webhook_events,
    problem_response_headers,
    redact_secrets,
    register_type_strategies,
    sanitize_for_display,
    sign_request,
    validate_checkout_url,
    validate_http_webhook_request,
    validate_resource_id,
    verify_http_webhook_request,
    verify_webhook_signature_detailed,
)

PROP_SETTINGS = settings(max_examples=50, deadline=None)


# ---------------------------------------------------------------------------
# Assets, currencies, networks, and exact Decimal amounts
# ---------------------------------------------------------------------------


@PROP_SETTINGS
@given(asset=paymos_stablecoins())
def test_paymos_stablecoins_strictly_4_and_never_xaut(asset: str) -> None:
    assert asset in STABLECOINS
    assert asset != "XAUT"
    assert currency_minor_units(asset) == 2


@PROP_SETTINGS
@given(asset=paymos_gold_assets())
def test_paymos_gold_assets_strictly_xaut_6dp(asset: str) -> None:
    assert asset == "XAUT"
    assert asset in GOLD_BACKED_ASSETS
    assert asset not in STABLECOINS
    assert currency_minor_units(asset) == 6


@PROP_SETTINGS
@given(asset=paymos_crypto_assets())
def test_paymos_crypto_assets_exact_5(asset: str) -> None:
    assert asset in CRYPTO_CURRENCIES
    assert currency_minor_units(asset) in (2, 6)


@PROP_SETTINGS
@given(
    fiat_all=paymos_fiat_currencies(),
    fiat_0=paymos_fiat_currencies(minor_units=0),
    fiat_2=paymos_fiat_currencies(minor_units=2),
    fiat_3=paymos_fiat_currencies(minor_units=3),
)
def test_paymos_fiat_currencies_exact_45_and_minor_units(
    fiat_all: str,
    fiat_0: str,
    fiat_2: str,
    fiat_3: str,
) -> None:
    assert len(FIAT_CURRENCIES) == 45
    assert fiat_all in FIAT_CURRENCIES
    assert fiat_0 in ("JPY", "KRW", "VND", "CLP")
    assert FIAT_MINOR_UNITS[fiat_0] == 0
    assert fiat_3 in ("BHD", "KWD")
    assert FIAT_MINOR_UNITS[fiat_3] == 3
    assert FIAT_MINOR_UNITS[fiat_2] == 2


@PROP_SETTINGS
@given(
    dep=paymos_networks("deposit"),
    wdr=paymos_networks("withdrawal"),
    pch=paymos_networks("payment_channel"),
    dep_only=paymos_networks("deposit_only"),
)
def test_paymos_networks_exact_scopes(dep: str, wdr: str, pch: str, dep_only: str) -> None:
    assert len(DEPOSIT_NETWORKS) == 13
    assert len(WITHDRAWAL_NETWORKS) == 11
    assert len(PAYMENT_CHANNEL_NETWORKS) == 11
    assert dep in DEPOSIT_NETWORKS
    assert wdr in WITHDRAWAL_NETWORKS
    assert wdr not in ("NEAR", "SUI")
    assert pch in PAYMENT_CHANNEL_NETWORKS
    assert pch not in ("NEAR", "SUI")
    assert dep_only in DEPOSIT_ONLY_NETWORKS


@PROP_SETTINGS
@given(
    usdt_amt=paymos_amounts("USDT"),
    xaut_amt=paymos_amounts("XAUT"),
    jpy_amt=paymos_amounts("JPY"),
    kwd_amt=paymos_amounts("KWD"),
    pair=paymos_currency_amounts(),
)
def test_paymos_amounts_exact_decimal_precision(
    usdt_amt: str,
    xaut_amt: str,
    jpy_amt: str,
    kwd_amt: str,
    pair: tuple[str, str],
) -> None:
    assert "." in usdt_amt and len(usdt_amt.split(".")[1]) == 2
    assert "." in xaut_amt and len(xaut_amt.split(".")[1]) == 6
    assert "." not in jpy_amt and jpy_amt.isdigit()
    assert "." in kwd_amt and len(kwd_amt.split(".")[1]) == 3

    cur, amt = pair
    dp = currency_minor_units(cur)
    assert dp is not None
    parsed = Decimal(amt)
    assert parsed > 0
    if dp == 0:
        assert "." not in amt
    else:
        assert "." in amt and len(amt.split(".")[1]) == dp


@PROP_SETTINGS
@given(amt=paymos_amounts(paymos_gold_assets(), min_minor=10, max_minor=999_999))
def test_paymos_amounts_with_currency_strategy(amt: str) -> None:
    assert "." in amt and len(amt.split(".")[1]) == 6
    assert Decimal(amt) >= Decimal("0.000010")


# ---------------------------------------------------------------------------
# Resource IDs and Hosted Checkout URLs (valid + adversarial)
# ---------------------------------------------------------------------------


@PROP_SETTINGS
@given(
    inv_id=paymos_resource_ids("inv_"),
    wdr_id=paymos_resource_ids("wdr_"),
    bare_id=paymos_resource_ids(""),
)
def test_paymos_resource_ids_valid_and_credential_free(
    inv_id: str,
    wdr_id: str,
    bare_id: str,
) -> None:
    assert validate_resource_id(inv_id, prefix="inv_") == inv_id
    assert validate_resource_id(wdr_id, prefix="wdr_") == wdr_id
    assert validate_resource_id(bare_id) == bare_id
    for rid in (inv_id, wdr_id, bare_id):
        assert 1 <= len(rid) <= 128
        assert not contains_anchored_secret_prefix(rid)
        assert redact_secrets(rid) == rid


@PROP_SETTINGS
@given(
    any_url=paymos_checkout_urls(),
    main_url=paymos_checkout_urls(host="checkout.paymos.io"),
    short_url=paymos_checkout_urls(host="pay.paymos.io"),
)
def test_paymos_checkout_urls_strictly_allowlisted(
    any_url: str,
    main_url: str,
    short_url: str,
) -> None:
    assert validate_checkout_url(any_url) == any_url
    assert main_url.startswith("https://checkout.paymos.io/invoice/")
    assert short_url.startswith("https://pay.paymos.io/i/")
    assert any(f"https://{h}/" in any_url for h in CHECKOUT_HOSTS)


@PROP_SETTINGS
@given(bad_url=paymos_invalid_checkout_urls())
def test_paymos_invalid_checkout_urls_always_rejected(bad_url: str) -> None:
    assert is_valid_checkout_url(bad_url) is False
    with pytest.raises(ValueError):
        validate_checkout_url(bad_url)


# ---------------------------------------------------------------------------
# Invoice statuses & monotonic state-machine transitions
# ---------------------------------------------------------------------------


@PROP_SETTINGS
@given(
    any_status=paymos_invoice_statuses(),
    term_status=paymos_invoice_statuses(terminal=True),
    open_status=paymos_invoice_statuses(terminal=False),
)
def test_paymos_invoice_statuses_exact_9(
    any_status: str,
    term_status: str,
    open_status: str,
) -> None:
    assert len(INVOICE_STATUSES) == 9
    assert any_status in INVOICE_STATUSES
    assert term_status in TERMINAL_INVOICE_STATUSES
    assert open_status in OPEN_INVOICE_STATUSES


@PROP_SETTINGS
@given(chain=paymos_invoice_status_transitions(valid=True, min_length=2, max_length=6))
def test_paymos_valid_invoice_status_transitions_monotonic(chain: tuple[str, ...]) -> None:
    assert 2 <= len(chain) <= 6
    for cur, nxt in zip(chain, chain[1:]):
        assert can_transition_invoice_status(cur, nxt) is True


@PROP_SETTINGS
@given(pair=paymos_invoice_status_transitions(valid=False))
def test_paymos_invalid_invoice_status_transitions_rejected(pair: tuple[str, ...]) -> None:
    assert len(pair) == 2
    cur, nxt = pair
    assert can_transition_invoice_status(cur, nxt) is False


# ---------------------------------------------------------------------------
# Webhook events & signed webhook deliveries (valid + dual-v1 + negative)
# ---------------------------------------------------------------------------


@PROP_SETTINGS
@given(ev_type=paymos_webhook_event_types())
def test_paymos_webhook_event_types_exact_18(ev_type: str) -> None:
    assert len(WEBHOOK_EVENTS) == 18
    assert ev_type in WEBHOOK_EVENTS


@PROP_SETTINGS
@given(event=paymos_webhook_events())
def test_paymos_webhook_events_valid_rfc8259_and_domain_invariants(event: dict) -> None:
    raw = json.dumps(event, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    parsed = decode_and_validate_payload(raw, require_known_event_type=True)
    assert parsed.event_id == event["event_id"]
    assert parsed.event_type == event["event_type"]
    assert parsed.is_known_event_type is True
    assert isinstance(parsed.is_test, bool)

    ev_type = parsed.event_type
    data = parsed.data
    if ev_type.startswith("invoice."):
        assert "invoice_id" in data
        assert "products" not in data
        assert "products" not in data["order"]
        assert data["payment"]["network"] in DEPOSIT_NETWORKS
        assert data["payment"]["currency"] in CRYPTO_CURRENCIES
        if ev_type == "invoice.paid_late":
            assert data["status"] in ("expired", "underpaid")
            assert data["status"] != "paid"
            assert data["is_final"] is True
            assert isinstance(data["paid_late_at"], int)
    elif ev_type.startswith("withdrawal."):
        assert "withdrawal_id" in data
        assert data["network"] in WITHDRAWAL_NETWORKS
        assert data["network"] not in ("NEAR", "SUI")
        assert data["currency"] in CRYPTO_CURRENCIES
    else:
        assert ev_type.startswith("payment_channel.deposit.")
        assert data["network"] in PAYMENT_CHANNEL_NETWORKS
        assert data["network"] not in ("NEAR", "SUI")
        assert data["currency"] in CRYPTO_CURRENCIES


@PROP_SETTINGS
@given(event=paymos_webhook_events(event_type="invoice.paid_late"))
def test_paymos_invoice_paid_late_keeps_terminal_expired_or_underpaid_status(event: dict) -> None:
    """Paymos canon: invoice.paid_late is note-only on already-terminal expired/underpaid invoices."""
    assert event["event_type"] == "invoice.paid_late"
    data = event["data"]
    assert data["status"] in ("expired", "underpaid")
    assert data["status"] != "paid"
    assert data["is_final"] is True
    assert isinstance(data["paid_late_at"], int)
    assert data["paid_late_at"] == event["occurred_at"]


@PROP_SETTINGS
@given(req=paymos_signed_webhook_requests(valid_signature=True))
def test_paymos_signed_webhook_requests_valid_pass_full_pipeline(
    req: SignedWebhookRequest,
) -> None:
    headers, raw_body, secret, timestamp, event = req
    body_bytes, sig_hdr = validate_http_webhook_request(
        method="POST",
        headers=headers,
        raw_body=raw_body,
    )
    assert body_bytes == raw_body
    assert sig_hdr == headers[WEBHOOK_SIGNATURE_HEADER]

    parsed_ev, ver_res = verify_http_webhook_request(
        method="POST",
        headers=headers,
        raw_body=raw_body,
        secret=secret,
        now_seconds=timestamp,
        tolerance_seconds=300,
        require_known_event_type=True,
    )
    assert ver_res.valid is True
    assert parsed_ev.event_id == event["event_id"]
    assert parsed_ev.event_type == event["event_type"]


@PROP_SETTINGS
@given(
    req=paymos_signed_webhook_requests(
        secret="whsec_" + "primaryRotateKey01",
        previous_secret="whsec_" + "previousRotateKey02",
        valid_signature=True,
        include_dual_v1=True,
    )
)
def test_paymos_signed_webhook_requests_dual_v1_rotation(req: SignedWebhookRequest) -> None:
    headers, raw_body, secret, timestamp, _ = req
    sig_hdr = headers[WEBHOOK_SIGNATURE_HEADER]
    assert sig_hdr.count(",v1=") == 2

    res_primary = verify_webhook_signature_detailed(
        raw_body,
        sig_hdr,
        secret,
        now_seconds=timestamp,
        tolerance_seconds=0,
    )
    assert res_primary.valid is True
    assert res_primary.matched_secret_slot == "primary"

    # Also verify with rotated previous secret slot
    alt_primary = "whsec_" + "brandNewPrimary99"
    res_prev = verify_webhook_signature_detailed(
        raw_body,
        sig_hdr,
        alt_primary,
        previous_secret="whsec_" + "previousRotateKey02",
        now_seconds=timestamp,
        tolerance_seconds=0,
    )
    assert res_prev.valid is True
    assert res_prev.matched_secret_slot == "previous"


@PROP_SETTINGS
@given(req=paymos_signed_webhook_requests(valid_signature=False, tolerance_seconds=300))
def test_paymos_signed_webhook_requests_invalid_fail_closed(req: SignedWebhookRequest) -> None:
    headers, raw_body, secret, timestamp, _ = req
    with pytest.raises(Exception):
        verify_http_webhook_request(
            method="POST",
            headers=headers,
            raw_body=raw_body,
            secret=secret,
            now_seconds=timestamp,
            tolerance_seconds=300,
        )
    sig_hdr = headers.get(WEBHOOK_SIGNATURE_HEADER)
    res = verify_webhook_signature_detailed(
        raw_body,
        sig_hdr,
        secret,
        now_seconds=timestamp,
        tolerance_seconds=300,
    )
    assert res.valid is False


# ---------------------------------------------------------------------------
# RFC 9457 ProblemDetails & Signed API v1 requests
# ---------------------------------------------------------------------------


@PROP_SETTINGS
@given(
    problem=paymos_problem_details(),
    problem_json=paymos_problem_details(status=400, as_json=True),
)
def test_paymos_problem_details_roundtrip_and_headers(
    problem: ProblemDetails,
    problem_json: str,
) -> None:
    assert 400 <= problem.status <= 599
    assert problem.type == "about:blank" or problem.type.startswith("https://paymos.io/docs/errors/codes#")
    reparsed = parse_problem_details(problem.to_json(), expected_status=problem.status)
    assert reparsed == problem

    hdrs = problem_response_headers()
    assert hdrs["Content-Type"] == "application/problem+json; charset=utf-8"
    assert hdrs["X-Content-Type-Options"] == "nosniff"
    assert hdrs["Cache-Control"] == "no-store"

    parsed_400 = parse_problem_details(problem_json, expected_status=400)
    assert parsed_400 is not None
    assert parsed_400.status == 400


@PROP_SETTINGS
@given(req=paymos_signed_api_requests())
def test_paymos_signed_api_requests_canonical_resigning(req: SignedApiRequest) -> None:
    assert req.base_url == API_BASE_URL
    assert req.api_secret.startswith(("sk_live_", "sk_test_"))
    assert req.headers["Authorization"] == req.authorization
    assert req.headers["X-Request-Timestamp"] == str(req.timestamp)
    assert req.authorization.startswith(f"HMAC-SHA256 {req.api_key}:")
    if req.body == "":
        assert req.body_hash == ""
    else:
        assert len(req.body_hash) == 64

    # Re-signing exact components must produce byte-identical HMAC signature
    resigned = sign_request(
        req.api_key,
        req.api_secret,
        req.timestamp,
        req.method,
        req.path,
        query=req.query,
        body=req.body,
        base_url=req.base_url,
    )
    assert resigned.signature == req.signature
    assert resigned.authorization == req.authorization
    assert req.api_secret not in repr(req)
    assert req.signature not in repr(req)


# ---------------------------------------------------------------------------
# Adversarial secret redaction property fuzzing
# ---------------------------------------------------------------------------


@settings(max_examples=80, deadline=None)
@given(case=paymos_secret_redaction_adversarial_inputs())
def test_paymos_adversarial_redaction_inputs_always_caught(
    case: RedactionAdversarialCase,
) -> None:
    payload, marker, category, explicit_secrets = case
    red = redact_secrets(payload, explicit_secrets)
    assert marker not in red, f"redact_secrets leaked {marker!r} in category={category}: {red!r}"
    assert REDACTED in red
    assert "\x1b[R" not in red
    assert redact_secrets(red, explicit_secrets) == red

    disp = sanitize_for_display(payload, explicit_secrets)
    assert marker not in disp, f"sanitize_for_display leaked {marker!r} in category={category}: {disp!r}"
    assert sanitize_for_display(disp, explicit_secrets) == disp


# ---------------------------------------------------------------------------
# Deterministic shrinking & Hypothesis entry-point type registration
# ---------------------------------------------------------------------------


def test_deterministic_shrinking() -> None:
    min_usdt = find(paymos_amounts("USDT"), lambda s: True)
    assert min_usdt == "0.01"

    min_xaut = find(paymos_amounts("XAUT"), lambda s: True)
    assert min_xaut == "0.000001"

    min_jpy = find(paymos_amounts("JPY"), lambda s: True)
    assert min_jpy == "1"

    min_kwd = find(paymos_amounts("KWD"), lambda s: True)
    assert min_kwd == "0.001"

    min_stable = find(paymos_stablecoins(), lambda s: True)
    assert min_stable == "USDT"

    min_chain = find(paymos_invoice_status_transitions(valid=True), lambda c: len(c) >= 2)
    assert len(min_chain) == 2
    assert can_transition_invoice_status(min_chain[0], min_chain[1])


@PROP_SETTINGS
@given(
    status_enum=st.from_type(InvoiceStatus),
    field_err=st.from_type(FieldError),
    problem=st.from_type(ProblemDetails),
    webhook_ev=st.from_type(PaymosWebhookEvent),
    signed_wh=st.from_type(SignedWebhookRequest),
    signed_api=st.from_type(SignedApiRequest),
    adv=st.from_type(RedactionAdversarialCase),
)
def test_hypothesis_entrypoint_from_type_registrations(
    status_enum: InvoiceStatus,
    field_err: FieldError,
    problem: ProblemDetails,
    webhook_ev: PaymosWebhookEvent,
    signed_wh: SignedWebhookRequest,
    signed_api: SignedApiRequest,
    adv: RedactionAdversarialCase,
) -> None:
    assert isinstance(status_enum, InvoiceStatus)
    assert isinstance(field_err, FieldError)
    assert isinstance(problem, ProblemDetails)
    assert isinstance(webhook_ev, PaymosWebhookEvent)
    assert isinstance(signed_wh, SignedWebhookRequest)
    assert isinstance(signed_api, SignedApiRequest)
    assert isinstance(adv, RedactionAdversarialCase)


def test_entrypoint_is_idempotent_and_validates_strategy_arguments() -> None:
    hypothesis_paymos._hypothesis_entrypoint()
    register_type_strategies()

    with pytest.raises(ValueError):
        paymos_fiat_currencies(minor_units=4)
    with pytest.raises(TypeError):
        paymos_fiat_currencies(minor_units=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        paymos_networks(scope="invalid")
    with pytest.raises(ValueError):
        paymos_amounts("BTC")
    with pytest.raises(ValueError):
        paymos_amounts("USDT", min_minor=10, max_minor=5)
    with pytest.raises(ValueError):
        paymos_checkout_urls(host="evil.example")
    with pytest.raises(ValueError):
        paymos_resource_ids(prefix="pk_")
    with pytest.raises(ValueError):
        paymos_webhook_event_types(category="unknown")
    with pytest.raises(ValueError):
        paymos_signed_api_requests(api_key="pk_test_onlykey")
    with pytest.raises(ValueError):
        paymos_problem_details(status=200)
    with pytest.raises(ValueError):
        paymos_invoice_status_transitions(valid=True, min_length=1)
    # LOW-2: validate min_length/max_length even when valid=False, and cap version <= MAX_VERSION_INT
    with pytest.raises(ValueError):
        paymos_invoice_status_transitions(valid=False, min_length=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        paymos_webhook_events(version=2_147_483_648)

    # MEDIUM-4: paymos_signed_api_requests eager type checks, strategy filter enforcement, and sk_* secrets only
    with pytest.raises(TypeError):
        paymos_signed_api_requests(api_key=123, api_secret=456)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        paymos_signed_api_requests(
            api_key="pk_test_key001",
            api_secret=st.just("sk_test_sec001"),
            environment="live",
        )
    with pytest.raises(ValueError):
        find(
            paymos_signed_api_requests(
                api_key=st.just("pk_test_key001"),
                api_secret=st.just("sk_test_sec001"),
                role="payout",
            ),
            lambda _: True,
        )
    payout_req = find(paymos_signed_api_requests(role="payout"), lambda _: True)
    assert payout_req.api_secret.startswith(("sk_live_", "sk_test_"))

    # MEDIUM-5: 256-char whsec_* secret with valid_signature=False must never crash
    sec256 = "whsec_" + ("a" * 250)
    bad_req_256 = find(
        paymos_signed_webhook_requests(secret=sec256, valid_signature=False),
        lambda r: r.headers.get(WEBHOOK_SIGNATURE_HEADER, "").startswith(f"t={r.timestamp},v1="),
    )
    res_256 = verify_webhook_signature_detailed(
        bad_req_256.raw_body,
        bad_req_256.headers.get(WEBHOOK_SIGNATURE_HEADER),
        sec256,
        now_seconds=bad_req_256.timestamp,
        tolerance_seconds=300,
    )
    assert res_256.valid is False

    # Confirm parse_webhook_event works directly with generated signed request
    req = find(paymos_signed_webhook_requests(valid_signature=True), lambda _: True)
    ev, vr = parse_webhook_event(
        req.raw_body,
        req.headers[WEBHOOK_SIGNATURE_HEADER],
        req.secret,
        now_seconds=req.timestamp,
        tolerance_seconds=300,
    )
    assert vr.valid is True
    assert ev.event_id == req.event["event_id"]
