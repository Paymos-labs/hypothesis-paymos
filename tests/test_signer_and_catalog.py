"""Catalog invariants, origin-lock validation, and Merchant API v1 route/role signer tests."""

from __future__ import annotations

import pytest

from hypothesis_paymos import (
    API_BASE_URL,
    CRYPTO_CURRENCIES,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES,
    FIAT_MINOR_UNITS,
    GOLD_BACKED_ASSETS,
    INVOICE_STATUSES,
    PAYMENT_CHANNEL_NETWORKS,
    STABLECOINS,
    WEBHOOK_EVENTS,
    WITHDRAWAL_NETWORKS,
    format_minor_amount,
    sign_request,
    validate_api_base_url,
    validate_checkout_url,
    validate_invoice_id,
)
from hypothesis_paymos.signer import is_unsigned_route


def test_canonical_catalog_counts_and_strict_separations() -> None:
    assert STABLECOINS == ("USDT", "USDC", "USD1", "DAI")
    assert GOLD_BACKED_ASSETS == ("XAUT",)
    assert "XAUT" not in STABLECOINS
    assert len(CRYPTO_CURRENCIES) == 5

    assert len(FIAT_CURRENCIES) == 45
    assert sorted(k for k, v in FIAT_MINOR_UNITS.items() if v == 0) == ["CLP", "JPY", "KRW", "VND"]
    assert sorted(k for k, v in FIAT_MINOR_UNITS.items() if v == 3) == ["BHD", "KWD"]
    assert len([k for k, v in FIAT_MINOR_UNITS.items() if v == 2]) == 39

    assert len(DEPOSIT_NETWORKS) == 13
    assert len(WITHDRAWAL_NETWORKS) == 11
    assert PAYMENT_CHANNEL_NETWORKS == WITHDRAWAL_NETWORKS
    assert DEPOSIT_ONLY_NETWORKS == ("NEAR", "SUI")
    assert set(DEPOSIT_NETWORKS) - set(WITHDRAWAL_NETWORKS) == {"NEAR", "SUI"}

    assert len(INVOICE_STATUSES) == 9
    assert len(WEBHOOK_EVENTS) == 18

    assert format_minor_amount(1050, "USDT") == "10.50"
    assert format_minor_amount(50_000, "XAUT") == "0.050000"
    assert format_minor_amount(1000, "JPY") == "1000"
    assert format_minor_amount(1250, "KWD") == "1.250"

    # MEDIUM-6: arbitrary-precision formatting (>28 digits and custom decimal precision)
    import decimal

    assert format_minor_amount(10**28 + 1, "USDT") == "100000000000000000000000000.01"
    assert format_minor_amount(10**30 + 1, "XAUT") == "1000000000000000000000000.000001"
    with decimal.localcontext() as ctx:
        ctx.prec = 4
        assert format_minor_amount(123456789, "USDT") == "1234567.89"


def test_origin_lock_and_route_role_enforcement() -> None:
    assert validate_api_base_url(API_BASE_URL) == "https://api.paymos.io"
    assert validate_api_base_url("http://127.0.0.1:8080", allow_loopback_http=True) == "http://127.0.0.1:8080"
    assert validate_api_base_url("http://[::1]:8080", allow_loopback_http=True) == "http://[::1]:8080"

    for bad_origin in (
        "https://evil.example",
        "http://api.paymos.io",
        "https://api.paymos.io:443",
        "https://api.paymos.io/v1",
        "http://127.0.0.1:8080",
        "http://127.0.0.1:08080",
    ):
        with pytest.raises(ValueError):
            validate_api_base_url(bad_origin)

    # /v1/time is unsigned and MUST NEVER be signed
    assert is_unsigned_route("/v1/time") is True
    assert is_unsigned_route("/v1/sandbox/time") is True
    with pytest.raises(ValueError):
        sign_request("pk_test_k1", "sk_test_s1", 1700000000, "GET", "/v1/time")

    # Payment vs Payout role separation
    with pytest.raises(ValueError):
        sign_request("pk_test_k1", "sk_test_s1", 1700000000, "GET", "/v1/balances")
    with pytest.raises(ValueError):
        sign_request("rk_test_k1", "rs_test_s1", 1700000000, "GET", "/v1/invoices")

    # Live key cannot call /v1/sandbox/*
    live_key = "_".join(("pk", "live", "key01"))
    live_sec = "_".join(("sk", "live", "sec01"))
    with pytest.raises(ValueError):
        sign_request(live_key, live_sec, 1700000000, "POST", "/v1/sandbox/invoices/inv_1/simulate-payment")

    # Widget key and mismatched roles/environments rejected
    with pytest.raises(ValueError):
        sign_request("wgt_public1", "sk_test_s1", 1700000000, "GET", "/v1/invoices")
    with pytest.raises(ValueError):
        sign_request("pk_test_k1", "rs_test_s1", 1700000000, "GET", "/v1/invoices")
    with pytest.raises(ValueError):
        sign_request("pk_test_k1", live_sec, 1700000000, "GET", "/v1/invoices")

    # Benign *_live_* IDs allowed; credential prefixes rejected
    assert validate_invoice_id("inv_orders_live_1") == "inv_orders_live_1"
    assert validate_checkout_url("https://checkout.paymos.io/invoice/inv_orders_live_1").endswith("inv_orders_live_1")
    for bad_id in ("pk_test_1", "sk_", "inv_-rk_1", "wgt_1"):
        with pytest.raises(ValueError):
            validate_invoice_id(bad_id)
