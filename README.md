# hypothesis-paymos

Shrinking-friendly [Hypothesis](https://hypothesis.readthedocs.io/) property-based testing strategies for the [Paymos](https://paymos.io/) Merchant API v1, signed webhooks, Hosted Checkout URLs, RFC 9457 `ProblemDetails`, and adversarial log-redaction fuzzing.

- **Python**: `>= 3.10` (fully typed, PEP 561 `py.typed`)
- **Runtime dependency**: `hypothesis>=6.100,<7` only (zero extra HTTP or web framework dependencies)
- **Hypothesis entry point**: automatically registers Paymos domain types for `hypothesis.strategies.from_type(...)`
- **Canonical wire truth**: pinned against the Paymos Merchant API v1 conformance contract (`https://api.paymos.io`)

## Installation

```bash
pip install hypothesis-paymos
```

## Quick Start

```python
from decimal import Decimal
from hypothesis import given
from hypothesis_paymos import (
    can_transition_invoice_status,
    is_valid_checkout_url,
    paymos_amounts,
    paymos_invalid_checkout_urls,
    paymos_invoice_status_transitions,
    paymos_secret_redaction_adversarial_inputs,
    paymos_signed_webhook_requests,
    redact_secrets,
    verify_http_webhook_request,
)


@given(amount=paymos_amounts("XAUT"))
def test_xaut_invoice_amounts_have_6_decimals(amount: str) -> None:
    assert "." in amount
    assert len(amount.split(".")[1]) == 6
    assert Decimal(amount) > 0


@given(req=paymos_signed_webhook_requests(valid_signature=True))
def test_webhook_handler_verifies_canonical_deliveries(req) -> None:
    headers, raw_body, secret, timestamp, event = req
    parsed, result = verify_http_webhook_request(
        method="POST",
        headers=headers,
        raw_body=raw_body,
        secret=secret,
        now_seconds=timestamp,
    )
    assert result.valid is True
    assert parsed.event_id == event["event_id"]


@given(bad_url=paymos_invalid_checkout_urls())
def test_checkout_redirect_allowlist_blocks_attacks(bad_url: str) -> None:
    assert is_valid_checkout_url(bad_url) is False


@given(pair=paymos_invoice_status_transitions(valid=False))
def test_state_machine_rejects_invoice_regressions(pair: tuple[str, str]) -> None:
    current, next_status = pair
    assert can_transition_invoice_status(current, next_status) is False


@given(case=paymos_secret_redaction_adversarial_inputs())
def test_log_redactor_blocks_ansi_and_escape_evasions(case) -> None:
    out = redact_secrets(case.payload, case.explicit_secrets)
    assert case.secret_marker not in out
```

## Strategies Reference

All strategies are re-exported from the top-level `hypothesis_paymos` package (and live in `hypothesis_paymos.strategies`):

| Strategy | Description |
| --- | --- |
| `paymos_stablecoins()` | Exact 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 invoice decimals), kept strictly separate from gold-backed `XAUT`. |
| `paymos_gold_assets()` | Gold-backed `XAUT` (6 invoice decimals). |
| `paymos_crypto_assets()` | All 5 supported crypto assets (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`). |
| `paymos_fiat_currencies(minor_units=None)` | Exact 45 ISO 4217 fiat invoicing currencies (`0`: `JPY/KRW/VND/CLP`; `3`: `BHD/KWD`; `2`: remaining 39). |
| `paymos_networks(scope="deposit")` | Exact 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) or 11 `"withdrawal"` / `"payment_channel"` networks (strictly excluding deposit-only `NEAR` and `SUI`). |
| `paymos_amounts(currency=None, *, min_minor=1, max_minor=...)` | Exact fixed-decimal strings formatted via arbitrary-precision minor-unit scaling (zero floating-point drift, clean shrinking down to `"0.01"` / `"0.000001"` / `"1"` / `"0.001"`). |
| `paymos_currency_amounts(currency=None, ...)` | Paired `(currency, amount_str)` tuples with matched minor-unit precision. |
| `paymos_resource_ids(prefix="inv_")` | Valid 1..128 ASCII resource identifiers rejecting credential prefixes (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`) while exercising safe IDs such as `inv_orders_live_1`. |
| `paymos_checkout_urls(host=None)` | Strictly allowlisted Hosted Checkout URLs (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`). |
| `paymos_invalid_checkout_urls()` | Adversarial URLs (`javascript:`, `data:`, userinfo `@`, explicit ports, traversal, percent-encoding, matrix params, query/fragment injection, credential-prefixed IDs). |
| `paymos_invoice_statuses(*, terminal=None)` | Exact 9 wire `InvoiceStatus` values (`awaiting_client`, `awaiting_payment`, `confirming`, `underpaid_waiting`, `paid`, `paid_over`, `underpaid`, `expired`, `cancelled`). |
| `paymos_invoice_status_transitions(*, valid=True)` | Monotonic valid transition chains (`valid=True`) and invalid regression pairs (`valid=False`). |
| `paymos_webhook_event_types(*, category=None)` | Exact 18 canonical Paymos webhook event types across invoices, Payment Channels, and withdrawals/refunds. |
| `paymos_webhook_events(event_type=None, *, is_test=None)` | Strict RFC 8259 webhook event dicts matching Paymos envelope schema and preserving JSON `null` values in `data`. |
| `paymos_signed_webhook_requests(*, secret=None, previous_secret=None, valid_signature=True, ...)` | Generates `(headers, raw_body, secret, timestamp, event)` tuples (`SignedWebhookRequest`) with canonical `X-Webhook-Signature: t={unix},v1={64-lower-hex}` (including dual-`v1=` rotation and negative tampered/expired/wrong-header deliveries). |
| `paymos_problem_details(status=None, *, as_json=False)` | Valid RFC 9457 `ProblemDetails` objects or JSON strings (`application/problem+json; charset=utf-8`, `https://paymos.io/docs/errors/codes#<code>` or `about:blank`). |
| `paymos_signed_api_requests(*, api_key=None, api_secret=None, ...)` | Canonical signed Paymos Merchant API v1 requests (`Authorization: HMAC-SHA256 ...`, `X-Request-Timestamp`, RFC 3986 sorted query, exact SHA-256 body hash) across `pk_*` Payment and `rk_*` Payout routes on `https://api.paymos.io`. |
| `paymos_secret_redaction_adversarial_inputs()` | Fuzzing inputs combining 7-bit/8-bit C1 ANSI controls, all 5 ECMA-48 control-string families (OSC, DCS, SOS, PM, APC), nF ESC & CSI lead swallows, VT100/2-byte ESCs, trailing-delimiter `Basic`, multi-pass percent/JSON/12-zero braced Unicode escapes, and multi-byte UTF-8 to harden downstream log redactors. |

## Automatic `from_type()` Registration

Installing `hypothesis-paymos` automatically registers Paymos domain types with Hypothesis via the standard `[project.entry-points.hypothesis]` hook (or call `register_type_strategies()` explicitly):

```python
from hypothesis import given, strategies as st
from hypothesis_paymos import InvoiceStatus, PaymosWebhookEvent, ProblemDetails


@given(
    status=st.from_type(InvoiceStatus),
    problem=st.from_type(ProblemDetails),
    event=st.from_type(PaymosWebhookEvent),
)
def test_from_type_support(status, problem, event) -> None:
    assert 400 <= problem.status <= 599
    assert event.is_known_event_type
```

## Hardened Utilities Included

Alongside the strategies, `hypothesis-paymos` ships hardened, zero-dependency Python helpers aligned with the Paymos API contract:

- **`hypothesis_paymos.webhook`**: Constant-time branchless `hmac.compare_digest` verification for `X-Webhook-Signature` (primary + rotated `previous_secret`), strict HTTP framing order (`405 -> 413 -> 415 Content-Encoding -> 400 -> 415 Content-Type -> 401 -> 400 JSON`), `0..86400s` replay tolerance, and strict RFC 8259 JSON parsing.
- **`hypothesis_paymos.signer`**: Canonical Paymos Merchant API v1 `HMAC-SHA256` request signing on `https://api.paymos.io` with RFC 3986 query canonicalization and Payment (`pk_*`) vs Payout (`rk_*`) route-role validation.
- **`hypothesis_paymos.problem_details`**: Strict RFC 9457 `ProblemDetails` parsing, safe `code`/`type` URI validation, and header collision prevention (`Content-Type: application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).
- **`hypothesis_paymos.redactor`**: Strictly O(N) ANSI/C1/escape-aware secret redactor and log sanitizer.

## Paymos Documentation

- [Testing & Sandbox Guide](https://paymos.io/docs/testing)
- [Paymos Overview](https://paymos.io/docs/overview)
- [Server SDKs](https://paymos.io/docs/server-sdks)
- [Webhooks Guide](https://paymos.io/docs/webhooks)
- [Webhook Verification](https://paymos.io/docs/webhooks/verify)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)

Paymos operates a custodial processing model supporting 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT` across 13 deposit networks (11 withdrawal networks; `NEAR` and `SUI` are deposit-only). Standard incoming processing is 1.0% (reduced down to 0.3% on request for high-volume merchants), with 0% Paymos withdrawal commission (disclosed subsidised network fee only).

## License

MIT — see [LICENSE](LICENSE).
