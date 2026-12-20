"""Shrinking-friendly Hypothesis strategies for Paymos Merchant API v1, webhooks, and security testing.

All strategies are deterministic, composable, strictly aligned with the Paymos Merchant API v1
wire contract (``https://api.paymos.io``), and designed to run cleanly under Hypothesis with
zero ``HealthCheck`` warnings and clean shrinking toward minimal canonical examples.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, NamedTuple
from urllib.parse import quote

from hypothesis import strategies as st
from hypothesis.strategies import SearchStrategy

from .catalog import (
    API_BASE_URL,
    CHECKOUT_HOSTS,
    CHECKOUT_INVOICE_PREFIX,
    CRYPTO_CURRENCIES,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES,
    FIAT_MINOR_UNITS,
    GOLD_BACKED_ASSETS,
    INVOICE_STATUSES,
    INVOICE_WEBHOOK_EVENTS,
    OPEN_INVOICE_STATUSES,
    PAY_INVOICE_PREFIX,
    PAYMENT_CHANNEL_NETWORKS,
    PAYMENT_CHANNEL_WEBHOOK_EVENTS,
    REFUND_MODES,
    STABLECOINS,
    SUPPORTED_CURRENCIES,
    TERMINAL_INVOICE_STATUSES,
    WEBHOOK_EVENTS,
    WEBHOOK_SIGNATURE_HEADER,
    WITHDRAWAL_NETWORKS,
    WITHDRAWAL_WEBHOOK_EVENTS,
    InvoiceStatus,
    build_hosted_checkout_url,
    can_transition_invoice_status,
    format_minor_amount,
    is_supported_currency,
    is_webhook_event,
)
from .problem_details import (
    FieldError,
    ProblemDetails,
    default_code_for_status,
    default_title_for_status,
    problem_type_uri,
)
from .redactor import (
    REDACTED,
    KeyEnvironment,
    KeyRole,
    classify_api_key,
    contains_anchored_secret_prefix,
    mask_key,
    validate_api_secret,
    validate_credential_pair,
    validate_webhook_secret,
)
from .signer import SignedRequest, sign_request
from .webhook import (
    FORBIDDEN_SIGNATURE_ALIASES,
    MAX_VERSION_INT,
    PaymosWebhookEvent,
    build_webhook_signature_header,
    sign_webhook_payload,
    validate_webhook_envelope,
)

__all__ = (
    "RedactionAdversarialCase",
    "SignedApiRequest",
    "SignedWebhookRequest",
    "paymos_amounts",
    "paymos_checkout_urls",
    "paymos_crypto_assets",
    "paymos_currency_amounts",
    "paymos_fiat_currencies",
    "paymos_gold_assets",
    "paymos_invalid_checkout_urls",
    "paymos_invoice_status_transitions",
    "paymos_invoice_statuses",
    "paymos_networks",
    "paymos_problem_details",
    "paymos_resource_ids",
    "paymos_secret_redaction_adversarial_inputs",
    "paymos_signed_api_requests",
    "paymos_signed_webhook_requests",
    "paymos_stablecoins",
    "paymos_webhook_event_types",
    "paymos_webhook_events",
    "register_type_strategies",
)

# Exact fiat currency buckets grouped by ISO 4217 minor units.
_FIAT_BY_MINOR_UNITS: dict[int, tuple[str, ...]] = {
    0: tuple(code for code, dp in FIAT_MINOR_UNITS.items() if dp == 0),
    2: tuple(code for code, dp in FIAT_MINOR_UNITS.items() if dp == 2),
    3: tuple(code for code, dp in FIAT_MINOR_UNITS.items() if dp == 3),
}

_RESOURCE_ID_PREFIX_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z", re.ASCII)
_ALNUM_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
_SAFE_ID_CHARS = _ALNUM_CHARS + "_-"
_LOWER_HEX_CHARS = "0123456789abcdef"
_BASE58_CHARS = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_TON_B64URL_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

# Realistic timestamp bounds (2023-11-14 .. 2030-01-01) so generated timestamps stay
# strictly canonical and close to contract.json's 1700000000 baseline.
_MIN_TS = 1_700_000_000
_MAX_TS = 1_893_456_000

_PROBLEM_STATUS_CODES: tuple[int, ...] = (
    400,
    401,
    403,
    404,
    405,
    409,
    410,
    413,
    415,
    422,
    429,
    500,
    502,
    503,
    504,
)

_SAFE_PROBLEM_CODES: dict[int, tuple[str, ...]] = {
    400: ("validation", "validation_failed", "invalid_payload", "invalid_header", "invalid_amount"),
    401: ("authentication", "invalid_signature", "timestamp_expired"),
    403: ("permission", "forbidden_role", "sandbox_key_required"),
    404: ("not_found", "invoice_not_found", "withdrawal_not_found"),
    405: ("method_not_allowed",),
    409: ("conflict", "duplicate_event", "idempotency_conflict"),
    410: ("gone", "invoice_expired"),
    413: ("payload_too_large",),
    415: ("unsupported_media_type",),
    422: ("validation", "unsupported_network", "invalid_precision"),
    429: ("rate_limit",),
    500: ("server", "internal_error"),
    502: ("bad_gateway",),
    503: ("unavailable",),
    504: ("request_timeout",),
}

_SAFE_FIELD_NAMES: tuple[str, ...] = (
    "amount",
    "currency",
    "network",
    "address",
    "destination_address",
    "project_id",
    "invoice_id",
    "external_order_id",
    "client_request_id",
    "mode",
    "products",
)

_SAFE_FIELD_ERROR_CODES: tuple[str, ...] = (
    "field_required",
    "invalid_format",
    "invalid_decimal_scale",
    "unsupported_network",
    "out_of_range",
)

_BENIGN_LIVE_TEST_IDS: tuple[str, ...] = (
    "orders_live_1",
    "task_live_1",
    "desk_live_1",
    "work_test_1",
    "checkout_live_42",
)

# Precomputed valid transition graph and exact invalid regression pairs for the 9 wire statuses.
_VALID_NEXT_STATUSES: dict[str, tuple[str, ...]] = {
    cur: tuple(nxt for nxt in INVOICE_STATUSES if can_transition_invoice_status(cur, nxt))
    for cur in INVOICE_STATUSES
}

_INVALID_TRANSITION_PAIRS: tuple[tuple[str, str], ...] = tuple(
    (cur, nxt)
    for cur in INVOICE_STATUSES
    for nxt in INVOICE_STATUSES
    if not can_transition_invoice_status(cur, nxt)
)

_INVOICE_EVENT_TO_STATUS: dict[str, str] = {
    "invoice.awaiting_payment": "awaiting_payment",
    "invoice.confirming": "confirming",
    "invoice.underpaid_waiting": "underpaid_waiting",
    "invoice.paid": "paid",
    "invoice.paid_over": "paid_over",
    "invoice.underpaid": "underpaid",
    "invoice.expired": "expired",
    "invoice.cancelled": "cancelled",
}

_WITHDRAWAL_EVENT_TO_STATUS: dict[str, str] = {
    "withdrawal.created": "created",
    "withdrawal.processing": "signed",
    "withdrawal.completed": "completed",
    "withdrawal.failed": "failed",
    "withdrawal.cancelled": "cancelled",
    "withdrawal.completion_rewound": "signed",
}

_CHANNEL_EVENT_TO_STATUS: dict[str, str] = {
    "payment_channel.deposit.confirming": "confirming",
    "payment_channel.deposit.confirmed": "confirmed",
    "payment_channel.deposit.reorged": "reorged",
}

_PAYMENT_ROUTES: tuple[tuple[str, str, bool], ...] = (
    ("POST", "/v1/invoices", True),
    ("GET", "/v1/invoices", False),
    ("GET", "/v1/invoices/{id}", False),
    ("POST", "/v1/invoices/{id}/cancel", False),
    ("POST", "/v1/invoices/{id}/confirm-payment", False),
    ("POST", "/v1/payment-channels", True),
    ("GET", "/v1/payment-channels", False),
    ("GET", "/v1/payment-channels/{id}", False),
    ("POST", "/v1/payment-channels/{id}/block", False),
    ("POST", "/v1/payment-channels/{id}/unblock", False),
    ("GET", "/v1/payment-channel-deposits", False),
    ("GET", "/v1/payment-channel-deposits/{id}", False),
    ("POST", "/v1/refunds", True),
    ("GET", "/v1/refunds", False),
    ("GET", "/v1/refunds/{id}", False),
)

_PAYMENT_SANDBOX_ROUTES: tuple[tuple[str, str, bool], ...] = (
    ("POST", "/v1/sandbox/invoices/{id}/simulate-payment", True),
    ("POST", "/v1/sandbox/payment-channels/{id}/simulate-deposit", True),
    ("POST", "/v1/sandbox/refunds/{id}/simulate", True),
)

_PAYOUT_ROUTES: tuple[tuple[str, str, bool], ...] = (
    ("GET", "/v1/balances", False),
    ("POST", "/v1/withdrawals", True),
    ("GET", "/v1/withdrawals", False),
    ("GET", "/v1/withdrawals/{id}", False),
    ("POST", "/v1/withdrawals/{id}/cancel", False),
)

_PAYOUT_SANDBOX_ROUTES: tuple[tuple[str, str, bool], ...] = (
    ("POST", "/v1/sandbox/withdrawals/{id}/simulate-completion", True),
)


class SignedWebhookRequest(NamedTuple):
    """Generated webhook request tuple ``(headers, raw_body, secret, timestamp, event)``.

    Supports both tuple unpacking (``headers, raw_body, secret, ts, event = req``)
    and named attribute access (``req.headers``, ``req.raw_body``, etc.).
    """

    headers: dict[str, str]
    raw_body: bytes
    secret: str
    timestamp: int
    event: dict[str, Any]


@dataclass(frozen=True)
class SignedApiRequest:
    """Generated canonical signed Paymos Merchant API v1 request with redacted ``repr``."""

    method: str
    path: str
    query: str
    body: str
    base_url: str
    api_key: str
    api_secret: str
    timestamp: int
    headers: MappingProxyType[str, str]
    signature: str
    authorization: str
    body_hash: str
    string_to_sign: str
    role: KeyRole
    environment: KeyEnvironment
    signed: SignedRequest

    def __repr__(self) -> str:
        return (
            f"SignedApiRequest(method={self.method!r}, path={self.path!r}, query={self.query!r}, "
            f"base_url={self.base_url!r}, api_key={mask_key(self.api_key)!r}, "
            f"api_secret='{REDACTED}', timestamp={self.timestamp!r}, "
            f"role={self.role.value!r}, environment={self.environment.value!r})"
        )


class RedactionAdversarialCase(NamedTuple):
    """Adversarial secret obfuscation case for property-based log redactor fuzzing."""

    payload: str
    secret_marker: str
    category: str
    explicit_secrets: tuple[str, ...]


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _as_strategy(value: Any) -> SearchStrategy[Any]:
    if isinstance(value, SearchStrategy):
        return value
    return st.just(value)


def _validate_positive_int(name: str, val: Any) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 1:
        raise ValueError(f"{name} must be a positive integer (>= 1).")
    return val


@st.composite
def _network_address(draw: st.DrawFn, network: str) -> str:
    """Generate a syntactically realistic address for the given Paymos network."""
    if network == "TON":
        raw_style = draw(st.booleans())
        if raw_style:
            hex64 = draw(st.text(alphabet=_LOWER_HEX_CHARS, min_size=64, max_size=64))
            return f"0:{hex64}"
        prefix = draw(st.sampled_from(("UQ", "EQ")))
        body = draw(st.text(alphabet=_TON_B64URL_CHARS, min_size=46, max_size=46))
        return f"{prefix}{body}"
    if network == "TRC20":
        tail = draw(st.text(alphabet=_BASE58_CHARS, min_size=33, max_size=33))
        return f"T{tail}"
    if network == "SOL":
        return draw(st.text(alphabet=_BASE58_CHARS, min_size=32, max_size=44))
    if network == "NEAR":
        slug = draw(st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=4, max_size=16))
        return f"{slug}.near"
    if network == "SUI":
        hex64 = draw(st.text(alphabet=_LOWER_HEX_CHARS, min_size=64, max_size=64))
        return f"0x{hex64}"
    # EVM chains (ERC20, BEP20, POLYGON, ARBITRUM, OPTIMISM, BASE, AVAX, PLASMA)
    hex40 = draw(st.text(alphabet=_LOWER_HEX_CHARS, min_size=40, max_size=40))
    return f"0x{hex40}"


@st.composite
def _synthetic_webhook_secret(draw: st.DrawFn) -> str:
    """Generate a synthetic ``whsec_*`` secret dynamically (zero hardcoded constants)."""
    suffix = draw(st.text(alphabet=_ALNUM_CHARS, min_size=12, max_size=32))
    return "whsec_" + suffix


@st.composite
def _synthetic_api_credentials(
    draw: st.DrawFn,
    *,
    role: KeyRole,
    environment: KeyEnvironment,
) -> tuple[str, str]:
    key_prefix = ("pk" if role is KeyRole.PAYMENT else "rk") + "_" + (
        "live" if environment is KeyEnvironment.LIVE else "test"
    )
    sec_role = "sk"
    sec_prefix = sec_role + "_" + ("live" if environment is KeyEnvironment.LIVE else "test")
    key_body = draw(st.text(alphabet=_ALNUM_CHARS, min_size=8, max_size=24))
    sec_body = draw(st.text(alphabet=_ALNUM_CHARS, min_size=12, max_size=24))
    return f"{key_prefix}_{key_body}", f"{sec_prefix}_{sec_body}"


@st.composite
def _field_errors(draw: st.DrawFn) -> FieldError:
    code = draw(st.sampled_from(_SAFE_FIELD_ERROR_CODES))
    field_name = draw(st.one_of(st.none(), st.sampled_from(_SAFE_FIELD_NAMES)))
    message = draw(
        st.sampled_from(
            (
                "Required.",
                "Invalid decimal precision for currency.",
                "Unsupported network for this operation.",
                "Value is outside the permitted range.",
                "Field format is invalid.",
            )
        )
    )
    return FieldError(code=code, field=field_name, message=message)


# ---------------------------------------------------------------------------
# Public Paymos Hypothesis strategies
# ---------------------------------------------------------------------------


def paymos_stablecoins() -> SearchStrategy[str]:
    """Strategy yielding the exact 4 Paymos stablecoins (``USDT``, ``USDC``, ``USD1``, ``DAI``; 2dp).

    Strictly separate from gold-backed ``XAUT`` (see :func:`paymos_gold_assets`).
    """
    return st.sampled_from(STABLECOINS)


def paymos_gold_assets() -> SearchStrategy[str]:
    """Strategy yielding Paymos's gold-backed asset (``XAUT``; 6 invoice decimal places)."""
    return st.sampled_from(GOLD_BACKED_ASSETS)


def paymos_crypto_assets() -> SearchStrategy[str]:
    """Strategy yielding all 5 Paymos crypto assets (4 stablecoins + gold-backed ``XAUT``)."""
    return st.sampled_from(CRYPTO_CURRENCIES)


def paymos_fiat_currencies(minor_units: int | None = None) -> SearchStrategy[str]:
    """Strategy yielding Paymos's 45 supported ISO 4217 fiat currencies.

    Parameters
    ----------
    minor_units:
        Optional precision filter:
        - ``None``: all 45 supported fiats
        - ``0``: exact 4 zero-decimal fiats (``JPY``, ``KRW``, ``VND``, ``CLP``)
        - ``2``: exact 39 two-decimal fiats
        - ``3``: exact 2 three-decimal fiats (``BHD``, ``KWD``)
    """
    if minor_units is None:
        return st.sampled_from(FIAT_CURRENCIES)
    if isinstance(minor_units, bool) or not isinstance(minor_units, int):
        raise TypeError("minor_units must be None or an integer in {0, 2, 3}.")
    bucket = _FIAT_BY_MINOR_UNITS.get(minor_units)
    if bucket is None:
        raise ValueError(f"minor_units must be one of (0, 2, 3); got {minor_units!r}.")
    return st.sampled_from(bucket)


def paymos_networks(scope: str = "deposit") -> SearchStrategy[str]:
    """Strategy yielding Paymos mainnet networks for the given operational ``scope``.

    Parameters
    ----------
    scope:
        - ``"deposit"``: exact 13 mainnet deposit networks
        - ``"withdrawal"``: exact 11 withdrawal networks (strictly excluding ``NEAR`` and ``SUI``)
        - ``"payment_channel"``: exact 11 Payment Channel networks (strictly excluding ``NEAR`` and ``SUI``)
        - ``"deposit_only"``: exact 2 deposit-only networks (``NEAR``, ``SUI``)
    """
    if scope == "deposit":
        return st.sampled_from(DEPOSIT_NETWORKS)
    if scope == "withdrawal":
        return st.sampled_from(WITHDRAWAL_NETWORKS)
    if scope == "payment_channel":
        return st.sampled_from(PAYMENT_CHANNEL_NETWORKS)
    if scope == "deposit_only":
        return st.sampled_from(DEPOSIT_ONLY_NETWORKS)
    raise ValueError(
        "scope must be one of 'deposit', 'withdrawal', 'payment_channel', or 'deposit_only'."
    )


def paymos_amounts(
    currency: str | SearchStrategy[str] | None = None,
    *,
    min_minor: int = 1,
    max_minor: int = 10_000_000_000,
) -> SearchStrategy[str]:
    """Strategy yielding exact fixed-decimal Paymos amount strings (zero floats, clean shrinking).

    Draws integer minor units from ``[min_minor, max_minor]`` and formats with
    :func:`~hypothesis_paymos.catalog.format_minor_amount` using exact :class:`decimal.Decimal`
    precision for stablecoins (2dp), gold-backed ``XAUT`` (6dp), and all 45 ISO 4217 fiats
    (0dp/2dp/3dp).
    """
    lo = _validate_positive_int("min_minor", min_minor)
    hi = _validate_positive_int("max_minor", max_minor)
    if lo > hi:
        raise ValueError("min_minor must be <= max_minor.")

    minor_st = st.integers(min_value=lo, max_value=hi)

    if isinstance(currency, str):
        if not is_supported_currency(currency):
            raise ValueError(f"Unsupported Paymos currency: {currency!r}")
        return minor_st.map(lambda m: format_minor_amount(m, currency))

    cur_st: SearchStrategy[str] = (
        st.sampled_from(SUPPORTED_CURRENCIES) if currency is None else currency
    )
    if not isinstance(cur_st, SearchStrategy):
        raise TypeError("currency must be a currency code string, a SearchStrategy, or None.")

    @st.composite
    def _draw_amount(draw: st.DrawFn) -> str:
        cur = draw(cur_st)
        if not is_supported_currency(cur):
            raise ValueError(f"Unsupported Paymos currency drawn from strategy: {cur!r}")
        minor = draw(minor_st)
        return format_minor_amount(minor, cur)

    return _draw_amount()


def paymos_currency_amounts(
    currency: str | SearchStrategy[str] | None = None,
    *,
    min_minor: int = 1,
    max_minor: int = 10_000_000_000,
) -> SearchStrategy[tuple[str, str]]:
    """Strategy yielding ``(currency, canonical_amount_str)`` pairs with exact minor-unit formatting."""
    lo = _validate_positive_int("min_minor", min_minor)
    hi = _validate_positive_int("max_minor", max_minor)
    if lo > hi:
        raise ValueError("min_minor must be <= max_minor.")

    if isinstance(currency, str):
        if not is_supported_currency(currency):
            raise ValueError(f"Unsupported Paymos currency: {currency!r}")
        cur_st: SearchStrategy[str] = st.just(currency)
    elif currency is None:
        cur_st = st.sampled_from(SUPPORTED_CURRENCIES)
    elif isinstance(currency, SearchStrategy):
        cur_st = currency
    else:
        raise TypeError("currency must be a currency code string, a SearchStrategy, or None.")

    minor_st = st.integers(min_value=lo, max_value=hi)

    @st.composite
    def _draw_pair(draw: st.DrawFn) -> tuple[str, str]:
        cur = draw(cur_st)
        if not is_supported_currency(cur):
            raise ValueError(f"Unsupported Paymos currency drawn from strategy: {cur!r}")
        minor = draw(minor_st)
        return cur, format_minor_amount(minor, cur)

    return _draw_pair()


def paymos_resource_ids(
    prefix: str = "inv_",
    *,
    min_suffix_length: int = 1,
    max_suffix_length: int = 32,
) -> SearchStrategy[str]:
    """Strategy yielding valid Paymos resource IDs (1..128 safe ASCII) without credential prefixes.

    Exercises both random alphanumeric/``_``/``-`` IDs and benign ``*_live_*`` / ``*_test_*``
    identifiers (such as ``inv_orders_live_1``) while guaranteeing no separator-anchored
    credential prefix (``pk_``, ``rk_``, ``sk_``, ``rs_``, ``whsec_``, ``wgt_``) is emitted.
    """
    if not isinstance(prefix, str):
        raise TypeError("prefix must be a string.")
    if prefix != "":
        if not _RESOURCE_ID_PREFIX_RE.fullmatch(prefix):
            raise ValueError(
                "prefix must start with ASCII alphanumeric and contain only [A-Za-z0-9_-] (<= 64 chars)."
            )
        if contains_anchored_secret_prefix(prefix):
            raise ValueError("prefix must not contain a Paymos credential prefix.")

    lo = _validate_positive_int("min_suffix_length", min_suffix_length)
    hi = _validate_positive_int("max_suffix_length", max_suffix_length)
    if lo > hi:
        raise ValueError("min_suffix_length must be <= max_suffix_length.")
    if len(prefix) + hi > 128:
        raise ValueError("len(prefix) + max_suffix_length must be <= 128.")

    @st.composite
    def _draw_id(draw: st.DrawFn) -> str:
        # Periodically exercise benign *_live_* / *_test_* edge-case identifiers.
        benign_candidates = [
            f"{prefix}{tail}"
            for tail in _BENIGN_LIVE_TEST_IDS
            if lo <= len(tail) <= hi
            and len(prefix) + len(tail) <= 128
            and not contains_anchored_secret_prefix(f"{prefix}{tail}")
        ]
        if benign_candidates and draw(st.integers(min_value=0, max_value=9)) == 0:
            return draw(st.sampled_from(tuple(benign_candidates)))

        first = draw(st.sampled_from(_ALNUM_CHARS))
        if hi == 1:
            candidate = f"{prefix}{first}"
        else:
            rest = draw(
                st.text(
                    alphabet=_SAFE_ID_CHARS,
                    min_size=max(0, lo - 1),
                    max_size=hi - 1,
                )
            )
            candidate = f"{prefix}{first}{rest}"

        # Deterministically neutralize any rare randomly synthesized anchored credential prefix
        # without calling Hypothesis .filter() (zero filter_too_much warnings).
        if contains_anchored_secret_prefix(candidate):
            safe_tail = "".join(ch if ch.isalnum() else "0" for ch in candidate[len(prefix) :])
            if prefix == "" and contains_anchored_secret_prefix(safe_tail):
                safe_tail = "id" + safe_tail[: max(0, hi - 2)]
            candidate = f"{prefix}{safe_tail}"
            if contains_anchored_secret_prefix(candidate):
                candidate = f"{prefix}a" + ("0" * max(0, lo - 1))
        return candidate

    return _draw_id()


def paymos_checkout_urls(host: str | None = None) -> SearchStrategy[str]:
    """Strategy yielding strictly allowlisted Paymos Hosted Checkout URLs.

    Permits ONLY ``https://checkout.paymos.io/invoice/{id}`` and ``https://pay.paymos.io/i/{id}``.
    """
    if host is not None and host not in CHECKOUT_HOSTS:
        raise ValueError(f"host must be None or one of {CHECKOUT_HOSTS!r}; got {host!r}.")

    id_st = paymos_resource_ids(prefix="inv_", min_suffix_length=1, max_suffix_length=24)

    if host == "checkout.paymos.io":
        return id_st.map(lambda inv_id: build_hosted_checkout_url(inv_id, short=False))
    if host == "pay.paymos.io":
        return id_st.map(lambda inv_id: build_hosted_checkout_url(inv_id, short=True))

    return st.one_of(
        id_st.map(lambda inv_id: build_hosted_checkout_url(inv_id, short=False)),
        id_st.map(lambda inv_id: build_hosted_checkout_url(inv_id, short=True)),
    )


def paymos_invalid_checkout_urls() -> SearchStrategy[str]:
    """Adversarial strategy yielding invalid Hosted Checkout URLs for negative allowlist testing.

    Covers dangerous schemes (``javascript:``, ``data:``, ``http://``), userinfo spoofing (``@``),
    explicit ports, path traversal, percent-encoding, matrix params, query/fragment injection,
    wrong hosts/paths, credential-prefixed IDs, control characters, whitespace, and oversized URLs.
    """
    safe_tail = st.text(alphabet=_ALNUM_CHARS, min_size=1, max_size=16)
    cred_prefix = st.sampled_from(("pk_", "rk_", "sk_", "rs_", "wgt_", "whsec" + "_"))

    @st.composite
    def _draw_invalid_url(draw: st.DrawFn) -> str:
        tail = draw(safe_tail)
        category = draw(st.integers(min_value=0, max_value=11))
        if category == 0:
            # Dangerous or non-HTTPS schemes
            return draw(
                st.sampled_from(
                    (
                        f"javascript:alert({tail})",
                        f"data:text/html,<script>{tail}</script>",
                        f"vbscript:msgbox({tail})",
                        f"http://checkout.paymos.io/invoice/inv_{tail}",
                        f"http://pay.paymos.io/i/inv_{tail}",
                        f"ftp://checkout.paymos.io/invoice/inv_{tail}",
                    )
                )
            )
        if category == 1:
            # Userinfo / authority confusion
            return draw(
                st.sampled_from(
                    (
                        f"https://checkout.paymos.io@evil.example/invoice/inv_{tail}",
                        f"https://user:pass@checkout.paymos.io/invoice/inv_{tail}",
                        f"https://pay.paymos.io@attacker.example/i/inv_{tail}",
                        f"https://checkout.paymos.io\\@evil.example/invoice/inv_{tail}",
                    )
                )
            )
        if category == 2:
            # Explicit ports (even :443)
            port = draw(st.sampled_from((443, 80, 8443, 8080, 0)))
            return draw(
                st.sampled_from(
                    (
                        f"https://checkout.paymos.io:{port}/invoice/inv_{tail}",
                        f"https://pay.paymos.io:{port}/i/inv_{tail}",
                    )
                )
            )
        if category == 3:
            # Path traversal, percent-encoding, double slashes, matrix params
            return draw(
                st.sampled_from(
                    (
                        f"https://checkout.paymos.io/invoice/../{tail}",
                        f"https://checkout.paymos.io/invoice/%2e%2e/{tail}",
                        f"https://checkout.paymos.io//invoice/inv_{tail}",
                        f"https://pay.paymos.io/i/inv_{tail};role=admin",
                        f"https://checkout.paymos.io/invoice/inv_%31{tail}",
                    )
                )
            )
        if category == 4:
            # Query / fragment injection
            return draw(
                st.sampled_from(
                    (
                        f"{CHECKOUT_INVOICE_PREFIX}inv_{tail}?redirect=https://evil.example",
                        f"{PAY_INVOICE_PREFIX}inv_{tail}#fragment",
                        f"{CHECKOUT_INVOICE_PREFIX}inv_{tail}?a=1",
                    )
                )
            )
        if category == 5:
            # Lookalike host or swapped path prefix
            return draw(
                st.sampled_from(
                    (
                        f"https://checkout.paymos.io.evil.example/invoice/inv_{tail}",
                        f"https://evil-checkout.paymos.io/invoice/inv_{tail}",
                        f"https://checkout.paymos.io/i/inv_{tail}",
                        f"https://pay.paymos.io/invoice/inv_{tail}",
                        f"https://api.paymos.io/invoice/inv_{tail}",
                    )
                )
            )
        if category == 6:
            # Anchored credential prefixes embedded in the invoice ID
            pref = draw(cred_prefix)
            return draw(
                st.sampled_from(
                    (
                        f"{CHECKOUT_INVOICE_PREFIX}{pref}{tail}",
                        f"{PAY_INVOICE_PREFIX}{pref}{tail}",
                        f"{CHECKOUT_INVOICE_PREFIX}inv-{pref}{tail}",
                    )
                )
            )
        if category == 7:
            # Missing / empty ID or trailing slash
            return draw(
                st.sampled_from(
                    (
                        "",
                        "   ",
                        CHECKOUT_INVOICE_PREFIX,
                        PAY_INVOICE_PREFIX,
                        f"{CHECKOUT_INVOICE_PREFIX}inv_{tail}/",
                    )
                )
            )
        if category == 8:
            # Control characters / CRLF / whitespace injection
            ctrl = draw(st.sampled_from(("\r\n", "\n", "\x00", "\x1b[31m", " ", "\t")))
            return f"{CHECKOUT_INVOICE_PREFIX}inv_{tail}{ctrl}"
        if category == 9:
            # Oversized invoice ID (>128 chars) or URL (>2048 chars)
            return f"{CHECKOUT_INVOICE_PREFIX}inv_" + ("a" * 130)
        if category == 10:
            # Non-ASCII homoglyph or Unicode
            return f"https://checkout.paymos.io/invoice/inv_{tail}é"
        # Leading hyphen / underscore in ID
        return f"{CHECKOUT_INVOICE_PREFIX}-inv_{tail}"

    return _draw_invalid_url()


def paymos_invoice_statuses(*, terminal: bool | None = None) -> SearchStrategy[str]:
    """Strategy yielding the exact 9 canonical wire ``InvoiceStatus`` values.

    Parameters
    ----------
    terminal:
        - ``None``: all 9 statuses
        - ``True``: exact 5 terminal statuses (``paid``, ``paid_over``, ``underpaid``, ``expired``, ``cancelled``)
        - ``False``: exact 4 open statuses (``awaiting_client``, ``awaiting_payment``, ``confirming``, ``underpaid_waiting``)
    """
    if terminal is None:
        return st.sampled_from(INVOICE_STATUSES)
    if not isinstance(terminal, bool):
        raise TypeError("terminal must be None or a bool.")
    return st.sampled_from(TERMINAL_INVOICE_STATUSES if terminal else OPEN_INVOICE_STATUSES)


def paymos_invoice_status_transitions(
    *,
    valid: bool = True,
    min_length: int = 2,
    max_length: int = 6,
) -> SearchStrategy[tuple[str, ...]]:
    """Strategy yielding monotonic Paymos invoice status chains (``valid=True``) or invalid regression pairs (``valid=False``).

    - When ``valid=True``, yields tuples ``(s_0, s_1, ..., s_{k-1})`` of length
      ``[min_length, max_length]`` where every consecutive pair satisfies
      :func:`~hypothesis_paymos.catalog.can_transition_invoice_status`.
    - When ``valid=False``, yields 2-tuples ``(current, next_status)`` where
      ``can_transition_invoice_status(current, next_status)`` is strictly ``False``
      (for testing state-machine regression guards).
    """
    if not isinstance(valid, bool):
        raise TypeError("valid must be a bool.")
    lo = _validate_positive_int("min_length", min_length)
    hi = _validate_positive_int("max_length", max_length)
    if lo < 2:
        raise ValueError("min_length must be >= 2 for transition chains.")
    if lo > hi:
        raise ValueError("min_length must be <= max_length.")
    if not valid:
        return st.sampled_from(_INVALID_TRANSITION_PAIRS)

    @st.composite
    def _draw_valid_chain(draw: st.DrawFn) -> tuple[str, ...]:
        target_len = draw(st.integers(min_value=lo, max_value=hi))
        chain: list[str] = [draw(st.sampled_from(INVOICE_STATUSES))]
        for _ in range(target_len - 1):
            nxt_options = _VALID_NEXT_STATUSES[chain[-1]]
            chain.append(draw(st.sampled_from(nxt_options)))
        return tuple(chain)

    return _draw_valid_chain()


def paymos_webhook_event_types(*, category: str | None = None) -> SearchStrategy[str]:
    """Strategy yielding the exact 18 canonical Paymos webhook event types."""
    if category is None:
        return st.sampled_from(WEBHOOK_EVENTS)
    if category == "invoice":
        return st.sampled_from(INVOICE_WEBHOOK_EVENTS)
    if category == "payment_channel":
        return st.sampled_from(PAYMENT_CHANNEL_WEBHOOK_EVENTS)
    if category == "withdrawal":
        return st.sampled_from(WITHDRAWAL_WEBHOOK_EVENTS)
    raise ValueError("category must be None, 'invoice', 'payment_channel', or 'withdrawal'.")


def paymos_webhook_events(
    event_type: str | SearchStrategy[str] | None = None,
    *,
    is_test: bool | None = None,
    version: int | SearchStrategy[int] = 1,
) -> SearchStrategy[dict[str, Any]]:
    """Strategy yielding strict RFC 8259 Paymos webhook event payload dicts across all 18 events.

    Generates realistic domain-accurate ``data`` payloads:
    - ``invoice.*``: 13 deposit networks, 5 crypto assets, 45 fiats / 5 crypto order currencies,
      exact minor-unit decimal strings, no ``products`` field (per contract), optional JSON ``null``s.
    - ``withdrawal.*``: 11 withdrawal networks (strictly excluding ``NEAR``/``SUI``), 5 crypto assets,
      optional refund variant (``type="refund"``, ``mode="full"|"overpayment"``, ``first_sender``).
    - ``payment_channel.deposit.*``: 11 Payment Channel networks (strictly excluding ``NEAR``/``SUI``),
      5 crypto assets, ``gross`` decimal string, source/destination/contract addresses.
    """
    if isinstance(event_type, str):
        if not is_webhook_event(event_type):
            raise ValueError(f"Unsupported Paymos webhook event_type: {event_type!r}")
        ev_type_st: SearchStrategy[str] = st.just(event_type)
    elif event_type is None:
        ev_type_st = paymos_webhook_event_types()
    elif isinstance(event_type, SearchStrategy):
        ev_type_st = event_type
    else:
        raise TypeError("event_type must be a canonical event string, a SearchStrategy, or None.")

    if is_test is not None and not isinstance(is_test, bool):
        raise TypeError("is_test must be None or a bool.")
    is_test_st: SearchStrategy[bool] = st.booleans() if is_test is None else st.just(is_test)

    if isinstance(version, SearchStrategy):
        ver_st: SearchStrategy[int] = version
    else:
        ver_val = _validate_positive_int("version", version)
        if ver_val > MAX_VERSION_INT:
            raise ValueError(f"version must be <= {MAX_VERSION_INT}.")
        ver_st = st.just(ver_val)

    evt_id_st = paymos_resource_ids(prefix="evt_", min_suffix_length=4, max_suffix_length=20)
    inv_id_st = paymos_resource_ids(prefix="inv_", min_suffix_length=4, max_suffix_length=20)
    wdr_id_st = paymos_resource_ids(prefix="wdr_", min_suffix_length=4, max_suffix_length=20)
    pcd_id_st = paymos_resource_ids(prefix="pcd_", min_suffix_length=4, max_suffix_length=20)
    pch_id_st = paymos_resource_ids(prefix="pch_", min_suffix_length=4, max_suffix_length=20)
    prj_id_st = paymos_resource_ids(prefix="prj_", min_suffix_length=2, max_suffix_length=16)
    ts_st = st.integers(min_value=_MIN_TS, max_value=_MAX_TS)

    @st.composite
    def _draw_event(draw: st.DrawFn) -> dict[str, Any]:
        ev_type = draw(ev_type_st)
        ev_id = draw(evt_id_st)
        ver = draw(ver_st)
        occurred_at = draw(ts_st)
        test_flag = draw(is_test_st)
        project_id = draw(prj_id_st)

        if ev_type.startswith("invoice."):
            inv_id = draw(inv_id_st)
            if ev_type == "invoice.paid_late":
                # Additive note-only event fired on an already-terminal expired or underpaid invoice.
                status = draw(st.sampled_from(("expired", "underpaid")))
            else:
                status = _INVOICE_EVENT_TO_STATUS.get(ev_type, "paid")
            is_final = status in TERMINAL_INVOICE_STATUSES
            pay_network = draw(paymos_networks("deposit"))
            pay_currency = draw(paymos_crypto_assets())
            order_currency = draw(st.sampled_from(SUPPORTED_CURRENCIES))
            expected_amt = draw(paymos_amounts(pay_currency, min_minor=1, max_minor=10_000_000))
            order_amt = draw(paymos_amounts(order_currency, min_minor=1, max_minor=10_000_000))
            addr = draw(_network_address(pay_network))
            contract_addr = draw(st.one_of(st.none(), _network_address(pay_network)))
            ext_id = draw(
                st.one_of(
                    st.none(),
                    paymos_resource_ids(prefix="ord_", min_suffix_length=2, max_suffix_length=16),
                )
            )
            data: dict[str, Any] = {
                "invoice_id": inv_id,
                "project_id": project_id,
                "status": status,
                "is_final": is_final,
                "is_test": test_flag,
                "order": {
                    "external_id": ext_id,
                    "amount": order_amt,
                    "currency": order_currency,
                },
                "payment": {
                    "network": pay_network,
                    "currency": pay_currency,
                    "address": addr,
                    "contract_address": contract_addr,
                    "expected": expected_amt,
                },
                "created_at": occurred_at,
                "completed_at": occurred_at if is_final else None,
            }
            if ev_type == "invoice.paid_late":
                data["paid_late_at"] = occurred_at
        elif ev_type.startswith("withdrawal."):
            wdr_id = draw(wdr_id_st)
            status = _WITHDRAWAL_EVENT_TO_STATUS.get(ev_type, "completed")
            is_final = status in ("completed", "failed", "cancelled")
            network = draw(paymos_networks("withdrawal"))
            currency = draw(paymos_crypto_assets())
            amount = draw(paymos_amounts(currency, min_minor=1, max_minor=10_000_000))
            dest_addr = draw(_network_address(network))
            is_refund = draw(st.booleans())
            data = {
                "withdrawal_id": wdr_id,
                "project_id": project_id,
                "status": status,
                "is_final": is_final,
                "is_test": test_flag,
                "network": network,
                "currency": currency,
                "amount": amount,
                "destination_address": dest_addr,
                "created_at": occurred_at,
                "completed_at": occurred_at if status == "completed" else None,
            }
            if is_refund:
                data["type"] = "refund"
                data["invoice_id"] = draw(inv_id_st)
                data["mode"] = draw(st.sampled_from(REFUND_MODES))
                data["first_sender"] = dest_addr
                data["external_order_id"] = draw(
                    st.one_of(
                        st.none(),
                        paymos_resource_ids(prefix="ref_", min_suffix_length=2, max_suffix_length=16),
                    )
                )
        else:
            pcd_id = draw(pcd_id_st)
            pch_id = draw(pch_id_st)
            status = _CHANNEL_EVENT_TO_STATUS.get(ev_type, "confirmed")
            network = draw(paymos_networks("payment_channel"))
            currency = draw(paymos_crypto_assets())
            gross = draw(paymos_amounts(currency, min_minor=1, max_minor=10_000_000))
            src_addr = draw(_network_address(network))
            dst_addr = draw(_network_address(network))
            contract_addr = draw(st.one_of(st.none(), _network_address(network)))
            data = {
                "id": pcd_id,
                "payment_channel_id": pch_id,
                "project_id": project_id,
                "status": status,
                "is_test": test_flag,
                "network": network,
                "currency": currency,
                "gross": gross,
                "source_address": src_addr,
                "destination_address": dst_addr,
                "contract_address": contract_addr,
            }

        return {
            "event_id": ev_id,
            "event_type": ev_type,
            "version": ver,
            "occurred_at": occurred_at,
            "data": data,
        }

    return _draw_event()


def paymos_signed_webhook_requests(
    *,
    secret: str | SearchStrategy[str] | None = None,
    previous_secret: str | SearchStrategy[str] | None = None,
    valid_signature: bool = True,
    event_type: str | SearchStrategy[str] | None = None,
    is_test: bool | None = None,
    tolerance_seconds: int = 300,
    include_dual_v1: bool | None = None,
) -> SearchStrategy[SignedWebhookRequest]:
    """Strategy yielding ``SignedWebhookRequest(headers, raw_body, secret, timestamp, event)``.

    - When ``valid_signature=True``, signs exact UTF-8 JSON bytes with canonical
      ``X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1={64-lower-hex}]`` (including
      dual-``v1=`` rotation when ``previous_secret`` is given or ``include_dual_v1`` triggers).
    - When ``valid_signature=False``, yields adversarial tampered/expired/wrong-secret/
      malformed/wrong-header deliveries that fail closed verification.
    """
    if not isinstance(valid_signature, bool):
        raise TypeError("valid_signature must be a bool.")
    if (
        isinstance(tolerance_seconds, bool)
        or not isinstance(tolerance_seconds, int)
        or not (0 <= tolerance_seconds <= 86_400)
    ):
        raise ValueError("tolerance_seconds must be an integer between 0 and 86400.")
    if include_dual_v1 is not None and not isinstance(include_dual_v1, bool):
        raise TypeError("include_dual_v1 must be None or a bool.")

    if isinstance(secret, str):
        validate_webhook_secret(secret)
        sec_st: SearchStrategy[str] = st.just(secret)
    elif secret is None:
        sec_st = _synthetic_webhook_secret()
    elif isinstance(secret, SearchStrategy):
        sec_st = secret
    else:
        raise TypeError("secret must be a valid whsec_* string, a SearchStrategy, or None.")

    prev_st: SearchStrategy[str | None]
    if isinstance(previous_secret, str):
        validate_webhook_secret(previous_secret)
        prev_st = st.just(previous_secret)
    elif previous_secret is None:
        prev_st = st.none()
    elif isinstance(previous_secret, SearchStrategy):
        prev_st = previous_secret
    else:
        raise TypeError("previous_secret must be a valid whsec_* string, a SearchStrategy, or None.")

    event_st = paymos_webhook_events(event_type=event_type, is_test=is_test)
    ct_st = st.sampled_from(("application/json", "application/json; charset=utf-8"))

    @st.composite
    def _draw_req(draw: st.DrawFn) -> SignedWebhookRequest:
        ev = draw(event_st)
        raw_body = json.dumps(ev, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        prim_secret = draw(sec_st)
        prev_sec = draw(prev_st)
        ts = int(ev["occurred_at"])
        content_type = draw(ct_st)

        if valid_signature:
            want_dual = (
                include_dual_v1
                if include_dual_v1 is not None
                else (prev_sec is not None or draw(st.booleans()))
            )
            if want_dual:
                secondary = prev_sec if prev_sec is not None else draw(_synthetic_webhook_secret())
                if draw(st.booleans()):
                    sig_header = build_webhook_signature_header(
                        prim_secret, ts, raw_body, secondary_secret=secondary
                    )
                else:
                    # Place rotated/secondary digest first so callers test multi-v1 order independence.
                    sig_header = build_webhook_signature_header(
                        secondary, ts, raw_body, secondary_secret=prim_secret
                    )
            else:
                sig_header = build_webhook_signature_header(prim_secret, ts, raw_body)

            headers = {
                "Content-Type": content_type,
                "Content-Length": str(len(raw_body)),
                WEBHOOK_SIGNATURE_HEADER: sig_header,
            }
            return SignedWebhookRequest(
                headers=headers,
                raw_body=raw_body,
                secret=prim_secret,
                timestamp=ts,
                event=ev,
            )

        # Negative delivery modes (guaranteed to fail closed against prim_secret at now=ts).
        mode = draw(st.integers(min_value=0, max_value=5))
        if mode == 0:
            # Tampered body byte after signing
            sig_header = build_webhook_signature_header(prim_secret, ts, raw_body)
            tampered = raw_body + b" "
            headers = {
                "Content-Type": content_type,
                "Content-Length": str(len(tampered)),
                WEBHOOK_SIGNATURE_HEADER: sig_header,
            }
            return SignedWebhookRequest(headers, tampered, prim_secret, ts, ev)

        if mode == 1:
            # Signed with wrong secret (mutate last char in-place so 256-char secrets stay valid)
            wrong_sec = prim_secret[:-1] + ("y" if prim_secret[-1] == "x" else "x")
            sig_header = build_webhook_signature_header(wrong_sec, ts, raw_body)
            headers = {
                "Content-Type": content_type,
                "Content-Length": str(len(raw_body)),
                WEBHOOK_SIGNATURE_HEADER: sig_header,
            }
            return SignedWebhookRequest(headers, raw_body, prim_secret, ts, ev)

        if mode == 2:
            # Expired timestamp (outside tolerance_seconds in the past)
            delta = draw(st.integers(min_value=1, max_value=7_200))
            stale_ts = max(1, ts - tolerance_seconds - delta)
            sig_header = build_webhook_signature_header(prim_secret, stale_ts, raw_body)
            headers = {
                "Content-Type": content_type,
                "Content-Length": str(len(raw_body)),
                WEBHOOK_SIGNATURE_HEADER: sig_header,
            }
            return SignedWebhookRequest(headers, raw_body, prim_secret, ts, ev)

        if mode == 3:
            # Future timestamp (outside tolerance_seconds in the future)
            delta = draw(st.integers(min_value=1, max_value=7_200))
            future_ts = ts + tolerance_seconds + delta
            sig_header = build_webhook_signature_header(prim_secret, future_ts, raw_body)
            headers = {
                "Content-Type": content_type,
                "Content-Length": str(len(raw_body)),
                WEBHOOK_SIGNATURE_HEADER: sig_header,
            }
            return SignedWebhookRequest(headers, raw_body, prim_secret, ts, ev)

        if mode == 4:
            # Malformed X-Webhook-Signature value (uppercase hex, truncated, or missing t=/v1=)
            good_hex = sign_webhook_payload(prim_secret, ts, raw_body)
            bad_sig = draw(
                st.sampled_from(
                    (
                        f"t={ts},v1={good_hex.upper()}",
                        f"t={ts},v1={good_hex[:32]}",
                        f"v1={good_hex}",
                        f"t={ts}",
                        f"t=0,v1={good_hex}",
                        f"t=0{ts},v1={good_hex}",
                    )
                )
            )
            headers = {
                "Content-Type": content_type,
                "Content-Length": str(len(raw_body)),
                WEBHOOK_SIGNATURE_HEADER: bad_sig,
            }
            return SignedWebhookRequest(headers, raw_body, prim_secret, ts, ev)

        # Wrong/aliased header name or missing signature header
        sig_header = build_webhook_signature_header(prim_secret, ts, raw_body)
        headers = {
            "Content-Type": content_type,
            "Content-Length": str(len(raw_body)),
        }
        if draw(st.booleans()):
            alias = draw(st.sampled_from(FORBIDDEN_SIGNATURE_ALIASES))
            headers[alias] = sig_header
        return SignedWebhookRequest(headers, raw_body, prim_secret, ts, ev)

    return _draw_req()


def paymos_problem_details(
    status: int | SearchStrategy[int] | None = None,
    *,
    as_json: bool = False,
) -> SearchStrategy[Any]:
    """Strategy yielding valid RFC 9457 :class:`ProblemDetails` instances (or canonical JSON strings)."""
    if not isinstance(as_json, bool):
        raise TypeError("as_json must be a bool.")

    if status is None:
        status_st: SearchStrategy[int] = st.sampled_from(_PROBLEM_STATUS_CODES)
    elif isinstance(status, SearchStrategy):
        status_st = status
    elif isinstance(status, bool) or not isinstance(status, int) or not (400 <= status <= 599):
        raise ValueError("status must be an integer between 400 and 599, a SearchStrategy, or None.")
    else:
        status_st = st.just(status)

    trace_st = paymos_resource_ids(prefix="trc_", min_suffix_length=4, max_suffix_length=16)

    @st.composite
    def _draw_problem(draw: st.DrawFn) -> Any:
        st_code = draw(status_st)
        codes = _SAFE_PROBLEM_CODES.get(st_code, (default_code_for_status(st_code),))
        code = draw(st.sampled_from(codes))
        use_docs_uri = draw(st.booleans())
        type_uri = problem_type_uri(code) if use_docs_uri else "about:blank"
        title = default_title_for_status(st_code)
        detail = draw(
            st.sampled_from(
                (
                    f"{title}.",
                    f"Request rejected with {code}.",
                    "Validation failed.",
                    "Webhook signature verification failed.",
                )
            )
        )
        trace_id = draw(st.one_of(st.none(), trace_st))
        instance = draw(
            st.one_of(
                st.none(),
                st.sampled_from(("/v1/invoices", "/v1/withdrawals", "/v1/refunds", "/v1/payment-channels")),
            )
        )

        # Keep flat `field` and multi `errors` cleanly exercised across shapes.
        if st_code in (400, 422) and draw(st.booleans()):
            field_errs = tuple(draw(st.lists(_field_errors(), min_size=1, max_size=4)))
            top_field = None
        else:
            field_errs = ()
            top_field = draw(st.one_of(st.none(), st.sampled_from(_SAFE_FIELD_NAMES)))

        problem = ProblemDetails(
            type=type_uri,
            title=title,
            status=st_code,
            detail=detail,
            code=code,
            field=top_field,
            instance=instance,
            trace_id=trace_id,
            errors=field_errs,
        )
        return problem.to_json() if as_json else problem

    return _draw_problem()


def paymos_signed_api_requests(
    *,
    api_key: str | SearchStrategy[str] | None = None,
    api_secret: str | SearchStrategy[str] | None = None,
    environment: str | None = None,
    role: str | None = None,
) -> SearchStrategy[SignedApiRequest]:
    """Strategy yielding canonical signed Paymos Merchant API v1 requests.

    Covers valid ``pk_live_*``/``pk_test_*`` Payment routes and ``rk_live_*``/``rk_test_*``
    Payout routes (including ``/v1/sandbox/...`` routes when using test keys) with exact
    ``Authorization: HMAC-SHA256 ...``, ``X-Request-Timestamp``, RFC 3986 sorted query strings,
    and exact SHA-256 body hashing (empty ``""`` for body-less GET and POST endpoints).
    """
    if (api_key is None) != (api_secret is None):
        raise ValueError("api_key and api_secret must either both be provided or both be None.")

    if environment is not None and environment not in ("live", "sandbox"):
        raise ValueError("environment must be None, 'live', or 'sandbox'.")
    if role is not None and role not in ("payment", "payout"):
        raise ValueError("role must be None, 'payment', or 'payout'.")

    if api_key is not None and not isinstance(api_key, (str, SearchStrategy)):
        raise TypeError("api_key must be a string, a SearchStrategy, or None.")
    if api_secret is not None and not isinstance(api_secret, (str, SearchStrategy)):
        raise TypeError("api_secret must be a string, a SearchStrategy, or None.")

    if isinstance(api_key, str) and isinstance(api_secret, str):
        meta = validate_credential_pair(api_key, api_secret)
        if environment is not None and meta.environment.value != environment:
            raise ValueError("Provided api_key environment does not match environment filter.")
        if role is not None and meta.role.value != role:
            raise ValueError("Provided api_key role does not match role filter.")
    elif isinstance(api_key, str):
        meta = classify_api_key(api_key)
        if environment is not None and meta.environment.value != environment:
            raise ValueError("Provided api_key environment does not match environment filter.")
        if role is not None and meta.role.value != role:
            raise ValueError("Provided api_key role does not match role filter.")
    elif isinstance(api_secret, str):
        sec_env = validate_api_secret(api_secret)
        if environment is not None and sec_env.value != environment:
            raise ValueError("Provided api_secret environment does not match environment filter.")
        if role == "payment" and api_secret.startswith("rs_"):
            raise ValueError("Payout signing secret (rs_*) does not match payment role filter.")

    id_st = paymos_resource_ids(prefix="inv_", min_suffix_length=4, max_suffix_length=16)
    wdr_id_st = paymos_resource_ids(prefix="wdr_", min_suffix_length=4, max_suffix_length=16)
    pch_id_st = paymos_resource_ids(prefix="pch_", min_suffix_length=4, max_suffix_length=16)
    pcd_id_st = paymos_resource_ids(prefix="pcd_", min_suffix_length=4, max_suffix_length=16)
    prj_id_st = paymos_resource_ids(prefix="prj_", min_suffix_length=2, max_suffix_length=12)
    ts_st = st.integers(min_value=_MIN_TS, max_value=_MAX_TS)

    @st.composite
    def _draw_api_req(draw: st.DrawFn) -> SignedApiRequest:
        if api_key is not None and api_secret is not None:
            key_val = draw(_as_strategy(api_key))
            sec_val = draw(_as_strategy(api_secret))
            meta = validate_credential_pair(key_val, sec_val)
            if environment is not None and meta.environment.value != environment:
                raise ValueError("Drawn api_key environment does not match environment filter.")
            if role is not None and meta.role.value != role:
                raise ValueError("Drawn api_key role does not match role filter.")
            key_role = meta.role
            key_env = meta.environment
        else:
            key_role = (
                KeyRole(role)
                if role is not None
                else draw(st.sampled_from((KeyRole.PAYMENT, KeyRole.PAYOUT)))
            )
            key_env = (
                KeyEnvironment(environment)
                if environment is not None
                else draw(st.sampled_from((KeyEnvironment.LIVE, KeyEnvironment.SANDBOX)))
            )
            key_val, sec_val = draw(_synthetic_api_credentials(role=key_role, environment=key_env))
            classify_api_key(key_val)

        if key_role is KeyRole.PAYMENT:
            routes = (
                _PAYMENT_ROUTES + _PAYMENT_SANDBOX_ROUTES
                if key_env is KeyEnvironment.SANDBOX
                else _PAYMENT_ROUTES
            )
        else:
            routes = (
                _PAYOUT_ROUTES + _PAYOUT_SANDBOX_ROUTES
                if key_env is KeyEnvironment.SANDBOX
                else _PAYOUT_ROUTES
            )

        method, path_tmpl, has_json_body = draw(st.sampled_from(routes))
        if "{id}" in path_tmpl:
            if "withdrawals" in path_tmpl or "refunds" in path_tmpl:
                res_id = draw(wdr_id_st)
            elif "payment-channel-deposits" in path_tmpl:
                res_id = draw(pcd_id_st)
            elif "payment-channels" in path_tmpl:
                res_id = draw(pch_id_st)
            else:
                res_id = draw(id_st)
            path = path_tmpl.replace("{id}", res_id)
        else:
            path = path_tmpl

        query_params: dict[str, Any] | None = None
        if method == "GET" and "{id}" not in path_tmpl and path != "/v1/balances":
            if draw(st.booleans()):
                q: dict[str, Any] = {"limit": draw(st.integers(min_value=1, max_value=100))}
                if draw(st.booleans()):
                    q["project_id"] = draw(st.sampled_from((draw(prj_id_st), "prj/a")))
                if "invoices" in path and draw(st.booleans()):
                    statuses = draw(
                        st.lists(
                            paymos_invoice_statuses(),
                            min_size=1,
                            max_size=3,
                            unique=True,
                        )
                    )
                    q["status"] = statuses
                query_params = q

        body_str = ""
        if has_json_body:
            if path == "/v1/invoices":
                cur = draw(st.sampled_from(SUPPORTED_CURRENCIES))
                amt = draw(paymos_amounts(cur, min_minor=1, max_minor=1_000_000))
                body_obj: dict[str, Any] = {
                    "project_id": draw(prj_id_st),
                    "amount": amt,
                    "currency": cur,
                    "external_order_id": draw(
                        paymos_resource_ids(prefix="order-", min_suffix_length=2, max_suffix_length=12)
                    ),
                }
            elif path == "/v1/payment-channels":
                body_obj = {
                    "project_id": draw(prj_id_st),
                    "network": draw(paymos_networks("payment_channel")),
                    "currency": draw(paymos_crypto_assets()),
                }
            elif path == "/v1/refunds":
                body_obj = {
                    "invoice_id": draw(id_st),
                    "mode": draw(st.sampled_from(REFUND_MODES)),
                    "external_order_id": draw(
                        paymos_resource_ids(prefix="refund-", min_suffix_length=2, max_suffix_length=12)
                    ),
                }
            elif path == "/v1/withdrawals":
                net = draw(paymos_networks("withdrawal"))
                cur = draw(paymos_crypto_assets())
                body_obj = {
                    "network": net,
                    "currency": cur,
                    "amount": draw(paymos_amounts(cur, min_minor=1, max_minor=1_000_000)),
                    "destination_address": draw(_network_address(net)),
                }
            elif "simulate-payment" in path:
                body_obj = {"status": draw(st.sampled_from(("paid", "paid_over", "underpaid")))}
            elif "simulate-deposit" in path:
                cur = draw(paymos_crypto_assets())
                body_obj = {"amount": draw(paymos_amounts(cur, min_minor=1, max_minor=100_000))}
            else:
                body_obj = {"status": draw(st.sampled_from(("completed", "failed", "cancelled")))}
            body_str = json.dumps(body_obj, separators=(",", ":"), ensure_ascii=False)

        ts = draw(ts_st)
        signed = sign_request(
            key_val,
            sec_val,
            ts,
            method,
            path,
            query=query_params,
            body=body_str,
            base_url=API_BASE_URL,
        )
        canonical_query = signed.string_to_sign.split("\n")[3]
        return SignedApiRequest(
            method=method,
            path=path,
            query=canonical_query,
            body=body_str,
            base_url=signed.base_url,
            api_key=key_val,
            api_secret=sec_val,
            timestamp=ts,
            headers=MappingProxyType(dict(signed.headers)),
            signature=signed.signature,
            authorization=signed.authorization,
            body_hash=signed.body_hash,
            string_to_sign=signed.string_to_sign,
            role=key_role,
            environment=key_env,
            signed=signed,
        )

    return _draw_api_req()


def paymos_secret_redaction_adversarial_inputs() -> SearchStrategy[RedactionAdversarialCase]:
    """Property-based generator for ANSI/C1/percent/JSON-escaped secret obfuscations.

    Downstream services can feed generated :class:`RedactionAdversarialCase` instances into
    their own log redactors and assert ``case.secret_marker not in redact(case.payload)``.
    """
    # Prefix with 'Z' (absent from "[REDACTED]") so synthetic markers never collide
    # with the "[REDACTED]" placeholder itself during property assertions.
    marker_st = st.text(
        alphabet="ABCDEFGHJKLMNPQRSTUVWXYZ23456789",
        min_size=7,
        max_size=13,
    ).map(lambda tail: "Z" + tail)
    hex_sig_st = st.text(alphabet=_LOWER_HEX_CHARS, min_size=32, max_size=64)

    @st.composite
    def _draw_adversarial(draw: st.DrawFn) -> RedactionAdversarialCase:
        marker = draw(marker_st)
        role_tok = draw(st.sampled_from(("pk", "rk", "sk", "rs")))
        env_tok = draw(st.sampled_from(("test", "live")))
        category_id = draw(st.integers(min_value=0, max_value=15))

        if category_id == 0:
            # 7-bit CSI / bare ESC spliced credential
            seq = draw(st.sampled_from(("\x1b[31m", "\x1b[0m", "\x1b[1;32m")))
            payload = f"{role_tok[0]}\x1b{role_tok[1]}{seq}_{env_tok}_{marker}"
            return RedactionAdversarialCase(payload, marker, "ansi_csi_splice", ())

        if category_id == 1:
            # 8-bit C1 CSI / OSC / DCS spliced credential
            variant = draw(st.integers(min_value=0, max_value=2))
            if variant == 0:
                payload = f"{role_tok}_\x9b0m{env_tok}_{marker}"
            elif variant == 1:
                payload = f"err \x9d0;{role_tok}\x00_{env_tok}_{marker}\x9c end"
            else:
                payload = f"err \x90{role_tok}_{env_tok}_{marker}\x9c end"
            return RedactionAdversarialCase(payload, marker, "c1_8bit_control", ())

        if category_id == 2:
            # 5-bit selective control-string unwrap (strip_intro_2byte=True and False)
            variant = draw(st.integers(min_value=0, max_value=4))
            if variant == 0:
                payload = f"{role_tok}_\x1b]0;hi\x07\x1bP{env_tok}_{marker}\x1b\\"
            elif variant == 1:
                payload = f"{role_tok}_\x1b]0;hi\x07\x1bX{env_tok}_{marker}\x1b\\"
            elif variant == 2:
                payload = f"{role_tok}_\x1b]0;hi\x07\x1b^{env_tok}_{marker}\x1b\\"
            elif variant == 3:
                payload = f"{role_tok}\x1b]0;hi\x07\x1b_{env_tok}_{marker}\x1b\\"
            else:
                payload = f"\x1b]0;hi\x07\x1bPk_{env_tok}_{marker}\x1b\\"
            return RedactionAdversarialCase(payload, marker, "selective_5bit_unwrap", ())

        if category_id == 3:
            # Esc2Mode.All inside DCS/SOS/OSC (\x1bM / \x1bE / \x1bc)
            esc2 = draw(st.sampled_from(("\x1bM", "\x1bE", "\x1bc")))
            cs_open = draw(st.sampled_from(("\x1bP", "\x1bX")))
            payload = f"{cs_open}{role_tok}{esc2}_{env_tok}_{marker}\x1b\\"
            return RedactionAdversarialCase(payload, marker, "esc2_all_inside_cs", ())

        if category_id == 4:
            # Esc2Mode.VT100 + non_ident on v1= hex signatures and HMAC-SHA256 headers
            sig = draw(hex_sig_st)
            vt = draw(st.sampled_from(("\x1b7", "\x1b8")))
            if draw(st.booleans()):
                payload = f"v{vt}\x1b1={sig}"
                return RedactionAdversarialCase(payload, sig[:16], "esc2_vt100_v1_sig", ())
            payload = f"HMAC-SHA{vt}\x1b256 {role_tok}_{env_tok}:{marker}"
            return RedactionAdversarialCase(payload, marker, "esc2_vt100_hmac", ())

        if category_id == 5:
            # Intermediate-pass constant-event run (%2573k%1b]0;hi%07_test_%25252520...)
            first_hex = f"{ord(role_tok[0]):02x}"
            payload = f"%25{first_hex}{role_tok[1]}%1b]0;hi%07_{env_tok}_%25252520{marker}"
            return RedactionAdversarialCase(payload, marker, "intermediate_pass_osc", ())

        if category_id == 6:
            # OSC newline abort at pass 2 while valid at pass 1 (sk%1b]%250afoo%07_test_...)
            payload = f"{role_tok}%1b]%250afoo%07_{env_tok}_{marker}"
            return RedactionAdversarialCase(payload, marker, "osc_decoded_newline_abort", ())

        if category_id == 7:
            # Post-strip ANSI revelation (follow-up strip queue)
            payload = f"{role_tok[0]}\x1b[31m%1\x1b[31mb[31m{role_tok[1]}_{env_tok}_{marker}"
            return RedactionAdversarialCase(payload, marker, "post_strip_ansi_revelation", ())

        if category_id == 8:
            # Preceding bare ESC before credential (tests zero \x1b[R CSI fusion)
            payload = f"prefix \x1b{role_tok}_{env_tok}_{marker} suffix"
            return RedactionAdversarialCase(payload, marker, "preceding_bare_esc_fusion", ())

        if category_id == 9:
            # JSON unicode / hex escape obfuscation (\uXXXX, \u{...}, \xXX)
            c0 = f"\\u{ord(role_tok[0]):04x}"
            c1 = f"\\x{ord(role_tok[1]):02x}"
            us = "\\u{0005f}"
            payload = f"{c0}{c1}{us}{env_tok}_{marker}"
            return RedactionAdversarialCase(payload, marker, "json_unicode_hex_escape", ())

        if category_id == 10:
            # Multi-byte UTF-8 surrounding percent/OSC obfuscated credential
            utf8_word = draw(st.sampled_from(("Übung", "Straße", "😀", "Привет", "支付")))
            enc_pref = quote(f"{role_tok}_{env_tok}_", safe="")
            payload = f"{utf8_word} \x1b]0;{utf8_word}\x07{enc_pref}{marker} {utf8_word}"
            return RedactionAdversarialCase(payload, marker, "utf8_multibyte_control", ())

        if category_id == 11:
            # Deep >6-pass nesting evasion (7..9 passes -> fail-closed "[REDACTED]")
            extra_25 = "25" * draw(st.integers(min_value=6, max_value=8))
            first_hex = f"{ord(role_tok[0]):02x}"
            payload = f"prefix %{extra_25}{first_hex}{role_tok[1]}_{env_tok}_{marker} suffix"
            return RedactionAdversarialCase(payload, marker, "deep_nesting_fail_closed", ())

        if category_id == 12:
            # nF ESC (\x1b , \x1b(, \x1b#) swallowing secret prefix first character
            nf_intro = draw(st.sampled_from(("\x1b ", "\x1b(", "\x1b#")))
            inner = draw(st.sampled_from(("\x1b[31m", "\x1b[m", "\x1bM")))
            payload = f"{nf_intro}{role_tok}{inner}_{env_tok}_{marker}"
            return RedactionAdversarialCase(payload, marker, "nf_esc_swallow_first_char", ())

        if category_id == 13:
            # 0-param / intermediate / non-digit-param CSI (\x1b[, \x1b[ , \x1b[=, \u009b) + inner reset
            csi_intro = draw(st.sampled_from(("\x1b[", "\x1b[ ", "\x1b[=", "\x1b[31 ", "\x9b", "\x9b ")))
            inner = draw(st.sampled_from(("\x1b[31m", "\x1b[m", "\x1b[K", "\x9bm")))
            payload = f"{csi_intro}{role_tok}{inner}_{env_tok}_{marker}"
            return RedactionAdversarialCase(payload, marker, "csi_swallow_first_char", ())

        if category_id == 14:
            # Basic auth token with trailing URL/punctuation delimiters or %40 / quotes
            delim = draw(st.sampled_from(("@", "@example.com", "?x=1", "!", "#frag", "%40")))
            if delim == "%40":
                payload = f"%42asic {marker}{delim}"
            elif draw(st.booleans()):
                payload = f'Basic "{marker}{delim}"'
            else:
                payload = f"Basic {marker}{delim}"
            return RedactionAdversarialCase(payload, marker, "basic_trailing_delimiter", ())

        # 12-zero braced Unicode (\u{000000000000XX}) or backslash-escaped intermediate-pass space
        if draw(st.booleans()):
            c0 = f"\\u{{000000000000{ord(role_tok[0]):02x}}}"
            payload = f"{c0}{role_tok[1]}_{env_tok}_{marker}"
            return RedactionAdversarialCase(payload, marker, "braced_12_zero_unicode", ())
        first_hex = f"{ord(role_tok[0]):02x}"
        payload = f"\\\\x{first_hex}{role_tok[1]}\\x1b[31m_{env_tok}_\\\\\\\\x20{marker}"
        return RedactionAdversarialCase(payload, marker, "backslash_intermediate_space", ())

    return _draw_adversarial()


# ---------------------------------------------------------------------------
# Hypothesis type-strategy registration & entry point
# ---------------------------------------------------------------------------


def register_type_strategies() -> None:
    """Register Paymos domain types with ``hypothesis.strategies.from_type()``.

    Safe to call repeatedly (idempotent) with zero network or filesystem side effects.
    """
    st.register_type_strategy(InvoiceStatus, paymos_invoice_statuses().map(InvoiceStatus))
    st.register_type_strategy(FieldError, _field_errors())
    st.register_type_strategy(ProblemDetails, paymos_problem_details())
    st.register_type_strategy(
        PaymosWebhookEvent,
        paymos_webhook_events().map(
            lambda ev: validate_webhook_envelope(
                ev,
                raw_body=json.dumps(ev, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
            )
        ),
    )
    st.register_type_strategy(SignedWebhookRequest, paymos_signed_webhook_requests())
    st.register_type_strategy(SignedApiRequest, paymos_signed_api_requests())
    st.register_type_strategy(
        RedactionAdversarialCase,
        paymos_secret_redaction_adversarial_inputs(),
    )
