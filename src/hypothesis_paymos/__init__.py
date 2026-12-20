"""Hypothesis property-based testing strategies for the Paymos Merchant API v1.

Provides shrinking-friendly Hypothesis strategies covering Paymos stablecoins, gold-backed
``XAUT``, 45 ISO 4217 fiat currencies, 13 deposit / 11 withdrawal networks, exact fixed-decimal
minor-unit amounts, Hosted Checkout URLs (valid + adversarial), monotonic invoice status
transitions, all 18 canonical webhook events, signed webhook deliveries (including dual-``v1=``
rotation and negative vectors), RFC 9457 ``ProblemDetails``, canonical HMAC-SHA256 signed API
v1 requests, and adversarial log-redaction fuzzing inputs.
"""

from __future__ import annotations

_PENDING_TYPE_REGISTRATION = False


def _hypothesis_entrypoint() -> None:
    """Hypothesis entry point hook registered under ``[project.entry-points.hypothesis]``.

    Handles both import orders cleanly: when ``hypothesis`` is imported first, registers
    all Paymos domain types immediately; when ``hypothesis_paymos`` is imported first and
    triggers Hypothesis entry-point discovery re-entrantly, defers registration until
    ``hypothesis_paymos.strategies`` finishes loading in the same import frame.
    """
    global _PENDING_TYPE_REGISTRATION
    try:
        from .strategies import register_type_strategies as _register
    except ImportError:
        _PENDING_TYPE_REGISTRATION = True
        return
    _register()


from ._version import __version__
from .catalog import (
    API_BASE_URL,
    API_HOST,
    CHECKOUT_HOSTS,
    CRYPTO_CURRENCIES,
    CRYPTO_MINOR_UNITS,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES,
    FIAT_MINOR_UNITS,
    GOLD_BACKED_ASSETS,
    INVOICE_STATUSES,
    OPEN_INVOICE_STATUSES,
    PAYMENT_CHANNEL_NETWORKS,
    PROBLEM_CONTENT_TYPE,
    SETTLED_INVOICE_STATUSES,
    STABLECOINS,
    SUPPORTED_CURRENCIES,
    SUPPORTED_CURRENCY_MINOR_UNITS,
    TERMINAL_INVOICE_STATUSES,
    USER_AGENT,
    WEBHOOK_EVENTS,
    WEBHOOK_SIGNATURE_HEADER,
    WITHDRAWAL_NETWORKS,
    Catalog,
    InvoiceStatus,
    build_hosted_checkout_url,
    can_transition_invoice_status,
    currency_minor_units,
    format_minor_amount,
    is_valid_checkout_url,
    validate_api_base_url,
    validate_checkout_url,
    validate_invoice_id,
    validate_resource_id,
)
from .problem_details import (
    FieldError,
    ProblemDetails,
    build_problem_details,
    is_safe_problem_code,
    parse_problem_details,
    parse_problem_details_or_fallback,
    problem_response_headers,
    problem_type_uri,
    validate_problem_type_uri,
)
from .redactor import (
    REDACTED,
    KeyEnvironment,
    KeyMetadata,
    KeyRole,
    classify_api_key,
    contains_anchored_secret_prefix,
    mask_key,
    redact_and_truncate,
    redact_secrets,
    sanitize_for_display,
    scrub_control_chars,
)
from .signer import (
    SignedRequest,
    build_string_to_sign,
    canonicalize_query,
    sha256_body_hash,
    sign_request,
)
from .strategies import (
    RedactionAdversarialCase,
    SignedApiRequest,
    SignedWebhookRequest,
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
    register_type_strategies,
)
from .webhook import (
    PaymosWebhookEvent,
    WebhookError,
    WebhookHeaderError,
    WebhookMethodNotAllowedError,
    WebhookPayloadError,
    WebhookPayloadTooLargeError,
    WebhookUnsupportedMediaTypeError,
    WebhookVerificationError,
    WebhookVerificationResult,
    build_webhook_signature_header,
    decode_and_validate_payload,
    parse_webhook_event,
    parse_webhook_signature_header,
    sign_webhook_payload,
    strict_json_loads,
    validate_http_webhook_request,
    verify_http_webhook_request,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
    webhook_error_to_problem,
)

__all__ = (
    "API_BASE_URL",
    "API_HOST",
    "CHECKOUT_HOSTS",
    "CRYPTO_CURRENCIES",
    "CRYPTO_MINOR_UNITS",
    "DEPOSIT_NETWORKS",
    "DEPOSIT_ONLY_NETWORKS",
    "FIAT_CURRENCIES",
    "FIAT_MINOR_UNITS",
    "GOLD_BACKED_ASSETS",
    "INVOICE_STATUSES",
    "OPEN_INVOICE_STATUSES",
    "PAYMENT_CHANNEL_NETWORKS",
    "PROBLEM_CONTENT_TYPE",
    "REDACTED",
    "SETTLED_INVOICE_STATUSES",
    "STABLECOINS",
    "SUPPORTED_CURRENCIES",
    "SUPPORTED_CURRENCY_MINOR_UNITS",
    "TERMINAL_INVOICE_STATUSES",
    "USER_AGENT",
    "WEBHOOK_EVENTS",
    "WEBHOOK_SIGNATURE_HEADER",
    "WITHDRAWAL_NETWORKS",
    "Catalog",
    "FieldError",
    "InvoiceStatus",
    "KeyEnvironment",
    "KeyMetadata",
    "KeyRole",
    "PaymosWebhookEvent",
    "ProblemDetails",
    "RedactionAdversarialCase",
    "SignedApiRequest",
    "SignedRequest",
    "SignedWebhookRequest",
    "WebhookError",
    "WebhookHeaderError",
    "WebhookMethodNotAllowedError",
    "WebhookPayloadError",
    "WebhookPayloadTooLargeError",
    "WebhookUnsupportedMediaTypeError",
    "WebhookVerificationError",
    "WebhookVerificationResult",
    "__version__",
    "_hypothesis_entrypoint",
    "build_hosted_checkout_url",
    "build_problem_details",
    "build_string_to_sign",
    "build_webhook_signature_header",
    "can_transition_invoice_status",
    "canonicalize_query",
    "classify_api_key",
    "contains_anchored_secret_prefix",
    "currency_minor_units",
    "decode_and_validate_payload",
    "format_minor_amount",
    "is_safe_problem_code",
    "is_valid_checkout_url",
    "mask_key",
    "parse_problem_details",
    "parse_problem_details_or_fallback",
    "parse_webhook_event",
    "parse_webhook_signature_header",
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
    "problem_response_headers",
    "problem_type_uri",
    "redact_and_truncate",
    "redact_secrets",
    "register_type_strategies",
    "sanitize_for_display",
    "scrub_control_chars",
    "sha256_body_hash",
    "sign_request",
    "sign_webhook_payload",
    "strict_json_loads",
    "validate_api_base_url",
    "validate_checkout_url",
    "validate_http_webhook_request",
    "validate_invoice_id",
    "validate_problem_type_uri",
    "validate_resource_id",
    "verify_http_webhook_request",
    "verify_webhook_signature",
    "verify_webhook_signature_detailed",
    "webhook_error_to_problem",
)


if _PENDING_TYPE_REGISTRATION:
    register_type_strategies()
    _PENDING_TYPE_REGISTRATION = False
