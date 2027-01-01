# Changelog

All notable changes to `hypothesis-paymos` are documented in this file.

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added
- Full suite of shrinking-friendly Hypothesis strategies for Paymos Merchant API v1:
  - `paymos_stablecoins`, `paymos_gold_assets`, `paymos_crypto_assets`, `paymos_fiat_currencies` (45 ISO 4217 fiats across 0dp/2dp/3dp), and `paymos_networks` (13 deposit / 11 withdrawal & Payment Channel).
  - `paymos_amounts` and `paymos_currency_amounts` using exact `Decimal` minor-unit formatting.
  - `paymos_resource_ids`, `paymos_checkout_urls`, and adversarial `paymos_invalid_checkout_urls`.
  - `paymos_invoice_statuses` (exact 9 wire statuses) and `paymos_invoice_status_transitions` (valid monotonic chains and invalid regression pairs).
  - `paymos_webhook_event_types` (exact 18 events), `paymos_webhook_events`, and `paymos_signed_webhook_requests` (canonical `X-Webhook-Signature` with dual-`v1=` rotation and negative adversarial deliveries).
  - `paymos_problem_details` (RFC 9457), `paymos_signed_api_requests` (canonical `HMAC-SHA256`), and `paymos_secret_redaction_adversarial_inputs`.
- Automatic Hypothesis entry-point type registration (`register_type_strategies` / `_hypothesis_entrypoint`) for `st.from_type(...)`.
- Hardened core modules (`catalog`, `signer`, `webhook`, `problem_details`, `redactor`) verified against all 20/20 Paymos SDK conformance vectors.
