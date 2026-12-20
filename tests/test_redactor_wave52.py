"""Wave 52 hardened Redactor tests: UTF-8 safety, Esc2 modes, 5-bit selective unwrap,
all intermediate passes in constant-event runs, full dedup key, cumulative decode_passes +
rem_passes, bounded follow-up strip queue, fail-closed view cap, <100ms 26 KB benchmarks,
and zero \\x1b[R CSI fusion.
"""

from __future__ import annotations

import time
import tracemalloc

import pytest

from hypothesis_paymos import redactor
from hypothesis_paymos.redactor import (
    REDACTED,
    contains_anchored_secret_prefix,
    mask_key,
    redact_and_truncate,
    redact_secrets,
    sanitize_for_display,
    scrub_control_chars,
)


def test_utf8_safe_control_string_scanning_preserves_multibyte_unicode() -> None:
    sample = "Übung Straße 😀 Привет 支付 order=42"
    assert scrub_control_chars(sample) == sample
    assert sanitize_for_display(sample) == sample

    osc_utf8 = "\x1b]0;Übung Straße 😀 Привет 支付\x07visible"
    assert scrub_control_chars(osc_utf8) == "visible"

    pct_secret = "Übung %1b]0;Straße 😀\x07sk_test_UTF8SEC99 支付"
    out = sanitize_for_display(pct_secret)
    assert "UTF8SEC99" not in out
    assert "Übung" in out
    assert "支付" in out


def test_zero_csi_r_fusion_on_preceding_bare_esc() -> None:
    raw = "\x1bsk_test_CSIFUSION99"
    redacted = redact_secrets(raw)
    assert "\x1b[R" not in redacted
    assert redacted == REDACTED
    assert sanitize_for_display(raw) == REDACTED

    raw_multi_esc = "prefix \x1b\x1bpk_test_CSIFUSION88 suffix"
    cleaned = sanitize_for_display(raw_multi_esc)
    assert cleaned == f"prefix {REDACTED} suffix"
    assert " EDACTED]" not in cleaned


@pytest.mark.parametrize(
    ("name", "payload", "needle"),
    [
        # Bare ESC + CSI / OSC / DCS / SOS / PM / APC
        ("bare_esc_csi", "s\x1bk\x1b[0m_test_SECRET99", "SECRET99"),
        ("bare_esc_osc_bel", "s\x1bk\x1b]0;hi\x07_test_SECRET99", "SECRET99"),
        ("bare_esc_dcs_st", "s\x1bk\x1bPfoo\x1b\\_test_SECRET99", "SECRET99"),
        ("bare_esc_sos_st", "s\x1bk\x1bXfoo\x1b\\_test_SECRET99", "SECRET99"),
        ("bare_esc_pm_st", "s\x1bk\x1b^foo\x1b\\_test_SECRET99", "SECRET99"),
        ("bare_esc_apc_st", "s\x1bk\x1b_foo\x1b\\_test_SECRET99", "SECRET99"),
        # Esc2 modes: all for \x1bP/\x1bX + \x1bM/\x1bE/\x1bc
        ("dcs_escM_sk", "\x1bPsk\x1bM_test_SECRET99\x1b\\", "SECRET99"),
        ("sos_escE_sk", "\x1bXsk\x1bE_test_SECRET99\x1b\\", "SECRET99"),
        ("dcs_escc_sk", "\x1bPsk\x1bc_test_SECRET99\x1b\\", "SECRET99"),
        ("dcs_escM_basic", "\x1bPBasic\x1bM dXNlcjpwYXNz\x1b\\", "dXNlcjpwYXNz"),
        ("dcs_escM_v1", "\x1bPv1\x1bM=0123456789abcdef0123456789abcdef\x1b\\", "0123456789abcdef"),
        ("multi_cs_dcs_escM_sk", "\x1b]0;title\x07\x1bPsk\x1bM_test_SECRET99\x1b\\", "SECRET99"),
        # Esc2 modes: non_ident in Modes 3d/4/5 (bare ESC before 7/8 inside control strings)
        ("esc2_non_ident_osc_sk78", "\x1b]0;sk_test_\x1b7\x1b8\x1b7\x1b8\x07", "sk_test_"),
        ("esc2_non_ident_osc_v1_8", "\x1b]0;v1=\x1b8f62822925c2d12a\x07", "f62822925c2d12a"),
        ("esc2_non_ident_selective_apc", "pk\x1b]0;hi\x07\x1b_test_\x1b7\x1b8\x1b7\x1b8\x1b\\", "7878"),
        # Esc2 VT100 + other digit
        ("esc2_vt100_v1_digit", "v\x1b7\x1b1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b", "8f62822925c2d12a"),
        ("esc2_vt100_hmac_256", "HMAC-SHA\x1b7\x1b256 mySecretSig99", "mySecretSig99"),
        ("esc2_non_alpha_digits", "s\x1b1k\x1b2_test_\x1b5\x1b6SECRET99", "SECRET99"),
        # 5-bit selective unwrap: strip_intro_2byte=True for all 5 kinds
        ("sel_true_osc_dcs", "pk_\x1b]0;hi\x07\x1bPtest_SELDCS99\x1b\\", "SELDCS99"),
        ("sel_true_osc_sos", "pk_\x1b]0;hi\x07\x1bXtest_SELSOS99\x1b\\", "SELSOS99"),
        ("sel_true_osc_pm", "pk_\x1b]0;hi\x07\x1b^test_SELPM99\x1b\\", "SELPM99"),
        ("sel_true_osc_apc", "pk_\x1b]0;hi\x07\x1b_test_SELAPC99\x1b\\", "SELAPC99"),
        ("sel_true_dcs_osc", "pk_\x1bPfoo\x1b\\\x1b]test_SELOSC99\x07", "SELOSC99"),
        # 5-bit selective unwrap: strip_intro_2byte=False for [APC, DCS, SOS]
        ("sel_false_osc_apc_keep_us", "pk\x1b]0;hi\x07\x1b_test_KEEPUS99\x1b\\", "KEEPUS99"),
        ("sel_false_osc_dcs_keep_p", "\x1b]0;hi\x07\x1bPk_test_KEEPP99\x1b\\", "KEEPP99"),
        ("sel_false_osc_sos_keep_x", "sk_test_\x1b]0;hi\x07\x1bXKEEPX99\x1b\\", "KEEPX99"),
        # 8-bit C1 controls
        ("c1_csi", "sk_\x9b0mtest_C1RAW99", "C1RAW99"),
        ("c1_osc_apc", "pk\x9d0;hi\x9c\x1b_test_C1APC99\x1b\\", "C1APC99"),
    ],
)
def test_wave52_esc2_and_5bit_selective_unwrap(name: str, payload: str, needle: str) -> None:
    red = redact_secrets(payload)
    assert needle not in red, f"case {name} leaked {needle!r} in redact_secrets={red!r}"
    assert REDACTED in red
    assert redact_secrets(red) == red

    out = sanitize_for_display(payload)
    assert needle not in out, f"case {name} leaked {needle!r} in sanitize_for_display={out!r}"
    assert sanitize_for_display(out) == out


def test_round2_intermediate_passes_in_constant_event_runs() -> None:
    cases: list[tuple[str, str, str, tuple[str, ...]]] = [
        ("osc_sk_intermediate", "%2573k%1b]0;hi%07_test_%25252520SECRET99", "SECRET99", ()),
        ("csi_sk_intermediate", "%2573k%1b[31m_test_%25252520SECRET99", "SECRET99", ()),
        ("osc_abort_newline", "sk%1b]%250afoo%07_test_SECRET99", "SECRET99", ()),
        (
            "osc_explicit_intermediate",
            "%2573uper%1b]0;hi%07secret%25252520123",
            "secret",
            ("supersecret%2520123",),
        ),
        ("osc_bearer_intermediate", "%2542earer%1b]0;hi%07 AB%25252520SECRETTOKEN99", "SECRETTOKEN99", ()),
        ("osc_v1_intermediate", "%25761=%1b]0;hi%070123456789abcdef%25252567", "0123456789abcdef", ()),
        ("csi_hmac_intermediate", "%2548MAC-SHA256%1b[31m pk_t%25252520est:REALSIG999999", "REALSIG999999", ()),
        ("csi_basic_intermediate", "%2542asic%1b[31m dXNlcjpwYXNz%25252540", "dXNlcjpwYXNz", ()),
        ("raw_csi_sk_intermediate", "%73k\x1b[31m_test_%252520SECRET99", "SECRET99", ()),
    ]
    for label, payload, needle, secrets in cases:
        red = redact_secrets(payload, secrets)
        assert needle not in red and REDACTED in red, f"{label} redact_secrets failed: {red!r}"
        assert redact_secrets(red, secrets) == red

        disp = sanitize_for_display(payload, secrets)
        assert needle not in disp, f"{label} sanitize_for_display leaked: {disp!r}"
        assert sanitize_for_display(disp, secrets) == disp


def test_full_dedup_key_prevents_boundary_gap_suppression() -> None:
    v1_hex = "0123456789abcdef0123456789abcdef"
    cases = [
        ("pocBasic", "\x1b]XBasic dXNlcjpwYXNz\x07\x1bPX\x1b\\\x1bXNOISE\x1b\\\x1bPBasic dXNlcjpwYXNz\x1b\\", "dXNlcjpwYXNz"),
        ("pocV1", f"\x1b]Xv1={v1_hex}\x07\x1bPX\x1b\\\x1bXNOISE\x1b\\\x1bPv1={v1_hex}\x1b\\", "0123456789abcdef"),
        ("pocSk", "\x1b]Xsk_test_COLLISION99\x07\x1bPX\x1b\\\x1bXNOISE\x1b\\\x1bPsk_test_COLLISION99\x1b\\", "COLLISION99"),
    ]
    for label, payload, needle in cases:
        red = redact_secrets(payload)
        assert REDACTED in red, f"{label} missed REDACTED: {red!r}"
        assert needle not in red[red.index("NOISE") :], f"{label} boundary-gap span missed: {red!r}"
        disp = sanitize_for_display(payload)
        assert needle not in disp, f"{label} display leaked: {disp!r}"


def test_cumulative_decode_passes_rem_passes_and_followup_strip_queue() -> None:
    for depth_bomb in (
        "%252525%2525251b[0m25252561",
        "%252525%2525251b[0m2525252561",
        "%252525252525\x1b[0m25252525252561",
        "%2525252525%1b[31m2561",
        "%252525252525%251b[31m2561",
        "%2525252525%25252525251b[31m252525252561",
        "%252525252525\x1b[31m61",
        "%2525252525252561",
    ):
        assert redact_secrets(depth_bomb) == REDACTED, f"depth bomb must fail closed: {depth_bomb}"
        assert sanitize_for_display(depth_bomb) == REDACTED

    # Bounded follow-up strip queue catches newly decoded ANSI CSI splice
    tail = "_".join(("k", "live", "REALSECRET999"))
    post_strip_ansi = f"s\x1b[31m%1\x1b[31mb[31m{tail}"
    r_post = redact_secrets(post_strip_ansi)
    assert "REALSECRET999" not in r_post and REDACTED in r_post
    d_post = sanitize_for_display(post_strip_ansi)
    assert "REALSECRET999" not in d_post


def test_fail_closed_when_view_cap_or_followup_cap_exceeded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(redactor, "MAX_TOTAL_VIEWS", 3)
    payload = "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1 sk_test_CAP99"
    assert redact_secrets(payload) == REDACTED


def test_26kb_all_5_plus_vt_and_6pct_under_100ms() -> None:
    unit = "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1\x1b2"
    cases = [
        ("all_5_plus_vt_pad", unit + ("x" * 26_000)),
        ("all_5_plus_vt_6pct_pad", unit + "%252525252561" + ("x" * 26_000)),
        ("all_5_plus_vt_800x", unit * 800),
        ("all_5_plus_vt_6pct_800x", "%252525252520" + (unit * 800)),
        ("osc_25k", ("\x1b]" * 12_500) + "\x07"),
        ("dcs_25k", ("\x1bP" * 12_500) + "\x1b\\"),
    ]
    for name, payload in cases:
        t0 = time.perf_counter()
        _ = scrub_control_chars(payload)
        red = redact_secrets(payload)
        _ = sanitize_for_display(payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert red == payload, f"benign stress payload {name} should not fail-closed"
        assert elapsed_ms < 100.0, f"{name} took {elapsed_ms:.1f}ms (budget 100ms)"


def test_quote_nesting_anchored_prefixes_and_truncate_safety() -> None:
    assert redact_secrets('WWW-Authenticate: Basic realm="Paymos"') == 'WWW-Authenticate: Basic realm="Paymos"'
    assert redact_secrets("Basic dXNlcjpwYXNz") == f"Basic {REDACTED}"
    assert redact_secrets("Token realm=Paymos") == f"Token {REDACTED}"
    assert redact_secrets("It's fine and I'm at 5 o'clock with users' Basic realm=\"Paymos\"") == (
        "It's fine and I'm at 5 o'clock with users' Basic realm=\"Paymos\""
    )

    for bad in ("pk_", "rk_", "sk_", "rs_", "whsec_", "wgt_", "inv-pk_", "foo/sk_", "PK_"):
        assert contains_anchored_secret_prefix(bad) is True
    for good in ("inv_orders_live_1", "orders_live_1", "task_live_1", "inv_desk_live_1", "pk"):
        assert contains_anchored_secret_prefix(good) is False

    assert mask_key("pk_test_demo123") == "pk_test_****"
    assert mask_key("") == "(not configured)"
    assert mask_key("pk_test_\n") == "(invalid)"

    t1 = redact_and_truncate("key=pk_test_SECRET123456 tail", 16)
    assert len(t1) <= 16
    assert "SECRET" not in t1
    assert "[REDAC" not in t1


def test_r1_critical1_nf_esc_and_csi_swallow_prevention_with_addendum() -> None:
    """CRITICAL-1 + Parent Addendum: nF ESC and CSI with 0-param/intermediate/non-digit params never swallow secret leads."""
    cases = (
        ("\x1b sk\x1b[31m_test_SECRET99", (), "SECRET99"),
        ("\x1b[sk\x1b[31m_test_SECRET99", (), "SECRET99"),
        ("\u009bsk\x1b[31m_test_SECRET99", (), "SECRET99"),
        ("\x1b sk\x1bM_test_SECRET99", (), "SECRET99"),
        ("\x1b(sk\x1b[31m_test_SECRET99", (), "SECRET99"),
        ("\x1b[whsec\x1b[31m_SECRET99", (), "SECRET99"),
        ("\x1b[Basic\x1b[31m dXNlcjpwYXNz", (), "dXNlcjpwYXNz"),
        ("\x1b[v1=\x1b[31m0123456789abcdef", (), "0123456789abcdef"),
        ("\x1b su\x1b[31mpersecret123", ("supersecret123",), "persecret123"),
        # Addendum: intermediate / non-digit param CSI & inner 0-param CSI reset (\x1b[m, \x1b[K, \u009bm)
        ("\x1b[ sk\x1b[31m_test_SECRET99", (), "SECRET99"),
        ("\x1b[=sk\x1b[31m_test_SECRET99", (), "SECRET99"),
        ("\x1b[31 sk\x1b[31m_test_SECRET99", (), "SECRET99"),
        ("\u009b sk\x1b[31m_test_SECRET99", (), "SECRET99"),
        ("\x1b sk\x1b[m_test_SECRET99", (), "SECRET99"),
        ("\x1b[sk\x1b[m_test_SECRET99", (), "SECRET99"),
        ("\x1b[sk\x1b[K_test_SECRET99", (), "SECRET99"),
        ("\x1b[sk\u009bm_test_SECRET99", (), "SECRET99"),
    )
    for payload, explicit, leak in cases:
        red = redact_secrets(payload, explicit)
        disp = sanitize_for_display(payload, explicit)
        assert leak not in red and REDACTED in red, f"CRITICAL-1 redact leak on {payload!r}: {red!r}"
        assert leak not in disp and REDACTED in disp, f"CRITICAL-1 sanitize leak on {payload!r}: {disp!r}"


def test_r1_critical2_basic_trailing_delimiters_and_prose_preservation() -> None:
    """CRITICAL-2 & LOW-1: Basic tokens with trailing delimiters redacted; prose & 100%valid preserved."""
    for payload in (
        "Basic dXNlcjpwYXNz@",
        "Basic dXNlcjpwYXNz@example.com",
        "Basic dXNlcjpwYXNz?x=1",
        "Basic dXNlcjpwYXNz!",
        "Basic dXNlcjpwYXNz#frag",
        "%42asic dXNlcjpwYXNz%40",
        'Basic "dXNlcjpwYXNz@"',
    ):
        red = redact_secrets(payload)
        assert "dXNlcjpwYXNz" not in red and REDACTED in red, f"CRITICAL-2 leak on {payload!r}: {red!r}"

    assert redact_secrets("Basic 100%valid") == "Basic 100%valid"
    assert redact_secrets('WWW-Authenticate: Basic realm="Paymos"') == 'WWW-Authenticate: Basic realm="Paymos"'
    assert redact_secrets("Basic mode") == "Basic mode"
    assert (
        redact_secrets("JSON integer token exceeds maximum allowed length.")
        == "JSON integer token exceeds maximum allowed length."
    )


def test_r1_critical3_backslash_intermediate_and_1pass_percent2520() -> None:
    """CRITICAL-3: Backslash-escaped intermediate spaces and 1-pass %2520 never leak."""
    cases = (
        ("\\\\x73k\\x1b[31m_test_\\\\\\\\x20SECRET99", "SECRET99"),
        ("\\\\x73k\\x1b[31m_test_\\\\\\\\\\\\\\\\x20SECRET99", "SECRET99"),
        ("\\\\x42earer\\x1b[31m AB\\\\\\\\x20SECRETTOKEN99", "SECRETTOKEN99"),
        ("%73k\x1b[31m_test_%2520SECRET99", "SECRET99"),
    )
    for payload, leak in cases:
        red = redact_secrets(payload)
        disp = sanitize_for_display(payload)
        assert leak not in red and REDACTED in red, f"CRITICAL-3 redact leak on {payload!r}: {red!r}"
        assert leak not in disp and REDACTED in disp, f"CRITICAL-3 sanitize leak on {payload!r}: {disp!r}"

    # Prose stopwords before \x20/\u0020 remain unredacted
    assert redact_secrets("Bearer mode\\x20enabled") == "Bearer mode\\x20enabled"
    assert redact_secrets("Bearer token\\u0020is\\u0020required") == "Bearer token\\u0020is\\u0020required"


def test_r1_high2_redacted_marker_never_truncated_and_high3_mask_key() -> None:
    """HIGH-2 & HIGH-3: [REDACTED] never truncated to REDACTED]; mask_key hides unrecognized secrets."""
    for payload in (
        "\x1b sk_test_SECRET99",
        "\x1b(sk_test_SECRET99",
        "\x1b[sk_test_SECRET99",
        "\x1b[ sk_test_SECRET99",
        "\u009bsk_test_SECRET99",
    ):
        assert sanitize_for_display(payload) == REDACTED

    for payload in (
        "\x1b [REDACTED]",
        "\x1b([REDACTED]",
        "\x1b[[REDACTED]",
        "\x1b[ [REDACTED]",
        "\u009b[REDACTED]",
        "\u009b [REDACTED]",
    ):
        assert scrub_control_chars(payload) == REDACTED

    assert mask_key("supersecret1234") == "****"
    assert mask_key("abcde") == "****"
    assert mask_key("pk_test_demo123") == "pk_test_****"


def test_r1_high1_active_secret_decoys_100kb_benign_and_1mb_dos_bound() -> None:
    """HIGH-1 + Proactive DoS bound: <100ms on 26KB active/decoy + 100KB benign + 1MB fail-closed cap."""
    unit = "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1\x1b2"
    u26 = unit * 800
    u26_6pct = "%252525252561" + u26
    u100_6pct = "%252525252561" + (unit * 3000)

    for name, payload, explicit, expect_mode in (
        ("26kb_explicit", u26, ("sk_test_active_secret_99",), "same"),
        ("26kb_6pct_explicit", u26_6pct, ("sk_test_active_secret_99",), "same"),
        ("26kb_6pct_active_secret", u26_6pct + " sk_test_ACTIVESECRET99", (), "redacted"),
        ("26kb_6pct_escM_decoys", u26_6pct + "\x1bM Bearer Basic v1 pk_", ("sk_test_active_secret_99",), "same"),
        ("100kb_6pct_basic_mode", u100_6pct + " Basic mode ", (), "same"),
        ("100kb_www_auth_basic_realm", 'WWW-Authenticate: Basic realm="Paymos" ' + u100_6pct, (), "same"),
        ("26kb_csi_a_www_auth", ("\x1b[a" * 8500) + ' WWW-Authenticate: Basic realm="Paymos"', (), "same"),
    ):
        t0 = time.perf_counter()
        red = redact_secrets(payload, explicit)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if expect_mode == "same":
            assert red == payload, f"benign benchmark {name} unexpectedly modified"
        else:
            assert "ACTIVESECRET99" not in red and REDACTED in red and red != REDACTED
        assert elapsed_ms < 100.0, f"{name} took {elapsed_ms:.1f}ms (budget 100ms)"

    # Adversarial 1 MiB decoy flood must hit MAX_DERIVED_VIEW_CHARS and fail closed fast
    flood_1mb = (unit * 28_000) + " Bearer NotProseDecoy12345"
    t0 = time.perf_counter()
    res_flood = redact_secrets(flood_1mb)
    flood_ms = (time.perf_counter() - t0) * 1000.0
    assert res_flood == REDACTED
    assert flood_ms < 250.0, f"1MB flood took {flood_ms:.1f}ms"


def test_r2_token_lead_full_prefix_lookahead_and_watermark() -> None:
    """Exact O(N) TokenLead full-prefix visible-char lookahead on CSI + nF ESC + watermark guard."""
    builtin_cases = (
        ("\x1b[sk_t\x1b[best_SECRET99", "SECRET99"),
        ("\x1b[Be\x1b[barer SECRETTOKEN99", "SECRETTOKEN99"),
        ("\x1b[sk\x1b m_test_SECRET99", "SECRET99"),
        ("prefix\x1b[sk\x1b[m_test_SECRET99", "SECRET99"),
        ("\x1b[w\x1b[sk\u0090x\u009c_\x1b[mtest_SE\u0090CRET9999999999", "CRET9999"),
        ("\x1b[s\x1b[k_test_SECRET99", "SECRET99"),
        ("\x1b[v\x1b[m1\x1b[K = 0123456789abcdef0123456789abcdef", "0123456789abcdef"),
        ("\x1b]\x1b[sk_test_SECRET99\x07", "SECRET99"),
        ("\x1b[sk\x1b7_test_SECRET99", "SECRET99"),
        ("\x1b[sk_test_\x1bMSECRET99", "SECRET99"),
    )
    for payload, forbidden in builtin_cases:
        red = redact_secrets(payload)
        disp = sanitize_for_display(payload)
        assert forbidden not in red and REDACTED in red, f"TokenLead redact leak on {payload!r}: {red!r}"
        assert forbidden not in disp and REDACTED in disp, f"TokenLead sanitize leak on {payload!r}: {disp!r}"

    # Explicit secret TokenLead with inner CSI/nF decoys and alphanumeric prefix
    for payload in (
        "\x1b[MY\x1b[mSECRET99",
        "M\x1b[YSECRET99",
        "\x1b[MY\x1b mSECRET99",
        "prefix\x1b[MY\x1b[mSECRET99",
    ):
        red = redact_secrets(payload, ("MYSECRET99",))
        disp = sanitize_for_display(payload, ("MYSECRET99",))
        assert "SECRET99" not in red and REDACTED in red, f"Explicit TokenLead leak on {payload!r}: {red!r}"
        assert "SECRET99" not in disp and REDACTED in disp

    # Benign RFC 9110 challenge wrapped in CSI remains unredacted
    benign_csi = '\x1b[Be\x1b[barer realm="Paymos"'
    assert redact_secrets(benign_csi) == benign_csi

    # Strict O(N) timing on skip-cache stress inputs
    stress_benign = ("\x1b[s" * 10_000) + ("\x00" * 10_000)
    t0 = time.perf_counter()
    assert redact_secrets(stress_benign) == stress_benign
    assert (time.perf_counter() - t0) * 1000.0 < 100.0

    stress_active = ("\x1b[s" * 10_000) + ("\x00" * 10_000) + "sk_test_SECRET99"
    t1 = time.perf_counter()
    red_active = redact_secrets(stress_active)
    assert "SECRET99" not in red_active and REDACTED in red_active
    assert (time.perf_counter() - t1) * 1000.0 < 150.0

    stress_split = ("\x1b[s" * 5_000) + "k" + ("\x00" * 5_000) + "_test_SECRET99"
    t2 = time.perf_counter()
    red_split = redact_secrets(stress_split)
    assert "SECRET99" not in red_split and REDACTED in red_split
    assert (time.perf_counter() - t2) * 1000.0 < 150.0


def test_r2_json_escaped_quoted_auth_credentials_and_zero_fp() -> None:
    """JSON-escaped quoted auth tokens redact cleanly while closing/challenge/prose quotes have zero FPs."""
    positives = (
        ('{"h":"Bearer \\"REALTOKEN99\\""}', "REALTOKEN99", '{"h":"Bearer \\"[REDACTED]\\""}'),
        ('{"h":"Basic \\"dXNlcjpwYXNz\\""}', "dXNlcjpwYXNz", '{"h":"Basic \\"[REDACTED]\\""}'),
        ('{"h":"Token \\"MYSECRET99\\""}', "MYSECRET99", '{"h":"Token \\"[REDACTED]\\""}'),
        ('{"h":"HMAC-SHA256 \\"mykey:SIG123456\\""}', "SIG123456", '{"h":"HMAC-SHA256 \\"[REDACTED]\\""}'),
        ('{"h":"Bearer \\\'REALTOKEN99\\\'"}', "REALTOKEN99", '{"h":"Bearer \\\'[REDACTED]\\\'"}'),
        ('{"h":"Bearer \\\\\\"REALTOKEN99\\\\\\""}', "REALTOKEN99", '{"h":"Bearer \\\\\\"[REDACTED]\\\\\\""}'),
    )
    for payload, forbidden, expected in positives:
        red = redact_secrets(payload)
        assert forbidden not in red and REDACTED in red, f"JSON auth leak on {payload!r}: {red!r}"
        assert red == expected, f"Unexpected JSON auth output for {payload!r}: {red!r}"

    negatives = (
        '{"a":"\\"Bearer \\"foo12345"}',
        '{"h":"Bearer realm=\\"paymos\\""}',
        '{"error":"missing Bearer ","code":"ERR_401"}',
        '{"msg":"expected Bearer \\"token\\" header"}',
        '{"a":"foo Bearer \\\\","b":"bar12345"}',
        '{"msg":"user said \\"Basic \\"abc12345"}',
    )
    for payload in negatives:
        assert redact_secrets(payload) == payload, f"False positive on {payload!r}"


def test_r2_critical1_precheck_head_splice_and_quote_parity_flip() -> None:
    """R2-CRITICAL-1: Precheck never masks head-spliced tokens/trailing-dot or quote-parity flips."""
    head_splices = (
        ("Basic mode\x1b[31mSECRET99", "SECRET99"),
        ("Bearer token\x1b[31m123456", "123456"),
        ("Bearer mode.\x1b[31mSECRET99", "SECRET99"),
        ("Bearer error=a.b.\x1b[31mc12345", "c12345"),
        ("Bearer error=a.b\x1b[31m.c12345", "c12345"),
        ("Basic realm=Paymos\x1b[31m:SECRET99", "SECRET99"),
        ("Token mode\x1b[31m123456", "123456"),
        ("Basic mode\x00SECRET99", "SECRET99"),
    )
    for payload, forbidden in head_splices:
        red = redact_secrets(payload)
        disp = sanitize_for_display(payload)
        assert forbidden not in red and REDACTED in red, f"R2-CRITICAL-1 redact leak on {payload!r}: {red!r}"
        assert forbidden not in disp and REDACTED in disp, f"R2-CRITICAL-1 sanitize leak on {payload!r}: {disp!r}"

    parity_flips = (
        ('"unclosed\x1b]0;"\x07 Basic realm="SECRET99"', '"unclosed Basic realm="SECRET99"'),
        ("'unclosed\x1b]0;'\x07 Basic realm='SECRET99'", "'unclosed Basic realm='SECRET99'"),
        ('"open\x1b]0;"\x07 Bearer error="SECRET99"', '"open Bearer error="SECRET99"'),
        ('"unclosed\x1bP"\x1b\\ Basic realm="SECRET99"', '"unclosed Basic realm="SECRET99"'),
    )
    for payload, stripped_ref in parity_flips:
        red = redact_secrets(payload)
        disp = sanitize_for_display(payload)
        ref_red = redact_secrets(stripped_ref)
        assert REDACTED in red and red != payload, f"R2-CRITICAL-1 parity-flip bypass on {payload!r}: {red!r}"
        assert disp == ref_red, f"R2-CRITICAL-1 sanitize mismatch on {payload!r}: {disp!r} != {ref_red!r}"


def test_r2_high1_benign_26kb_non_fp_unit_csi_vt_and_1mb_pct_flood() -> None:
    """R2-HIGH-1: Benign 26KB stays unchanged, unit_csi_vt <100ms, 1MB %25 floods fail closed <150ms/<25MB."""
    unit_csi_vt = "\x1b[31m\x1b]0;t\x07\x1bPfoo\x1b\\\x1bXbar\x1b\\\x1b_baz\x1b\\\x0b"
    active = ("sk_test_active_secret_99",)

    # Warm regex cache once so timings measure hot-path complexity accurately
    assert redact_secrets(unit_csi_vt + "ok", active) == unit_csi_vt + "ok"

    benign_cases = (
        ("26kb_prefix_ctrl", unit_csi_vt + "%252525252561" + ("x" * 26_000), active, 50.0),
        ("26kb_prefix_end_escM", unit_csi_vt + "%252525252561" + ("x" * 26_000) + "\x1bM Bearer Basic v1 pk_", active, 80.0),
        ("26kb_prefix_end_escM_noexp", unit_csi_vt + "%252525252561" + ("x" * 26_000) + "\x1bM Bearer Basic v1 pk_", (), 80.0),
        ("unit_csi_vt_800_6pct_escM", "%252525252561" + (unit_csi_vt * 800) + "\x1bM Bearer Basic v1 pk_", active, 100.0),
    )
    for name, payload, sec, budget_ms in benign_cases:
        t0 = time.perf_counter()
        red = redact_secrets(payload, sec)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert red == payload, f"{name} unexpectedly modified (false fail-closed? {red == REDACTED})"
        assert elapsed_ms < budget_ms, f"{name} took {elapsed_ms:.1f}ms (budget {budget_ms}ms)"

    # Active secret inside unit_csi_vt + 26KB still redacts targetedly (never leaks, never full-string FP)
    targeted_secret = unit_csi_vt + "%252525252561" + ("x" * 26_000) + " \x1bMsk_test_ACTIVESECRET99"
    red_targeted = redact_secrets(targeted_secret, active)
    assert "ACTIVESECRET99" not in red_targeted and REDACTED in red_targeted and red_targeted != REDACTED

    # Plain control-free 1 MiB text with %20 never falsely fails closed
    plain_1mb = ("hello%20world " * 75_000) + "ok"
    assert redact_secrets(plain_1mb) == plain_1mb

    # Both 1 MiB %25 + unit_csi_vt + decoy floods must fail closed fast and with <25MB peak RAM
    floods = (
        ("1mb_prefix_6pct", "%252525252561" + ((unit_csi_vt + "Bearer Basic v1 pk_ ") * 18_500)),
        ("1mb_repeated_6pct", ("%252525252561" + unit_csi_vt + "Bearer Basic v1 pk_ ") * 16_000),
    )
    for name, payload in floods:
        t0 = time.perf_counter()
        res = redact_secrets(payload, active)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert res == REDACTED, f"{name} did not fail closed"
        assert elapsed_ms < 150.0, f"{name} took {elapsed_ms:.1f}ms (budget 150ms)"

        tracemalloc.start()
        res_mem = redact_secrets(payload, active)
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert res_mem == REDACTED
        assert peak_bytes < 25 * 1024 * 1024, f"{name} peaked at {peak_bytes / 1e6:.2f}MB (budget 25MB)"


def test_r2_high2_csi_intermediate_quote_v1_gap() -> None:
    """R2-HIGH-2: CSI intermediate quote before v1 ('\\x1b[\"v1\"\\x1b[m:...') redacts cleanly."""
    for payload in (
        '\x1b["v1"\x1b[m:0123456789abcdef',
        'prefix \x1b["v1"\x1b[m:0123456789abcdef',
        "\x1b['v1'\x1b[m:0123456789abcdef",
        '\x1b["v1"\x1b[m=0123456789abcdef',
    ):
        red = redact_secrets(payload)
        disp = sanitize_for_display(payload)
        assert "0123456789abcdef" not in red and REDACTED in red, f"R2-HIGH-2 redact leak on {payload!r}: {red!r}"
        assert "0123456789abcdef" not in disp and REDACTED in disp, f"R2-HIGH-2 sanitize leak on {payload!r}: {disp!r}"

    # Unquoted leading v1 with stray trailing quote and no stripped gap remains unredacted
    assert redact_secrets('v1":0123456789abcdef') == 'v1":0123456789abcdef'


def test_r3_critical1_head_split_mid_token_jwt_and_long_credentials() -> None:
    """R3-CRITICAL-1: Long credentials (>=65 chars) and JWTs before ANSI never leak across head_split."""
    unit_csi_vt = "\x1b[31m\x1b]0;t\x07\x1bPfoo\x1b\\\x1bXbar\x1b\\\x1b_baz\x1b\\\x0b"
    cases = (
        (("a" * 300) + " sk_test_" + ("x" * 65) + "\x1b[31mSECRET99", "SECRET99", True),
        (("a" * 300) + " whsec_" + ("x" * 70) + "\x1b[31mSECRET99", "SECRET99", True),
        (("a" * 300) + " Basic " + ("A" * 70) + "\x1b[31mSECRET99", "SECRET99", True),
        (("a" * 300) + " v1=" + ("a" * 130) + "\x1b[31mdeadbeef", "deadbeef", True),
        (
            ("a" * 300)
            + " Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            + "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.\x1b[31mSIG_SECRET_9999",
            "SIG_SECRET_9999",
            True,
        ),
        (("a" * 300) + ' Bearer "' + ("x" * 70) + '\x1b[31mSECRET99"', "SECRET99", True),
        (("a" * 300) + " Token " + ("x" * 70) + "\x1b[31mSECRET99", "SECRET99", True),
        (("a" * 300) + " HMAC-SHA256 " + ("k" * 70) + "\x1b[31m:SIG99999", "SIG99999", True),
        ("%2561 " + ("a" * 300) + " sk_test_" + ("x" * 70) + "\x1b[31mSECRET99", "SECRET99", True),
        (
            unit_csi_vt
            + "%252525252561"
            + ("x" * 13_000)
            + " sk_test_"
            + ("y" * 70)
            + "\x1b[31mMIDSECRET99"
            + ("x" * 13_000),
            "MIDSECRET99",
            True,
        ),
        ("%2561 Bearer " + ("x" * 350) + "\x1b[31mSECRET99", "SECRET99", True),
        ("Bearer %2561" + ("x" * 350) + "\x1b[31mSECRET99", "SECRET99", True),
        ("Bearer %61" + ("x" * 350) + "\x1b[31mSECRET99", "SECRET99", True),
        ("sk_test_%2561" + ("x" * 350) + "\x1b[31mSECRET99", "SECRET99", False),
        ("sk_test_" + ("x" * 10_000) + "\x1b[31mSECRET99", "SECRET99", False),
        ("%2561 Bearer" + (" " * 350) + "\x1b[31mSECRET99", "SECRET99", True),
        (("a" * 300) + " Bearer" + (" " * 5_000) + "\x1b[31mSECRET99", "SECRET99", True),
    )
    for payload, forbidden, expect_targeted in cases:
        red = redact_secrets(payload)
        disp = sanitize_for_display(payload)
        assert forbidden not in red and REDACTED in red, f"R3-CRITICAL-1 redact leak: {forbidden}"
        if expect_targeted:
            assert red != REDACTED, f"R3-CRITICAL-1 false fail-closed on {forbidden}"
        assert forbidden not in disp and REDACTED in disp, f"R3-CRITICAL-1 sanitize leak: {forbidden}"


def test_r3_high1_tail_split_auth_colon_and_plus_separator_runs() -> None:
    """R3-HIGH-1: Long ':'/'+' auth separator runs after ANSI-split schemes never leak across tail_split."""
    cases = (
        ("Bea\x1b[31mrer" + (":" * 70) + "SECRET99" + (" " * 300), "SECRET99"),
        ("Bas\x1b[31mic" + (":" * 70) + "dXNlcjpwYXNz" + (" " * 300), "dXNlcjpwYXNz"),
        ("Tok\x1b[31men" + (":" * 70) + "SECRET99" + (" " * 300), "SECRET99"),
        ("HMAC-\x1b[31mSHA256" + (":" * 70) + "key:SIG99999" + (" " * 300), "SIG99999"),
        ("Bea\x1b[31mrer" + ("+" * 70) + "SECRET99" + (" " * 300), "SECRET99"),
        ("Bea\x1b[31mrer" + (": + \t" * 30) + "SECRET99" + (" " * 300), "SECRET99"),
        ("v\x1b[31m1=" + (" " * 70) + "0123456789abcdef" + (" " * 300), "0123456789abcdef"),
        ('"v\x1b[31m1"' + (" " * 70) + ":" + (" " * 70) + '"0123456789abcdef"' + (" " * 300), "0123456789abcdef"),
    )
    for payload, forbidden in cases:
        red = redact_secrets(payload)
        disp = sanitize_for_display(payload)
        assert forbidden not in red and REDACTED in red and red != REDACTED, f"R3-HIGH-1 redact leak on {payload[:30]!r}"
        assert forbidden not in disp and REDACTED in disp and disp != REDACTED, f"R3-HIGH-1 sanitize leak on {payload[:30]!r}"


def test_r4_high1_decoded_prefix_whitespace_padded_v1_and_auth_suffix() -> None:
    """R4-HIGH-1: Decoded prefix followed by >=32-space padded =/: and ANSI never drops =/: on suf_clean_head."""
    cases = (
        ("v1%2520" + (" " * 350) + "=" + (" " * 20) + ("a" * 70) + "\x1b[31mdeadbeef", "deadbeef", ()),
        ("v1%2520" + (" " * 350) + "=" + (" " * 350) + "\x1b[31m0123456789abcdef", "0123456789abcdef", ()),
        ('"v1"%2520' + (" " * 500) + ":" + (" " * 500) + "\x1b[31m0123456789abcdef", "0123456789abcdef", ()),
        ('"v%2531"' + (" " * 350) + ":" + (" " * 350) + "\x1b[31m0123456789abcdef", "0123456789abcdef", ()),
        ("v1%2520" + (" " * 350) + "=" + (" " * 20) + "\x1b[31m0123456789abcdef", "0123456789abcdef", ()),
        ("V1%2520" + ("\t" * 350) + "=" + ("\n" * 20) + "\x1b[31m0123456789abcdef", "0123456789abcdef", ()),
        ('"v%2531"' + (" " * 350) + "\x1b[31m:" + (" " * 20) + "0123456789abcdef", "0123456789abcdef", ()),
        ("v1" + (" " * 350) + "\x1b[31m=" + (" " * 20) + "0123456789abcdef", "0123456789abcdef", ()),
        ('"v1"' + (" " * 350) + "\x1b[31m:" + (" " * 20) + "0123456789abcdef", "0123456789abcdef", ()),
        ("v1" + (" " * 5_000) + "\x1b[31m=" + (" " * 20) + "0123456789abcdef", "0123456789abcdef", ()),
        ("Bea%2572er" + (":" * 350) + "\x1b[31mSECRET99", "SECRET99", ()),
        ("Bea%2572er" + ("+" * 350) + "\x1b[31mSECRET99", "SECRET99", ()),
        ("Bea%2572er" + (" " * 350) + ":" + ("+" * 350) + "\x1b[31mSECRET99", "SECRET99", ()),
        (
            "MY_%2553ECRET" + (" " * 350) + "\x1b[31m_TAIL99",
            "_TAIL99",
            ("MY_SECRET" + (" " * 350) + "_TAIL99",),
        ),
    )
    for payload, forbidden, explicit in cases:
        red = redact_secrets(payload, explicit)
        disp = sanitize_for_display(payload, explicit)
        assert forbidden not in red and REDACTED in red, f"R4-HIGH-1 redact leak on {payload[:30]!r}"
        assert forbidden not in disp and REDACTED in disp, f"R4-HIGH-1 sanitize leak on {payload[:30]!r}"


def test_r5_high1_head_split_zero_reaches_prefix() -> None:
    """R5-HIGH-1: When first_ctrl < margin+256 (head_split=0), suf_head_reaches_prefix stays True."""
    cases = (
        ("v1%2520" + (" " * 10) + "\x1b[31m" + (" " * 350) + "=" + (" " * 350) + "0123456789abcdef", "0123456789abcdef"),
        ("v1%2520" + "\x1b[31m" + (" " * 350) + "=" + (" " * 350) + "0123456789abcdef", "0123456789abcdef"),
        ('"v%2531"' + (" " * 10) + "\x1b[31m" + (" " * 350) + ":" + (" " * 350) + "0123456789abcdef", "0123456789abcdef"),
        (
            "v1%2520" + (" " * 10) + "\x1b[31m" + (" " * 350) + "=" + (" " * 20) + ("a" * 70) + "\x1b[31mdeadbeef",
            "deadbeef",
        ),
    )
    for payload, forbidden in cases:
        red = redact_secrets(payload)
        disp = sanitize_for_display(payload)
        assert forbidden not in red and REDACTED in red and red != REDACTED, f"R5-HIGH-1 redact leak: {payload[:30]!r}"
        assert forbidden not in disp and REDACTED in disp and disp != REDACTED, f"R5-HIGH-1 sanitize leak: {payload[:30]!r}"


def test_r6_high1_v1_head_trailing_ws_and_optional_opening_quote() -> None:
    """R6-HIGH-1: _V1_HEAD_RE covers trailing whitespace and optional opening quote after =/: across seams."""
    cases = (
        ("v1=%2520" + (" " * 350) + ("a" * 70) + "\x1b[31mdeadbeef", "deadbeef"),
        ('v1= "%2561' + ("a" * 350) + '\x1b[31mdeadbeef"', "deadbeef"),
        ('v1= %2520"' + ("a" * 350) + '\x1b[31mdeadbeef"', "deadbeef"),
        ("v\x1b[31m1=" + (" " * 20) + "\x1b[31m" + (" " * 350) + "0123456789abcdef", "0123456789abcdef"),
        ("v1=%2520" + (" " * 350) + "\x1b[31m0123456789abcdef", "0123456789abcdef"),
        ('"v1":%2520' + (" " * 350) + "\x1b[31m0123456789abcdef", "0123456789abcdef"),
        ("v1=" + (" " * 10) + "%2520" + (" " * 350) + "\x1b[31m0123456789abcdef", "0123456789abcdef"),
        ("v1=%2520" + (" " * 10) + "\x1b[31m" + (" " * 350) + "0123456789abcdef", "0123456789abcdef"),
        ('"v1": "' + ("a" * 350) + '\x1b[31mdeadbeef"', "deadbeef"),
        ('v1= %2520"' + (" " * 0) + ("a" * 70) + '\x1b[31mdeadbeef"', "deadbeef"),
        (
            "v\x1b[31m1" + (" " * 70) + "=" + (" " * 70) + "\x1b[31m" + (" " * 350) + "0123456789abcdef",
            "0123456789abcdef",
        ),
        ('Bearer "%2561' + ("x" * 350) + '\x1b[31mSECRET99"', "SECRET99"),
        ('Bearer %2520"' + ("x" * 350) + '\x1b[31mSECRET99"', "SECRET99"),
    )
    for payload, forbidden in cases:
        red = redact_secrets(payload)
        disp = sanitize_for_display(payload)
        assert forbidden not in red and REDACTED in red and red != REDACTED, f"R6-HIGH-1 redact leak: {payload[:30]!r}"
        assert forbidden not in disp and REDACTED in disp and disp != REDACTED, f"R6-HIGH-1 sanitize leak: {payload[:30]!r}"
