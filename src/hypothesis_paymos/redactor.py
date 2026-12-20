"""Strictly O(N) fail-closed secret redactor, key masker, and ECMA-48 ANSI/control scrubber.

Security invariants:
- Strictly linear-time O(N) character scanners with zero catastrophic regex backtracking.
- UTF-8-safe control-string scanning (preserving multi-byte Unicode such as ``Übung``,
  ``Straße``, ``😀``, ``Привет``, ``支付`` while still detecting standalone C1 controls).
- Monotonic OSC and ST watermarks guarantee O(N) performance on adversarial 7-bit and
  8-bit C1 CSI, OSC, DCS/SOS/PM/APC, nF ESC, VT100, and 2-byte ESC floods (26 KB
  ``all_5_plus_vt`` and ``all_5_plus_vt_6pct`` complete well under 100ms).
- Complete ``Esc2`` equivalence modes (``all``, ``non_ident``, ``vt100``, ``non_alpha``),
  emitting ``all`` whenever ``has_2byte_ident`` is true (including ``\\x1bP``/``\\x1bX``
  paired with ``\\x1bM``/``\\x1bE``/``\\x1bc``) and ``non_ident`` in selective and full
  control-string unwrap modes (Modes 3d/4/5) whenever VT100 ``\\x1b7``/``\\x1b8`` is present.
- 5-bit selective control-string unwrapping with ``strip_intro_2byte=True`` for all
  5 kinds ``[OSC, DCS, SOS, PM, APC]`` and ``strip_intro_2byte=False`` for
  ``[APC, DCS, SOS]``.
- Zero intermediate-pass skipping: processes ALL base decode passes from ``r_end``
  down to ``r_start`` so intermediate-pass secrets inside constant-event runs are
  always caught.
- Full ``(text, orig_starts, orig_ends, bs_level)`` view deduplication prevents
  boundary-gap suppression across coexisting control-string kinds.
- Cumulative ``decode_passes`` + ``rem_passes`` tracking fails closed to ``"[REDACTED]"``
  whenever multi-pass ANSI-split decoding exceeds ``MAX_DECODE_PASSES`` (7..12 passes).
- Bounded follow-up strip queue catches post-strip decoded ANSI/control splices
  (e.g. ``s\\x1b[31m%1\\x1b[31mb[31m...``).
- Fail-closed view cap returns ``"[REDACTED]"`` whenever ``MAX_TOTAL_VIEWS`` or
  ``MAX_FOLLOW_UP_STRIPS`` is exceeded.
- Preceding bare ``\\x1b`` absorption + ``[REDACTED]`` CSI guard eliminates ``\\x1b[R`` fusion.
- Scoped O(N) quote-nesting stack with strict English contractions, plural possessives,
  odd/even backslash run depths, raw-only newline reset, and ``basic``/``bearer``-only
  RFC 9110 ``tchar`` challenge parameter preservation.
- O(N) Aho-Corasick explicit secret matcher across CRLF/CR/LF/1-space/2-space, JSON,
  ``\\/``, percent-encoded, and control-scrubbed variants.
"""

from __future__ import annotations

import json
import re
from array import array
from bisect import bisect_right
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from functools import lru_cache
from urllib.parse import quote

__all__ = (
    "CHALLENGE_PARAM_NAMES",
    "CREDENTIAL_PREFIXES",
    "MAX_CREDENTIAL_LENGTH",
    "MAX_DECODE_PASSES",
    "MAX_DERIVED_VIEW_CHARS",
    "MAX_FOLLOW_UP_STRIPS",
    "MAX_TOTAL_VIEWS",
    "MIN_EXPLICIT_SECRET_LENGTH",
    "REDACTED",
    "KeyEnvironment",
    "KeyMetadata",
    "KeyRole",
    "classify_api_key",
    "contains_anchored_secret_prefix",
    "contains_control_char",
    "contains_lone_surrogate",
    "contains_whitespace_or_control",
    "decode_escaped_variants",
    "mask_key",
    "redact_and_truncate",
    "redact_secrets",
    "sanitize_for_display",
    "scrub_control_chars",
    "validate_api_secret",
    "validate_credential_pair",
    "validate_webhook_secret",
)

REDACTED = "[REDACTED]"
MIN_EXPLICIT_SECRET_LENGTH = 6
MAX_CREDENTIAL_LENGTH = 256
MAX_DECODE_PASSES = 6
MAX_TOTAL_VIEWS = 4096
MAX_FOLLOW_UP_STRIPS = 64
MAX_DERIVED_VIEW_CHARS = 1_500_000

CREDENTIAL_PREFIXES: tuple[str, ...] = (
    "pk_live_",
    "pk_test_",
    "rk_live_",
    "rk_test_",
    "sk_live_",
    "sk_test_",
    "rs_live_",
    "rs_test_",
    "whsec_",
    "wgt_",
)

_SHORT_ANCHORED_PREFIXES: tuple[str, ...] = (
    "pk_",
    "rk_",
    "sk_",
    "rs_",
    "whsec_",
    "wgt_",
)

_API_KEY_RE = re.compile(r"^(pk|rk)_(live|test)_([!-9;-~]+)\Z", re.ASCII)
_API_SECRET_RE = re.compile(r"^(sk|rs)_(live|test)_([\x21-\x7e]+)\Z", re.ASCII)
_WEBHOOK_SECRET_RE = re.compile(r"^whsec_[\x21-\x7e]+\Z", re.ASCII)

_DISALLOWED_WEBHOOK_SECRET_PREFIXES: tuple[str, ...] = (
    "pk_live_",
    "pk_test_",
    "pk_",
    "rk_live_",
    "rk_test_",
    "rk_",
    "sk_live_",
    "sk_test_",
    "sk_",
    "rs_live_",
    "rs_test_",
    "rs_",
    "wgt_live_",
    "wgt_test_",
    "wgt_",
)
_BARE_WEBHOOK_SECRET_PREFIXES: frozenset[str] = frozenset(
    {"whsec_", "whsec_live_", "whsec_test_"}
)

CHALLENGE_PARAM_NAMES: frozenset[str] = frozenset(
    {
        "realm",
        "charset",
        "error",
        "error_description",
        "error_uri",
        "scope",
    }
)

_MAX_CHALLENGE_PARAM_LEN = max(len(p) for p in CHALLENGE_PARAM_NAMES)
_MAX_CHALLENGE_VALUE_LEN = 128
_MAX_UNQUOTED_CHALLENGE_VAL_LEN = 64
_MAX_ESC_NF_INTERMEDIATES = 16
_REDACTED_UPPER = REDACTED.upper()
_REPLACEMENT_CHAR = "\ufffd"

# 2-byte ECMA-48 ESC handling modes (bitmask over ident class 1=7/8, 2=other digits, 3=alpha)
_ESC2_NON_IDENT = 0  # mask 0b0000: strip ONLY non-ident 2-byte ESC (preserve 7/8, digits, alpha)
_ESC2_VT100 = 1      # mask 0b0010: strip non-ident + VT100 7/8 (preserve other digits, alpha)
_ESC2_NON_ALPHA = 2  # mask 0b0110: strip non-ident + 7/8 + other digits (preserve alpha)
_ESC2_ALL = 3        # mask 0b1110: strip ALL 2-byte ECMA-48 ESC (incl. alpha)

_ESC2_MASKS: tuple[int, ...] = (0b0000, 0b0010, 0b0110, 0b1110)

# Control-string stripping modes
_CS_STRIP_NONE = 0
_CS_STRIP_SELECTIVE = 1
_CS_STRIP_ALL = 2

# 5-bit control-string kind bitmask
_CS_KIND_NONE = 0
_CS_KIND_OSC = 1 << 0  # \x1b] / 0x9D
_CS_KIND_DCS = 1 << 1  # \x1bP / 0x90
_CS_KIND_SOS = 1 << 2  # \x1bX / 0x98
_CS_KIND_PM = 1 << 3   # \x1b^ / 0x9E
_CS_KIND_APC = 1 << 4  # \x1b_ / 0x9F

_NON_APC_CS_KINDS: tuple[int, ...] = (
    _CS_KIND_OSC,
    _CS_KIND_DCS,
    _CS_KIND_SOS,
    _CS_KIND_PM,
)
_KEEP_INTRO_CHAR_CS_KINDS: tuple[int, ...] = (
    _CS_KIND_DCS,
    _CS_KIND_SOS,
)

_QUOTE_RAW = 0
_QUOTE_DECODED = 1
_QUOTE_ESCAPED = 2

_CREDENTIAL_DELIMITERS = frozenset(
    {
        '"',
        "'",
        "`",
        "<",
        ">",
        ",",
        ";",
        "(",
        ")",
        "[",
        "]",
        "{",
        "}",
        "\\",
        "&",
    }
)
_AUTH_SEPARATORS = frozenset({" ", "\t", "\n", "\r", "\x0b", "\x0c", "+"})
_V1_WHITESPACE = frozenset({" ", "\t", "\n", "\r", "\x0b", "\x0c"})

_AUTH_PROSE_STOPWORDS = frozenset(
    {
        "authentication",
        "authorization",
        "basic",
        "bearer",
        "credentials",
        "credential",
        "token",
        "tokens",
        "header",
        "headers",
        "scheme",
        "signature",
        "signing",
        "secret",
        "verification",
        "digest",
        "validation",
        "setup",
        "mode",
        "access",
        "auth",
        "request",
        "payload",
        "mismatch",
        "missing",
        "invalid",
        "required",
        "failed",
        "error",
        "paymos",
        "expired",
        "revoked",
        "refreshed",
        "format",
        "type",
        "prefix",
        "length",
        "status",
        "exceeds",
    }
)

_CHALLENGE_VALUE_BAD_START = frozenset(
    {" ", "\t", "\n", "\r", ",", ";", ":", "}", "]", ")", '"', "'", "\\", "<", ">", "&"}
)
_CHALLENGE_AFTER_CLOSE_OK = frozenset(
    {" ", "\t", "\n", "\r", ",", ";", ")", "]", "}", '"', "'"}
)
_RFC9110_UNQUOTED_TCHAR_EXTRA = frozenset("!#$%&'*-^_`|~")
_JSON_CONTROL_ESCAPES: dict[str, str] = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "b": "\b",
    "f": "\f",
}
_RAW_C1_SEQUENCE_BYTES = frozenset({0x90, 0x98, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F})
_C1_CONTROL_STRING_INTRODUCERS = frozenset({0x90, 0x98, 0x9D, 0x9E, 0x9F})
_CREDENTIAL_FIRST_CHARS = frozenset("pPrRsSwW")
_AUTH_SCHEME_FIRST_CHARS = frozenset("hHbBtT")

_BUILTIN_TRIGGER_RE = re.compile(r"[\\\%prswbthv]", re.IGNORECASE | re.ASCII)
_CTRL_OR_ESCAPE_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff\\%]")
_ANY_CTRL_ONLY_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff]")
_DECODABLE_ESCAPE_LEAD_RE = re.compile(
    r"%[0-9A-Fa-f]{2}|\\+(?:[\"'/nrtbf]|[xX][0-9A-Fa-f]{2}|[uU](?:[0-9A-Fa-f]{4}|\{))",
    re.ASCII,
)
_STRIP_CTRL_CLASS = r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff]"
_NON_STRIP_CTRL_CLASS = r"[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff]"
_POTENTIAL_STRIP_ESC_RE = re.compile(
    rf"%(?:{_NON_STRIP_CTRL_CLASS}?{_STRIP_CTRL_CLASS})"
    rf"|(?<!\x1b)\\(?:[uU]\{{|[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff]{{0,12}}{_STRIP_CTRL_CLASS})",
    re.DOTALL,
)
_SCRUB_SKIP_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]")
_HAS_ANSI_RE = re.compile(r"[\x1b\x90\x98\x9b\x9d\x9e\x9f]")
_HAS_NON_ANSI_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f-\x8f\x91-\x97\x99\x9a\x9c\u2028\u2029\ufffd\ud800-\udfff]"
)
_NON_ANSI_CTRL_RUN_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f-\x8f\x91-\x97\x99\x9a\x9c\u2028\u2029\ufffd\ud800-\udfff]+"
)
_HAS_C1_CTRL_RE = re.compile(r"[\x90\x98\x9b\x9d\x9e\x9f]")
_HAS_ESC2_OTHER_DIGIT_RE = re.compile(r"\x1b[0-69]")
_HAS_ESC2_ALPHA_RE = re.compile(r"\x1b[A-OQ-WYZa-z]")
_HAS_SWALLOWABLE_FINAL_RE = re.compile(
    r"(?:\x1b\[(?!REDACTED\])|\x9b)(?:[\x30-\x3f]*[\x20-\x2f]+|(?:[\x30-\x39]*[\x3a-\x3f])+)?(?=[A-Za-z_])"
    r"|\x1b[\x20-\x2f]{1,16}(?=[0-9A-Za-z_])"
)
_CLEAN_BUILTIN_RE = re.compile(
    r"(?:pk|rk|sk|rs|whsec|wgt)_|bearer|basic|token|hmac-sha256|v1[\t\n\r\x0b\x0c ]*[=:]",
    re.IGNORECASE | re.ASCII,
)
_CREDENTIAL_CANDIDATE_RE = re.compile(
    r"(?:(?:pk|rk|sk|rs)_(?:live|test)|whsec|wgt)_",
    re.IGNORECASE | re.ASCII,
)
_AUTH_CANDIDATE_RE = re.compile(
    r"(?:bearer|basic|token|hmac-sha256)[\t\n\r\x0b\x0c +:]+",
    re.IGNORECASE | re.ASCII,
)
_V1_HEAD_RE = re.compile(
    r"v1['\"]?[\t\n\r\x0b\x0c ]*[=:][\t\n\r\x0b\x0c ]*['\"]?",
    re.IGNORECASE | re.ASCII,
)
_V1_TRAILING_KEY_RE = re.compile(
    r"(?:^|[^0-9A-Za-z])v1['\"]?\Z",
    re.IGNORECASE | re.ASCII,
)
_V1_CANDIDATE_RE = re.compile(
    r"v1['\"]?[\t\n\r\x0b\x0c ]*[=:][\t\n\r\x0b\x0c ]*['\"]?[0-9A-Fa-f]{16}",
    re.IGNORECASE | re.ASCII,
)
_CS_BODY_HAS_ESC_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x0a\x0d\x1b\x90\x98\x9b-\x9f%\\]*[%\\][^\x07\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x07|\x1b\\|\x9c)"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x0a\x0d\x1b\x90\x98\x9b-\x9f%\\]*[%\\][^\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x1b\\|\x9c)"
    r"|\x1b[\x20-\x2f]{0,16}[%]"
)
_EXEMPT_CHALLENGE_NAMES_ALT = "|".join(sorted(CHALLENGE_PARAM_NAMES, key=len, reverse=True))
_EXEMPT_CLEAN_AUTH_RE = re.compile(
    rf"(?:^|(?<=[\t\n\r ]))(?i:bearer|basic|token|hmac-sha256)[\t\n\r ]+"
    rf"(?:(?:{_EXEMPT_CHALLENGE_NAMES_ALT})=(?:\"[^\x00-\x1f\x7f-\x9f\"\\{{}}\[\]]{{1,128}}\"|'[^\x00-\x1f\x7f-\x9f'\\{{}}\[\]]{{1,128}}'|[A-Za-z0-9!#$%&'*\-^_`|~]{{1,64}})|[A-Za-z]{{2,32}})"
    rf"(?=$|[\t\n\r .,;)])",
    re.ASCII,
)
_PRESERVE_NONE = 0
_PRESERVE_ALL_IDENT = 1
_CRED_PREFIXES_BY_FIRST: dict[str, tuple[str, ...]] = {
    "p": ("pk_live_", "pk_test_"),
    "r": ("rk_live_", "rk_test_", "rs_live_", "rs_test_"),
    "s": ("sk_live_", "sk_test_"),
    "w": ("whsec_", "wgt_"),
}
_AUTH_PREFIXES_BY_FIRST: dict[str, tuple[str, ...]] = {
    "b": ("bearer", "basic"),
    "t": ("token",),
    "h": ("hmac-sha256",),
}
_TOKEN_LEAD_FIRST_CHARS: frozenset[str] = frozenset("prswbthv")

# Exact per-prefix / per-scheme character-set bitmask table for sound pre-strip pruning.
_TRIGGER_BIT_BY_ORD: tuple[int, ...] = tuple(
    {
        ord("_"): 1 << 0,
        ord("1"): 1 << 1,
        ord("="): 1 << 2,
        ord("-"): 1 << 3,
        ord("a"): 1 << 4, ord("A"): 1 << 4,
        ord("b"): 1 << 5, ord("B"): 1 << 5,
        ord("c"): 1 << 6, ord("C"): 1 << 6,
        ord("e"): 1 << 7, ord("E"): 1 << 7,
        ord("g"): 1 << 8, ord("G"): 1 << 8,
        ord("h"): 1 << 9, ord("H"): 1 << 9,
        ord("i"): 1 << 10, ord("I"): 1 << 10,
        ord("k"): 1 << 11, ord("K"): 1 << 11,
        ord("l"): 1 << 22, ord("L"): 1 << 22,
        ord("m"): 1 << 12, ord("M"): 1 << 12,
        ord("n"): 1 << 13, ord("N"): 1 << 13,
        ord("o"): 1 << 14, ord("O"): 1 << 14,
        ord("p"): 1 << 15, ord("P"): 1 << 15,
        ord("r"): 1 << 16, ord("R"): 1 << 16,
        ord("s"): 1 << 17, ord("S"): 1 << 17,
        ord("t"): 1 << 18, ord("T"): 1 << 18,
        ord("v"): 1 << 19, ord("V"): 1 << 19,
        ord("w"): 1 << 20, ord("W"): 1 << 20,
        ord(":"): 1 << 21,
    }.get(idx, 0)
    for idx in range(128)
)

def _bits_for(chars: str) -> int:
    acc = 0
    for c in chars:
        acc |= _TRIGGER_BIT_BY_ORD[ord(c)]
    return acc

_PREFIX_TRIGGER_MASKS: tuple[int, ...] = (
    _bits_for("pk_live_"),
    _bits_for("pk_test_"),
    _bits_for("rk_live_"),
    _bits_for("rk_test_"),
    _bits_for("rs_live_"),
    _bits_for("rs_test_"),
    _bits_for("sk_live_"),
    _bits_for("sk_test_"),
    _bits_for("whsec_"),
    _bits_for("wgt_"),
)
_AUTH_BEARER_MASK = _bits_for("bearer")
_AUTH_BASIC_MASK = _bits_for("basic")
_AUTH_TOKEN_MASK = _bits_for("token")
_AUTH_HMAC_MASK = _bits_for("hmac-sha256")
_V1_BASE_MASK = _bits_for("v1")
_V1_EQ_BIT = _TRIGGER_BIT_BY_ORD[ord("=")]
_V1_COLON_BIT = _TRIGGER_BIT_BY_ORD[ord(":")]


class KeyRole(str, Enum):
    """Paymos Merchant API key role determined by prefix."""

    PAYMENT = "payment"
    PAYOUT = "payout"


class KeyEnvironment(str, Enum):
    """Paymos environment determined purely by key/secret prefix on ``https://api.paymos.io``."""

    LIVE = "live"
    SANDBOX = "sandbox"


@dataclass(frozen=True)
class KeyMetadata:
    """Validated metadata parsed from a Paymos Merchant API key."""

    role: KeyRole
    environment: KeyEnvironment
    masked_key: str


class _IdentitySeq:
    """Zero-allocation virtual index sequence for untransformed Pass-0 views."""

    __slots__ = ("_length", "_mode")

    def __init__(self, length: int, mode: int) -> None:
        self._length = length
        self._mode = mode  # 0: idx, 1: idx + 1, 2: 0

    def __len__(self) -> int:
        return self._length

    def __getitem__(self, idx: int) -> int:
        if idx < 0:
            idx += self._length
        if self._mode == 0:
            return idx
        if self._mode == 1:
            return idx + 1
        return 0

    def to_array(self) -> array:
        n = self._length
        if self._mode == 0:
            return array("i", range(n))
        if self._mode == 1:
            return array("i", range(1, n + 1))
        return array("i", [0]) * n


class _MappedView:
    """Escape/control-transformed view with exact original index spans and cumulative decode depth."""

    __slots__ = ("text", "orig_starts", "orig_ends", "bs_level", "decode_passes")

    def __init__(
        self,
        text: str,
        orig_starts: array | _IdentitySeq,
        orig_ends: array | _IdentitySeq,
        bs_level: array | _IdentitySeq,
        decode_passes: int = 0,
    ) -> None:
        self.text = text
        self.orig_starts = orig_starts
        self.orig_ends = orig_ends
        self.bs_level = bs_level
        self.decode_passes = decode_passes

    def ensure_arrays(self) -> tuple[array, array, array]:
        if isinstance(self.orig_starts, _IdentitySeq):
            self.orig_starts = self.orig_starts.to_array()
            self.orig_ends = self.orig_ends.to_array()  # type: ignore[union-attr]
            self.bs_level = self.bs_level.to_array()  # type: ignore[union-attr]
        return self.orig_starts, self.orig_ends, self.bs_level  # type: ignore[return-value]


class _LazyOrigSlice:
    """O(log K) virtual index view over a base array without copying per stripped view."""

    __slots__ = ("_base_arr", "_out_starts", "_base_starts")

    def __init__(self, base_arr: array, out_starts: list[int], base_starts: list[int]) -> None:
        self._base_arr = base_arr
        self._out_starts = out_starts
        self._base_starts = base_starts

    def __getitem__(self, idx: int) -> int:
        k = bisect_right(self._out_starts, idx) - 1
        return self._base_arr[self._base_starts[k] + (idx - self._out_starts[k])]


class _LazyStripView:
    """Zero-array-copy stripped view; materializes full ``_MappedView`` only on post-decode."""

    __slots__ = (
        "text",
        "orig_starts",
        "orig_ends",
        "bs_level",
        "decode_passes",
        "_base",
        "_kept_ranges",
    )

    def __init__(
        self,
        text: str,
        base: _MappedView,
        out_starts: list[int],
        base_starts: list[int],
        kept_ranges: list[tuple[int, int]],
    ) -> None:
        self.text = text
        self.orig_starts = _LazyOrigSlice(base.orig_starts, out_starts, base_starts)
        self.orig_ends = _LazyOrigSlice(base.orig_ends, out_starts, base_starts)
        self.bs_level = _LazyOrigSlice(base.bs_level, out_starts, base_starts)
        self.decode_passes = base.decode_passes
        self._base = base
        self._kept_ranges = kept_ranges

    def materialize(self) -> _MappedView:
        base = self._base
        in_starts, in_ends, in_levels = base.ensure_arrays()
        itemsize = in_starts.itemsize
        mv_starts = memoryview(in_starts).cast("B")
        mv_ends = memoryview(in_ends).cast("B")
        mv_levels = memoryview(in_levels).cast("B")
        out_starts = array("i")
        out_ends = array("i")
        out_levels = array("i")
        fb_s = out_starts.frombytes
        fb_e = out_ends.frombytes
        fb_l = out_levels.frombytes
        for a, b in self._kept_ranges:
            b0 = a * itemsize
            b1 = b * itemsize
            fb_s(mv_starts[b0:b1])
            fb_e(mv_ends[b0:b1])
            fb_l(mv_levels[b0:b1])
        return _MappedView(self.text, out_starts, out_ends, out_levels, self.decode_passes)


class _CtrlStringWatermark:
    """Strictly O(N) monotonic terminator watermark for OSC / ST control strings."""

    __slots__ = ("scan_start", "next_term", "term_end")

    def __init__(self) -> None:
        self.scan_start = -1
        self.next_term = -1
        self.term_end = -1


def _is_hex_code(code: int) -> bool:
    return (0x30 <= code <= 0x39) or (0x41 <= code <= 0x46) or (0x61 <= code <= 0x66)


def _hex_value(ch: str) -> int:
    code = ord(ch)
    if 0x30 <= code <= 0x39:
        return code - 0x30
    if 0x41 <= code <= 0x46:
        return code - 0x41 + 10
    if 0x61 <= code <= 0x66:
        return code - 0x61 + 10
    return -1


def _is_ascii_upper(code: int) -> bool:
    return 0x41 <= code <= 0x5A


def _is_ascii_lower(code: int) -> bool:
    return 0x61 <= code <= 0x7A


def _is_ascii_digit(code: int) -> bool:
    return 0x30 <= code <= 0x39


def _is_ascii_alpha(code: int) -> bool:
    return (0x41 <= code <= 0x5A) or (0x61 <= code <= 0x7A)


def _is_ascii_alnum(code: int) -> bool:
    return (0x30 <= code <= 0x39) or (0x41 <= code <= 0x5A) or (0x61 <= code <= 0x7A)


def _is_ident_code(code: int) -> bool:
    return _is_ascii_alnum(code) or code == 0x5F


def _is_printable_ascii_only(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code < 0x21 or code > 0x7E:
            return False
    return True


def _starts_with_ascii_ci(text: str, offset: int, target_lower: str) -> bool:
    t_len = len(target_lower)
    if offset < 0 or offset + t_len > len(text):
        return False
    return text[offset : offset + t_len].lower() == target_lower


def _is_disallowed_control_code(code: int) -> bool:
    return (
        code <= 0x1F
        or (0x7F <= code <= 0x9F)
        or code == 0x2028
        or code == 0x2029
    )


def _cs_kind_7bit(code: int) -> int:
    if code == 0x5D:  # ']'
        return _CS_KIND_OSC
    if code == 0x50:  # 'P'
        return _CS_KIND_DCS
    if code == 0x58:  # 'X'
        return _CS_KIND_SOS
    if code == 0x5E:  # '^'
        return _CS_KIND_PM
    if code == 0x5F:  # '_'
        return _CS_KIND_APC
    return _CS_KIND_NONE


def _cs_kind_c1(code: int) -> int:
    if code == 0x9D:
        return _CS_KIND_OSC
    if code == 0x90:
        return _CS_KIND_DCS
    if code == 0x98:
        return _CS_KIND_SOS
    if code == 0x9E:
        return _CS_KIND_PM
    if code == 0x9F:
        return _CS_KIND_APC
    return _CS_KIND_NONE


def _is_two_byte_ecma48_esc(code: int) -> bool:
    if code < 0x30 or code > 0x7E:
        return False
    return code not in (0x5B, 0x5D, 0x50, 0x58, 0x5E, 0x5F)


def _popcount5(mask: int) -> int:
    c = 0
    while mask:
        c += mask & 1
        mask >>= 1
    return c


def contains_lone_surrogate(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains any lone UTF-16 surrogate code point."""
    if not isinstance(value, str):
        return False
    for ch in value:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def contains_control_char(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains C0/DEL/C1 controls or U+2028/U+2029."""
    if not isinstance(value, str):
        return False
    for ch in value:
        if _is_disallowed_control_code(ord(ch)):
            return True
    return False


def contains_whitespace_or_control(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains any whitespace or disallowed control character."""
    if not isinstance(value, str):
        return False
    for ch in value:
        if ch.isspace() or _is_disallowed_control_code(ord(ch)):
            return True
    return False


def contains_anchored_secret_prefix(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains a separator-anchored Paymos credential prefix.

    Rejects anchored ``pk_``, ``rk_``, ``sk_``, ``rs_``, ``whsec_``, and ``wgt_`` prefixes
    (including bare 3-character ``pk_``/``rk_``/``sk_``/``rs_``) while allowing benign
    identifiers such as ``task_live_1``, ``orders_live_1``, and ``inv_orders_live_1``.
    """
    if not isinstance(value, str) or len(value) < 3:
        return False
    length = len(value)
    for i in range(length):
        if i > 0 and _is_ascii_alnum(ord(value[i - 1])):
            continue
        if value[i] not in _CREDENTIAL_FIRST_CHARS:
            continue
        for pref in _SHORT_ANCHORED_PREFIXES:
            if _starts_with_ascii_ci(value, i, pref):
                return True
    return False


# ---------------------------------------------------------------------------
# O(N) monotonic control-string scanning and ANSI scrubbing (UTF-8 safe)
# ---------------------------------------------------------------------------


def _scan_control_string_term(
    text: str,
    body_start: int,
    allow_bel: bool,
    wm: _CtrlStringWatermark,
) -> int:
    """Find exclusive end index of OSC/DCS/SOS/PM/APC terminator in O(N) amortized time.

    Operates on Unicode scalar values so multi-byte UTF-8 sequences (``Übung``,
    ``Straße``, ``😀``, ``Привет``, ``支付``) are never misread as C1 controls.
    """
    if 0 <= wm.scan_start <= body_start <= wm.next_term:
        if wm.term_end >= 0:
            return wm.term_end
        if body_start < wm.next_term:
            return -1

    length = len(text)
    j = body_start
    c1_intro = _C1_CONTROL_STRING_INTRODUCERS
    _ord = ord
    while j < length:
        code = _ord(text[j])
        if (allow_bel and code == 0x07) or code == 0x9C:
            wm.scan_start = body_start
            wm.next_term = j
            wm.term_end = j + 1
            return j + 1
        if code == 0x1B:
            if j + 1 < length and text[j + 1] == "\\":
                wm.scan_start = body_start
                wm.next_term = j
                wm.term_end = j + 2
                return j + 2
            wm.scan_start = body_start
            wm.next_term = j
            wm.term_end = -1
            return -1
        if code == 0x0A or code == 0x0D or code == 0x9B or code in c1_intro:
            wm.scan_start = body_start
            wm.next_term = j
            wm.term_end = -1
            return -1
        j += 1

    wm.scan_start = body_start
    wm.next_term = length
    wm.term_end = -1
    return -1


def _consume_csi_tail(text: str, start_idx: int, fallback: int) -> int:
    length = len(text)
    j = start_idx
    _ord = ord
    while j < length and 0x30 <= _ord(text[j]) <= 0x3F:
        j += 1
    while j < length and 0x20 <= _ord(text[j]) <= 0x2F:
        j += 1
    if j < length and 0x40 <= _ord(text[j]) <= 0x7E:
        if text.startswith(REDACTED, j):
            return j
        return j + 1
    return fallback


def scrub_control_chars(text: str | None) -> str:
    """Strip 7-bit/8-bit ANSI CSI/OSC/DCS/SOS/PM/APC/nF/2-byte ESC, lone surrogates, and controls in O(N)."""
    if not isinstance(text, str) or not text:
        return ""
    search_skip = _SCRUB_SKIP_RE.search
    m_first = search_skip(text, 0)
    if m_first is None:
        return text
    length = len(text)
    out: list[str] = []
    out_append = out.append
    osc_wm = _CtrlStringWatermark()
    st_wm = _CtrlStringWatermark()
    _ord = ord
    i = 0
    pos = m_first.start()
    while pos != -1:
        if pos > i:
            out_append(text[i:pos])
        i = pos
        ch = text[i]
        code = _ord(ch)
        if code == 0x1B:
            if i + 1 >= length:
                i += 1
            else:
                nxt = text[i + 1]
                nxt_code = _ord(nxt)
                if nxt == "[":
                    if text.startswith(REDACTED, i + 1):
                        i += 1
                    else:
                        i = _consume_csi_tail(text, i + 2, i + 1)
                else:
                    cs_k = _cs_kind_7bit(nxt_code)
                    if cs_k != _CS_KIND_NONE:
                        if i + 2 < length and text[i + 2] == "\x1b" and (i + 3 >= length or text[i + 3] != "\\"):
                            i += 1
                        else:
                            allow_bel = cs_k == _CS_KIND_OSC
                            wm = osc_wm if allow_bel else st_wm
                            end_idx = _scan_control_string_term(text, i + 2, allow_bel, wm)
                            i = end_idx if end_idx >= 0 else i + 1
                    elif 0x20 <= nxt_code <= 0x2F:
                        j = i + 1
                        limit = min(length, i + 1 + _MAX_ESC_NF_INTERMEDIATES)
                        while j < limit and 0x20 <= _ord(text[j]) <= 0x2F:
                            j += 1
                        if j > i + 1 and j < length and 0x30 <= _ord(text[j]) <= 0x7E:
                            if text.startswith(REDACTED, j):
                                i = j
                            else:
                                i = j + 1
                        else:
                            i += 1
                    elif _is_two_byte_ecma48_esc(nxt_code):
                        i += 2
                    else:
                        i += 1
        elif code == 0x9B:
            i = _consume_csi_tail(text, i + 1, i + 1)
        else:
            c1_k = _cs_kind_c1(code)
            if c1_k != _CS_KIND_NONE:
                if code == 0x9D and i + 1 < length and text[i + 1] == "\x9d":
                    i += 1
                else:
                    allow_bel = c1_k == _CS_KIND_OSC
                    wm = osc_wm if allow_bel else st_wm
                    end_idx = _scan_control_string_term(text, i + 1, allow_bel, wm)
                    i = end_idx if end_idx >= 0 else i + 1
            elif code == 0x0D:
                out_append(" ")
                i += 2 if (i + 1 < length and text[i + 1] == "\n") else 1
            elif code == 0x0A or code == 0x09 or code == 0x2028 or code == 0x2029:
                out_append(" ")
                i += 1
            else:
                i += 1
        if i >= length:
            break
        m_next = search_skip(text, i)
        pos = m_next.start() if m_next is not None else -1
    if i < length:
        out_append(text[i:])
    return "".join(out)


# ---------------------------------------------------------------------------
# Key masking and Paymos credential classification/validation
# ---------------------------------------------------------------------------


def mask_key(key: str | None) -> str:
    """Return a log-safe masked representation of a Paymos key (e.g. ``pk_test_****``)."""
    if not isinstance(key, str) or not key.strip():
        return "(not configured)"
    if contains_control_char(key) or contains_lone_surrogate(key):
        return "(invalid)"
    scrubbed = scrub_control_chars(key).strip()
    if not scrubbed:
        return "(not configured)"
    for prefix in CREDENTIAL_PREFIXES:
        if _starts_with_ascii_ci(scrubbed, 0, prefix):
            return scrubbed[: len(prefix)] + "****"
    return "****"


def classify_api_key(api_key: str) -> KeyMetadata:
    """Validate and classify a Paymos Merchant API key using strict lowercase prefixes."""
    if not isinstance(api_key, str) or not api_key:
        raise ValueError("API key is required.")
    if len(api_key) > MAX_CREDENTIAL_LENGTH:
        raise ValueError("API key exceeds maximum allowed length.")
    if (
        contains_whitespace_or_control(api_key)
        or contains_lone_surrogate(api_key)
        or not _is_printable_ascii_only(api_key)
        or ":" in api_key
    ):
        raise ValueError(
            "API key must contain printable ASCII characters without ':', whitespace, or controls."
        )
    if api_key.startswith("wgt_") or _starts_with_ascii_ci(api_key, 0, "wgt_"):
        raise ValueError(
            "Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests."
        )
    match = _API_KEY_RE.fullmatch(api_key)
    if match is None:
        raise ValueError(
            "API key must use a strict lowercase prefix: 'pk_live_', 'pk_test_', 'rk_live_', or 'rk_test_'."
        )
    role_prefix, env_prefix = match.group(1), match.group(2)
    role = KeyRole.PAYMENT if role_prefix == "pk" else KeyRole.PAYOUT
    env = KeyEnvironment.LIVE if env_prefix == "live" else KeyEnvironment.SANDBOX
    return KeyMetadata(role=role, environment=env, masked_key=mask_key(api_key))


def validate_api_secret(api_secret: str) -> KeyEnvironment:
    """Validate a Paymos Merchant API signing secret (``sk_live_*``, ``sk_test_*``, ``rs_live_*``, ``rs_test_*``)."""
    if not isinstance(api_secret, str) or not api_secret:
        raise ValueError("API secret is required.")
    if len(api_secret) > MAX_CREDENTIAL_LENGTH:
        raise ValueError("API secret exceeds maximum allowed length.")
    if (
        contains_whitespace_or_control(api_secret)
        or contains_lone_surrogate(api_secret)
        or not _is_printable_ascii_only(api_secret)
    ):
        raise ValueError(
            "API secret must contain printable non-whitespace ASCII characters without controls."
        )
    match = _API_SECRET_RE.fullmatch(api_secret)
    if match is None:
        raise ValueError(
            "API secret must use a strict lowercase prefix: 'sk_live_', 'sk_test_', 'rs_live_', or 'rs_test_'."
        )
    return KeyEnvironment.LIVE if match.group(2) == "live" else KeyEnvironment.SANDBOX


def validate_credential_pair(api_key: str, api_secret: str) -> KeyMetadata:
    """Validate that ``api_key`` and ``api_secret`` are valid and match in environment and role."""
    meta = classify_api_key(api_key)
    secret_env = validate_api_secret(api_secret)
    if meta.environment != secret_env:
        raise ValueError(
            "API key and API secret environments must match (live with *_live_*, test with *_test_*)."
        )
    if api_secret.startswith("rs_") and meta.role != KeyRole.PAYOUT:
        raise ValueError(
            "Payout signing secrets (rs_*) cannot be paired with payment API keys (pk_*)."
        )
    return meta


def validate_webhook_secret(secret: str) -> str:
    """Validate a Paymos webhook signing secret (``whsec_<printable-ascii>``)."""
    if not isinstance(secret, str) or not secret:
        raise ValueError("Webhook secret is required.")
    if len(secret) > MAX_CREDENTIAL_LENGTH:
        raise ValueError("Webhook secret exceeds maximum allowed length.")
    if (
        contains_whitespace_or_control(secret)
        or contains_lone_surrogate(secret)
        or not _WEBHOOK_SECRET_RE.fullmatch(secret)
    ):
        raise ValueError(
            "Webhook secret must match whsec_<printable-ascii> without whitespace or controls."
        )
    lower = secret.lower()
    if lower in _BARE_WEBHOOK_SECRET_PREFIXES:
        raise ValueError("Webhook secret must include secret material after the prefix.")
    for bad in _DISALLOWED_WEBHOOK_SECRET_PREFIXES:
        if lower.startswith(bad):
            raise ValueError("Webhook secret must use the whsec_ prefix.")
    return secret


# ---------------------------------------------------------------------------
# Multi-pass O(N) escape decoder with exact spans & cumulative decode depth
# ---------------------------------------------------------------------------


def _is_valid_percent_at(s: str, i: int) -> bool:
    return (
        i + 2 < len(s)
        and s[i] == "%"
        and _is_hex_code(ord(s[i + 1]))
        and _is_hex_code(ord(s[i + 2]))
    )


def _is_n_hex_at(s: str, start: int, count: int) -> bool:
    if start + count > len(s):
        return False
    for k in range(start, start + count):
        if not _is_hex_code(ord(s[k])):
            return False
    return True


def _parse_braced_unicode(s: str, brace_idx: int) -> tuple[int, int] | None:
    """Parse ``{000...HEX}`` with unbounded leading zeros and <= 6 significant hex digits (<= 0x10FFFF)."""
    length = len(s)
    if brace_idx >= length or s[brace_idx] != "{":
        return None
    p = brace_idx + 1
    saw_zero = False
    while p < length and s[p] == "0":
        saw_zero = True
        p += 1
    sig_start = p
    sig_digits = 0
    while p < length and sig_digits < 6 and _is_hex_code(ord(s[p])):
        p += 1
        sig_digits += 1
    if (not saw_zero and sig_digits == 0) or p >= length or s[p] != "}":
        return None
    cp = 0 if sig_digits == 0 else int(s[sig_start:p], 16)
    if cp > 0x10FFFF:
        return None
    return p, cp


def _parse_8hex_unicode(s: str, start: int) -> int | None:
    if not _is_n_hex_at(s, start, 8):
        return None
    cp = int(s[start : start + 8], 16)
    if cp > 0x10FFFF:
        return None
    return cp


def _is_nonquote_escape_target_at(s: str, pos: int) -> bool:
    if pos >= len(s):
        return False
    ch = s[pos]
    return (
        ch == "/"
        or ch in _JSON_CONTROL_ESCAPES
        or (ch in ("x", "X") and _is_n_hex_at(s, pos + 1, 2))
        or (ch == "U" and _parse_8hex_unicode(s, pos + 1) is not None)
        or (
            ch in ("u", "U")
            and (_is_n_hex_at(s, pos + 1, 4) or _parse_braced_unicode(s, pos + 1) is not None)
        )
    )


def _has_decodable_escape(s: str) -> bool:
    if "%" not in s and "\\" not in s:
        return False
    m = _DECODABLE_ESCAPE_LEAD_RE.search(s)
    if m is None:
        return False
    length = len(s)
    pos = m.start()
    while pos < length:
        if s[pos] == "%":
            if _is_valid_percent_at(s, pos):
                return True
            next_search = pos + 1
        else:
            run_end = pos + 1
            while run_end < length and s[run_end] == "\\":
                run_end += 1
            if run_end < length:
                after = s[run_end]
                if after in ('"', "'"):
                    if (run_end - pos) & 1:
                        return True
                elif _is_nonquote_escape_target_at(s, run_end):
                    return True
            next_search = run_end
        m = _DECODABLE_ESCAPE_LEAD_RE.search(s, next_search)
        if m is None:
            return False
        pos = m.start()
    return False


def _decode_utf8_bytes_preserving_c1(raw_bytes: bytes) -> list[str]:
    """Decode RFC 3629 UTF-8 bytes while preserving standalone raw C1 sequence bytes (0x90..0x9F)."""
    out: list[str] = []
    n = len(raw_bytes)
    i = 0
    while i < n:
        b0 = raw_bytes[i]
        if b0 < 0x80:
            out.append(chr(b0))
            i += 1
            continue
        if 0xC2 <= b0 <= 0xDF and i + 1 < n:
            b1 = raw_bytes[i + 1]
            if (b1 & 0xC0) == 0x80:
                cp = ((b0 & 0x1F) << 6) | (b1 & 0x3F)
                out.append(chr(cp))
                i += 2
                continue
        elif 0xE0 <= b0 <= 0xEF and i + 2 < n:
            b1 = raw_bytes[i + 1]
            b2 = raw_bytes[i + 2]
            if (b1 & 0xC0) == 0x80 and (b2 & 0xC0) == 0x80:
                cp = ((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F)
                if cp >= 0x0800 and not (0xD800 <= cp <= 0xDFFF):
                    out.append(chr(cp))
                    i += 3
                    continue
        elif 0xF0 <= b0 <= 0xF4 and i + 3 < n:
            b1 = raw_bytes[i + 1]
            b2 = raw_bytes[i + 2]
            b3 = raw_bytes[i + 3]
            if (b1 & 0xC0) == 0x80 and (b2 & 0xC0) == 0x80 and (b3 & 0xC0) == 0x80:
                cp = (
                    ((b0 & 0x07) << 18)
                    | ((b1 & 0x3F) << 12)
                    | ((b2 & 0x3F) << 6)
                    | (b3 & 0x3F)
                )
                if 0x10000 <= cp <= 0x10FFFF:
                    out.append(chr(cp))
                    i += 4
                    continue
        if b0 in _RAW_C1_SEQUENCE_BYTES:
            out.append(chr(b0))
        else:
            out.append(_REPLACEMENT_CHAR)
        i += 1
    return out


def _decode_one_mapped_pass_with_bounds(view: _MappedView) -> tuple[_MappedView, bool, int]:
    """Decode one pass and also return the exact unchanged suffix length ``len(s) - last_edit_end``."""
    s = view.text
    in_starts, in_ends, in_levels = view.ensure_arrays()
    pass_num = view.decode_passes + 1
    length = len(s)

    out_chunks: list[str] = []
    out_starts = array("i")
    out_ends = array("i")
    out_levels = array("i")
    itemsize = in_starts.itemsize
    mv_starts = memoryview(in_starts).cast("B")
    mv_ends = memoryview(in_ends).cast("B")
    mv_levels = memoryview(in_levels).cast("B")
    changed = False
    last_edit_end = 0
    search_lead = _DECODABLE_ESCAPE_LEAD_RE.search
    i = 0

    while i < length:
        m_lead = search_lead(s, i)
        if m_lead is None:
            if i == 0:
                return view, False, length
            out_chunks.append(s[i:])
            b0 = i * itemsize
            out_starts.frombytes(mv_starts[b0:])
            out_ends.frombytes(mv_ends[b0:])
            out_levels.frombytes(mv_levels[b0:])
            break
        nxt_special = m_lead.start()

        if nxt_special > i:
            out_chunks.append(s[i:nxt_special])
            b0 = i * itemsize
            b1 = nxt_special * itemsize
            out_starts.frombytes(mv_starts[b0:b1])
            out_ends.frombytes(mv_ends[b0:b1])
            out_levels.frombytes(mv_levels[b0:b1])
            i = nxt_special

        ch = s[i]

        # 1. Contiguous backslash runs before quotes (k=1, 3, 5, 7, ...) or non-quote targets
        if ch == "\\":
            run_end = i + 1
            while run_end < length and s[run_end] == "\\":
                run_end += 1
            k = run_end - i
            after = s[run_end] if run_end < length else ""
            if after in ('"', "'"):
                if (k & 1) == 0:
                    out_chunks.append(s[i:run_end])
                    b0 = i * itemsize
                    b1 = run_end * itemsize
                    out_starts.frombytes(mv_starts[b0:b1])
                    out_ends.frombytes(mv_ends[b0:b1])
                    out_levels.frombytes(mv_levels[b0:b1])
                    i = run_end
                    continue
                if (k % 4) == 1:
                    lit_pairs = (k - 1) // 2
                    for m in range(lit_pairs):
                        p0 = i + (m * 2)
                        out_chunks.append("\\")
                        out_starts.append(in_starts[p0])
                        out_ends.append(in_ends[p0 + 1])
                        out_levels.append(0)
                    out_chunks.append(after)
                    out_starts.append(in_starts[run_end - 1])
                    out_ends.append(in_ends[run_end])
                    out_levels.append(pass_num)
                    changed = True
                    i = run_end + 1
                    last_edit_end = i
                    continue
                new_count = (k - 1) // 2
                for m in range(new_count):
                    p0 = i + (m * 2)
                    en = in_ends[run_end - 1] if m == new_count - 1 else in_ends[p0 + 1]
                    out_chunks.append("\\")
                    out_starts.append(in_starts[p0])
                    out_ends.append(en)
                    out_levels.append(0)
                changed = True
                i = run_end
                last_edit_end = i
                continue

            if k >= 2:
                if _is_nonquote_escape_target_at(s, run_end):
                    out_chunks.append("\\")
                    out_starts.append(in_starts[i])
                    out_ends.append(in_ends[i + 1])
                    out_levels.append(0)
                    changed = True
                    i += 2
                    last_edit_end = i
                    continue
                out_chunks.append(s[i:run_end])
                b0 = i * itemsize
                b1 = run_end * itemsize
                out_starts.frombytes(mv_starts[b0:b1])
                out_ends.frombytes(mv_ends[b0:b1])
                out_levels.frombytes(mv_levels[b0:b1])
                i = run_end
                continue

            # Single backslash escapes
            if i + 1 < length:
                nxt = s[i + 1]
                # 2. Braced Unicode escape \u{000...HEX}
                if nxt in ("u", "U"):
                    braced = _parse_braced_unicode(s, i + 2)
                    if braced is not None:
                        close_brace, cp = braced
                        emitted = (
                            _REPLACEMENT_CHAR
                            if (cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF)
                            else chr(cp)
                        )
                        out_chunks.append(emitted)
                        out_starts.append(in_starts[i])
                        out_ends.append(in_ends[close_brace])
                        out_levels.append(0)
                        changed = True
                        i = close_brace + 1
                        last_edit_end = i
                        continue
                    # 3a. 8-hex Unicode escape \UXXXXXXXX (before 4-hex \uXXXX)
                    if nxt == "U":
                        cp8 = _parse_8hex_unicode(s, i + 2)
                        if cp8 is not None:
                            emitted = (
                                _REPLACEMENT_CHAR if (0xD800 <= cp8 <= 0xDFFF) else chr(cp8)
                            )
                            out_chunks.append(emitted)
                            out_starts.append(in_starts[i])
                            out_ends.append(in_ends[i + 9])
                            out_levels.append(0)
                            changed = True
                            i += 10
                            last_edit_end = i
                            continue
                    # 3b. 4-hex Unicode escape \uXXXX (with surrogate pair combining)
                    if _is_n_hex_at(s, i + 2, 4):
                        cu = int(s[i + 2 : i + 6], 16)
                        if (
                            0xD800 <= cu <= 0xDBFF
                            and i + 11 < length
                            and s[i + 6] == "\\"
                            and s[i + 7] in ("u", "U")
                            and _is_n_hex_at(s, i + 8, 4)
                        ):
                            lo = int(s[i + 8 : i + 12], 16)
                            if 0xDC00 <= lo <= 0xDFFF:
                                combined = 0x10000 + ((cu - 0xD800) << 10) + (lo - 0xDC00)
                                out_chunks.append(chr(combined))
                                out_starts.append(in_starts[i])
                                out_ends.append(in_ends[i + 11])
                                out_levels.append(0)
                                changed = True
                                i += 12
                                last_edit_end = i
                                continue
                        emitted = _REPLACEMENT_CHAR if (0xD800 <= cu <= 0xDFFF) else chr(cu)
                        out_chunks.append(emitted)
                        out_starts.append(in_starts[i])
                        out_ends.append(in_ends[i + 5])
                        out_levels.append(0)
                        changed = True
                        i += 6
                        last_edit_end = i
                        continue
                # 4. 2-hex escape \xXX
                if nxt in ("x", "X") and _is_n_hex_at(s, i + 2, 2):
                    cp = int(s[i + 2 : i + 4], 16)
                    out_chunks.append(chr(cp))
                    out_starts.append(in_starts[i])
                    out_ends.append(in_ends[i + 3])
                    out_levels.append(0)
                    changed = True
                    i += 4
                    last_edit_end = i
                    continue
                # 5. JSON escaped slash \/ and single-char control escapes
                if nxt == "/":
                    out_chunks.append("/")
                    out_starts.append(in_starts[i])
                    out_ends.append(in_ends[i + 1])
                    out_levels.append(0)
                    changed = True
                    i += 2
                    last_edit_end = i
                    continue
                ctrl_mapped = _JSON_CONTROL_ESCAPES.get(nxt)
                if ctrl_mapped is not None:
                    out_chunks.append(ctrl_mapped)
                    out_starts.append(in_starts[i])
                    out_ends.append(in_ends[i + 1])
                    out_levels.append(0)
                    changed = True
                    i += 2
                    last_edit_end = i
                    continue

        # 6. Percent-encoding %XX (single ASCII byte or contiguous UTF-8 / raw C1 run)
        if ch == "%" and _is_valid_percent_at(s, i):
            byte_val = (_hex_value(s[i + 1]) << 4) | _hex_value(s[i + 2])
            if byte_val < 0x80:
                out_chunks.append(chr(byte_val))
                out_starts.append(in_starts[i])
                out_ends.append(in_ends[i + 2])
                out_levels.append(0)
                changed = True
                i += 3
                last_edit_end = i
                continue
            run_start = i
            raw_bytes = bytearray()
            while i < length and _is_valid_percent_at(s, i):
                b = (_hex_value(s[i + 1]) << 4) | _hex_value(s[i + 2])
                if b < 0x80:
                    break
                raw_bytes.append(b)
                i += 3
            decoded_chars = _decode_utf8_bytes_preserving_c1(bytes(raw_bytes))
            span_s = in_starts[run_start]
            span_e = in_ends[i - 1]
            for dec_ch in decoded_chars:
                out_chunks.append(dec_ch)
                out_starts.append(span_s)
                out_ends.append(span_e)
                out_levels.append(0)
            changed = True
            last_edit_end = i
            continue

        out_chunks.append(ch)
        out_starts.append(in_starts[i])
        out_ends.append(in_ends[i])
        out_levels.append(in_levels[i])
        i += 1

    if not changed:
        return view, False, length
    return (
        _MappedView("".join(out_chunks), out_starts, out_ends, out_levels, pass_num),
        True,
        length - last_edit_end,
    )


def _decode_one_mapped_pass(view: _MappedView) -> tuple[_MappedView, bool]:
    nxt, changed, _ = _decode_one_mapped_pass_with_bounds(view)
    return nxt, changed


# ---------------------------------------------------------------------------
# Pre-parsed O(N) control event builder, 5-bit selective unwrap, & view graph
# ---------------------------------------------------------------------------


def _could_strip_form_escape(s: str) -> bool:
    """Exact sound C-speed check: can stripping controls from ``s`` create a NEW decodable escape?"""
    if "%" not in s and "\\" not in s:
        return False
    return _POTENTIAL_STRIP_ESC_RE.search(s) is not None


def _has_strip_bridged_escape(view: _MappedView) -> bool:
    """Return ``True`` if control-stripping bridged a NEW decodable ``%XX`` or ``\\...`` across a gap."""
    s = view.text
    if "%" not in s and "\\" not in s:
        return False
    os_ = view.orig_starts
    oe_ = view.orig_ends
    n = len(s)

    pos = s.find("%")
    while pos != -1:
        if _is_valid_percent_at(s, pos):
            if os_[pos + 1] != oe_[pos] or os_[pos + 2] != oe_[pos + 1]:
                return True
        pos = s.find("%", pos + 1)

    pos = s.find("\\")
    while pos != -1:
        bs_end = pos
        while bs_end < n and s[bs_end] == "\\":
            bs_end += 1
        k = bs_end - pos
        if bs_end < n:
            nxt = s[bs_end]
            esc_end = -1
            if nxt in ('"', "'") and (k & 1) == 1:
                esc_end = bs_end + 1
            elif nxt == "/" or nxt in _JSON_CONTROL_ESCAPES:
                esc_end = bs_end + 1
            elif nxt in ("x", "X") and _is_n_hex_at(s, bs_end + 1, 2):
                esc_end = bs_end + 3
            elif nxt == "U" and _parse_8hex_unicode(s, bs_end + 1) is not None:
                esc_end = bs_end + 9
            elif nxt in ("u", "U"):
                if _is_n_hex_at(s, bs_end + 1, 4):
                    esc_end = bs_end + 5
                else:
                    braced = _parse_braced_unicode(s, bs_end + 1)
                    if braced is not None:
                        esc_end = braced[0] + 1
            if esc_end > pos:
                for t in range(pos + 1, esc_end):
                    if os_[t] != oe_[t - 1]:
                        return True
        pos = s.find("\\", bs_end)
    return False


def _view_control_flags(
    s: str,
) -> tuple[bool, bool, bool, bool, bool, bool, bool, bool, bool, int]:
    """Scan control properties in C-speed O(N) checks.

    Returns ``(has_ansi, has_non_ansi_ctrl, has_esc, has_c1, has_2byte_ident,
    has_2byte_alpha, has_esc2_78, has_esc2_other_digit, has_swallowable_final, cs_mask)``.
    """
    has_esc = "\x1b" in s
    has_c1 = _HAS_C1_CTRL_RE.search(s) is not None
    has_ansi = has_esc or has_c1
    has_non_ansi_ctrl = _HAS_NON_ANSI_CTRL_RE.search(s) is not None

    cs_mask = _CS_KIND_NONE
    if has_ansi:
        if (has_esc and "\x1b]" in s) or (has_c1 and "\x9d" in s):
            cs_mask |= _CS_KIND_OSC
        if (has_esc and "\x1bP" in s) or (has_c1 and "\x90" in s):
            cs_mask |= _CS_KIND_DCS
        if (has_esc and "\x1bX" in s) or (has_c1 and "\x98" in s):
            cs_mask |= _CS_KIND_SOS
        if (has_esc and "\x1b^" in s) or (has_c1 and "\x9e" in s):
            cs_mask |= _CS_KIND_PM
        if (has_esc and "\x1b_" in s) or (has_c1 and "\x9f" in s):
            cs_mask |= _CS_KIND_APC

    has_esc2_78 = has_esc and ("\x1b7" in s or "\x1b8" in s)
    has_esc2_other_digit = has_esc and (_HAS_ESC2_OTHER_DIGIT_RE.search(s) is not None)
    has_2byte_alpha = has_esc and (_HAS_ESC2_ALPHA_RE.search(s) is not None)
    has_2byte_ident = has_esc2_78 or has_esc2_other_digit or has_2byte_alpha
    has_swallowable_final = has_ansi and (_HAS_SWALLOWABLE_FINAL_RE.search(s) is not None)

    return (
        has_ansi,
        has_non_ansi_ctrl,
        has_esc,
        has_c1,
        has_2byte_ident,
        has_2byte_alpha,
        has_esc2_78,
        has_esc2_other_digit,
        has_swallowable_final,
        cs_mask,
    )


@lru_cache(maxsize=None)
def _get_strip_regex(
    strip_all_controls: bool,
    cs_mode: int,
    unwrap_kind: int,
    strip_intro_2byte: bool,
    mode_2byte: int,
    preserve_mode: int,
    has_c1: bool = True,
) -> re.Pattern[str]:
    """Build strictly O(N), zero-backtracking C-speed strip regex for a control-strip mode."""
    parts: list[str] = []
    csi_intro = r"(?:\x1b\[(?!REDACTED\])|\x9b)" if has_c1 else r"\x1b\[(?!REDACTED\])"

    # 1. CSI (7-bit \x1b[ and optional 8-bit \x9b), guarding [REDACTED] and optional final preservation
    if preserve_mode == _PRESERVE_ALL_IDENT:
        parts.append(
            csi_intro
            + r"(?:[\x30-\x3f]*[\x20-\x2f]+|(?:[\x30-\x39]*[\x3a-\x3f])+)?"
            + r"(?=[A-Za-z_])"
        )
    parts.append(
        csi_intro + r"[\x30-\x3f]*[\x20-\x2f]*(?:(?=\[REDACTED\])|[\x40-\x7e])"
    )

    # 2. Five ECMA-48 control-string families (OSC, DCS, SOS, PM, APC)
    strip_osc = cs_mode == _CS_STRIP_ALL or (
        cs_mode == _CS_STRIP_SELECTIVE and unwrap_kind != _CS_KIND_OSC
    )
    if strip_osc:
        osc_intro = r"(?:\x1b\]|\x9d)" if has_c1 else r"\x1b\]"
        parts.append(osc_intro + r"[^\x07\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x07|\x1b\\|\x9c)")
    elif strip_intro_2byte:
        parts.append(r"\x1b\]|\x9d" if has_c1 else r"\x1b\]")
    elif has_c1:
        parts.append(r"\x9d")

    non_osc_spec = (
        (_CS_KIND_DCS, "P", r"\x90"),
        (_CS_KIND_SOS, "X", r"\x98"),
        (_CS_KIND_PM, r"\^", r"\x9e"),
        (_CS_KIND_APC, "_", r"\x9f"),
    )
    strip_7: list[str] = []
    strip_8: list[str] = []
    unwrap_7: list[str] = []
    unwrap_8: list[str] = []
    for k_flag, c7, c8 in non_osc_spec:
        if cs_mode == _CS_STRIP_ALL or (cs_mode == _CS_STRIP_SELECTIVE and unwrap_kind != k_flag):
            strip_7.append(c7)
            if has_c1:
                strip_8.append(c8)
        else:
            if strip_intro_2byte:
                unwrap_7.append(c7)
            if has_c1:
                unwrap_8.append(c8)

    if strip_7:
        st_intro = (
            rf"(?:\x1b[{''.join(strip_7)}]|[{''.join(strip_8)}])"
            if strip_8
            else rf"\x1b[{''.join(strip_7)}]"
        )
        parts.append(st_intro + r"[^\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x1b\\|\x9c)")
    if unwrap_7:
        parts.append(rf"\x1b[{''.join(unwrap_7)}]")
    if unwrap_8:
        parts.append(rf"[{''.join(unwrap_8)}]")

    # 3. nF ESC (\x1b + intermediates 0x20..0x2F + final 0x30..0x7E)
    if preserve_mode != _PRESERVE_NONE:
        parts.append(r"\x1b[\x20-\x2f]{1,16}(?:(?=[0-9A-Za-z_]|\[REDACTED\])|[\x30-\x7e])")
    else:
        parts.append(r"\x1b[\x20-\x2f]{1,16}(?:(?=\[REDACTED\])|[\x30-\x7e])")

    # 4. 2-byte ECMA-48 ESC (strictly excluding CSI/CS introducers [, ], P, X, ^, _)
    if mode_2byte == _ESC2_NON_IDENT:
        parts.append(r"\x1b[:;<=>?@\\`{|}~]")
    elif mode_2byte == _ESC2_VT100:
        parts.append(r"\x1b[78:;<=>?@\\`{|}~]")
    elif mode_2byte == _ESC2_NON_ALPHA:
        parts.append(r"\x1b[0-9:;<=>?@\\`{|}~]")
    else:
        parts.append(r"\x1b[0-9:;<=>?@A-OQ-WYZa-z\\`{|}~]")

    # 5. Trailing lone controls
    if strip_all_controls:
        parts.append(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff]")
    else:
        parts.append(r"[\x1b\x90\x98\x9b\x9d\x9e\x9f]" if has_c1 else r"\x1b")

    return re.compile("|".join(parts))


def _strip_lazy_by_regex(base: _MappedView, rx: re.Pattern[str]) -> _LazyStripView | None:
    """Build a zero-array-copy ``_LazyStripView`` from ``rx.finditer(base.text)``."""
    s = base.text
    n = len(s)
    chunks: list[str] = []
    out_starts: list[int] = []
    base_starts: list[int] = []
    kept_ranges: list[tuple[int, int]] = []
    app_chunk = chunks.append
    app_out = out_starts.append
    app_base = base_starts.append
    app_range = kept_ranges.append
    out_len = 0
    cursor = 0
    changed = False
    for m in rx.finditer(s):
        st = m.start()
        en = m.end()
        if en <= st:
            continue
        changed = True
        if st > cursor:
            app_chunk(s[cursor:st])
            app_out(out_len)
            app_base(cursor)
            app_range((cursor, st))
            out_len += st - cursor
        cursor = en
    if not changed:
        return None
    if cursor < n:
        app_chunk(s[cursor:n])
        app_out(out_len)
        app_base(cursor)
        app_range((cursor, n))
    text_out = "".join(chunks)
    if not text_out:
        return None
    return _LazyStripView(text_out, base, out_starts, base_starts, kept_ranges)


@lru_cache(maxsize=None)
def _get_stage1_cs_regex(
    cs_mode: int,
    unwrap_kind: int,
    strip_intro_2byte: bool,
    preserve_mode: int,
    has_c1: bool = True,
) -> re.Pattern[str]:
    """Stage-1 regex: strips CSI, control strings, nF ESC, and bare non-2byte-ESC intros, leaving 2-byte ESC intact."""
    parts: list[str] = []
    csi_intro = r"(?:\x1b\[(?!REDACTED\])|\x9b)" if has_c1 else r"\x1b\[(?!REDACTED\])"

    if preserve_mode == _PRESERVE_ALL_IDENT:
        parts.append(
            csi_intro
            + r"(?:[\x30-\x3f]*[\x20-\x2f]+|(?:[\x30-\x39]*[\x3a-\x3f])+)?"
            + r"(?=[A-Za-z_])"
        )
    parts.append(
        csi_intro + r"[\x30-\x3f]*[\x20-\x2f]*(?:(?=\[REDACTED\])|[\x40-\x7e])"
    )

    strip_osc = cs_mode == _CS_STRIP_ALL or (
        cs_mode == _CS_STRIP_SELECTIVE and unwrap_kind != _CS_KIND_OSC
    )
    if strip_osc:
        osc_intro = r"(?:\x1b\]|\x9d)" if has_c1 else r"\x1b\]"
        parts.append(osc_intro + r"[^\x07\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x07|\x1b\\|\x9c)")
    elif strip_intro_2byte:
        parts.append(r"\x1b\]|\x9d" if has_c1 else r"\x1b\]")
    elif has_c1:
        parts.append(r"\x9d")

    non_osc_spec = (
        (_CS_KIND_DCS, "P", r"\x90"),
        (_CS_KIND_SOS, "X", r"\x98"),
        (_CS_KIND_PM, r"\^", r"\x9e"),
        (_CS_KIND_APC, "_", r"\x9f"),
    )
    strip_7: list[str] = []
    strip_8: list[str] = []
    unwrap_7: list[str] = []
    unwrap_8: list[str] = []
    for k_flag, c7, c8 in non_osc_spec:
        if cs_mode == _CS_STRIP_ALL or (cs_mode == _CS_STRIP_SELECTIVE and unwrap_kind != k_flag):
            strip_7.append(c7)
            if has_c1:
                strip_8.append(c8)
        else:
            if strip_intro_2byte:
                unwrap_7.append(c7)
            if has_c1:
                unwrap_8.append(c8)

    if strip_7:
        st_intro = (
            rf"(?:\x1b[{''.join(strip_7)}]|[{''.join(strip_8)}])"
            if strip_8
            else rf"\x1b[{''.join(strip_7)}]"
        )
        parts.append(st_intro + r"[^\x0a\x0d\x1b\x90\x98\x9b-\x9f]*(?:\x1b\\|\x9c)")
    if unwrap_7:
        parts.append(rf"\x1b[{''.join(unwrap_7)}]")
    if unwrap_8:
        parts.append(rf"[{''.join(unwrap_8)}]")

    if preserve_mode != _PRESERVE_NONE:
        parts.append(r"\x1b[\x20-\x2f]{1,16}(?:(?=[0-9A-Za-z_]|\[REDACTED\])|[\x30-\x7e])")
    else:
        parts.append(r"\x1b[\x20-\x2f]{1,16}(?:(?=\[REDACTED\])|[\x30-\x7e])")

    # Strip any bare ESC NOT followed by a valid 2-byte ECMA-48 ESC char so Stage 1 NEVER
    # fuses a preceding bare ESC with a subsequent character in Stage 2.
    parts.append(r"\x1b(?![0-9:;<=>?@A-OQ-WYZa-z\\`{|}~])")
    if has_c1:
        parts.append(r"[\x90\x98\x9b\x9d\x9e\x9f]")
    return re.compile("|".join(parts))


def _strip_token_lead_view(
    base: _MappedView,
    *,
    cs_mode: int,
    strip_intro_2byte: bool,
    mode_2byte: int,
    explicit_matcher: _AhoCorasickMatcher | None,
    check_builtin: bool,
) -> _LazyStripView | None:
    """Strictly O(N) TokenLead strip preserving CSI/nF-ESC ident finals only when a full prefix or explicit secret starts there."""
    s = base.text
    n = len(s)
    if n == 0:
        return None
    _ord = ord
    esc2_mask = _ESC2_MASKS[mode_2byte]
    main_wm_osc = _CtrlStringWatermark()
    main_wm_st = _CtrlStringWatermark()
    look_wm_osc = _CtrlStringWatermark()
    look_wm_st = _CtrlStringWatermark()
    skip_cache: dict[int, int] = {}
    ws_cache: dict[int, int] = {}
    lead_memo: dict[tuple[str, int], bool] = {}
    match_non_ansi_run = _NON_ANSI_CTRL_RUN_RE.match
    explicit_next = (
        explicit_matcher._next
        if explicit_matcher is not None and len(explicit_matcher._next) > 1
        else None
    )
    explicit_end = explicit_matcher._exact_end if explicit_next is not None else None

    def _single_stripped_step(pos: int) -> int:
        code = _ord(s[pos])
        if (0x20 <= code <= 0x7E) or code in (0x09, 0x0A, 0x0D):
            return pos
        if not (
            code <= 0x1F
            or (0x7F <= code <= 0x9F)
            or code == 0x2028
            or code == 0x2029
            or code == 0xFFFD
            or (0xD800 <= code <= 0xDFFF)
        ):
            return pos
        if code == 0x1B:
            if pos + 1 >= n:
                return pos + 1
            c1_code = _ord(s[pos + 1])
            if c1_code == 0x5B:
                if s.startswith(REDACTED, pos + 1):
                    return pos + 1
                j = pos + 2
                while j < n and 0x30 <= _ord(s[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= _ord(s[j]) <= 0x2F:
                    j += 1
                if j < n and s.startswith(REDACTED, j):
                    return j
                if j < n and 0x40 <= _ord(s[j]) <= 0x7E:
                    return j + 1
                return pos + 1
            if c1_code in (0x5D, 0x50, 0x58, 0x5E, 0x5F):
                if cs_mode == _CS_STRIP_ALL:
                    t_end = _scan_control_string_term(
                        s,
                        pos + 2,
                        c1_code == 0x5D,
                        look_wm_osc if c1_code == 0x5D else look_wm_st,
                    )
                    if t_end > 0:
                        return t_end
                    return pos + 1
                return pos + 2 if strip_intro_2byte else pos + 1
            if 0x20 <= c1_code <= 0x2F:
                j = pos + 1
                lim = pos + 1 + _MAX_ESC_NF_INTERMEDIATES
                if lim > n:
                    lim = n
                while j < lim and 0x20 <= _ord(s[j]) <= 0x2F:
                    j += 1
                if j < n and s.startswith(REDACTED, j):
                    return j
                if j < n and 0x30 <= _ord(s[j]) <= 0x7E:
                    return j + 1
                return pos + 1
            if 0x30 <= c1_code <= 0x7E:
                if not _is_ident_code(c1_code):
                    return pos + 2
                if c1_code == 0x37 or c1_code == 0x38:
                    return pos + 2 if (esc2_mask & 0b0010) else pos + 1
                if 0x30 <= c1_code <= 0x39:
                    return pos + 2 if (esc2_mask & 0b0100) else pos + 1
                return pos + 2 if (esc2_mask & 0b1000) else pos + 1
            return pos + 1
        if code == 0x9B:
            j = pos + 1
            while j < n and 0x30 <= _ord(s[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= _ord(s[j]) <= 0x2F:
                j += 1
            if j < n and s.startswith(REDACTED, j):
                return j
            if j < n and 0x40 <= _ord(s[j]) <= 0x7E:
                return j + 1
            return pos + 1
        if code in _C1_CONTROL_STRING_INTRODUCERS:
            if cs_mode == _CS_STRIP_ALL:
                t_end = _scan_control_string_term(
                    s,
                    pos + 1,
                    code == 0x9D,
                    look_wm_osc if code == 0x9D else look_wm_st,
                )
                if t_end > 0:
                    return t_end
            return pos + 1
        m_run = match_non_ansi_run(s, pos)
        return m_run.end() if m_run is not None else pos + 1

    def _skip_stripped_run(p: int) -> int:
        cached = skip_cache.get(p)
        if cached is not None:
            return cached
        cur = p
        visited: list[int] = []
        while cur < n:
            c_hit = skip_cache.get(cur)
            if c_hit is not None:
                cur = c_hit
                break
            nxt = _single_stripped_step(cur)
            if nxt <= cur:
                break
            visited.append(cur)
            cur = nxt
        for v in visited:
            skip_cache[v] = cur
        return cur

    def _skip_ws_and_stripped(p: int) -> int:
        cached = ws_cache.get(p)
        if cached is not None:
            return cached
        cur = p
        visited: list[int] = []
        while cur < n:
            c_hit = ws_cache.get(cur)
            if c_hit is not None:
                cur = c_hit
                break
            cur2 = _skip_stripped_run(cur)
            if cur2 < n and s[cur2] in _V1_WHITESPACE:
                visited.append(cur)
                cur = cur2 + 1
                continue
            cur = cur2
            break
        for v in visited:
            ws_cache[v] = cur
        return cur

    def _matches_token_lead(lead_pos: int) -> bool:
        ch0 = s[lead_pos]
        c0_lo = ch0.lower() if check_builtin else ""
        has_builtin = check_builtin and c0_lo in _TOKEN_LEAD_FIRST_CHARS
        exp_state0 = explicit_next[0].get(ch0) if explicit_next is not None else None
        if not has_builtin and exp_state0 is None:
            return False
        if exp_state0 is not None and explicit_end is not None and explicit_end[exp_state0]:
            return True
        first_after = _skip_stripped_run(lead_pos + 1)
        mkey = (ch0, first_after)
        cached_res = lead_memo.get(mkey)
        if cached_res is not None:
            return cached_res

        res = False
        if has_builtin:
            cred_cands = _CRED_PREFIXES_BY_FIRST.get(c0_lo)
            if cred_cands is not None:
                vis = [c0_lo]
                cur = first_after
                max_len = 6 if c0_lo == "w" else 8
                while len(vis) < max_len:
                    if cur >= n:
                        break
                    vis.append(s[cur].lower())
                    cur = _skip_stripped_run(cur + 1)
                    vlen = len(vis)
                    v_last = vis[-1]
                    any_alive = False
                    for cand in cred_cands:
                        if vlen <= len(cand) and cand[vlen - 1] == v_last:
                            matched = True
                            for k in range(vlen - 1):
                                if cand[k] != vis[k]:
                                    matched = False
                                    break
                            if matched:
                                if vlen == len(cand):
                                    res = True
                                    break
                                any_alive = True
                    if res or not any_alive:
                        break
            elif c0_lo in _AUTH_PREFIXES_BY_FIRST:
                auth_cands = _AUTH_PREFIXES_BY_FIRST[c0_lo]
                vis = [c0_lo]
                cur = first_after
                max_len = 11 if c0_lo == "h" else 6
                while len(vis) < max_len:
                    if cur >= n:
                        break
                    vis.append(s[cur].lower())
                    cur = _skip_stripped_run(cur + 1)
                    vlen = len(vis)
                    v_last = vis[-1]
                    any_alive = False
                    for cand in auth_cands:
                        if vlen <= len(cand) and cand[vlen - 1] == v_last:
                            matched = True
                            for k in range(vlen - 1):
                                if cand[k] != vis[k]:
                                    matched = False
                                    break
                            if matched:
                                if vlen == len(cand):
                                    if cur < n and (
                                        s[cur] in _AUTH_SEPARATORS or s[cur] == ":"
                                    ):
                                        res = True
                                        break
                                else:
                                    any_alive = True
                    if res or not any_alive:
                        break
            else:
                p = first_after
                if p < n and s[p] == "1":
                    p = _skip_stripped_run(p + 1)
                    if p < n and s[p] in ('"', "'"):
                        p = _skip_stripped_run(p + 1)
                    p = _skip_ws_and_stripped(p)
                    if p < n and s[p] in ("=", ":"):
                        res = True
        if not res and exp_state0 is not None and explicit_next is not None and explicit_end is not None:
            state = exp_state0
            cur = first_after
            depth = 1
            while depth < 64:
                if cur >= n:
                    break
                nxt_state = explicit_next[state].get(s[cur])
                if nxt_state is None:
                    break
                state = nxt_state
                depth += 1
                cur = _skip_stripped_run(cur + 1)
                if explicit_end[state]:
                    res = True
                    break
            else:
                res = True
        lead_memo[mkey] = res
        return res

    chunks: list[str] = []
    out_starts: list[int] = []
    base_starts: list[int] = []
    kept_ranges: list[tuple[int, int]] = []
    app_chunk = chunks.append
    app_out = out_starts.append
    app_base = base_starts.append
    app_range = kept_ranges.append
    out_len = 0
    cursor = 0
    changed = False
    search_ctrl = _ANY_CTRL_ONLY_RE.search
    i = 0

    while i < n:
        m = search_ctrl(s, i)
        if m is None:
            break
        pos = m.start()
        code = _ord(s[pos])
        strip_end = pos + 1

        if code == 0x1B:
            if pos + 1 < n:
                c1_code = _ord(s[pos + 1])
                if c1_code == 0x5B:
                    if not s.startswith(REDACTED, pos + 1):
                        csi_start = pos + 2
                        j = csi_start
                        while j < n and 0x30 <= _ord(s[j]) <= 0x3F:
                            j += 1
                        while j < n and 0x20 <= _ord(s[j]) <= 0x2F:
                            j += 1
                        if j < n and s.startswith(REDACTED, j):
                            strip_end = j
                        elif j < n and 0x40 <= _ord(s[j]) <= 0x7E:
                            if (
                                (j == csi_start or not s[j - 1].isdigit())
                                and _is_ident_code(_ord(s[j]))
                                and _matches_token_lead(j)
                            ):
                                strip_end = j
                            else:
                                strip_end = j + 1
                elif c1_code in (0x5D, 0x50, 0x58, 0x5E, 0x5F):
                    if cs_mode == _CS_STRIP_ALL:
                        t_end = _scan_control_string_term(
                            s,
                            pos + 2,
                            c1_code == 0x5D,
                            main_wm_osc if c1_code == 0x5D else main_wm_st,
                        )
                        if t_end > 0:
                            strip_end = t_end
                    elif strip_intro_2byte:
                        strip_end = pos + 2
                elif 0x20 <= c1_code <= 0x2F:
                    j = pos + 1
                    lim = pos + 1 + _MAX_ESC_NF_INTERMEDIATES
                    if lim > n:
                        lim = n
                    while j < lim and 0x20 <= _ord(s[j]) <= 0x2F:
                        j += 1
                    if j < n and s.startswith(REDACTED, j):
                        strip_end = j
                    elif j < n and 0x30 <= _ord(s[j]) <= 0x7E:
                        if _is_ident_code(_ord(s[j])) and _matches_token_lead(j):
                            strip_end = j
                        else:
                            strip_end = j + 1
                elif 0x30 <= c1_code <= 0x7E:
                    if not _is_ident_code(c1_code):
                        strip_end = pos + 2
                    elif c1_code == 0x37 or c1_code == 0x38:
                        if esc2_mask & 0b0010:
                            strip_end = pos + 2
                    elif 0x30 <= c1_code <= 0x39:
                        if esc2_mask & 0b0100:
                            strip_end = pos + 2
                    elif esc2_mask & 0b1000:
                        strip_end = pos + 2
        elif code == 0x9B:
            csi_start = pos + 1
            j = csi_start
            while j < n and 0x30 <= _ord(s[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= _ord(s[j]) <= 0x2F:
                j += 1
            if j < n and s.startswith(REDACTED, j):
                strip_end = j
            elif j < n and 0x40 <= _ord(s[j]) <= 0x7E:
                if (
                    (j == csi_start or not s[j - 1].isdigit())
                    and _is_ident_code(_ord(s[j]))
                    and _matches_token_lead(j)
                ):
                    strip_end = j
                else:
                    strip_end = j + 1
        elif code in _C1_CONTROL_STRING_INTRODUCERS:
            if cs_mode == _CS_STRIP_ALL:
                t_end = _scan_control_string_term(
                    s,
                    pos + 1,
                    code == 0x9D,
                    main_wm_osc if code == 0x9D else main_wm_st,
                )
                if t_end > 0:
                    strip_end = t_end
        else:
            m_run = match_non_ansi_run(s, pos)
            if m_run is not None:
                strip_end = m_run.end()

        changed = True
        if pos > cursor:
            app_chunk(s[cursor:pos])
            app_out(out_len)
            app_base(cursor)
            app_range((cursor, pos))
            out_len += pos - cursor
        cursor = strip_end
        i = strip_end

    if not changed:
        return None
    if cursor < n:
        app_chunk(s[cursor:n])
        app_out(out_len)
        app_base(cursor)
        app_range((cursor, n))
    text_out = "".join(chunks)
    if not text_out:
        return None
    return _LazyStripView(text_out, base, out_starts, base_starts, kept_ranges)


@lru_cache(maxsize=None)
def _get_stage2_esc2_regex(mode_2byte: int) -> re.Pattern[str]:
    """Stage-2 regex: strips 2-byte ECMA-48 ESC according to ``mode_2byte`` + all remaining controls."""
    if mode_2byte == _ESC2_NON_IDENT:
        esc2 = r"\x1b[:;<=>?@\\`{|}~]"
    elif mode_2byte == _ESC2_VT100:
        esc2 = r"\x1b[78:;<=>?@\\`{|}~]"
    elif mode_2byte == _ESC2_NON_ALPHA:
        esc2 = r"\x1b[0-9:;<=>?@\\`{|}~]"
    else:
        esc2 = r"\x1b[0-9:;<=>?@A-OQ-WYZa-z\\`{|}~]"
    return re.compile(
        esc2 + r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff]"
    )


def _find_last_ctrl_index(s: str, min_idx: int = 0) -> int:
    """Find the last control-character index ``>= min_idx`` in C-speed reverse 4 KB blocks."""
    end = len(s)
    search = _ANY_CTRL_ONLY_RE.search
    block = 4096
    while end > min_idx:
        start = max(min_idx, end - block)
        if search(s, start, end) is not None:
            for idx in range(end - 1, start - 1, -1):
                code = ord(s[idx])
                if (
                    (code <= 0x1F and code not in (0x09, 0x0A, 0x0D))
                    or (0x7F <= code <= 0x9F)
                    or code in (0x2028, 0x2029, 0xFFFD)
                    or (0xD800 <= code <= 0xDFFF)
                ):
                    return idx
        end = start
    return -1


def _strip_exempt_clean_spans_for_precheck(s: str, *, allow_clean_only: bool = False) -> str:
    """Mask literal ``[REDACTED]`` and control-free exempt prose/challenges outside controls."""
    work = s.replace(REDACTED, " ") if REDACTED in s else s
    sl_work = work.lower()
    if (
        "bearer" not in sl_work
        and "basic" not in sl_work
        and "token" not in sl_work
        and "hmac-sha256" not in sl_work
    ):
        return work

    def _mask_region(
        region: str,
        check_prefix_quotes: str,
        *,
        require_nonzero_start: bool = False,
        require_nonend: bool = False,
    ) -> str:
        if _AUTH_CANDIDATE_RE.search(region) is None:
            return region

        def _repl(match: re.Match[str]) -> str:
            if require_nonzero_start and match.start() == 0:
                return match.group(0)
            if require_nonend and (
                match.end() >= len(region)
                or region[match.end()] not in (" ", "\t", "\n", "\r", ",", ";", ")")
            ):
                return match.group(0)
            span_txt = match.group(0)
            if "=" in span_txt:
                if check_prefix_quotes and (
                    '"' in check_prefix_quotes
                    or "'" in check_prefix_quotes
                    or "\\" in check_prefix_quotes
                ):
                    return span_txt
                pre = region[: match.start()]
                if "\\" in pre or (pre.count('"') & 1) or (pre.count("'") & 1):
                    return span_txt
                eq_pos = span_txt.find("=")
                val_part = span_txt[eq_pos + 1 :]
                if not val_part.startswith(('"', "'")) and val_part.count(".") >= 2:
                    return span_txt
                return " "
            parts = span_txt.split()
            if len(parts) == 2 and _is_auth_prose_word(parts[1]):
                return " "
            return span_txt

        return _EXEMPT_CLEAN_AUTH_RE.sub(_repl, region)

    m_first = _ANY_CTRL_ONLY_RE.search(work)
    if m_first is None:
        return _mask_region(work, "") if allow_clean_only else work
    first_ctrl = m_first.start()
    last_ctrl = _find_last_ctrl_index(work, first_ctrl)
    last_ctrl_end = (last_ctrl + 1) if last_ctrl >= 0 else len(work)

    head = work[:first_ctrl]
    mid = work[first_ctrl:last_ctrl_end]
    tail = work[last_ctrl_end:]
    new_head = _mask_region(head, "", require_nonend=True) if head else ""
    new_tail = _mask_region(tail, work[:last_ctrl_end], require_nonzero_start=True) if tail else ""
    if new_head is head and new_tail is tail:
        return work
    return new_head + mid + new_tail


def _char_trigger_bits(s: str) -> int:
    tbl = _TRIGGER_BIT_BY_ORD
    m = 0
    for ch in set(s):
        code = ord(ch)
        if code < 128:
            m |= tbl[code]
    return m


def _trigger_mask_from_bits(m: int) -> int:
    mask = 0
    if (
        (m & _AUTH_BEARER_MASK) == _AUTH_BEARER_MASK
        or (m & _AUTH_BASIC_MASK) == _AUTH_BASIC_MASK
        or (m & _AUTH_TOKEN_MASK) == _AUTH_TOKEN_MASK
        or (m & _AUTH_HMAC_MASK) == _AUTH_HMAC_MASK
    ):
        mask |= 1
    if (m & _V1_BASE_MASK) == _V1_BASE_MASK and (m & (_V1_EQ_BIT | _V1_COLON_BIT)):
        mask |= 2
    if m & 1:
        for pmask in _PREFIX_TRIGGER_MASKS:
            if (m & pmask) == pmask:
                mask |= 4
                break
    return mask


def _prestrip_trigger_mask(s: str) -> int:
    """Exact sound character-set bitmask before control stripping (masks exempt clean spans)."""
    cleaned = _strip_exempt_clean_spans_for_precheck(s)
    return _trigger_mask_from_bits(_char_trigger_bits(cleaned))


def _view_trigger_mask(s: str, s_lower: str | None = None) -> int:
    """Exact C-speed lowercase substring trigger mask for an already-stripped/decoded view."""
    sl = s.lower() if s_lower is None else s_lower
    mask = 0
    if "bearer" in sl or "basic" in sl or "token" in sl or "hmac-sha256" in sl:
        mask |= 1
    if "v1" in sl and ("=" in sl or ":" in sl):
        mask |= 2
    if "_" in sl:
        for pref in CREDENTIAL_PREFIXES:
            if pref in sl:
                mask |= 4
                break
    return mask


def _consume_non_delimiter_backslash_escape(s: str, pos: int, n: int) -> int:
    """Consume non-quote/non-JSON-control backslash escapes (e.g. ``\\/``, ``\\x20``, ``\\\\x20``)."""
    if pos >= n or s[pos] != "\\":
        return pos
    bs_end = pos + 1
    while bs_end < n and s[bs_end] == "\\":
        bs_end += 1
    if bs_end >= n:
        return pos
    k = bs_end - pos
    nxt = s[bs_end]
    if nxt == "/":
        return bs_end + 1
    if nxt in ('"', "'"):
        return pos
    if k == 1 and nxt in _JSON_CONTROL_ESCAPES:
        return pos
    if nxt in ("x", "X") and _is_n_hex_at(s, bs_end + 1, 2):
        cp = (_hex_value(s[bs_end + 1]) << 4) | _hex_value(s[bs_end + 2])
        if cp < 0x20 or cp == 0x7F or (cp < 0x80 and chr(cp) in _CREDENTIAL_DELIMITERS):
            return pos
        return bs_end + 3
    if nxt == "U":
        cp8 = _parse_8hex_unicode(s, bs_end + 1)
        if cp8 is not None:
            if cp8 < 0x20 or cp8 == 0x7F or (cp8 < 0x80 and chr(cp8) in _CREDENTIAL_DELIMITERS):
                return pos
            return bs_end + 9
    if nxt in ("u", "U"):
        if _is_n_hex_at(s, bs_end + 1, 4):
            cp4 = int(s[bs_end + 1 : bs_end + 5], 16)
            if cp4 < 0x20 or cp4 == 0x7F or (cp4 < 0x80 and chr(cp4) in _CREDENTIAL_DELIMITERS):
                return pos
            return bs_end + 5
        braced = _parse_braced_unicode(s, bs_end + 1)
        if braced is not None:
            close_brace, cp_b = braced
            if cp_b < 0x20 or cp_b == 0x7F or (cp_b < 0x80 and chr(cp_b) in _CREDENTIAL_DELIMITERS):
                return pos
            return close_brace + 1
    return pos


def _iter_substrings_sorted(s_lower: str, needles: tuple[str, ...]) -> list[tuple[int, int]]:
    """Return sorted ``(start, end)`` positions of any needle in ``s_lower`` via C-speed ``str.find``."""
    hits: list[tuple[int, int]] = []
    for needle in needles:
        if needle not in s_lower:
            continue
        nlen = len(needle)
        pos = s_lower.find(needle)
        while pos != -1:
            hits.append((pos, pos + nlen))
            pos = s_lower.find(needle, pos + 1)
    if len(hits) > 1:
        hits.sort()
    return hits


_AUTH_SCHEME_NEEDLES: tuple[str, ...] = ("bearer", "basic", "token", "hmac-sha256")


def _has_active_auth_candidate(s: str, s_lower: str | None = None) -> bool:
    """Fast sound prefilter for auth schemes skipping prose stopwords, adjacent schemes, and unquoted challenges."""
    sl = s.lower() if s_lower is None else s_lower
    n = len(s)
    for start_i, after_scheme in _iter_substrings_sorted(sl, _AUTH_SCHEME_NEEDLES):
        ws_end = after_scheme
        while ws_end < n and (s[ws_end] in _AUTH_SEPARATORS or s[ws_end] == ":"):
            ws_end += 1
        if ws_end == after_scheme or ws_end >= n:
            continue
        ch = s[ws_end]
        quoted = ch in ('"', "'")
        tok_start = ws_end + 1 if quoted else ws_end
        if tok_start >= n:
            continue
        if _is_adjacent_auth_scheme(s, tok_start, n):
            continue
        if s.startswith(REDACTED, tok_start):
            after_r = tok_start + len(REDACTED)
            if after_r >= n or not _is_credential_body_char(s[after_r]):
                continue
            if s[after_r] == "." and (after_r + 1 >= n or not _is_credential_body_char(s[after_r + 1])):
                continue
        tok_end = tok_start
        while tok_end < n:
            c = s[tok_end]
            if quoted and c == ch:
                break
            if _is_credential_body_char(c):
                tok_end += 1
            elif c == "\\":
                if tok_end > tok_start and _is_auth_prose_word(s[tok_start:tok_end]):
                    break
                nxt_pos = _consume_non_delimiter_backslash_escape(s, tok_end, n)
                if nxt_pos > tok_end:
                    tok_end = nxt_pos
                else:
                    break
            else:
                break
        core_end = tok_end
        if tok_end == n or not _is_credential_body_char(s[tok_end]):
            while core_end > tok_start and s[core_end - 1] == ".":
                core_end -= 1
        if core_end <= tok_start:
            continue
        tok = s[tok_start:core_end]
        if _is_auth_prose_word(tok) or _is_redacted_placeholder_token(tok):
            continue
        scheme5 = sl[start_i : start_i + 5]
        if scheme5 == "basic":
            if not quoted:
                eq_idx = s.find("=", tok_start, min(core_end, tok_start + _MAX_CHALLENGE_PARAM_LEN + 1))
                if (
                    eq_idx > tok_start
                    and (eq_idx + 1 >= n or s[eq_idx + 1] != "=")
                    and s[tok_start:eq_idx].lower() in CHALLENGE_PARAM_NAMES
                ):
                    if eq_idx + 1 < core_end and _is_strict_unquoted_challenge_value(s, eq_idx + 1, core_end):
                        continue
            b_end = tok_start
            while b_end < core_end and _is_basic_token_char(ord(s[b_end])):
                b_end += 1
            if b_end < core_end and s[b_end] == "%" and not _is_valid_percent_at(s, b_end):
                continue
            if not _looks_like_basic_token(s[tok_start:b_end]):
                continue
        elif scheme5 == "hmac-":
            if not (":" in tok or len(tok) >= 6):
                continue
        else:
            if not quoted and scheme5 == "beare":
                eq_idx = s.find("=", tok_start, min(core_end, tok_start + _MAX_CHALLENGE_PARAM_LEN + 1))
                if (
                    eq_idx > tok_start
                    and (eq_idx + 1 >= n or s[eq_idx + 1] != "=")
                    and s[tok_start:eq_idx].lower() in CHALLENGE_PARAM_NAMES
                ):
                    if eq_idx + 1 < core_end and _is_strict_unquoted_challenge_value(s, eq_idx + 1, core_end):
                        continue
            if not _looks_like_bearer_token(tok):
                continue
        return True
    return False


def _has_stripped_candidate(
    s: str,
    explicit_matcher: _AhoCorasickMatcher | None,
    check_builtin: bool,
) -> bool:
    if explicit_matcher is not None and explicit_matcher.has_match(s):
        return True
    if not check_builtin:
        return False
    sl = s.lower()
    tmask = _view_trigger_mask(s, sl)
    if tmask == 0:
        return False
    if tmask & 4:
        return True
    if (tmask & 2) and _V1_CANDIDATE_RE.search(s) is not None:
        return True
    if (tmask & 1) and _has_active_auth_candidate(s, sl):
        return True
    return False


def _build_base_decode_views(
    text: str,
    *,
    enforce_ctrl_budget: bool = False,
    only_builtin: bool = True,
) -> tuple[list[_MappedView], bool, int]:
    """Run Phase 1 bounded escape decoding (passes 0..MAX_DECODE_PASSES).

    Returns ``(views, cap_or_depth_exceeded, common_unchanged_suffix_len)``.
    """
    length = len(text)
    initial = _MappedView(
        text,
        _IdentitySeq(length, 0),
        _IdentitySeq(length, 1),
        _IdentitySeq(length, 2),
        0,
    )
    views: list[_MappedView] = [initial]
    if "\\" not in text and "%" not in text:
        return views, False, length

    seen_texts: set[str] = {text}
    current = initial
    common_suf = length
    base_ctrl_decode_chars = 0
    for step in range(1, MAX_DECODE_PASSES + 1):
        if not _has_decodable_escape(current.text):
            break
        if (
            enforce_ctrl_budget
            and base_ctrl_decode_chars + len(current.text) > MAX_DERIVED_VIEW_CHARS
            and _ANY_CTRL_ONLY_RE.search(current.text) is not None
            and (
                not only_builtin
                or _prestrip_trigger_mask(current.text) != 0
                or _could_strip_form_escape(current.text)
            )
        ):
            return views, True, 0
        nxt, changed, unchanged_suf = _decode_one_mapped_pass_with_bounds(current)
        if not changed or nxt.text == current.text:
            break
        if enforce_ctrl_budget and _ANY_CTRL_ONLY_RE.search(nxt.text) is not None:
            base_ctrl_decode_chars += len(nxt.text)
        if len(views) >= MAX_TOTAL_VIEWS:
            return views, True, 0
        if unchanged_suf < common_suf:
            common_suf = unchanged_suf
        if nxt.text in seen_texts:
            break
        seen_texts.add(nxt.text)
        views.append(nxt)
        current = nxt
        if step == MAX_DECODE_PASSES and _has_decodable_escape(current.text):
            probe, probe_changed = _decode_one_mapped_pass(current)
            if probe_changed and probe.text != current.text:
                return views, True, 0

    if common_suf < 256:
        common_suf = 0
    return views, False, common_suf


def decode_escaped_variants(text: str) -> tuple[str, ...]:
    """Return bounded multi-pass escape-decoded text variants (raw + up to 6 passes)."""
    if not isinstance(text, str) or not text:
        return ()
    views, _, _ = _build_base_decode_views(text)
    return tuple(v.text for v in views)


# ---------------------------------------------------------------------------
# O(N) Aho-Corasick explicit secret matcher
# ---------------------------------------------------------------------------


class _AhoCorasickMatcher:
    """Linear-time multi-pattern matcher for expanded explicit caller secrets."""

    __slots__ = ("_next", "_fail", "_max_len", "_exact_end", "_fast_re", "max_pattern_len")

    def __init__(self, patterns: Sequence[str]) -> None:
        self._next: list[dict[str, int]] = [{}]
        self._fail: list[int] = [0]
        self._max_len: list[int] = [0]
        self._exact_end: list[bool] = [False]
        self.max_pattern_len: int = 0
        non_empty: list[str] = []

        for pattern in patterns:
            if not pattern:
                continue
            if len(pattern) > self.max_pattern_len:
                self.max_pattern_len = len(pattern)
            non_empty.append(pattern)
            state = 0
            for ch in pattern:
                nxt = self._next[state].get(ch)
                if nxt is None:
                    nxt = len(self._next)
                    self._next[state][ch] = nxt
                    self._next.append({})
                    self._fail.append(0)
                    self._max_len.append(0)
                    self._exact_end.append(False)
                state = nxt
            if len(pattern) > self._max_len[state]:
                self._max_len[state] = len(pattern)
            self._exact_end[state] = True

        if 1 <= len(non_empty) <= 64:
            self._fast_re: re.Pattern[str] | None = re.compile(
                "|".join(re.escape(p) for p in sorted(non_empty, key=len, reverse=True))
            )
        else:
            self._fast_re = None

        queue: deque[int] = deque()
        for child in self._next[0].values():
            self._fail[child] = 0
            queue.append(child)

        while queue:
            current = queue.popleft()
            cur_fail = self._fail[current]
            for ch, child in self._next[current].items():
                f = cur_fail
                while f != 0 and ch not in self._next[f]:
                    f = self._fail[f]
                fail_target = self._next[f].get(ch, 0)
                self._fail[child] = fail_target
                if self._max_len[fail_target] > self._max_len[child]:
                    self._max_len[child] = self._max_len[fail_target]
                queue.append(child)

    def has_match(self, s: str) -> bool:
        if len(self._next) <= 1 or not s:
            return False
        if self._fast_re is not None:
            return self._fast_re.search(s) is not None
        next_table = self._next
        fail_table = self._fail
        max_len_table = self._max_len
        state = 0
        for ch in s:
            while state != 0 and ch not in next_table[state]:
                state = fail_table[state]
            state = next_table[state].get(ch, 0)
            if max_len_table[state] > 0:
                return True
        return False

    def collect_spans(self, view: _MappedView | _LazyStripView, out_spans: list[tuple[int, int]]) -> None:
        if len(self._next) <= 1:
            return
        s = view.text
        if self._fast_re is not None and self._fast_re.search(s) is None:
            return
        os_ = view.orig_starts
        oe_ = view.orig_ends
        next_table = self._next
        fail_table = self._fail
        max_len_table = self._max_len
        state = 0
        for i, ch in enumerate(s):
            while state != 0 and ch not in next_table[state]:
                state = fail_table[state]
            state = next_table[state].get(ch, 0)
            match_len = max_len_table[state]
            if match_len > 0:
                start_idx = i - match_len + 1
                out_spans.append((os_[start_idx], oe_[i]))


def _expand_explicit_secrets(secrets: Sequence[str]) -> list[str]:
    variants: set[str] = set()

    def _add(candidate: str | None) -> None:
        if not candidate or len(candidate) < MIN_EXPLICIT_SECRET_LENGTH:
            return
        if not candidate.strip():
            return
        if candidate.upper() in _REDACTED_UPPER:
            return
        variants.add(candidate)

    def _expand_one(base: str) -> None:
        if len(base) < MIN_EXPLICIT_SECRET_LENGTH or not base.strip() or base.upper() in _REDACTED_UPPER:
            return
        _add(base)
        if not contains_lone_surrogate(base):
            try:
                json_utf8 = json.dumps(base, ensure_ascii=False)[1:-1]
                _add(json_utf8)
                if "/" in json_utf8:
                    _add(json_utf8.replace("/", "\\/"))
            except (TypeError, ValueError):
                pass
            try:
                json_ascii = json.dumps(base, ensure_ascii=True)[1:-1]
                _add(json_ascii)
            except (TypeError, ValueError):
                pass
            try:
                pct = quote(base, safe="")
                _add(pct)
                _add(pct.lower())
                _add(quote(pct, safe=""))
            except UnicodeEncodeError:
                pass
        if "/" in base:
            _add(base.replace("/", "\\/"))

    def _expand_with_trim(candidate: str) -> None:
        _expand_one(candidate)
        trimmed = candidate.strip()
        if trimmed != candidate:
            _expand_one(trimmed)

    for item in secrets:
        if not isinstance(item, str) or not item:
            continue
        _expand_with_trim(item)
        if "\r" in item or "\n" in item:
            lf = item.replace("\r\n", "\n").replace("\r", "\n")
            if lf != item:
                _expand_with_trim(lf)
            crlf = lf.replace("\n", "\r\n")
            if crlf != item and crlf != lf:
                _expand_with_trim(crlf)
            cr = lf.replace("\n", "\r")
            if cr != item and cr != lf:
                _expand_with_trim(cr)
            _expand_with_trim(lf.replace("\n", " "))
            _expand_with_trim(lf.replace("\n", "  "))
            scrubbed_lf = scrub_control_chars(lf)
            if scrubbed_lf != lf:
                _expand_with_trim(scrubbed_lf)
        if contains_control_char(item) or contains_lone_surrogate(item):
            scrubbed = scrub_control_chars(item)
            if scrubbed and scrubbed != item:
                _expand_with_trim(scrubbed)

    return list(variants)


# ---------------------------------------------------------------------------
# Linear-time span scanners (executed uniformly over EVERY mapped view)
# ---------------------------------------------------------------------------


def _has_left_boundary(
    s: str,
    os_: array,
    oe_: array,
    i: int,
    *,
    allow_underscore: bool = True,
) -> bool:
    if i == 0:
        return True
    if os_[i] > oe_[i - 1]:
        return True
    prev_code = ord(s[i - 1])
    if _is_ascii_alnum(prev_code):
        return False
    if not allow_underscore and prev_code == 0x5F:
        return False
    return True


def _is_credential_body_char(ch: str) -> bool:
    code = ord(ch)
    if code <= 0x20 or code >= 0x7F:
        return False
    return ch not in _CREDENTIAL_DELIMITERS


def _is_basic_token_char(code: int) -> bool:
    return _is_ascii_alnum(code) or code in (0x2B, 0x2F, 0x3D, 0x3A, 0x2D, 0x5F)


def _is_redacted_placeholder_token(token: str) -> bool:
    return token == REDACTED or token == f"{REDACTED}."


def _is_auth_prose_word(token: str) -> bool:
    if not token or not token.isascii() or not token.isalpha():
        return False
    if token.islower() or token.istitle() or token.isupper():
        return token.lower() in _AUTH_PROSE_STOPWORDS
    return False


def _looks_like_bearer_token(token: str) -> bool:
    if len(token) < 4 or _is_redacted_placeholder_token(token) or _is_auth_prose_word(token):
        return False
    if len(token) >= 6:
        return True
    return any(not _is_ascii_lower(ord(ch)) for ch in token)


def _looks_like_basic_token(token: str) -> bool:
    if len(token) < 4 or _is_redacted_placeholder_token(token) or _is_auth_prose_word(token):
        return False
    has_upper = False
    has_lower = False
    has_special = False
    for ch in token:
        code = ord(ch)
        if _is_ascii_upper(code):
            has_upper = True
        elif _is_ascii_lower(code):
            has_lower = True
        elif _is_ascii_digit(code) or code in (0x2B, 0x2F, 0x3D, 0x3A, 0x2D, 0x5F):
            has_special = True
        else:
            return False
    if len(token) >= 8:
        return True
    return (has_upper and has_lower) or has_special


def _match_auth_scheme_at(s: str, offset: int) -> tuple[str, int] | None:
    if offset + 5 > len(s):
        return None
    c0 = s[offset]
    c1 = s[offset + 1]
    if c0 in ("b", "B"):
        if c1 in ("e", "E") and _starts_with_ascii_ci(s, offset, "bearer"):
            return ("bearer", 6)
        if c1 in ("a", "A") and _starts_with_ascii_ci(s, offset, "basic"):
            return ("basic", 5)
        return None
    if c0 in ("t", "T"):
        if c1 in ("o", "O") and _starts_with_ascii_ci(s, offset, "token"):
            return ("token", 5)
        return None
    if c0 in ("h", "H"):
        if c1 in ("m", "M") and _starts_with_ascii_ci(s, offset, "hmac-sha256"):
            return ("hmac", 11)
        return None
    return None


def _is_adjacent_auth_scheme(s: str, pos: int, length: int) -> bool:
    matched = _match_auth_scheme_at(s, pos)
    if matched is None:
        return False
    after = pos + matched[1]
    if after >= length:
        return True
    ch = s[after]
    return ch in _AUTH_SEPARATORS or ch == ":" or not _is_credential_body_char(ch)


def _escaped_backslash_level(odd_k: int) -> int:
    v = odd_k + 1
    tz = 0
    while (v & 1) == 0:
        v >>= 1
        tz += 1
    return tz


def _is_english_contraction_at(s: str, idx: int) -> bool:
    n = len(s)
    if idx <= 0 or idx + 1 >= n or s[idx] != "'" or not _is_ascii_alpha(ord(s[idx - 1])):
        return False
    if _is_adjacent_auth_scheme(s, idx + 1, n):
        return False
    word_start = idx - 1
    while word_start > 0 and _is_ascii_alpha(ord(s[word_start - 1])):
        word_start -= 1
    word_len = idx - word_start

    if word_len == 1 and s[word_start] in ("o", "O"):
        if word_start == 0 or not _is_ascii_alnum(ord(s[word_start - 1])):
            if idx + 6 <= n and (idx + 6 == n or not _is_ascii_alnum(ord(s[idx + 6]))):
                tail = s[idx + 1 : idx + 6]
                if tail == "clock" or (s[word_start] == "O" and tail == "CLOCK"):
                    return True
        return False

    if word_len == 1 and s[word_start] in ("I", "i"):
        if word_start == 0 or not _is_ascii_alnum(ord(s[word_start - 1])):
            upper_prefix = s[word_start] == "I"
            c1 = s[idx + 1]
            if idx + 2 >= n or not _is_ascii_alnum(ord(s[idx + 2])):
                if c1 in ("m", "d") or (upper_prefix and c1 in ("M", "D")):
                    return True
            if idx + 3 <= n and (idx + 3 == n or not _is_ascii_alnum(ord(s[idx + 3]))):
                t2 = s[idx + 1 : idx + 3]
                if t2 in ("ve", "ll") or (upper_prefix and t2 in ("VE", "LL")):
                    return True
        return False

    if word_len < 2:
        return False

    prev_all_upper = s[word_start:idx].isupper()
    c1 = s[idx + 1]
    if idx + 2 >= n or not _is_ascii_alnum(ord(s[idx + 2])):
        if c1 in ("s", "t", "m", "d"):
            return True
        if prev_all_upper and c1 in ("S", "T", "M", "D"):
            return True
        return False
    if idx + 3 <= n and (idx + 3 == n or not _is_ascii_alnum(ord(s[idx + 3]))):
        t2 = s[idx + 1 : idx + 3]
        if t2 in ("re", "ve", "ll"):
            return True
        if prev_all_upper and t2 in ("RE", "VE", "LL"):
            return True
    return False


def _is_english_plural_possessive_at(s: str, idx: int) -> bool:
    return (
        idx >= 2
        and s[idx] == "'"
        and s[idx - 1] in ("s", "S")
        and _is_ascii_alpha(ord(s[idx - 2]))
        and (idx + 1 >= len(s) or not _is_ascii_alnum(ord(s[idx + 1])))
    )


class _QuoteTracker:
    """Scoped O(N) quote-nesting stack keyed by (quote_char, kind, level)."""

    __slots__ = ("_s", "_os", "_oe", "_lvl", "_pos", "_stack")

    def __init__(self, view: _MappedView) -> None:
        self._s = view.text
        self._os = view.orig_starts
        self._oe = view.orig_ends
        self._lvl = view.bs_level
        self._pos = 0
        self._stack: list[tuple[str, int, int]] = []

    def is_open(self, q: str, kind: int, level: int) -> bool:
        for fq, fkind, flvl in self._stack:
            if fq == q and fkind == kind and flvl == level:
                return True
        return False

    def _toggle(self, q: str, kind: int, level: int) -> None:
        for idx in range(len(self._stack) - 1, -1, -1):
            fq, fkind, flvl = self._stack[idx]
            if fq == q and fkind == kind and flvl == level:
                del self._stack[idx:]
                return
        self._stack.append((q, kind, level))

    def advance_to(self, target: int) -> None:
        s = self._s
        os_ = self._os
        oe_ = self._oe
        lvl = self._lvl
        n = len(s)
        limit = target if target < n else n
        while self._pos < limit:
            idx = self._pos
            ch = s[idx]
            if ch in ("\n", "\r"):
                if oe_[idx] - os_[idx] == 1:
                    self._stack.clear()
                self._pos += 1
                continue
            if ch == "\\":
                bs_start = idx
                while self._pos < limit and s[self._pos] == "\\":
                    self._pos += 1
                k = self._pos - bs_start
                if (k & 1) == 1 and self._pos < limit:
                    esc_ch = s[self._pos]
                    if esc_ch in ('"', "'"):
                        esc_lvl = _escaped_backslash_level(k)
                        if esc_ch == "'" and _is_english_contraction_at(s, self._pos):
                            self._pos += 1
                            continue
                        if (
                            esc_ch == "'"
                            and not self.is_open("'", _QUOTE_ESCAPED, esc_lvl)
                            and _is_english_plural_possessive_at(s, self._pos)
                        ):
                            self._pos += 1
                            continue
                        self._toggle(esc_ch, _QUOTE_ESCAPED, esc_lvl)
                    self._pos += 1
                continue
            if ch in ('"', "'"):
                dl = lvl[idx]
                kind = _QUOTE_DECODED if dl > 0 else _QUOTE_RAW
                if ch == "'" and _is_english_contraction_at(s, idx):
                    self._pos += 1
                    continue
                if (
                    ch == "'"
                    and not self.is_open("'", kind, dl)
                    and _is_english_plural_possessive_at(s, idx)
                ):
                    self._pos += 1
                    continue
                self._toggle(ch, kind, dl)
            self._pos += 1


def _is_strict_unquoted_challenge_value(s: str, start_idx: int, end_idx: int) -> bool:
    length = end_idx - start_idx
    if length <= 0 or length > _MAX_UNQUOTED_CHALLENGE_VAL_LEN:
        return False
    dots = 0
    for k in range(start_idx, end_idx):
        ch = s[k]
        if ch == ".":
            dots += 1
            if dots >= 2:
                return False
        elif not _is_ascii_alnum(ord(ch)) and ch not in _RFC9110_UNQUOTED_TCHAR_EXTRA:
            return False
    return True


def _is_rfc9110_challenge_param_at(
    view: _MappedView,
    raw_qt: _QuoteTracker,
    view_qt: _QuoteTracker,
    tok_start: int,
    core_end: int,
) -> bool:
    s = view.text
    lvl = view.bs_level
    n = len(s)

    limit = min(core_end, tok_start + _MAX_CHALLENGE_PARAM_LEN + 1)
    eq_idx = s.find("=", tok_start, limit)
    if eq_idx <= tok_start:
        return False
    if eq_idx + 1 < n and s[eq_idx + 1] == "=":
        return False
    if s[tok_start:eq_idx].lower() not in CHALLENGE_PARAM_NAMES:
        return False

    if eq_idx + 1 < core_end:
        return _is_strict_unquoted_challenge_value(s, eq_idx + 1, core_end)

    if core_end >= n:
        return False

    ch = s[core_end]
    q = ""
    esc_lvl = 0
    dec_lvl = 0
    val_start = 0

    if ch == "\\":
        bs_end = core_end
        while bs_end < n and s[bs_end] == "\\":
            bs_end += 1
        run_k = bs_end - core_end
        if (run_k & 1) == 1 and bs_end < n and s[bs_end] in ('"', "'"):
            q = s[bs_end]
            esc_lvl = _escaped_backslash_level(run_k)
            val_start = bs_end + 1
        else:
            return False
    elif ch in ('"', "'"):
        q = ch
        if lvl[core_end] > 0:
            dec_lvl = lvl[core_end]
            val_start = core_end + 1
        else:
            if raw_qt.is_open(q, _QUOTE_RAW, 0) or view_qt.is_open(q, _QUOTE_RAW, 0):
                return False
            val_start = core_end + 1
    else:
        return False

    if esc_lvl > 0 and view_qt.is_open(q, _QUOTE_ESCAPED, esc_lvl):
        return False
    if dec_lvl > 0 and view_qt.is_open(q, _QUOTE_DECODED, dec_lvl):
        return False
    if val_start >= n or s[val_start] in _CHALLENGE_VALUE_BAD_START:
        return False

    scan_limit = min(n, val_start + _MAX_CHALLENGE_VALUE_LEN)
    found_close = -1
    after_close = -1
    p = val_start

    while p < scan_limit:
        c = s[p]
        code = ord(c)
        if code <= 0x1F or code >= 0x7F or c in ("{", "}", "[", "]"):
            return False
        if esc_lvl > 0:
            if c == q:
                return False
            if c == "\\":
                bs_end = p
                while bs_end < n and s[bs_end] == "\\":
                    bs_end += 1
                run_k = bs_end - p
                if bs_end < n and s[bs_end] == q:
                    if (run_k & 1) == 0:
                        return False
                    c_lvl = _escaped_backslash_level(run_k)
                    if c_lvl == esc_lvl:
                        found_close = p
                        after_close = bs_end + 1
                        break
                    if c_lvl < esc_lvl:
                        return False
                    p = bs_end + 1
                    continue
                p = bs_end + (1 if ((run_k & 1) == 1 and bs_end < n) else 0)
                continue
        elif dec_lvl > 0:
            if c == q:
                if lvl[p] == dec_lvl:
                    found_close = p
                    after_close = p + 1
                    break
                if lvl[p] < dec_lvl:
                    return False
        else:
            if c == "\\":
                if p + 1 < n:
                    p += 2
                    continue
                return False
            if c == q and lvl[p] == 0:
                found_close = p
                after_close = p + 1
                break
        p += 1

    if found_close <= val_start:
        return False
    if after_close < n and s[after_close] not in _CHALLENGE_AFTER_CLOSE_OK:
        if not ((esc_lvl > 0 or dec_lvl > 0) and s[after_close] == "\\"):
            return False
    return True


def _collect_auth_scheme_spans(
    raw_view: _MappedView,
    view: _MappedView | _LazyStripView,
    out_spans: list[tuple[int, int]],
    s_lower: str | None = None,
) -> None:
    s = view.text
    sl = s.lower() if s_lower is None else s_lower
    os_ = view.orig_starts
    oe_ = view.orig_ends
    lvl = view.bs_level
    n = len(s)

    raw_qt: _QuoteTracker | None = None
    view_qt: _QuoteTracker | None = None
    raw_idx = 0
    raw_len = len(raw_view.text)
    raw_os = raw_view.orig_starts

    cached_run_start = -1
    cached_run_end = -1
    cached_core_end = -1
    cached_bad_basic_idx = -1
    min_pos = 0

    for i, after_scheme in _iter_substrings_sorted(sl, _AUTH_SCHEME_NEEDLES):
        if i < min_pos:
            continue
        if not _has_left_boundary(s, os_, oe_, i, allow_underscore=False):
            continue
        ws_end = after_scheme
        while ws_end < n and (s[ws_end] in _AUTH_SEPARATORS or s[ws_end] == ":"):
            ws_end += 1
        if ws_end == after_scheme or ws_end >= n:
            continue
        scheme_word = sl[i:after_scheme]
        scheme = "hmac" if scheme_word == "hmac-sha256" else scheme_word

        quoted = False
        quote_char = ""
        quote_lvl = 0
        if s[ws_end] in ('"', "'"):
            q_lvl = lvl[ws_end]
            if q_lvl == 0:
                quoted = True
                quote_char = s[ws_end]
                quote_lvl = 0
            else:
                if view_qt is None:
                    view_qt = _QuoteTracker(view)
                view_qt.advance_to(ws_end)
                if not view_qt.is_open(s[ws_end], _QUOTE_DECODED, q_lvl):
                    quoted = True
                    quote_char = s[ws_end]
                    quote_lvl = q_lvl
        inner_start = ws_end + 1 if quoted else ws_end
        if inner_start >= n:
            continue

        if _is_adjacent_auth_scheme(s, inner_start, n):
            continue

        if not quoted and cached_run_start <= inner_start < cached_run_end:
            tok_end = cached_run_end
            core_end = cached_core_end
        else:
            tok_end = inner_start
            while tok_end < n:
                if (
                    quoted
                    and s[tok_end] == quote_char
                    and (quote_lvl == 0 or lvl[tok_end] == quote_lvl or lvl[tok_end] == 0)
                ):
                    break
                if s.startswith(REDACTED, tok_end):
                    tok_end += len(REDACTED)
                elif _is_credential_body_char(s[tok_end]):
                    tok_end += 1
                elif s[tok_end] == "\\":
                    if tok_end > inner_start and _is_auth_prose_word(s[inner_start:tok_end]):
                        break
                    nxt_bs = _consume_non_delimiter_backslash_escape(s, tok_end, n)
                    if nxt_bs > tok_end:
                        tok_end = nxt_bs
                    else:
                        break
                else:
                    break
            core_end = tok_end
            if tok_end == n or not _is_credential_body_char(s[tok_end]):
                while core_end > inner_start and s[core_end - 1] == ".":
                    core_end -= 1
            if not quoted:
                cached_run_start = inner_start
                cached_run_end = tok_end
                cached_core_end = core_end
                cached_bad_basic_idx = inner_start

        if core_end > inner_start:
            if not quoted and scheme in ("basic", "bearer"):
                eq_limit = min(core_end, inner_start + _MAX_CHALLENGE_PARAM_LEN + 1)
                eq_idx = s.find("=", inner_start, eq_limit)
                if (
                    eq_idx > inner_start
                    and (eq_idx + 1 >= n or s[eq_idx + 1] != "=")
                    and s[inner_start:eq_idx].lower() in CHALLENGE_PARAM_NAMES
                ):
                    if eq_idx + 1 < core_end:
                        if _is_strict_unquoted_challenge_value(s, eq_idx + 1, core_end):
                            continue
                    else:
                        if raw_qt is None:
                            raw_qt = _QuoteTracker(raw_view)
                        if view_qt is None:
                            view_qt = _QuoteTracker(view)
                        orig_pos = os_[i]
                        while raw_idx < raw_len and raw_os[raw_idx] < orig_pos:
                            raw_idx += 1
                        raw_qt.advance_to(raw_idx)
                        view_qt.advance_to(i)
                        if _is_rfc9110_challenge_param_at(view, raw_qt, view_qt, inner_start, core_end):
                            continue

            span_end_idx = core_end
            if scheme == "basic":
                if not quoted:
                    if cached_bad_basic_idx < inner_start:
                        cached_bad_basic_idx = inner_start
                    while cached_bad_basic_idx < core_end and _is_basic_token_char(
                        ord(s[cached_bad_basic_idx])
                    ):
                        cached_bad_basic_idx += 1
                    basic_end = cached_bad_basic_idx
                else:
                    basic_end = inner_start
                    while basic_end < core_end and _is_basic_token_char(ord(s[basic_end])):
                        basic_end += 1
                if basic_end < core_end:
                    if s[basic_end] == "%" and not _is_valid_percent_at(s, basic_end):
                        continue
                    span_end_idx = basic_end
                should_redact = _looks_like_basic_token(s[inner_start:span_end_idx])
            elif scheme == "hmac":
                token = s[inner_start:core_end]
                should_redact = (
                    not _is_redacted_placeholder_token(token)
                    and not _is_auth_prose_word(token)
                    and (":" in token or len(token) >= 6)
                )
            else:
                should_redact = _looks_like_bearer_token(s[inner_start:core_end])

            if should_redact:
                out_spans.append((os_[inner_start], oe_[span_end_idx - 1]))
                if (
                    quoted
                    and tok_end < n
                    and s[tok_end] == quote_char
                    and (quote_lvl == 0 or lvl[tok_end] == quote_lvl or lvl[tok_end] == 0)
                ):
                    min_pos = tok_end + 1
                else:
                    min_pos = span_end_idx


def _collect_v1_hex_spans(
    view: _MappedView | _LazyStripView,
    out_spans: list[tuple[int, int]],
    s_lower: str | None = None,
) -> None:
    s = view.text
    n = len(s)
    if n < 19:
        return
    sl = s.lower() if s_lower is None else s_lower
    os_ = view.orig_starts
    oe_ = view.orig_ends
    min_pos = 0
    pos = sl.find("v1")
    while pos != -1:
        i = pos
        pos = sl.find("v1", pos + 2)
        if i < min_pos:
            continue
        if not _has_left_boundary(s, os_, oe_, i, allow_underscore=True):
            continue
        p = i + 2
        if p < n and s[p] in ('"', "'"):
            if (
                (i > 0 and s[i - 1] == s[p])
                or (i == 0 and os_[0] > 0)
                or (i > 0 and os_[i] > oe_[i - 1])
            ):
                p += 1
        while p < n and s[p] in _V1_WHITESPACE:
            p += 1
        if p >= n or s[p] not in ("=", ":"):
            continue
        p += 1
        while p < n and s[p] in _V1_WHITESPACE:
            p += 1
        quoted = p < n and s[p] in ('"', "'")
        quote_char = s[p] if quoted else ""
        if quoted:
            p += 1
        hex_start = p
        while p < n and _is_hex_code(ord(s[p])):
            p += 1
        hex_len = p - hex_start
        right_ok = p == n or (quoted and s[p] == quote_char) or not _is_ascii_alnum(ord(s[p]))
        if hex_len >= 64 or (hex_len >= 16 and right_ok):
            out_spans.append((os_[hex_start], oe_[p - 1]))
            min_pos = p + 1 if (quoted and p < n and s[p] == quote_char) else p


def _collect_credential_prefix_spans(
    view: _MappedView | _LazyStripView,
    out_spans: list[tuple[int, int]],
    s_lower: str | None = None,
) -> None:
    s = view.text
    n = len(s)
    if n < 5 or "_" not in s:
        return
    sl = s.lower() if s_lower is None else s_lower
    os_ = view.orig_starts
    oe_ = view.orig_ends
    min_pos = 0
    for i, body_start in _iter_substrings_sorted(sl, CREDENTIAL_PREFIXES):
        if i < min_pos:
            continue
        if not _has_left_boundary(s, os_, oe_, i, allow_underscore=True):
            continue
        prefix_len = body_start - i
        prefix_transformed = (
            view.decode_passes > 0 or (oe_[body_start - 1] - os_[i]) > prefix_len
        )
        body_end = body_start
        has_non_space_body = False
        while body_end < n:
            ch = s[body_end]
            if ch == "%":
                if _is_valid_percent_at(s, body_end):
                    dec_byte = (_hex_value(s[body_end + 1]) << 4) | _hex_value(s[body_end + 2])
                    if dec_byte == 0x20 and prefix_transformed and not has_non_space_body:
                        body_end += 3
                        continue
                    if (
                        dec_byte <= 0x20
                        or dec_byte == 0x7F
                        or (dec_byte < 0x80 and chr(dec_byte) in _CREDENTIAL_DELIMITERS)
                    ):
                        break
                    has_non_space_body = True
                    body_end += 3
                    continue
                has_non_space_body = True
                body_end += 1
            elif _is_credential_body_char(ch):
                has_non_space_body = True
                body_end += 1
            elif ch == "\\":
                nxt_bs = _consume_non_delimiter_backslash_escape(s, body_end, n)
                if nxt_bs > body_end:
                    has_non_space_body = True
                    body_end = nxt_bs
                else:
                    break
            else:
                break

        core_end = body_end
        if body_end > body_start and (body_end == n or not _is_credential_body_char(s[body_end])):
            trimmed = core_end
            while trimmed > body_start and s[trimmed - 1] == ".":
                trimmed -= 1
            if trimmed > body_start:
                core_end = trimmed

        if has_non_space_body and core_end > body_start:
            stars_start = core_end
            while stars_start > body_start and s[stars_start - 1] == "*":
                stars_start -= 1
            if stars_start == body_start:
                min_pos = max(body_end, body_start)
                continue
            out_spans.append((os_[i], oe_[core_end - 1]))
        min_pos = max(body_end, body_start)


def _merge_spans(spans: list[tuple[int, int]], text_len: int) -> list[tuple[int, int]]:
    valid = [(s, e) for s, e in spans if 0 <= s < e <= text_len]
    if len(valid) <= 1:
        return valid
    valid.sort(key=lambda item: (item[0], item[1]))
    merged: list[tuple[int, int]] = [valid[0]]
    for start, end in valid[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end:
            if end > last_end:
                merged[-1] = (last_start, end)
        else:
            merged.append((start, end))
    return merged


def _apply_spans(text: str, spans: list[tuple[int, int]]) -> str:
    merged = _merge_spans(spans, len(text))
    if not merged:
        return text

    # Absorb any immediately preceding bare ESC (0x1B) so "[REDACTED]" can NEVER
    # fuse with ESC into CSI "\x1b[R" during subsequent control scrubbing.
    extended: list[tuple[int, int]] = []
    for start, end in merged:
        st = start
        while st > 0 and text[st - 1] == "\x1b":
            st -= 1
        extended.append((st, end))
    merged = _merge_spans(extended, len(text))

    parts: list[str] = []
    cursor = 0
    for start, end in merged:
        if start > cursor:
            parts.append(text[cursor:start])
        parts.append(REDACTED)
        cursor = end
    if cursor < len(text):
        parts.append(text[cursor:])
    return "".join(parts)


def _scan_single_view(
    raw_view: _MappedView,
    view: _MappedView | _LazyStripView,
    explicit_matcher: _AhoCorasickMatcher | None,
    check_builtin: bool,
    out_spans: list[tuple[int, int]],
) -> None:
    if explicit_matcher is not None:
        explicit_matcher.collect_spans(view, out_spans)
    if not check_builtin:
        return
    sl = view.text.lower()
    tmask = _view_trigger_mask(view.text, sl)
    if tmask & 1:
        _collect_auth_scheme_spans(raw_view, view, out_spans, sl)
    if tmask & 2:
        _collect_v1_hex_spans(view, out_spans, sl)
    if tmask & 4:
        _collect_credential_prefix_spans(view, out_spans, sl)


_BOUNDARY_SEP_CHARS = frozenset({" ", "\t", "\n", "\r", "\x0b", "\x0c", "+", ":", "=", '"', "'"})
_TAIL_SPLIT_SEPS = frozenset({" ", "\t", "\n", "\r", ":", "+", "="})
_TAIL_COLLAPSE_SEPS = " \t\n\r:+"


def _has_head_token_trigger(
    s: str,
    explicit_matcher: _AhoCorasickMatcher | None,
    check_builtin: bool,
) -> bool:
    if not s:
        return False
    if explicit_matcher is not None and explicit_matcher.has_match(s):
        return True
    if not check_builtin:
        return False
    if "_" in s and _CREDENTIAL_CANDIDATE_RE.search(s) is not None:
        return True
    if _AUTH_CANDIDATE_RE.search(s) is not None:
        return True
    if ("=" in s or ":" in s) and _V1_HEAD_RE.search(s) is not None:
        return True
    return False


def _tail_token_context(s: str) -> str:
    """Return the suffix of ``s`` from 32 chars before its trailing unbroken token (plus leading separators)."""
    if not s:
        return ""
    if len(s) <= 128:
        return s
    end = len(s)
    ws_pos = max(
        s.rfind(" ", 0, end),
        s.rfind("\t", 0, end),
        s.rfind("\n", 0, end),
        s.rfind("\r", 0, end),
    )
    tok_start = ws_pos + 1
    ctx_anchor = tok_start
    while ctx_anchor > 0 and s[ctx_anchor - 1] in _BOUNDARY_SEP_CHARS:
        ctx_anchor -= 1
    return s[max(0, ctx_anchor - 32) :]


def _find_clean_head_tail_splits(
    s: str,
    margin: int = 64,
    explicit_matcher: _AhoCorasickMatcher | None = None,
    check_builtin: bool = True,
) -> tuple[int, int, bool, bool]:
    """Return ``(head_split, tail_split, head_seam_active, head_reaches_start)``."""
    n = len(s)
    m_first = _ANY_CTRL_ONLY_RE.search(s)
    if m_first is None:
        return 0, n, False, False
    first_ctrl = m_first.start()
    last_ctrl = _find_last_ctrl_index(s, first_ctrl)
    if last_ctrl < 0:
        last_ctrl = first_ctrl

    # Clean head strictly before first_ctrl - margin, without splitting mid-token on a credential/auth/v1
    head_seam_active = False
    head_reaches_start = False
    if first_ctrl >= margin + 256:
        h = first_ctrl - margin
        ws_pos = max(
            s.rfind(" ", 0, h),
            s.rfind("\t", 0, h),
            s.rfind("\n", 0, h),
            s.rfind("\r", 0, h),
        )
        tok_start = ws_pos + 1
        ctx_anchor = tok_start
        while ctx_anchor > 0 and s[ctx_anchor - 1] in _BOUNDARY_SEP_CHARS:
            ctx_anchor -= 1
        ctx_start = max(0, ctx_anchor - 32)
        if _has_head_token_trigger(
            s[ctx_start : min(n, h + 16)], explicit_matcher, check_builtin
        ) or (
            check_builtin
            and ctx_anchor < tok_start
            and _V1_TRAILING_KEY_RE.search(s[ctx_start:ctx_anchor]) is not None
        ):
            if (h - ctx_start) <= 4096:
                head_split = ctx_start if ctx_start >= 256 else 0
            else:
                head_split = h
                head_seam_active = True
        else:
            head_split = h
            head_reaches_start = ctx_anchor == 0
    else:
        head_split = 0
    if head_split == 0:
        head_reaches_start = True

    # Advance past any ANSI tail starting at last_ctrl so we never split inside CSI / nF / 2-byte ESC
    pos = last_ctrl + 1
    if s[last_ctrl] == "\x1b" and pos < n:
        nxt = s[pos]
        nxt_code = ord(nxt)
        if nxt == "[":
            pos = _consume_csi_tail(s, pos + 1, pos)
        elif 0x20 <= nxt_code <= 0x2F:
            j = pos
            limit = min(n, pos + _MAX_ESC_NF_INTERMEDIATES)
            while j < limit and 0x20 <= ord(s[j]) <= 0x2F:
                j += 1
            if j < n and 0x30 <= ord(s[j]) <= 0x7E:
                pos = j + 1
        elif nxt_code < 0x80 and _is_two_byte_ecma48_esc(nxt_code):
            pos += 1
    elif s[last_ctrl] == "\x9b":
        pos = _consume_csi_tail(s, pos, pos)

    if pos < n and s[pos] in _TAIL_SPLIT_SEPS:
        tail_split = pos if (pos < n - 1) else n
    else:
        stop_at = min(n, pos + margin)
        while pos < stop_at and s[pos] not in _TAIL_SPLIT_SEPS:
            pos += 1
        if pos < n and s[pos] in _TAIL_SPLIT_SEPS:
            tail_split = pos if (pos < n - 1) else n
        else:
            tail_split = pos if (n - pos >= 256) else n
    if tail_split < n:
        ctrl_seg = s[head_split:tail_split]
        tail_seg = s[tail_split:]
        if ('"' in ctrl_seg and '"' in tail_seg) or ("'" in ctrl_seg and "'" in tail_seg):
            tail_split = n
    return head_split, tail_split, head_seam_active, head_reaches_start


def _clean_left_seam_tail(left: str, margin: int) -> str:
    if not left:
        return ""
    if left[-1] in _TAIL_COLLAPSE_SEPS or left[-1] == "=":
        p = len(left)
        trail_sep = ""
        if p > 0 and left[p - 1] in _TAIL_COLLAPSE_SEPS:
            s_end = p
            while p > 0 and left[p - 1] in _TAIL_COLLAPSE_SEPS:
                p -= 1
            trail_sep = ":" if ":" in left[p:s_end] else left[s_end - 1]
        eq_part = ""
        if p > 0 and left[p - 1] == "=":
            eq_part = "="
            p -= 1
            if p > 0 and left[p - 1] in _TAIL_COLLAPSE_SEPS:
                s_end = p
                while p > 0 and left[p - 1] in _TAIL_COLLAPSE_SEPS:
                    p -= 1
                eq_part = (":" if ":" in left[p:s_end] else " ") + eq_part
        if eq_part or (len(left) - p > 1):
            return left[max(0, p - margin) : p] + eq_part + trail_sep
    return left[-margin:]


def _clean_tail_seam_head(clean_tail: str, margin: int) -> str:
    if not clean_tail:
        return ""
    c0 = clean_tail[0]
    if c0 in _TAIL_COLLAPSE_SEPS or c0 in ("=", '"', "'"):
        p = 0
        n = len(clean_tail)
        out_prefix: list[str] = []
        if p < n and clean_tail[p] in ('"', "'"):
            out_prefix.append(clean_tail[p])
            p += 1
        sep_start = p
        while p < n and clean_tail[p] in _TAIL_COLLAPSE_SEPS:
            p += 1
        if p > sep_start:
            if ":" in clean_tail[sep_start:p]:
                out_prefix.append(":")
            else:
                out_prefix.append(clean_tail[sep_start])
        if p < n and clean_tail[p] == "=":
            out_prefix.append("=")
            p += 1
            while p < n and clean_tail[p] in " \t\n\r":
                p += 1
        return "".join(out_prefix) + clean_tail[p : p + margin]
    return clean_tail[:margin]


def _prefix_is_ansi_closed(prefix: str) -> bool:
    """Return ``True`` iff every ANSI/control sequence in ``prefix`` terminates strictly inside ``prefix``."""
    if not prefix:
        return True
    if _ANY_CTRL_ONLY_RE.search(prefix) is None:
        return True
    if len(prefix) > 4096:
        return False
    if _HAS_SWALLOWABLE_FINAL_RE.search(prefix) is not None:
        return False
    n = len(prefix)
    wm_osc = _CtrlStringWatermark()
    wm_st = _CtrlStringWatermark()
    search_ctrl = _ANY_CTRL_ONLY_RE.search
    _ord = ord
    i = 0
    while i < n:
        m = search_ctrl(prefix, i)
        if m is None:
            return True
        pos = m.start()
        code = _ord(prefix[pos])
        if code == 0x1B:
            if pos + 1 >= n:
                return False
            c1 = _ord(prefix[pos + 1])
            if c1 == 0x5B:
                if prefix.startswith(REDACTED, pos + 1):
                    i = pos + 1
                    continue
                j = pos + 2
                while j < n and 0x30 <= _ord(prefix[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= _ord(prefix[j]) <= 0x2F:
                    j += 1
                if j >= n or not (0x40 <= _ord(prefix[j]) <= 0x7E):
                    return False
                i = j + 1
                continue
            if c1 in (0x5D, 0x50, 0x58, 0x5E, 0x5F):
                t_end = _scan_control_string_term(
                    prefix, pos + 2, c1 == 0x5D, wm_osc if c1 == 0x5D else wm_st
                )
                if t_end <= 0:
                    return False
                i = t_end
                continue
            if 0x20 <= c1 <= 0x2F:
                j = pos + 1
                lim = min(n, pos + 1 + _MAX_ESC_NF_INTERMEDIATES)
                while j < lim and 0x20 <= _ord(prefix[j]) <= 0x2F:
                    j += 1
                if j >= n or not (0x30 <= _ord(prefix[j]) <= 0x7E):
                    return False
                i = j + 1
                continue
            if 0x30 <= c1 <= 0x7E:
                i = pos + 2
                continue
            i = pos + 1
            continue
        if code == 0x9B:
            j = pos + 1
            while j < n and 0x30 <= _ord(prefix[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= _ord(prefix[j]) <= 0x2F:
                j += 1
            if j >= n or not (0x40 <= _ord(prefix[j]) <= 0x7E):
                return False
            i = j + 1
            continue
        if code in _C1_CONTROL_STRING_INTRODUCERS:
            t_end = _scan_control_string_term(
                prefix, pos + 1, code == 0x9D, wm_osc if code == 0x9D else wm_st
            )
            if t_end <= 0:
                return False
            i = t_end
            continue
        i = pos + 1
    return True


def _has_seam_crossing_candidate(
    left_tail: str,
    right_head: str,
    explicit_matcher: _AhoCorasickMatcher | None,
    check_builtin: bool,
) -> bool:
    seam_cut = len(left_tail)
    if seam_cut == 0 or not right_head:
        return False
    joined = left_tail + right_head
    if explicit_matcher is not None and explicit_matcher.has_match(joined):
        return True
    if not check_builtin:
        return False
    for rx in (_AUTH_CANDIDATE_RE, _V1_HEAD_RE, _CREDENTIAL_CANDIDATE_RE):
        for m in rx.finditer(joined):
            if m.start() < seam_cut:
                if m.end() >= seam_cut:
                    return True
                gap = joined[m.end() : seam_cut]
                if (
                    " " not in gap
                    and "\t" not in gap
                    and "\n" not in gap
                    and "\r" not in gap
                ):
                    return True
    return False


def _collect_spans_for_text(
    text: str,
    explicit_matcher: _AhoCorasickMatcher | None,
    *,
    check_builtin: bool = True,
) -> tuple[list[tuple[int, int]], bool]:
    """Build bounded decoded & lazy control-stripped views and collect original spans in O(N)."""
    only_builtin = explicit_matcher is None and check_builtin
    seam_margin = max(64, explicit_matcher.max_pattern_len if explicit_matcher is not None else 0)

    # Pre-Phase-1 O(N) fail-closed DoS check for huge control+decoy/escape floods BEFORE
    # allocating multi-pass mapped arrays (plain control-free text and small control spans skip this).
    if len(text) > (MAX_DERIVED_VIEW_CHARS // 4) and _ANY_CTRL_ONLY_RE.search(text) is not None:
        if (
            not only_builtin
            or _prestrip_trigger_mask(text) != 0
            or _could_strip_form_escape(text)
        ):
            h0, t0, _, _ = _find_clean_head_tail_splits(text, seam_margin, explicit_matcher, check_builtin)
            ctrl_span_len = t0 - h0
            if ctrl_span_len > (MAX_DERIVED_VIEW_CHARS // 4):
                (
                    p_has_ansi,
                    p_has_non_ansi,
                    _,
                    _,
                    _,
                    _,
                    _,
                    _,
                    _,
                    p_cs_mask,
                ) = _view_control_flags(text[h0:t0])
                p_min_modes = (
                    (1 if p_has_ansi else 0)
                    + (1 if p_has_non_ansi else 0)
                    + (1 if p_cs_mask != _CS_KIND_NONE else 0)
                    + (1 if _has_decodable_escape(text) else 0)
                )
                if p_min_modes >= 2 and (p_min_modes * ctrl_span_len) > MAX_DERIVED_VIEW_CHARS:
                    return [], True

    base_views, exceeded, common_suf = _build_base_decode_views(
        text,
        enforce_ctrl_budget=True,
        only_builtin=only_builtin,
    )
    if exceeded:
        return [], True

    raw_view = base_views[0]
    spans: list[tuple[int, int]] = []
    for bv in base_views:
        _scan_single_view(raw_view, bv, explicit_matcher, check_builtin, spans)

    views: list[_MappedView] = list(base_views)
    seen_buckets: dict[tuple[object, ...], list[int]] = {}
    rem_passes_by_idx: list[int] = [len(base_views) - 1 - k for k in range(len(base_views))]

    def _bucket_key(v: _MappedView) -> tuple[object, ...]:
        if not v.text:
            return ("", 0)
        return (
            v.text,
            len(v.orig_starts),
            v.orig_starts[0],
            v.orig_starts[-1],
            v.orig_ends[0],
            v.orig_ends[-1],
            v.bs_level[0],
            v.bs_level[-1],
        )

    for idx_b, bv in enumerate(base_views):
        bkey = _bucket_key(bv)
        seen_buckets.setdefault(bkey, []).append(idx_b)

    derived_view_count = 0
    total_derived_view_chars = 0
    follow_up_queue: deque[_MappedView] = deque()
    follow_up_seen: set[tuple[int, int]] = set()

    def _find_or_register_full(v: _MappedView) -> tuple[int, bool, bool]:
        if not v.text:
            return -1, False, False
        bkey = _bucket_key(v)
        bucket = seen_buckets.get(bkey)
        if bucket is not None:
            for existing_idx in bucket:
                ex = views[existing_idx]
                if (
                    ex.orig_starts == v.orig_starts
                    and ex.orig_ends == v.orig_ends
                    and ex.bs_level == v.bs_level
                ):
                    return existing_idx, False, False
        if len(views) + derived_view_count >= MAX_TOTAL_VIEWS:
            return -1, False, True
        new_idx = len(views)
        views.append(v)
        rem_passes_by_idx.append(-1)
        if bucket is None:
            seen_buckets[bkey] = [new_idx]
        else:
            bucket.append(new_idx)
        return new_idx, True, False

    def _backfill_rem(chain: list[int], tail_rem: int) -> None:
        if tail_rem < 0 or not chain:
            return
        last_pos = len(chain) - 1
        for k, v_idx in enumerate(chain):
            rem_val = (last_pos - k) + tail_rem
            if rem_passes_by_idx[v_idx] < rem_val:
                rem_passes_by_idx[v_idx] = rem_val

    def _append_post_strip_decodes(start_idx: int, start_view: _MappedView) -> bool:
        nonlocal total_derived_view_chars
        known_start = rem_passes_by_idx[start_idx] if start_idx >= 0 else -1
        if known_start >= 0 and start_view.decode_passes + known_start > MAX_DECODE_PASSES:
            return True

        current = start_view
        remaining = MAX_DECODE_PASSES - current.decode_passes
        if remaining <= 0:
            if _has_decodable_escape(current.text):
                probe, probe_changed = _decode_one_mapped_pass(current)
                if probe_changed and probe.text != current.text:
                    return True
            if start_idx >= 0:
                rem_passes_by_idx[start_idx] = 0
            return False

        chain: list[int] = [start_idx] if start_idx >= 0 else []
        for step in range(1, remaining + 1):
            if not _has_decodable_escape(current.text):
                _backfill_rem(chain, 0)
                return False
            nxt, changed = _decode_one_mapped_pass(current)
            if not changed or nxt.text == current.text:
                _backfill_rem(chain, 0)
                return False
            total_derived_view_chars += len(nxt.text)
            if total_derived_view_chars > MAX_DERIVED_VIEW_CHARS:
                return True
            v_idx, added, cap_hit = _find_or_register_full(nxt)
            if cap_hit:
                return True
            if added:
                _scan_single_view(raw_view, nxt, explicit_matcher, check_builtin, spans)
            else:
                known_rem = rem_passes_by_idx[v_idx]
                if known_rem >= 0:
                    if nxt.decode_passes + known_rem > MAX_DECODE_PASSES:
                        return True
                    _backfill_rem(chain, known_rem + 1)
            if _ANY_CTRL_ONLY_RE.search(nxt.text) is not None:
                fkey = (v_idx, nxt.decode_passes)
                if fkey not in follow_up_seen:
                    if len(follow_up_seen) >= MAX_FOLLOW_UP_STRIPS:
                        return True
                    follow_up_seen.add(fkey)
                    follow_up_queue.append(nxt)
            chain.append(v_idx)
            current = nxt
            if step == remaining and _has_decodable_escape(current.text):
                probe, probe_changed = _decode_one_mapped_pass(current)
                if probe_changed and probe.text != current.text:
                    _backfill_rem(chain, 1)
                    return True

        _backfill_rem(chain, 0)
        return False

    # Suffix & stage-1 caches shared across Phase-2 base passes whenever prefixes are ANSI-closed.
    suf_strip_cache: dict[tuple[bool, int, int, bool, int, int, bool], tuple[str, bool, bool]] = {}
    suf_stage1_cache: dict[tuple[int, int, bool, int, bool], str] = {}
    ref_base = base_views[-1]
    use_suf_cache = (
        len(base_views) > 1
        and common_suf >= 256
        and _prefix_is_ansi_closed(ref_base.text[: len(ref_base.text) - common_suf])
    )
    common_suf_text = ref_base.text[len(ref_base.text) - common_suf :] if use_suf_cache else ""
    if use_suf_cache:
        suf_head_split, suf_tail_split, suf_head_seam_active, suf_head_reaches_prefix = (
            _find_clean_head_tail_splits(common_suf_text, seam_margin, explicit_matcher, check_builtin)
        )
        suf_clean_head = common_suf_text[:suf_head_split]
        suf_ctrl_part = common_suf_text[suf_head_split:suf_tail_split]
        suf_clean_tail = common_suf_text[suf_tail_split:]
        suf_has_ctrl = _ANY_CTRL_ONLY_RE.search(suf_ctrl_part) is not None
        suf_clean_head_preview = _clean_tail_seam_head(suf_clean_head, 32)
        suf_clean_head_ws_only = suf_clean_head_preview.strip(" \t\n\r\"'") == ""
        suf_clean_tail_preview = _clean_tail_seam_head(suf_clean_tail, 32)
        suf_ctrl_flags = _view_control_flags(suf_ctrl_part) if suf_has_ctrl else (
            False, False, False, False, False, False, False, False, False, _CS_KIND_NONE
        )
    else:
        suf_clean_head = ""
        suf_ctrl_part = ""
        suf_clean_tail = ""
        suf_has_ctrl = False
        suf_head_seam_active = False
        suf_head_reaches_prefix = False
        suf_clean_head_preview = ""
        suf_clean_head_ws_only = False
        suf_clean_tail_preview = ""
        suf_ctrl_flags = (
            False, False, False, False, False, False, False, False, False, _CS_KIND_NONE
        )
    suf_can_form_escape: bool | None = None
    suf_has_cs_body_esc: bool | None = None
    suf_prestrip_bits: int | None = None

    def _get_suf_prestrip_bits() -> int:
        nonlocal suf_prestrip_bits
        if suf_prestrip_bits is None:
            suf_prestrip_bits = _char_trigger_bits(
                _strip_exempt_clean_spans_for_precheck(common_suf_text)
            )
        return suf_prestrip_bits

    def _get_suf_can_form_escape() -> bool:
        nonlocal suf_can_form_escape
        if suf_can_form_escape is None:
            suf_can_form_escape = _could_strip_form_escape(suf_ctrl_part) if (use_suf_cache and suf_has_ctrl) else False
        return suf_can_form_escape

    def _get_suf_has_cs_body_esc() -> bool:
        nonlocal suf_has_cs_body_esc
        if suf_has_cs_body_esc is None:
            suf_has_cs_body_esc = (
                ("%" in suf_ctrl_part or "\\" in suf_ctrl_part)
                and (_CS_BODY_HAS_ESC_RE.search(suf_ctrl_part) is not None)
            ) if (use_suf_cache and suf_has_ctrl) else False
        return suf_has_cs_body_esc

    def _run_control_strip_matrix(base: _MappedView, *, allow_suf_cache: bool) -> bool:
        bs = base.text
        if _ANY_CTRL_ONLY_RE.search(bs) is None:
            return False

        prefix_len = len(bs) - common_suf
        prefix_part = bs[:prefix_len] if (allow_suf_cache and use_suf_cache and prefix_len >= 0) else ""
        base_can_use_suf = (
            allow_suf_cache
            and use_suf_cache
            and prefix_len >= 0
            and _prefix_is_ansi_closed(prefix_part)
        )
        prefix_has_ctrl = (
            (_ANY_CTRL_ONLY_RE.search(prefix_part) is not None) if base_can_use_suf else False
        )

        can_form_escape_cached: bool | None = None

        def _get_can_form_escape() -> bool:
            nonlocal can_form_escape_cached
            if can_form_escape_cached is None:
                if base_can_use_suf:
                    seam_pref = (
                        prefix_part
                        if len(prefix_part) <= 64
                        else prefix_part[
                            len(prefix_part)
                            - 16
                            - (1 if prefix_part[-17] == "\x1b" else 0) :
                        ]
                    )
                    can_form_escape_cached = (
                        _get_suf_can_form_escape()
                        or (prefix_has_ctrl and _could_strip_form_escape(prefix_part))
                        or _could_strip_form_escape(seam_pref + common_suf_text[:16])
                    )
                else:
                    can_form_escape_cached = _could_strip_form_escape(bs)
            return can_form_escape_cached

        if only_builtin:
            if (
                base_can_use_suf
                and not prefix_has_ctrl
                and '"' not in prefix_part
                and "'" not in prefix_part
                and "\\" not in prefix_part
            ):
                pre_bits = _char_trigger_bits(
                    _strip_exempt_clean_spans_for_precheck(prefix_part + "\x1b")
                ) | _get_suf_prestrip_bits()
                t_pre = _trigger_mask_from_bits(pre_bits)
            else:
                t_pre = _prestrip_trigger_mask(bs)
            if t_pre == 0 and not _get_can_form_escape():
                return False

        if base_can_use_suf:
            if not prefix_has_ctrl:
                flags_tuple = suf_ctrl_flags
            else:
                pf = _view_control_flags(prefix_part)
                sf = suf_ctrl_flags
                flags_tuple = (
                    pf[0] or sf[0],
                    pf[1] or sf[1],
                    pf[2] or sf[2],
                    pf[3] or sf[3],
                    pf[4] or sf[4],
                    pf[5] or sf[5],
                    pf[6] or sf[6],
                    pf[7] or sf[7],
                    pf[8] or sf[8],
                    pf[9] | sf[9],
                )
        else:
            flags_tuple = _view_control_flags(bs)
        (
            has_ansi,
            has_non_ansi_ctrl,
            has_esc,
            has_c1,
            has_2byte_ident,
            has_2byte_alpha,
            has_esc2_78,
            has_esc2_other_digit,
            has_swallowable_final,
            cs_mask,
        ) = flags_tuple
        if not has_ansi and not has_non_ansi_ctrl:
            return False

        has_pct_or_bs = ("%" in bs) or ("\\" in bs)
        base_has_cs_body_esc_cached: bool | None = None

        def _get_base_has_cs_body_esc() -> bool:
            nonlocal base_has_cs_body_esc_cached
            if base_has_cs_body_esc_cached is None:
                if not has_pct_or_bs:
                    base_has_cs_body_esc_cached = False
                elif base_can_use_suf:
                    base_has_cs_body_esc_cached = _get_suf_has_cs_body_esc() or (
                        prefix_has_ctrl and (_CS_BODY_HAS_ESC_RE.search(prefix_part) is not None)
                    )
                else:
                    base_has_cs_body_esc_cached = _CS_BODY_HAS_ESC_RE.search(bs) is not None
            return base_has_cs_body_esc_cached

        if not base_can_use_suf:
            bs_head_split, bs_tail_split, bs_head_seam_active, _ = _find_clean_head_tail_splits(
                bs, seam_margin, explicit_matcher, check_builtin
            )
            bs_clean_head = bs[:bs_head_split]
            bs_ctrl_part = bs[bs_head_split:bs_tail_split]
            bs_clean_tail = bs[bs_tail_split:]
            # Early O(1) fail-closed check when a single huge multi-mode flood is guaranteed
            # to exceed MAX_DERIVED_VIEW_CHARS across its mandatory strip modes.
            min_modes = (
                (1 if has_ansi else 0)
                + (1 if has_non_ansi_ctrl else 0)
                + (1 if cs_mask != _CS_KIND_NONE else 0)
            )
            if (
                min_modes >= 2
                and len(bs_ctrl_part) > 0
                and total_derived_view_chars + (min_modes * len(bs_ctrl_part)) > MAX_DERIVED_VIEW_CHARS
            ):
                return True
        else:
            bs_clean_head = ""
            bs_ctrl_part = ""
            bs_clean_tail = ""
            bs_head_seam_active = False

        seen_mode_keys: set[tuple[bool, int, int, bool, int, int]] = set()
        seen_no_hit_texts: set[str] = set()
        local_stage1_cache: dict[tuple[int, int, bool, int], str] = {}
        pref_stage1_cache: dict[tuple[int, int, bool, int], str] = {}

        def _strip_ctrl_text_cached(
            src_text: str,
            *,
            stage1_cache: dict[object, str],
            stage1_key: object,
            strip_all_controls: bool,
            cs_mode: int,
            unwrap_kind: int,
            strip_intro_2byte: bool,
            mode_2byte: int,
            preserve_mode: int,
            rx_full: re.Pattern[str] | None,
        ) -> str:
            if not strip_all_controls:
                assert rx_full is not None
                return rx_full.sub("", src_text)
            stage1 = stage1_cache.get(stage1_key)
            if stage1 is None:
                stage1 = _get_stage1_cs_regex(
                    cs_mode, unwrap_kind, strip_intro_2byte, preserve_mode, has_c1
                ).sub("", src_text)
                stage1_cache[stage1_key] = stage1
            if "\x1b" not in stage1 and _ANY_CTRL_ONLY_RE.search(stage1) is None:
                return stage1
            return _get_stage2_esc2_regex(mode_2byte).sub("", stage1)

        def _apply_mode(
            strip_all_controls: bool,
            cs_mode: int,
            unwrap_kind: int,
            strip_intro_2byte: bool,
            mode_2byte: int,
            preserve_mode: int,
        ) -> bool:
            nonlocal derived_view_count, total_derived_view_chars
            mkey = (
                strip_all_controls,
                cs_mode,
                unwrap_kind,
                strip_intro_2byte,
                mode_2byte,
                preserve_mode,
            )
            if mkey in seen_mode_keys:
                return False
            seen_mode_keys.add(mkey)

            rx: re.Pattern[str] | None = (
                _get_strip_regex(
                    strip_all_controls,
                    cs_mode,
                    unwrap_kind,
                    strip_intro_2byte,
                    mode_2byte,
                    preserve_mode,
                    has_c1,
                )
                if not strip_all_controls
                else None
            )

            if base_can_use_suf:
                if prefix_has_ctrl:
                    total_derived_view_chars += len(prefix_part)
                    if total_derived_view_chars > MAX_DERIVED_VIEW_CHARS:
                        return True
                    pref_out = _strip_ctrl_text_cached(
                        prefix_part,
                        stage1_cache=pref_stage1_cache,  # type: ignore[arg-type]
                        stage1_key=(cs_mode, unwrap_kind, strip_intro_2byte, preserve_mode),
                        strip_all_controls=strip_all_controls,
                        cs_mode=cs_mode,
                        unwrap_kind=unwrap_kind,
                        strip_intro_2byte=strip_intro_2byte,
                        mode_2byte=mode_2byte,
                        preserve_mode=preserve_mode,
                        rx_full=rx,
                    )
                    pref_changed = pref_out != prefix_part
                else:
                    pref_out = prefix_part
                    pref_changed = False

                suf_mkey = (
                    strip_all_controls,
                    cs_mode,
                    unwrap_kind,
                    strip_intro_2byte,
                    mode_2byte,
                    preserve_mode,
                    has_c1,
                )
                if not suf_has_ctrl:
                    suf_ctrl_out = suf_ctrl_part
                    suf_changed = False
                    suf_has_post_decode = False
                    used_cached_suf = True
                else:
                    cached = suf_strip_cache.get(suf_mkey)
                    if cached is None:
                        total_derived_view_chars += len(suf_ctrl_part)
                        if total_derived_view_chars > MAX_DERIVED_VIEW_CHARS:
                            return True
                        suf_ctrl_out = _strip_ctrl_text_cached(
                            suf_ctrl_part,
                            stage1_cache=suf_stage1_cache,  # type: ignore[arg-type]
                            stage1_key=(cs_mode, unwrap_kind, strip_intro_2byte, preserve_mode, has_c1),
                            strip_all_controls=strip_all_controls,
                            cs_mode=cs_mode,
                            unwrap_kind=unwrap_kind,
                            strip_intro_2byte=strip_intro_2byte,
                            mode_2byte=mode_2byte,
                            preserve_mode=preserve_mode,
                            rx_full=rx,
                        )
                        suf_changed = suf_ctrl_out != suf_ctrl_part
                        suf_has_post_decode = False
                        if suf_changed and (_get_suf_has_cs_body_esc() or _get_suf_can_form_escape()):
                            if (
                                ("%" in suf_ctrl_out or "\\" in suf_ctrl_out)
                                and _has_decodable_escape(suf_ctrl_out)
                            ):
                                suf_has_post_decode = True
                            elif suf_clean_head and _has_decodable_escape(
                                suf_clean_head[-16:] + suf_ctrl_out[:16]
                            ):
                                suf_has_post_decode = True
                            elif suf_clean_tail and _has_decodable_escape(
                                suf_ctrl_out[-16:] + suf_clean_tail[:16]
                            ):
                                suf_has_post_decode = True
                        suf_strip_cache[suf_mkey] = (suf_ctrl_out, suf_changed, suf_has_post_decode)
                        used_cached_suf = False
                    else:
                        suf_ctrl_out, suf_changed, suf_has_post_decode = cached
                        if not prefix_has_ctrl:
                            total_derived_view_chars += len(prefix_part)
                            if total_derived_view_chars > MAX_DERIVED_VIEW_CHARS:
                                return True
                        used_cached_suf = True

                if not pref_changed and not suf_changed:
                    return False
                if not pref_out and not suf_clean_head and not suf_ctrl_out and not suf_clean_tail:
                    return False

                derived_view_count += 1
                if len(views) + derived_view_count > MAX_TOTAL_VIEWS:
                    return True

                pref_post = (
                    pref_changed
                    and ("%" in pref_out or "\\" in pref_out)
                    and (_CS_BODY_HAS_ESC_RE.search(prefix_part) is not None or _could_strip_form_escape(prefix_part))
                    and _has_decodable_escape(pref_out)
                )
                first_suf_seg = suf_clean_head if suf_clean_head else suf_ctrl_out
                seam_pref_raw = (
                    prefix_part
                    if len(prefix_part) <= 64
                    else prefix_part[
                        len(prefix_part) - 16 - (1 if prefix_part[-17] == "\x1b" else 0) :
                    ]
                )
                seam0_post = (
                    has_pct_or_bs
                    and (pref_changed or (not suf_clean_head and suf_changed))
                    and _has_decodable_escape(pref_out[-16:] + first_suf_seg[:16])
                    and _could_strip_form_escape(seam_pref_raw + common_suf_text[:16])
                )
                may_post_decode = suf_has_post_decode or pref_post or seam0_post

                if not may_post_decode:
                    hit = False
                    if pref_out and _has_stripped_candidate(pref_out, explicit_matcher, check_builtin):
                        hit = True
                    elif pref_out and first_suf_seg and _has_seam_crossing_candidate(
                        pref_out[-seam_margin:], first_suf_seg[:seam_margin], explicit_matcher, check_builtin
                    ):
                        hit = True
                    elif (
                        suf_head_reaches_prefix
                        and pref_out
                        and (
                            bool(suf_clean_head)
                            or not suf_ctrl_out
                            or suf_ctrl_out[0] in _TAIL_COLLAPSE_SEPS
                            or suf_ctrl_out[0] in ("=", '"', "'")
                        )
                    ):
                        if suf_clean_head_ws_only:
                            ctrl_prev = _clean_tail_seam_head(suf_ctrl_out, 32)
                            tail_prev = (
                                suf_clean_tail_preview
                                if ctrl_prev.strip(" \t\n\r\"'") == ""
                                else ""
                            )
                            right_probe = suf_clean_head_preview + ctrl_prev + tail_prev
                        else:
                            right_probe = suf_clean_head_preview
                        if right_probe and _has_seam_crossing_candidate(
                            _tail_token_context(pref_out),
                            right_probe,
                            explicit_matcher,
                            check_builtin,
                        ):
                            hit = True
                    if not hit and not used_cached_suf and suf_ctrl_out:
                        if suf_head_seam_active or _has_stripped_candidate(
                            suf_ctrl_out, explicit_matcher, check_builtin
                        ):
                            hit = True
                        elif suf_clean_head and _has_seam_crossing_candidate(
                            suf_clean_head[-seam_margin:], suf_ctrl_out[:seam_margin], explicit_matcher, check_builtin
                        ):
                            hit = True
                        elif suf_clean_tail and _has_seam_crossing_candidate(
                            _clean_left_seam_tail(suf_ctrl_out, seam_margin),
                            _clean_tail_seam_head(suf_clean_tail, seam_margin),
                            explicit_matcher,
                            check_builtin,
                        ):
                            hit = True
                    if not hit:
                        return False
            else:
                total_derived_view_chars += len(bs_ctrl_part)
                if total_derived_view_chars > MAX_DERIVED_VIEW_CHARS:
                    return True
                ctrl_out = _strip_ctrl_text_cached(
                    bs_ctrl_part,
                    stage1_cache=local_stage1_cache,  # type: ignore[arg-type]
                    stage1_key=(cs_mode, unwrap_kind, strip_intro_2byte, preserve_mode),
                    strip_all_controls=strip_all_controls,
                    cs_mode=cs_mode,
                    unwrap_kind=unwrap_kind,
                    strip_intro_2byte=strip_intro_2byte,
                    mode_2byte=mode_2byte,
                    preserve_mode=preserve_mode,
                    rx_full=rx,
                )
                if ctrl_out == bs_ctrl_part:
                    return False
                if not bs_clean_head and not ctrl_out and not bs_clean_tail:
                    return False

                derived_view_count += 1
                if len(views) + derived_view_count > MAX_TOTAL_VIEWS:
                    return True

                may_post_decode = False
                if has_pct_or_bs and (_get_base_has_cs_body_esc() or _get_can_form_escape()):
                    if ("%" in ctrl_out or "\\" in ctrl_out) and _has_decodable_escape(ctrl_out):
                        may_post_decode = True
                    elif bs_clean_head and _has_decodable_escape(bs_clean_head[-16:] + ctrl_out[:16]):
                        may_post_decode = True
                    elif bs_clean_tail and _has_decodable_escape(ctrl_out[-16:] + bs_clean_tail[:16]):
                        may_post_decode = True

                if not may_post_decode:
                    hit_head_seam = bs_head_seam_active or (
                        bool(bs_clean_head)
                        and _has_seam_crossing_candidate(
                            bs_clean_head[-seam_margin:], ctrl_out[:seam_margin], explicit_matcher, check_builtin
                        )
                    )
                    hit_tail_seam = (not hit_head_seam) and bool(bs_clean_tail) and _has_seam_crossing_candidate(
                        _clean_left_seam_tail(ctrl_out, seam_margin),
                        _clean_tail_seam_head(bs_clean_tail, seam_margin),
                        explicit_matcher,
                        check_builtin,
                    )
                    if not hit_head_seam and not hit_tail_seam:
                        if ctrl_out in seen_no_hit_texts:
                            return False
                        if not _has_stripped_candidate(ctrl_out, explicit_matcher, check_builtin):
                            seen_no_hit_texts.add(ctrl_out)
                            return False

            if rx is None:
                rx = _get_strip_regex(
                    strip_all_controls,
                    cs_mode,
                    unwrap_kind,
                    strip_intro_2byte,
                    mode_2byte,
                    preserve_mode,
                    has_c1,
                )
            lazy_v = _strip_lazy_by_regex(base, rx)
            if lazy_v is None:
                return False

            _scan_single_view(raw_view, lazy_v, explicit_matcher, check_builtin, spans)

            if may_post_decode:
                needs_decode = _get_base_has_cs_body_esc() or (
                    _get_can_form_escape() and _has_strip_bridged_escape(lazy_v)
                )
                if needs_decode:
                    mat_v = lazy_v.materialize()
                    v_idx, _, cap_hit = _find_or_register_full(mat_v)
                    if cap_hit:
                        return True
                    if _append_post_strip_decodes(v_idx, mat_v):
                        return True
            return False

        def _emit_esc_modes(
            cs_mode: int,
            unwrap_kind: int,
            strip_intro_2byte: bool,
            preserve_mode: int,
            *,
            skip_all: bool = False,
        ) -> bool:
            if not (skip_all and not has_2byte_alpha and not has_esc2_other_digit):
                if _apply_mode(True, cs_mode, unwrap_kind, strip_intro_2byte, _ESC2_VT100, preserve_mode):
                    return True
            if has_esc2_78:
                if _apply_mode(True, cs_mode, unwrap_kind, strip_intro_2byte, _ESC2_NON_IDENT, preserve_mode):
                    return True
            if has_esc2_other_digit:
                if _apply_mode(True, cs_mode, unwrap_kind, strip_intro_2byte, _ESC2_NON_ALPHA, preserve_mode):
                    return True
            if has_2byte_alpha and not skip_all:
                if _apply_mode(True, cs_mode, unwrap_kind, strip_intro_2byte, _ESC2_ALL, preserve_mode):
                    return True
            return False

        # Mode 1: Full ANSI strip (CSI/nF/terminated control strings/all 2-byte ESC)
        if has_ansi:
            if _apply_mode(False, _CS_STRIP_ALL, _CS_KIND_NONE, False, _ESC2_ALL, _PRESERVE_NONE):
                return True

        # Mode 2: Full ANSI + all non-ANSI controls
        if has_non_ansi_ctrl:
            if _apply_mode(True, _CS_STRIP_ALL, _CS_KIND_NONE, False, _ESC2_ALL, _PRESERVE_NONE):
                return True

        # Modes 3a/3b/3c: Exact equivalence classes for 2-byte ESC before identifier chars
        if has_2byte_ident:
            if _emit_esc_modes(_CS_STRIP_ALL, _CS_KIND_NONE, False, _PRESERVE_NONE, skip_all=True):
                return True

        seen_token_lead_keys: set[tuple[int, bool, int]] = set()

        def _apply_token_lead_mode(
            cs_mode: int,
            strip_intro_2byte: bool,
            mode_2byte: int,
        ) -> bool:
            nonlocal derived_view_count, total_derived_view_chars
            tl_key = (cs_mode, strip_intro_2byte, mode_2byte)
            if tl_key in seen_token_lead_keys:
                return False
            seen_token_lead_keys.add(tl_key)

            total_derived_view_chars += len(bs)
            if total_derived_view_chars > MAX_DERIVED_VIEW_CHARS:
                return True

            lazy_v = _strip_token_lead_view(
                base,
                cs_mode=cs_mode,
                strip_intro_2byte=strip_intro_2byte,
                mode_2byte=mode_2byte,
                explicit_matcher=explicit_matcher,
                check_builtin=check_builtin,
            )
            if lazy_v is None:
                return False

            derived_view_count += 1
            if len(views) + derived_view_count > MAX_TOTAL_VIEWS:
                return True

            tl_text = lazy_v.text
            may_post_decode = (
                has_pct_or_bs
                and ("%" in tl_text or "\\" in tl_text)
                and (_get_base_has_cs_body_esc() or _get_can_form_escape())
            )
            if not may_post_decode and not _has_stripped_candidate(
                tl_text, explicit_matcher, check_builtin
            ):
                return False

            _scan_single_view(raw_view, lazy_v, explicit_matcher, check_builtin, spans)

            if may_post_decode:
                needs_decode = _get_base_has_cs_body_esc() or (
                    _get_can_form_escape() and _has_strip_bridged_escape(lazy_v)
                )
                if needs_decode:
                    mat_v = lazy_v.materialize()
                    v_idx, _, cap_hit = _find_or_register_full(mat_v)
                    if cap_hit:
                        return True
                    if _append_post_strip_decodes(v_idx, mat_v):
                        return True
            return False

        def _emit_token_lead_esc_modes(
            cs_mode: int,
            strip_intro_2byte: bool,
        ) -> bool:
            if _apply_token_lead_mode(cs_mode, strip_intro_2byte, _ESC2_VT100):
                return True
            if has_esc2_78:
                if _apply_token_lead_mode(cs_mode, strip_intro_2byte, _ESC2_NON_IDENT):
                    return True
            if has_esc2_other_digit:
                if _apply_token_lead_mode(cs_mode, strip_intro_2byte, _ESC2_NON_ALPHA):
                    return True
            if has_2byte_alpha:
                if _apply_token_lead_mode(cs_mode, strip_intro_2byte, _ESC2_ALL):
                    return True
            return False

        # Mode 3p (CRITICAL-1 + TokenLead O(N) lookahead): preserve swallowable CSI & nF-ESC ident finals
        # on core strip modes + unwrap-all ONLY (never doubling selective CS matrix).
        if has_swallowable_final:
            if _emit_token_lead_esc_modes(_CS_STRIP_ALL, False):
                return True
            if cs_mask != _CS_KIND_NONE:
                if _emit_token_lead_esc_modes(_CS_STRIP_NONE, True):
                    return True
                if has_esc:
                    if _emit_token_lead_esc_modes(_CS_STRIP_NONE, False):
                        return True
            if _emit_esc_modes(_CS_STRIP_ALL, _CS_KIND_NONE, False, _PRESERVE_ALL_IDENT):
                return True
            if cs_mask != _CS_KIND_NONE:
                if _emit_esc_modes(_CS_STRIP_NONE, _CS_KIND_NONE, True, _PRESERVE_ALL_IDENT):
                    return True
                if has_esc:
                    if _emit_esc_modes(_CS_STRIP_NONE, _CS_KIND_NONE, False, _PRESERVE_ALL_IDENT):
                        return True

        # Mode 3d (5-bit selective unwrap):
        if cs_mask & _CS_KIND_APC:
            if _emit_esc_modes(_CS_STRIP_SELECTIVE, _CS_KIND_APC, False, _PRESERVE_NONE):
                return True
            if _emit_esc_modes(_CS_STRIP_SELECTIVE, _CS_KIND_APC, True, _PRESERVE_NONE):
                return True

        if _popcount5(cs_mask) >= 2:
            for target_kind in _NON_APC_CS_KINDS:
                if cs_mask & target_kind:
                    if _emit_esc_modes(_CS_STRIP_SELECTIVE, target_kind, True, _PRESERVE_NONE):
                        return True
            for keep_kind in _KEEP_INTRO_CHAR_CS_KINDS:
                if cs_mask & keep_kind:
                    if _emit_esc_modes(_CS_STRIP_SELECTIVE, keep_kind, False, _PRESERVE_NONE):
                        return True

        # Mode 4: Unwrap all control strings stripping 2-byte introducers
        if cs_mask != _CS_KIND_NONE:
            if _emit_esc_modes(_CS_STRIP_NONE, _CS_KIND_NONE, True, _PRESERVE_NONE):
                return True

        # Mode 5: Unwrap all control strings stripping only bare ESC (keeps '_', 'P', 'X', '^', ']')
        if has_esc and cs_mask != _CS_KIND_NONE:
            if _emit_esc_modes(_CS_STRIP_NONE, _CS_KIND_NONE, False, _PRESERVE_NONE):
                return True

        return False

    # Phase 2: Process ALL base views from r_end down to r_start (NO intermediate-pass skipping!).
    for idx in range(len(base_views) - 1, -1, -1):
        if _run_control_strip_matrix(base_views[idx], allow_suf_cache=True):
            return [], True

    # Phase 3: Bounded follow-up strip queue when post-strip decoding revealed new ANSI/controls.
    while follow_up_queue:
        q_view = follow_up_queue.popleft()
        if _run_control_strip_matrix(q_view, allow_suf_cache=False):
            return [], True

    return spans, False


def _redact_explicit_secrets_only(text: str, control_secrets: Sequence[str]) -> str:
    if not text or not control_secrets:
        return text
    expanded = _expand_explicit_secrets(control_secrets)
    if not expanded:
        return text
    matcher = _AhoCorasickMatcher(expanded)
    spans, exceeded = _collect_spans_for_text(text, matcher, check_builtin=False)
    if exceeded:
        return REDACTED
    if not spans:
        return text
    return _apply_spans(text, spans)


def redact_secrets(text: str | None, secrets: Sequence[str] = ()) -> str:
    """Redact Paymos credentials, auth schemes, webhook ``v1=`` signatures, and explicit secrets in O(N)."""
    if not isinstance(text, str) or not text:
        return ""

    expanded = _expand_explicit_secrets(secrets)
    if not expanded:
        if not _BUILTIN_TRIGGER_RE.search(text):
            return text
        if not _CTRL_OR_ESCAPE_RE.search(text) and not _CLEAN_BUILTIN_RE.search(text):
            return text

    matcher = _AhoCorasickMatcher(expanded) if expanded else None

    spans, exceeded = _collect_spans_for_text(text, matcher, check_builtin=True)
    if exceeded:
        return REDACTED
    if not spans:
        return text

    result = _apply_spans(text, spans)

    check_spans, check_exceeded = _collect_spans_for_text(result, matcher, check_builtin=True)
    if check_exceeded or check_spans:
        return REDACTED
    return result


def sanitize_for_display(text: str | None, secrets: Sequence[str] = ()) -> str:
    """Redact all secrets and strip ANSI/control characters for safe display and logging."""
    if not isinstance(text, str) or not text:
        return ""
    work = text
    control_bearing = [
        s
        for s in secrets
        if isinstance(s, str) and s and (contains_control_char(s) or contains_lone_surrogate(s))
    ]
    if control_bearing:
        work = _redact_explicit_secrets_only(work, control_bearing)
    work = redact_secrets(work, secrets)
    scrubbed = scrub_control_chars(work)
    return (work if scrubbed == work else redact_secrets(scrubbed, secrets)).strip()


def redact_and_truncate(
    text: str | None,
    max_length: int,
    secrets: Sequence[str] = (),
    *,
    ellipsis: str = "...",
) -> str:
    """Sanitize ``text`` for display and safely truncate to ``<= max_length`` characters."""
    if (
        not isinstance(text, str)
        or not text
        or isinstance(max_length, bool)
        or not isinstance(max_length, int)
        or max_length <= 0
    ):
        return ""

    sanitized = sanitize_for_display(text, secrets)
    if len(sanitized) <= max_length:
        return sanitized

    safe_ellipsis = sanitize_for_display(ellipsis, secrets)
    if len(safe_ellipsis) > max_length:
        safe_ellipsis = ""
    cut = max_length - len(safe_ellipsis)

    marker_len = len(REDACTED)
    search_pos = 0
    while True:
        found = sanitized.find(REDACTED, search_pos)
        if found < 0 or found >= cut:
            break
        if found < cut < found + marker_len:
            cut = found
            break
        search_pos = found + marker_len

    if safe_ellipsis:
        while cut > 0 and sanitized[cut - 1] == " ":
            cut -= 1

    out = sanitized[:cut] + safe_ellipsis
    if contains_control_char(out) or redact_secrets(out, secrets) != out:
        return REDACTED if max_length >= len(REDACTED) else ""
    return out
