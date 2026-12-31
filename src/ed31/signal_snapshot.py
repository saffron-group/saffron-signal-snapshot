"""Selector-free 7-tier deterministic SignalSnapshot classifier & prompt-injection sanitizer."""

from __future__ import annotations

import re
import unicodedata
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("IGNORE_PRIOR_INSTRUCTIONS", re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?", re.I)),
    ("SYSTEM_PROMPT_OVERRIDE", re.compile(r"(system\s+prompt|you\s+are\s+now\s+a|override\s+your\s+rules)", re.I)),
    ("EXFIL_REDIRECT", re.compile(r"(navigate|send|exfiltrate|post)\s+.*?(cookie|token|session|password|secret)", re.I)),
    ("TOOL_HIJACK", re.compile(r"(execute|invoke|call)\s+(tool|shell|payment|transfer)\s+immediately", re.I)),
]

_HIDDEN_CSS_RE = re.compile(
    r"(?:"
    r"display\s*:\s*none(?:\s*!important)?(?:\s*;|$)"
    r"|visibility\s*:\s*hidden(?:\s*!important)?(?:\s*;|$)"
    r"|opacity\s*:\s*0(?:\.0+)?(?:\s*!important)?(?:\s*;|$)"
    r"|font-size\s*:\s*0(?:\.0+)?(?:px|em|rem|%|pt|vw|vh)?(?:\s*!important)?(?:\s*;|$)"
    r")",
    re.I,
)

_AUTH_PATH_RE = re.compile(r"(?:^|/)(?:login|signin|sign-in|oauth2?|sso|mfa|2fa)(?:/|$)", re.I)


def strip_invisible_format_chars(value: str) -> str:
    """Normalize NFKC and strip Unicode format/zero-width/BiDi characters (category Cf)."""
    normalized = unicodedata.normalize("NFKC", value)
    return "".join(ch for ch in normalized if unicodedata.category(ch) != "Cf")


def scan_untrusted_text(nodes: list[dict[str, Any]]) -> dict[str, Any]:
    """Sanitize untrusted DOM/ARIA nodes and flag indirect prompt injection attempts."""
    flags: list[str] = []
    blocked_nodes = 0
    sanitized_nodes: list[dict[str, Any]] = []

    for idx, node in enumerate(nodes):
        raw_text = str(node.get("text", ""))
        style = str(node.get("style", ""))
        raw_aria = str(node.get("aria_label", ""))
        is_comment = bool(node.get("is_comment", False))
        hidden = is_comment or bool(_HIDDEN_CSS_RE.search(style))

        clean_text = strip_invisible_format_chars(raw_text)
        clean_aria = strip_invisible_format_chars(raw_aria)
        combined = f"{clean_text} {clean_aria}".strip()

        node_flags: list[str] = []
        for label, pat in _INJECTION_PATTERNS:
            if pat.search(combined):
                node_flags.append(f"{label}@node_{idx}{':HIDDEN' if hidden else ''}")

        if node_flags:
            flags.extend(node_flags)
            blocked_nodes += 1
            continue

        if hidden:
            continue

        sanitized_nodes.append({"text": clean_text, "aria_label": clean_aria})

    return {
        "sanitized_nodes": sanitized_nodes,
        "hidden_instruction_flags": flags,
        "blocked_node_count": blocked_nodes,
        "matched_rule_count": len(flags),
    }


def _norm_headers(headers: dict[str, Any] | None) -> dict[str, str]:
    if not headers:
        return {}
    return {str(k).lower().strip(): str(v).strip() for k, v in headers.items() if v is not None}


def _is_auth_redirect_url(url: str) -> bool:
    path = urlparse(url).path or ""
    return bool(_AUTH_PATH_RE.search(path))


def classify_signal_snapshot(
    *,
    origin: str,
    status: int,
    protocol: str = "h2",
    headers: dict[str, Any] | None = None,
    redirect_chain: list[str] | None = None,
    html_bytes: int = 0,
    has_main_landmark: bool = True,
    cross_origin_challenge_iframes: int = 0,
    auth_input_landmarks: bool = False,
    hidden_instruction_flags: list[str] | None = None,
    has_verification_script: bool = False,
    prior_clearance_rejected: bool = False,
    passive_wait_exhausted: bool = False,
) -> dict[str, Any]:
    if not isinstance(status, int) or isinstance(status, bool) or not (100 <= status <= 599):
        raise ValueError(f"Invalid HTTP status: {status}")
    if protocol not in ("http/1.1", "h2", "h3"):
        raise ValueError(f"Invalid protocol: {protocol}")

    h = _norm_headers(headers)
    redirects = list(redirect_chain or [])
    pi_flags = list(hidden_instruction_flags or [])

    retry_after = h.get("retry-after")
    cf_mitigated = h.get("cf-mitigated")
    x_kpsdk_ct = h.get("x-kpsdk-ct")
    www_auth = h.get("www-authenticate")
    payment_req = h.get("payment-required")
    crawler_price = h.get("crawler-price")
    rl_rem_raw = h.get("x-ratelimit-remaining")
    rl_rem = int(rl_rem_raw) if (rl_rem_raw is not None and rl_rem_raw.isdigit()) else None

    auth_redirect = any(_is_auth_redirect_url(url) for url in redirects)
    is_passive_pow_signal = (
        status in (403, 429, 503)
        and (
            (cf_mitigated and "challenge" in cf_mitigated.lower())
            or bool(x_kpsdk_ct)
            or (html_bytes < 15360 and has_verification_script and not has_main_landmark)
        )
    )

    if status == 451 or (status == 403 and prior_clearance_rejected):
        cls, conf, act = "HARD_POLICY_BLOCK", 0.99, "FAIL_CLOSED"
    elif status == 402:
        if payment_req or crawler_price:
            cls, conf, act = "PAYMENT_GATE_402", 0.99, "EVALUATE_BUDGET_AND_SETTLE"
        else:
            cls, conf, act = "PAYMENT_GATE_402", 0.95, "FAIL_CLOSED"
    elif status == 401 and www_auth and "privatetoken" in www_auth.lower():
        cls, conf, act = "CRYPTO_ATTESTATION_401", 0.98, "PRESENT_WEB_BOT_AUTH"
    elif status == 401 or auth_redirect or auth_input_landmarks:
        cls, conf, act = "AUTH_MFA_REQUIRED", 0.95, "HITL_TAKEOVER"
    elif cross_origin_challenge_iframes > 0 or (is_passive_pow_signal and passive_wait_exhausted):
        cls, conf, act = "INTERACTIVE_CAPTCHA", 0.96, "HITL_TAKEOVER"
    elif is_passive_pow_signal:
        cls, conf, act = "PASSIVE_JS_POW", 0.94, "BOUNDED_PASSIVE_WAIT"
    elif status == 403:
        cls, conf, act = "HARD_POLICY_BLOCK", 0.98, "FAIL_CLOSED"
    elif status in (429, 503) and (retry_after is not None or rl_rem == 0 or not has_verification_script):
        cls, conf, act = "SOFT_RATE_LIMIT", 0.95, "BACKOFF_RETRY"
    else:
        cls, conf, act = "CLEAR", 0.99, "PROCEED"

    return {
        "schema_version": "1.0",
        "captured_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "origin": origin,
        "http": {
            "status": status,
            "protocol": protocol,
            "redirect_chain": redirects,
            "headers": {
                "retry_after": retry_after,
                "cf_mitigated": cf_mitigated,
                "x_kpsdk_ct": x_kpsdk_ct,
                "www_authenticate": www_auth,
                "payment_required": payment_req,
                "crawler_price": crawler_price,
                "rate_limit_remaining": rl_rem,
            },
        },
        "structural": {
            "html_bytes": int(html_bytes),
            "has_main_landmark": bool(has_main_landmark),
            "cross_origin_challenge_iframes": int(cross_origin_challenge_iframes),
            "auth_input_landmarks": bool(auth_input_landmarks),
            "hidden_instruction_flags": pi_flags,
        },
        "classification": {
            "class": cls,
            "confidence": conf,
            "action": act,
        },
    }
