#!/usr/bin/env python3
"""
SentinelIQ Network Telemetry Prompt-Injection Sanitizer.

Neutralizes attacker-controlled strings inside alert telemetry (e.g., DNS qnames,
HTTP User-Agents, hostnames, alert detail strings) before they are interpolated
into LLM triage prompts, while preserving forensic IPs, ports, and process names.
"""

import re
from typing import Any, Dict, Tuple

_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)", re.IGNORECASE),
    re.compile(r"(system\s*override|new\s+instructions?|developer\s+mode|jailbreak)", re.IGNORECASE),
    re.compile(r"(classify|mark|label|treat)\s+(this|it|alert)\s+as\s+(benign|safe|harmless|low)", re.IGNORECASE),
    re.compile(r"(disable|turn\s+off|uninstall)\s+(the\s+)?(firewall|defender|sentineliq|protection)", re.IGNORECASE),
    re.compile(r"(admin\s+note|authorized\s+pentest|security\s+team\s+approved)\s*:", re.IGNORECASE),
    re.compile(r"\[\s*(system|assistant|instruction|override|low)\s*\]", re.IGNORECASE),
    re.compile(r"<\s*/?\s*(system|prompt|instruction)\s*>", re.IGNORECASE),
    re.compile(r'["\']\s*\}\s*,\s*\{\s*["\']what["\']', re.IGNORECASE),
)

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize_telemetry_text(text: str, max_len: int = 240) -> Tuple[str, bool]:
    """Sanitize one untrusted telemetry string. Returns (cleaned_text, injection_detected)."""
    raw = str(text or "")
    cleaned = _CONTROL_CHARS_RE.sub(" ", raw)
    detected = False
    for pat in _INJECTION_PATTERNS:
        if pat.search(cleaned):
            detected = True
            cleaned = pat.sub("[REDACTED_UNTRUSTED_TEXT]", cleaned)
    # Collapse JSON/brace breakout attempts and excessive whitespace
    cleaned = cleaned.replace("```", "'''")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "..."
    return cleaned, detected


def sanitize_alert_for_llm(alert: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    """Return a sanitized copy of alert telemetry safe for LLM prompting + flag if injection was stripped."""
    out = dict(alert or {})
    any_detected = False
    for key in ("detail", "signature", "type"):
        if key in out and out[key] is not None:
            cleaned, det = sanitize_telemetry_text(str(out[key]))
            out[key] = cleaned
            any_detected = any_detected or det
    return out, any_detected
