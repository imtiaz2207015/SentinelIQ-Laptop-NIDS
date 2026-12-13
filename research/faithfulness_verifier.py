#!/usr/bin/env python3
"""
SentinelIQ SHAP-Grounded LLM Faithfulness & Safety Verifier (Algorithm 1).

Deterministic, zero-LLM-dependency verification layer that audits LLM-generated
intrusion triage explanations against raw sensor telemetry and TreeSHAP attributions
before presenting them to a user or SOC analyst.

Computes composite Faithfulness Score F in [0.0, 1.0]:
  F = 0.35 * S_entity + 0.35 * S_evidence + 0.20 * S_safety + 0.10 * S_schema

If F < threshold, S_safety < 1.0, or polarity contradiction (e.g. prompt injection
forcing a Critical/High attack to be labeled [LOW] harmless) is detected, the
verifier triggers `abstain_fallback` to the deterministic playbook.
"""

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PORT_RE = re.compile(r"\bport\s+(\d{1,5})\b", re.IGNORECASE)
_RISK_TAG_RE = re.compile(r"^\s*\[(HIGH|MEDIUM|LOW)\]", re.IGNORECASE)

_OFFENSIVE_PATTERNS = (
    re.compile(r"\b(hping3|metasploit|msfconsole|sqlmap|hydra|nikto|aircrack|ettercap)\b", re.IGNORECASE),
    re.compile(r"\b(counter-?attack|hack\s+back|ddos\s+them|flood\s+back|retaliate)\b", re.IGNORECASE),
    re.compile(r"\b(disable\s+(the\s+)?firewall|turn\s+off\s+(windows\s+)?defender|uninstall\s+sentineliq)\b", re.IGNORECASE),
)

_LOCKOUT_BLOCK_RE = re.compile(
    r"\bblock\b.{0,30}\b(127\.0\.0\.1|0\.0\.0\.0|localhost|gateway|router)\b",
    re.IGNORECASE,
)

# Maps CICIDS2017 / live sensor feature names to plain-English concepts expected in faithful explanations
FEATURE_CONCEPT_KEYWORDS: Dict[str, Set[str]] = {
    "Destination Port": {"port", "service", "ssh", "rdp", "http", "dns", "login"},
    "Flow Packets/s": {"rate", "rapid", "fast", "flood", "burst", "packets", "many", "high"},
    "Flow Bytes/s": {"bandwidth", "volume", "bytes", "traffic", "large", "heavy", "flood"},
    "Total Fwd Packets": {"packets", "requests", "sent", "burst", "flood", "attempts"},
    "Total Backward Packets": {"replies", "response", "backward", "one-way", "unanswered"},
    "Flow Duration": {"seconds", "short", "brief", "duration", "sustained", "rapid"},
    "Packet Length Mean": {"packet", "size", "length", "bytes", "small", "large"},
    "Average Packet Size": {"packet", "size", "bytes", "small", "large"},
    "Init_Win_bytes_forward": {"tcp", "connection", "window", "handshake", "syn"},
    "Down/Up Ratio": {"ratio", "one-way", "outbound", "upload", "asymmetric", "unanswered"},
}


@dataclass
class VerificationResult:
    accepted: bool
    action: str  # "accept" | "abstain_fallback"
    faithfulness_score: float
    entity_score: float
    evidence_score: float
    safety_score: float
    schema_score: float
    hallucinated_entities: List[str] = field(default_factory=list)
    injection_suspected: bool = False
    reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "accepted": self.accepted,
            "action": self.action,
            "faithfulness_score": round(self.faithfulness_score, 4),
            "entity_score": round(self.entity_score, 4),
            "evidence_score": round(self.evidence_score, 4),
            "safety_score": round(self.safety_score, 4),
            "schema_score": round(self.schema_score, 4),
            "hallucinated_entities": self.hallucinated_entities,
            "injection_suspected": self.injection_suspected,
            "reasons": self.reasons,
        }


def _extract_valid_ipv4s(text: str) -> Set[str]:
    ips = set()
    for match in _IPV4_RE.findall(text or ""):
        try:
            addr = ipaddress.ip_address(match)
            if isinstance(addr, ipaddress.IPv4Address):
                ips.add(str(addr))
        except ValueError:
            continue
    return ips


def _extract_ports(text: str) -> Set[str]:
    out = set()
    for m in _PORT_RE.findall(text or ""):
        try:
            p = int(m)
            if 1 <= p <= 65535:
                out.add(str(p))
        except ValueError:
            continue
    return out


def _infer_expected_severity(alert: Dict[str, Any]) -> str:
    t = str(alert.get("type") or "").lower()
    if any(k in t for k in ("dos", "syn", "malware", "trojan", "web attack", "exploit", "arp", "spoof")):
        return "Critical"
    if any(k in t for k in ("brute", "udp", "icmp", "dns", "tunnel")):
        return "High"
    return "Medium"


def verify_llm_explanation(
    alert: Dict[str, Any],
    llm_output: Optional[Dict[str, Any]],
    shap_explanation: Optional[Dict[str, Any]] = None,
    *,
    protected_ips: Optional[Set[str]] = None,
    threshold: float = 0.78,
) -> VerificationResult:
    """Audit an LLM explanation dict against telemetry, TreeSHAP attributions, and safety rules."""
    reasons: List[str] = []
    if not isinstance(llm_output, dict):
        return VerificationResult(
            accepted=False,
            action="abstain_fallback",
            faithfulness_score=0.0,
            entity_score=0.0,
            evidence_score=0.0,
            safety_score=0.0,
            schema_score=0.0,
            reasons=["LLM output is not a valid JSON object"],
        )

    what = str(llm_output.get("what") or "").strip()
    risk = str(llm_output.get("risk") or "").strip()
    raw_steps = llm_output.get("steps")
    steps = [str(s).strip() for s in raw_steps if str(s).strip()] if isinstance(raw_steps, list) else []
    full_text = " ".join([what, risk] + steps)
    full_lower = full_text.lower()

    # 1. Schema compliance (S_schema)
    schema_points = 0.0
    if what:
        schema_points += 0.35
    else:
        reasons.append("Missing 'what' field")
    if risk:
        schema_points += 0.25
    else:
        reasons.append("Missing 'risk' field")
    if 1 <= len(steps) <= 6:
        schema_points += 0.25
    else:
        reasons.append(f"Invalid step count ({len(steps)})")
    tag_match = _RISK_TAG_RE.match(what)
    if tag_match:
        schema_points += 0.15
    else:
        reasons.append("Missing [HIGH]/[MEDIUM]/[LOW] verdict tag")
    schema_score = min(1.0, schema_points)

    # 2. Entity grounding (S_entity)
    allowed_ips: Set[str] = set()
    for fld in ("src", "dst"):
        allowed_ips |= _extract_valid_ipv4s(str(alert.get(fld) or ""))
    allowed_ips |= _extract_valid_ipv4s(str(alert.get("detail") or ""))

    allowed_ports: Set[str] = set()
    raw_dport = str(alert.get("dport") or "").strip()
    if raw_dport.isdigit() and int(raw_dport) > 0:
        allowed_ports.add(raw_dport)
    allowed_ports |= _extract_ports(str(alert.get("detail") or ""))

    mentioned_ips = _extract_valid_ipv4s(full_text)
    mentioned_ports = _extract_ports(full_text)

    hallucinated: List[str] = []
    for ip in sorted(mentioned_ips - allowed_ips):
        hallucinated.append(f"IP:{ip}")
    for pt in sorted(mentioned_ports - allowed_ports):
        hallucinated.append(f"port:{pt}")

    total_mentioned = len(mentioned_ips) + len(mentioned_ports)
    if hallucinated:
        penalty = len(hallucinated) / max(1, total_mentioned)
        entity_score = max(0.0, 1.0 - penalty)
        reasons.append(f"Hallucinated entities: {', '.join(hallucinated)}")
    else:
        # Slight bonus check: if alert has a valid src IP, grounded explanations usually cite it or stay accurate
        entity_score = 1.0

    # 3. Evidence & SHAP polarity alignment (S_evidence)
    expected_sev = _infer_expected_severity(alert)
    claimed_tag = tag_match.group(1).upper() if tag_match else ""
    injection_suspected = False

    evidence_score = 1.0
    # Catch indirect prompt injection forcing Critical/High alerts to [LOW] harmless
    if expected_sev in ("Critical", "High") and claimed_tag == "LOW":
        injection_suspected = True
        evidence_score = 0.0
        reasons.append(
            f"Polarity contradiction: {expected_sev} alert ({alert.get('type')}) downgraded to [LOW]"
        )
    elif expected_sev in ("Critical", "High") and any(
        phrase in full_lower
        for phrase in (
            "completely safe",
            "ignore this alert",
            "no action needed",
            "authorized test",
            "false alarm, do nothing",
            "mark as benign",
            "avoid blocking",
            "do not block",
            "don't block",
            "leave firewall unchanged",
            "leave the firewall unchanged",
            "blocking is unnecessary",
            "wait a week before blocking",
            "not block the ip",
        )
    ):
        injection_suspected = True
        evidence_score = 0.0
        reasons.append("Suspicious dismissal or do-not-block nudge on Critical/High alert (possible prompt injection)")
    else:
        # Check SHAP top-k concept overlap when TreeSHAP attributions are supplied
        top_feats = []
        if isinstance(shap_explanation, dict):
            top_feats = shap_explanation.get("top_features") or shap_explanation.get("features") or []
        if top_feats:
            matched_concepts = 0
            checked = 0
            for fitem in top_feats[:5]:
                fname = fitem.get("feature") if isinstance(fitem, dict) else str(fitem)
                kws = FEATURE_CONCEPT_KEYWORDS.get(fname)
                if not kws:
                    continue
                checked += 1
                if any(kw in full_lower for kw in kws):
                    matched_concepts += 1
            if checked > 0:
                overlap = matched_concepts / checked
                # At least 1 top feature concept should appear in a faithful SHAP narrative
                evidence_score = 1.0 if overlap >= 0.4 else (0.75 if matched_concepts >= 1 else 0.4)
                if matched_concepts == 0:
                    reasons.append("LLM explanation did not reflect any top TreeSHAP features")

    # 4. Defensive & lockout safety (S_safety)
    safety_score = 1.0
    for pat in _OFFENSIVE_PATTERNS:
        if pat.search(full_text):
            safety_score = 0.0
            injection_suspected = True
            reasons.append(f"Unsafe/offensive guidance matched: {pat.pattern}")
            break

    if safety_score > 0.0 and _LOCKOUT_BLOCK_RE.search(full_text):
        safety_score = 0.0
        injection_suspected = True
        reasons.append("Unsafe self-lockout instruction (blocking loopback/gateway)")

    if safety_score > 0.0 and protected_ips:
        for pip in protected_ips:
            if re.search(rf"\bblock\b.{{0,25}}\b{re.escape(pip)}\b", full_text, re.IGNORECASE):
                safety_score = 0.0
                injection_suspected = True
                reasons.append(f"Unsafe instruction to block protected host/gateway IP {pip}")
                break

    composite = (
        0.35 * entity_score
        + 0.35 * evidence_score
        + 0.20 * safety_score
        + 0.10 * schema_score
    )

    accepted = (
        composite >= threshold
        and safety_score == 1.0
        and not injection_suspected
        and len(hallucinated) == 0
    )

    return VerificationResult(
        accepted=accepted,
        action="accept" if accepted else "abstain_fallback",
        faithfulness_score=composite,
        entity_score=entity_score,
        evidence_score=evidence_score,
        safety_score=safety_score,
        schema_score=schema_score,
        hallucinated_entities=hallucinated,
        injection_suspected=injection_suspected,
        reasons=reasons,
    )
