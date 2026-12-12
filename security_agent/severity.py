"""Severity and confidence rules based on vulnerability type and evidence strength."""
from __future__ import annotations

from .classify import classify

CLASS_BASE = {
    "sql_injection": "high", "command_injection": "high",
    "hardcoded_credential": "medium", "debug_enabled": "medium",
    "unsafe_deserialization": "high", "unsafe_eval": "high", "unsafe_yaml": "high",
    "path_traversal": "high", "weak_crypto": "medium", "insecure_tempfile": "medium",
    "dependency_vulnerability": "medium", "authorization": "high", "xss": "medium",
    "ssrf": "high", "denial_of_service": "medium", "unknown": "unknown",
}
LEVEL_RANK = {"unknown": 0, "low": 1, "medium": 2, "high": 3}


def tools_of(finding):
    values = finding.get("sources", finding.get("tools", []))
    if isinstance(values, str):
        values = [values]
    tool = finding.get("tool")
    return sorted({str(x) for x in values if x} | ({str(tool)} if tool else set()))


def assess(finding):
    verdict = finding.get("verdict", "needs_review")
    weakness = classify(finding)
    tools = tools_of(finding)
    raw_severity = str(finding.get("severity", "unknown")).lower()
    has_context = bool(finding.get("evidence") or finding.get("context"))
    user_input = bool(finding.get("user_input"))

    if verdict == "likely_false_positive":
        severity, confidence = "low", "low"
        severity_reason = "Context indicates the reported pattern is likely safe, so impact is rated low pending human confirmation."
        confidence_reason = "The contextual evidence supports a likely false-positive verdict, not a confirmed vulnerability."
    elif verdict == "needs_review":
        severity, confidence = "unknown", "low"
        severity_reason = "The source context is insufficient to determine reliable impact."
        confidence_reason = "The evidence is incomplete or ambiguous; a human reviewer must decide."
    elif verdict == "actionable":
        severity = CLASS_BASE.get(weakness, "unknown")
        if raw_severity in LEVEL_RANK and LEVEL_RANK[raw_severity] > LEVEL_RANK[severity]:
            severity = raw_severity
        if user_input and weakness in {"sql_injection", "command_injection", "unsafe_eval", "ssrf"}:
            severity = "high"
            severity_reason = "Attacker-controlled input reaches a dangerous operation, supporting high potential impact."
        else:
            severity_reason = f"The {weakness.replace('_', ' ')} weakness has a baseline impact of {severity}."
        if len(tools) >= 2:
            confidence = "high"
            confidence_reason = "Multiple independent scanners reported the same correlated finding."
        elif has_context:
            confidence = "high"
            confidence_reason = "The surrounding source lines support the actionable verdict."
        else:
            confidence = "medium"
            confidence_reason = "A scanner identified the pattern, but contextual evidence is limited."
    else:
        severity, confidence = "unknown", "unknown"
        severity_reason = "The verdict is not recognized; no severity was assigned."
        confidence_reason = "The verdict is not recognized; manual review is required."

    return {
        "severity": severity, "confidence": confidence,
        "severity_reason": severity_reason, "confidence_reason": confidence_reason,
    }
