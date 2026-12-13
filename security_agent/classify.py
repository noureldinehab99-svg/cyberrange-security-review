"""Map scanner rules/CWEs to normalized security weakness classes."""
from __future__ import annotations
import re

ALL_CLASSES = {
    "sql_injection", "command_injection", "hardcoded_credential", "debug_enabled",
    "unsafe_deserialization", "unsafe_eval", "unsafe_yaml", "path_traversal",
    "weak_crypto", "insecure_tempfile", "dependency_vulnerability",
    "authorization", "xss", "ssrf", "denial_of_service", "unknown",
}

CWE_CLASSES = {
    89: "sql_injection", 78: "command_injection", 798: "hardcoded_credential",
    259: "hardcoded_credential", 321: "hardcoded_credential", 489: "debug_enabled",
    502: "unsafe_deserialization", 95: "unsafe_eval", 94: "unsafe_eval",
    22: "path_traversal", 23: "path_traversal", 327: "weak_crypto",
    377: "insecure_tempfile", 1395: "dependency_vulnerability",
    862: "authorization", 863: "authorization", 79: "xss",
    918: "ssrf", 400: "denial_of_service",
}
RULE_CLASSES = {
    "B608": "sql_injection", "B602": "command_injection", "B603": "command_injection",
    "B301": "unsafe_deserialization", "B302": "unsafe_deserialization", "B403": "unsafe_deserialization",
    "B604": "command_injection", "B605": "command_injection", "B606": "command_injection",
    "B607": "command_injection", "B105": "hardcoded_credential", "B106": "hardcoded_credential",
    "B107": "hardcoded_credential", "B201": "debug_enabled", "B301": "unsafe_deserialization",
    "B302": "unsafe_deserialization", "B303": "weak_crypto", "B324": "weak_crypto",
    "B307": "unsafe_eval", "B506": "unsafe_yaml", "B602": "command_injection",
}
KEYWORDS = {
    "sql_injection": ("sql injection", "tainted-sql", "sql-injection"),
    "command_injection": ("command injection", "shell injection", "command-injection"),
    "hardcoded_credential": ("hardcoded password", "hardcoded secret", "hardcoded-secret"),
    "debug_enabled": ("debug mode", "debug enabled"),
    "unsafe_deserialization": ("deserialization", "pickle.load", "unsafe deserialize"),
    "unsafe_eval": ("unsafe eval", "dynamic evaluation"),
    "unsafe_yaml": ("yaml.load", "unsafe yaml"),
    "path_traversal": ("path traversal", "directory traversal"),
    "weak_crypto": ("weak cryptography", "weak hash", "weak crypto"),
    "insecure_tempfile": ("insecure temporary", "tempfile"),
    "dependency_vulnerability": ("vulnerable dependency", "dependency vulnerability"),
    "authorization": ("authorization", "access control", "privilege escalation"),
    "xss": ("cross-site scripting", "xss"),
    "ssrf": ("server-side request forgery", "ssrf"),
    "denial_of_service": ("denial of service", "resource exhaustion"),
}

def _cwe_number(value):
    if isinstance(value, dict):
        value = value.get("id")
    if isinstance(value, str):
        m = re.search(r"\d+", value)
        return int(m.group()) if m else None
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None

def classify(finding):
    finding = finding or {}
    cwe = _cwe_number(finding.get("cwe"))
    rule = str(finding.get("rule_id", "")).upper()
    # A specific scanner rule is more precise than its CWE (Bandit tags B307 eval as CWE-78 and
    # B201 Flask debug as CWE-94), so the rule decides first and the CWE is the fallback.
    if rule in RULE_CLASSES:
        return RULE_CLASSES[rule]
    if cwe in CWE_CLASSES:
        return CWE_CLASSES[cwe]
    text = " ".join(str(finding.get(k, "")) for k in ("rule_id", "title", "message", "description")).lower()
    for cls, words in KEYWORDS.items():
        if any(word in text for word in words):
            return cls
    return "unknown"
