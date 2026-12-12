"""CWE/rule-to-STRIDE mapping with an explanation for every mapping."""
from __future__ import annotations

from .classify import classify

# Each entry is (STRIDE category, one-sentence reason).
STRIDE_RULES = {
    "CWE-89": ("Tampering", "SQL injection can alter database queries and the records they modify or return."),
    "CWE-78": ("Elevation of Privilege", "OS command injection can execute attacker-selected commands with the application's privileges."),
    "CWE-798": ("Information Disclosure", "Hard-coded credentials can expose protected data or grant access to protected systems."),
    "CWE-502": ("Tampering", "Unsafe deserialization can construct attacker-controlled objects and alter application state."),
    "CWE-22": ("Information Disclosure", "Path traversal can read files outside the intended storage directory."),
    "CWE-23": ("Information Disclosure", "Relative path traversal can expose files outside the intended directory."),
    "CWE-862": ("Elevation of Privilege", "Missing authorization allows a user to perform actions outside their assigned permissions."),
    "CWE-863": ("Elevation of Privilege", "Incorrect authorization checks allow access to protected operations or resources."),
    "CWE-400": ("Denial of Service", "Uncontrolled resource consumption can exhaust server capacity and interrupt service."),
    "CWE-778": ("Repudiation", "Insufficient event logging makes actions harder to attribute or verify."),
    "CWE-79": ("Tampering", "Cross-site scripting lets injected script alter page content or perform actions in a user's browser."),
    "CWE-918": ("Information Disclosure", "Server-side request forgery can expose internal services and data to an attacker."),
    "CWE-327": ("Information Disclosure", "Broken or risky cryptography can make protected information recoverable."),
    "CWE-489": ("Information Disclosure", "Active debug code can expose stack traces, configuration and an interactive console to remote users."),
    "CWE-1395": ("Tampering", "A vulnerable dependency may allow attacker-controlled modification or execution within the application."),
}
RULE_ID_STRIDE = {
    "B608": ("Tampering", "The SQL construction may let untrusted input change the database command."),
    "B602": ("Elevation of Privilege", "Shell execution may run attacker-controlled commands with application privileges."),
    "B603": ("Elevation of Privilege", "An external command can cross the application's privilege boundary if its arguments are attacker-controlled."),
    "B105": ("Information Disclosure", "A hard-coded password or secret can expose protected data or access."),
    "B106": ("Information Disclosure", "A hard-coded parameter password can expose protected data or access."),
    "B107": ("Information Disclosure", "A hard-coded default password can expose protected data or access."),
    "B201": ("Information Disclosure", "Debug mode can disclose internal application details and diagnostic data."),
    "B307": ("Elevation of Privilege", "Unrestricted dynamic evaluation can execute attacker-controlled code."),
    "B506": ("Tampering", "Unsafe YAML object construction can alter application state."),
}
CLASS_STRIDE = {
    "sql_injection": STRIDE_RULES["CWE-89"],
    "command_injection": STRIDE_RULES["CWE-78"],
    "hardcoded_credential": STRIDE_RULES["CWE-798"],
    "debug_enabled": STRIDE_RULES["CWE-489"],
    "unsafe_deserialization": STRIDE_RULES["CWE-502"],
    "unsafe_eval": ("Elevation of Privilege", "Dynamic code evaluation can execute attacker-controlled instructions."),
    "unsafe_yaml": STRIDE_RULES["CWE-502"],
    "path_traversal": STRIDE_RULES["CWE-22"],
    "weak_crypto": STRIDE_RULES["CWE-327"],
    "insecure_tempfile": ("Tampering", "Predictable temporary files can be replaced or modified by another actor."),
    "dependency_vulnerability": STRIDE_RULES["CWE-1395"],
    "authorization": STRIDE_RULES["CWE-862"],
    "xss": STRIDE_RULES["CWE-79"],
    "ssrf": STRIDE_RULES["CWE-918"],
    "denial_of_service": STRIDE_RULES["CWE-400"],
    "unknown": ("Unmapped", "No reliable STRIDE category can be assigned from the available finding evidence."),
}


def _cwe_number(value):
    if isinstance(value, dict):
        value = value.get("id")
    try:
        return int(str(value).upper().replace("CWE-", ""))
    except (TypeError, ValueError):
        return None


def map_stride(finding):
    cwe = _cwe_number(finding.get("cwe"))
    rule = str(finding.get("rule_id", "")).upper()
    if cwe is not None and f"CWE-{cwe}" in STRIDE_RULES:
        category, reason = STRIDE_RULES[f"CWE-{cwe}"]
    elif rule in RULE_ID_STRIDE:
        category, reason = RULE_ID_STRIDE[rule]
    else:
        cls = classify(finding)
        category, reason = CLASS_STRIDE.get(cls, CLASS_STRIDE["unknown"])
    return {"stride": category, "stride_reason": reason, "class": classify(finding)}
