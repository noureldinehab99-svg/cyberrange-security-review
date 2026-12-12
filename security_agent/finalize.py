"""Member 4 finalization: validation, STRIDE, scoring, FP matching and reports."""
from __future__ import annotations

import json
from pathlib import Path

from .false_positives import STORE, load_false_positives, match_approved_fp
from .report import write_reports
from .severity import assess
from .stride import map_stride
from .validate import validate_finding

IMPACT = {
    "sql_injection": "An attacker may read, modify, or delete database records and potentially bypass application logic.",
    "command_injection": "An attacker may execute operating-system commands with the privileges of the application process.",
    "hardcoded_credential": "Credentials may be recovered from source code and reused to access protected systems or data.",
    "debug_enabled": "Diagnostic information or interactive debugging capabilities may expose internal application state.",
    "unsafe_deserialization": "Attacker-controlled serialized data may execute code or manipulate application objects.",
    "unsafe_eval": "Attacker-controlled expressions may execute arbitrary code in the application process.",
    "unsafe_yaml": "Untrusted YAML may instantiate unsafe objects or alter application state.",
    "path_traversal": "An attacker may read or overwrite files outside the intended directory.",
    "weak_crypto": "Sensitive data may be recovered because the cryptographic protection is inadequate.",
    "insecure_tempfile": "Another local actor may predict, replace, or tamper with temporary files.",
    "dependency_vulnerability": "A known vulnerable third-party package may expose the application to its documented attack path.",
    "authorization": "A user may access data or perform actions beyond their assigned role.",
    "xss": "Injected browser script may act in the victim's session or alter trusted page content.",
    "ssrf": "The server may be induced to contact internal services or disclose their responses.",
    "denial_of_service": "An attacker may consume resources and reduce or stop service availability.",
    "unknown": "The impact cannot be determined from the available evidence and requires human review.",
}
REMEDIATION = {
    "sql_injection": "Use parameterized queries for all user-controlled values; never build SQL with string formatting or concatenation.",
    "command_injection": "Avoid shell=True; pass a fixed executable and argument list, validate arguments, and apply least privilege.",
    "hardcoded_credential": "Remove the literal secret, rotate it, and load secrets from environment variables or a secret manager.",
    "debug_enabled": "Disable debug mode in deployed environments and keep development-only launch settings out of production.",
    "unsafe_deserialization": "Do not deserialize untrusted pickle/object data; use a safe, schema-validated data format.",
    "unsafe_eval": "Replace eval() with a safe parser or an explicit allow-list of supported operations.",
    "unsafe_yaml": "Use yaml.safe_load() and validate the resulting data against an expected schema.",
    "path_traversal": "Canonicalize paths, enforce containment within the intended directory, and reject traversal and unsafe symlinks.",
    "weak_crypto": "Use current, vetted cryptographic algorithms and secure parameter sizes; avoid custom cryptography.",
    "insecure_tempfile": "Use secure temporary-file APIs with exclusive creation and restrictive permissions.",
    "dependency_vulnerability": "Upgrade the affected dependency to a fixed supported version and pin/monitor dependencies.",
    "authorization": "Enforce authorization server-side on every protected operation using the current database role and resource ownership.",
    "xss": "Contextually escape untrusted output, avoid unsafe HTML insertion, and apply a restrictive Content Security Policy.",
    "ssrf": "Allow-list destinations, block private/link-local ranges, validate redirects, and restrict outbound network access.",
    "denial_of_service": "Add bounded input sizes, request limits, timeouts, quotas, and resource-aware pagination.",
    "unknown": "Have a reviewer inspect the source context and determine a weakness-specific remediation before release.",
}


def _append(*parts):
    return "\n".join(str(part).strip() for part in parts if part and str(part).strip())


def finalize_intermediate(input_path="security_reports/intermediate.json",
                          out_dir="security_reports", repo_dir=".", fp_store=STORE):
    data = json.loads(Path(input_path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("findings", []), list):
        raise ValueError("intermediate.json must contain a findings list")
    records = load_false_positives(fp_store)
    finalized = []
    for raw in data.get("findings", []):
        finding = dict(raw)
        validation = validate_finding(finding, repo_dir)
        finding["verdict"] = validation["verdict"]
        finding["context"] = validation.get("context", "")
        finding["user_input"] = validation.get("user_input", False)
        stride = map_stride(finding)
        finding["stride"] = stride["stride"]
        score = assess({**finding, "evidence": validation.get("reasoning", "")})
        finding["severity"] = score["severity"]
        finding["confidence"] = score["confidence"]
        weakness = stride["class"]
        finding["stride_reason"] = stride["stride_reason"]
        finding["evidence"] = _append(
            validation.get("reasoning"),
            f"Severity rationale: {score['severity_reason']}",
            f"Confidence rationale: {score['confidence_reason']}",
        )
        finding["potential_impact"] = IMPACT.get(weakness, IMPACT["unknown"])
        finding["recommended_remediation"] = REMEDIATION.get(weakness, REMEDIATION["unknown"])

        approved = match_approved_fp(finding, records)
        if approved:
            finding["status"] = "suppressed (human-approved)"
            finding["suppression_reason"] = approved["reason"]
            finding["approved_by"] = approved["approved_by"]
            finding["suppression_scope"] = approved["scope"]
            finding["evidence"] = _append(
                finding["evidence"],
                f"Human-approved by {approved['approved_by']} on {approved['date']}: {approved['reason']}",
            )
        else:
            finding["status"] = "pending"

        # Preserve all 17 shared-contract fields; report-only fields are added separately.
        defaults = {
            "id": "", "tool": "", "rule_id": "", "title": "", "file": "",
            "line_start": 0, "line_end": finding.get("line_start", 0),
            "severity": "unknown", "confidence": "unknown", "cwe": None,
            "message": "", "snippet": "", "sources": [], "verdict": "needs_review",
            "evidence": "", "stride": "Unmapped", "status": "pending",
        }
        canonical = {key: finding.get(key, default) for key, default in defaults.items()}
        for key in ("stride_reason", "potential_impact", "recommended_remediation", "context",
                    "suppression_reason", "suppression_scope", "approved_by"):
            if key in finding:
                canonical[key] = finding[key]
        finalized.append(canonical)

    markdown_path, json_path = write_reports(
        finalized, data.get("not_scanned", []), out_dir=out_dir, repo_dir=repo_dir,
        scanner_statuses=data.get("scanner_statuses", []),
        meta={key: data[key] for key in ("base", "head", "generated_at") if key in data},
    )
    return finalized, markdown_path, json_path


def approve_from_intermediate(input_path, finding_id, reason, approved_by,
                              scope="file", fp_store=STORE):
    from .false_positives import approve_false_positive
    data = json.loads(Path(input_path).read_text(encoding="utf-8"))
    match = next((item for item in data.get("findings", []) if item.get("id") == finding_id), None)
    if match is None:
        raise ValueError(f"Finding ID not found: {finding_id}")
    return approve_false_positive(match, reason, approved_by, scope, path=fp_store)
