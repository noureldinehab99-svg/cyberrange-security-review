"""Contextual validation of findings using a bounded source-code window.

This module is read-only: it never edits the repository.
"""
from __future__ import annotations

import re
from pathlib import Path

RULE_CLASSES = {
    "B608": "sql", "B105": "secret", "B106": "secret", "B107": "secret",
    "B201": "debug", "B602": "command", "B603": "command", "B307": "eval",
    "B506": "yaml", "B301": "deserialize", "B302": "deserialize",
}


def _line(finding):
    try:
        return int(finding.get("line_start", finding.get("line", 0)))
    except (TypeError, ValueError):
        return 0


def _end_line(finding, default):
    try:
        return int(finding.get("line_end", default))
    except (TypeError, ValueError):
        return default


def _is_prose(value):
    """A value made of five or more space-separated words is documentation text, not a secret."""
    return len(value.split()) >= 5


def _looks_like_credential(value):
    """Strong credential signal: 6+ characters, not a sentence, and not a plain single-case word.

    A plain word such as "medium" under a key like ``"..._secret"`` is far more likely to be a
    lookup-table value than a password, so it is left to a human instead of being called actionable.
    """
    if len(value) < 6 or _is_prose(value):
        return False
    return (any(c.isdigit() for c in value) or any(not c.isalnum() for c in value)
            or (value != value.lower() and value != value.upper()))


def _result(verdict, reasoning, **extra):
    return {"verdict": verdict, "reasoning": reasoning, **extra}


def validate_finding(finding, repo_dir="."):
    """Read approximately 10 surrounding lines and classify the finding."""
    finding = finding or {}
    sources = finding.get("sources", finding.get("tools", []))
    if isinstance(sources, str):
        sources = [sources]
    is_dependency = str(finding.get("tool", "")).lower() == "pip-audit" or any(
        "pip-audit" in str(source).lower() for source in sources
    )
    if is_dependency:
        file_name = str(finding.get("file", "")).replace("\\", "/")
        line = _line(finding)
        root = Path(repo_dir).resolve()
        candidate = (root / file_name).resolve()
        try:
            candidate.relative_to(root)
        except ValueError:
            return _result("needs_review", "Dependency manifest path resolves outside the repository; validation was stopped.")
        if not file_name or not candidate.is_file() or line < 1:
            return _result("needs_review", "The dependency manifest or affected requirement line is missing.")
        try:
            lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return _result("needs_review", "The dependency manifest could not be read.")
        if line > len(lines):
            return _result("needs_review", "The dependency finding line is outside the current manifest.")
        start, end = max(1, line - 5), min(len(lines), line + 5)
        context = "\n".join(lines[start - 1:end])
        title = str(finding.get("title", ""))
        match = re.search(r"Vulnerable dependency:\s*([A-Za-z0-9_.-]+)", title, re.I)
        expected_package = re.sub(r"[-_.]+", "-", match.group(1)).lower() if match else ""
        requirement = lines[line - 1].strip()
        requirement_match = re.match(r"([A-Za-z0-9_.-]+)", requirement)
        actual_package = re.sub(r"[-_.]+", "-", requirement_match.group(1)).lower() if requirement_match else ""
        if expected_package and expected_package == actual_package and finding.get("rule_id"):
            message = "pip-audit identified a known vulnerability and the changed manifest line matches the affected package."
            if re.search(r"fix versions:\s*none", str(finding.get("message", "")), re.I):
                message += " No fixed version is currently listed by the scanner."
            return _result("actionable", message, context=context, context_start=start)
        return _result("needs_review", "The vulnerable package could not be matched confidently to the affected dependency-manifest line.",
                       context=context, context_start=start)

    file_name = str(finding.get("file", "")).replace("\\", "/")
    line = _line(finding)
    if not file_name or line < 1:
        return _result("needs_review", "The finding is missing a valid source path or line number.")
    root = Path(repo_dir).resolve()
    candidate = (root / file_name).resolve()
    try:
        candidate.relative_to(root)
    except ValueError:
        return _result("needs_review", "The source path resolves outside the repository; validation was stopped.")
    if not candidate.is_file():
        return _result("needs_review", "The source file is missing or unreadable in the checked-out working tree.")
    try:
        lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return _result("needs_review", "The source file could not be read.")
    if line > len(lines):
        return _result("needs_review", "The finding line is outside the current source file.")

    start, end = max(1, line - 5), min(len(lines), line + 5)
    context_lines = lines[start - 1:end]
    context = "\n".join(context_lines)
    target = lines[line - 1]
    rule = str(finding.get("rule_id", "")).upper()
    kind = RULE_CLASSES.get(rule)
    if "# nosec" in target.lower():
        return _result("needs_review", "A Bandit suppression comment is present; suppression requires human review.",
                       context=context, context_start=start)
    if file_name.lower().startswith("tests/") or "/tests/" in file_name.lower():
        return _result("likely_false_positive", "The finding is in test-only code; confirm it is not shipped in production.",
                       context=context, context_start=start)

    user_input = bool(re.search(
        r"request\.(?:args|form|values|json|data)|request\.get_json|input\s*\(", context, re.I
    ))
    if kind == "sql":
        parameterized = re.search(r"\.execute\s*\(\s*['\"].*?['\"]\s*,\s*\(", context, re.S)
        dynamic = bool(re.search(r"\bf['\"]|\.format\s*\(|%\s*\(|\+\s*[A-Za-z_]\w*", context))
        execute_variable = bool(re.search(r"\.execute\s*\(\s*(?:sql|query|statement)\s*\)", context))
        if parameterized:
            return _result("likely_false_positive", "The SQL call uses bound parameters; user values are not concatenated into the SQL text.",
                           context=context, context_start=start, user_input=user_input)
        if dynamic and (user_input or execute_variable):
            return _result("actionable", "SQL text is dynamically constructed and the surrounding code shows user-controlled input or a variable query passed to execute().",
                           context=context, context_start=start, user_input=user_input)
        if re.search(r"\.execute\s*\(\s*['\"]", context) and not dynamic:
            return _result("likely_false_positive", "The SQL statement appears constant and does not interpolate untrusted values.",
                           context=context, context_start=start, user_input=user_input)
        return _result("needs_review", "The SQL construction or data flow cannot be established from the available surrounding lines.",
                       context=context, context_start=start, user_input=user_input)

    if kind == "secret":
        # Bandit reports a multi-line dict/call at its first line, so inspect the whole reported span.
        end_line = max(line, _end_line(finding, line))
        span = "\n".join(lines[line - 1:min(len(lines), end_line, line + 39)])
        pairs = re.findall(
            r"['\"]?(\w*(?:secret|token|passw(?:or)?d|pwd|api_?key)\w*)['\"]?\s*[:=]\s*['\"]([^'\"\n]*)['\"]",
            span, re.I)
        literals = [value for _, value in pairs if value]
        credential_like = [v for v in literals if _looks_like_credential(v)]
        if credential_like:
            return _result("actionable", "A credential-like value is hard-coded directly in the source.",
                           context=context, context_start=start)
        if literals and all(_is_prose(v) for v in literals):
            return _result("likely_false_positive",
                           "The flagged name only contains a descriptive sentence, not a credential "
                           "(for example a message or documentation string stored in a table keyed by a weakness name).",
                           context=context, context_start=start)
        if "os.environ" in context or "os.getenv" in context:
            if re.search(r"(?:get|setdefault)\([^)]*,\s*['\"][^'\"]+['\"]", context):
                return _result("needs_review", "The environment lookup has a fallback value that may itself be a secret.",
                               context=context, context_start=start)
            return _result("likely_false_positive", "The value is obtained from an environment variable rather than embedded as a literal.",
                           context=context, context_start=start)
        return _result("needs_review", "The credential-like value needs manual review; the surrounding code does not establish whether it is a real secret.",
                       context=context, context_start=start)

    if kind == "debug":
        if re.search(r"debug\s*=\s*True", context, re.I) and "__main__" not in context:
            return _result("actionable", "Debug mode is enabled without a visible development-only main guard.",
                           context=context, context_start=start)
        if re.search(r"debug\s*=\s*True", context, re.I):
            return _result("needs_review", "Debug mode appears in a main-guarded launch; deployment exposure is not established.",
                           context=context, context_start=start)
        return _result("needs_review", "The surrounding lines do not confirm an active debug configuration.",
                       context=context, context_start=start)

    if kind == "command":
        if re.search(r"shell\s*=\s*True", context, re.I) and user_input:
            return _result("actionable", "A shell-enabled command is connected to request or interactive user input.",
                           context=context, context_start=start, user_input=True)
        if re.search(r"subprocess\.(?:run|call|Popen)\s*\(\s*\[", context) and not re.search(r"shell\s*=\s*True", context):
            return _result("likely_false_positive", "The subprocess call uses an argument list without shell execution.",
                           context=context, context_start=start, user_input=user_input)
        return _result("needs_review", "The command arguments or shell setting are not sufficiently clear in the surrounding code.",
                       context=context, context_start=start, user_input=user_input)

    if kind == "eval":
        if "ast.literal_eval" in context:
            return _result("likely_false_positive", "The code uses ast.literal_eval, which does not execute arbitrary expressions.",
                           context=context, context_start=start)
        if re.search(r"\beval\s*\(", context):
            return _result("actionable", "An unrestricted eval() call is present; its input source must be treated as executable code.",
                           context=context, context_start=start, user_input=user_input)
        return _result("needs_review", "The reported dynamic evaluation could not be confirmed in context.",
                       context=context, context_start=start, user_input=user_input)

    if kind == "yaml":
        if "safe_load" in context:
            return _result("likely_false_positive", "The YAML input is parsed with yaml.safe_load().",
                           context=context, context_start=start)
        if re.search(r"yaml\.load\s*\(", context):
            return _result("actionable", "yaml.load() is used without a safe loader in the available context.",
                           context=context, context_start=start)
        return _result("needs_review", "The YAML loading API or loader argument is ambiguous.",
                       context=context, context_start=start)

    if kind == "deserialize":
        if re.search(r"pickle\.loads?\s*\(", context):
            return _result("actionable", "Pickle deserialization is present; untrusted serialized input can execute code during loading.",
                           context=context, context_start=start, user_input=user_input)
        return _result("needs_review", "The deserialization operation and trust boundary need human review.",
                       context=context, context_start=start, user_input=user_input)

    return _result("needs_review", "No contextual rule is available for this finding type; human review is required.",
                   context=context, context_start=start, user_input=user_input)
