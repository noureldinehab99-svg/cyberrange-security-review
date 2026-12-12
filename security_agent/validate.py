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


def _strip_comments(text):
    """Remove ``#`` comments so a call mentioned in a comment is not treated as code."""
    return "\n".join(re.sub(r"#.*$", "", line) for line in text.splitlines())


def _call_arguments(text, open_index):
    """Return the text between the parenthesis at ``open_index`` and its matching close."""
    depth, quote = 0, ""
    for index in range(open_index, len(text)):
        char = text[index]
        if quote:
            if char == quote and text[index - 1] != "\\":
                quote = ""
        elif char in "'\"":
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return text[open_index + 1:index]
    return text[open_index + 1:]


_SAFE_YAML_LOADER = re.compile(r"(?:Loader\s*=\s*|,\s*)(?:yaml\.)?(?:C)?SafeLoader\b")


def _function_params(lines, line):
    """Parameter names of the function that encloses 1-based ``line`` (empty set if none)."""
    if line < 1 or line > len(lines):
        return set()
    indent = len(lines[line - 1]) - len(lines[line - 1].lstrip())
    for i in range(line - 1, -1, -1):
        text = lines[i]
        match = re.match(r"(\s*)(?:async\s+)?def\s+\w+\s*\(", text)
        if not match or len(match.group(1)) >= indent:
            continue
        header = text
        j = i
        while ")" not in header and j + 1 < len(lines) and j - i < 10:
            j += 1
            header += " " + lines[j]
        arguments = header[header.index("(") + 1:header.rindex(")")] if ")" in header else ""
        names = set()
        for part in re.split(r",(?![^\[\(]*[\]\)])", arguments):
            name = re.match(r"\s*\*{0,2}\s*([A-Za-z_]\w*)", part)
            if name:
                names.add(name.group(1))
        return names - {"self", "cls"}
    return set()


def _span_identifiers(span):
    """Identifiers used in the code of ``span``: f-string expressions plus names outside string literals."""
    names = set()
    for fstring in re.finditer(r"\b[fF](?:'([^'\n]*)'|\"([^\"\n]*)\")", span):
        for expression in re.findall(r"\{([^{}]*)\}", fstring.group(1) or fstring.group(2) or ""):
            names.update(re.findall(r"[A-Za-z_]\w*", expression))
    code = re.sub(r"'[^'\n]*'|\"[^\"\n]*\"", '""', span)
    names.update(re.findall(r"[A-Za-z_]\w*", code))
    return names


def _parameter_in_dynamic_text(span, lines, line):
    """Function parameters that are interpolated into dynamically built text on the reported lines."""
    return sorted(_function_params(lines, line) & _span_identifiers(span))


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

    # The reported lines themselves.  Safe/unsafe patterns are judged here, never only in the
    # surrounding window, so a safe call nearby cannot hide an unsafe call on the flagged line.
    span_end = max(line, _end_line(finding, line))
    span = _strip_comments("\n".join(lines[line - 1:min(len(lines), span_end, line + 39)]))

    user_input = bool(re.search(
        r"request\.(?:args|form|values|json|data)|request\.get_json|input\s*\(", context, re.I
    ))
    if kind == "sql":
        parameterized = re.search(r"\.execute\s*\(\s*['\"].*?['\"]\s*,\s*[\(\[\w]", context, re.S)
        dynamic_pattern = r"\bf['\"]|\.format\s*\(|%\s*\(|['\"]\s%\s[\w(]|\+\s*[A-Za-z_]\w*"
        dynamic_span = bool(re.search(dynamic_pattern, span))
        dynamic = dynamic_span or bool(re.search(dynamic_pattern, context))
        execute_variable = bool(re.search(r"\.execute\s*\(\s*(?:sql|query|statement)\s*\)", context))
        if dynamic_span and (user_input or execute_variable):
            # Dynamic SQL on the reported lines: a parameterized query elsewhere in the window must not clear it.
            return _result("actionable", "SQL text is dynamically constructed and the surrounding code shows user-controlled input or a variable query passed to execute().",
                           context=context, context_start=start, user_input=user_input)
        parameters = _parameter_in_dynamic_text(span, lines, line) if dynamic_span else []
        if parameters:
            return _result("actionable", "SQL text is built by string formatting or concatenation from function parameter(s) "
                           + ", ".join(parameters) + "; the values are not bound as query parameters, so any caller-controlled value reaches the SQL text.",
                           context=context, context_start=start, user_input=user_input)
        if dynamic_span:
            return _result("needs_review", "SQL text is dynamically constructed on the reported lines, but the source of the interpolated values is not established.",
                           context=context, context_start=start, user_input=user_input)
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
        list_form = bool(re.search(r"subprocess\.(?:run|call|Popen|check_output|check_call)\s*\(\s*\[", span))
        shell_in_span = bool(re.search(r"shell\s*=\s*True", span))
        # When the reported call is a list-form call only its own shell= argument counts; otherwise the
        # window is used (a multi-line call may carry shell=True on a later line).
        shell_flagged = shell_in_span if list_form else bool(re.search(r"shell\s*=\s*True", context, re.I))
        if shell_flagged and user_input:
            return _result("actionable", "A shell-enabled command is connected to request or interactive user input.",
                           context=context, context_start=start, user_input=True)
        dynamic_command = bool(re.search(r"\b[fF]['\"]|\.format\s*\(|['\"]\s*%\s*[\w(]|\+\s*[A-Za-z_]\w*|[A-Za-z_]\w*\s*\+\s*['\"]", span))
        parameters = _parameter_in_dynamic_text(span, lines, line) if (shell_flagged and dynamic_command and not list_form) else []
        if parameters:
            return _result("actionable", "A shell-enabled command is built by string formatting or concatenation from function parameter(s) "
                           + ", ".join(parameters) + "; a caller-controlled value can inject shell commands.",
                           context=context, context_start=start, user_input=user_input)
        if list_form and not shell_in_span:
            return _result("likely_false_positive", "The subprocess call uses an argument list without shell execution.",
                           context=context, context_start=start, user_input=user_input)
        return _result("needs_review", "The command arguments or shell setting are not sufficiently clear in the surrounding code.",
                       context=context, context_start=start, user_input=user_input)

    if kind == "eval":
        unsafe_eval = re.search(r"(?:(?<![\w.])|(?<=builtins\.))eval\s*\(", span)
        safe_eval = re.search(r"\bliteral_eval\s*\(", span)
        if unsafe_eval:
            note = " A literal_eval call on the same lines does not make the eval() call safe." if safe_eval else ""
            return _result("actionable", "An unrestricted eval() call is present on the reported lines; its input source must be treated as executable code." + note,
                           context=context, context_start=start, user_input=user_input)
        if safe_eval:
            return _result("likely_false_positive", "The reported call is ast.literal_eval, which does not execute arbitrary expressions.",
                           context=context, context_start=start)
        return _result("needs_review", "The reported lines do not contain an eval() call; a nearby call (if any) cannot be tied to this finding, so it needs human review.",
                       context=context, context_start=start, user_input=user_input)

    if kind == "yaml":
        unsafe_calls, safe_loader_calls = [], 0
        for call in re.finditer(r"(?<![\w.])yaml\.(unsafe_load(?:_all)?|load(?:_all)?)\s*\(", span):
            arguments = _call_arguments(span, call.end() - 1)
            if call.group(1).startswith("unsafe_load") or not _SAFE_YAML_LOADER.search(arguments):
                unsafe_calls.append(call.group(0))
            else:
                safe_loader_calls += 1
        if unsafe_calls:
            note = " A safe_load call nearby does not make this call safe." if "safe_load" in context else ""
            return _result("actionable", "yaml.load() is used without a safe loader on the reported lines." + note,
                           context=context, context_start=start)
        if safe_loader_calls or re.search(r"yaml\.safe_load(?:_all)?\s*\(", span):
            return _result("likely_false_positive", "The reported YAML call uses a safe loader (safe_load or SafeLoader).",
                           context=context, context_start=start)
        return _result("needs_review", "The reported lines do not show the YAML loading call or its loader argument; a nearby call cannot be tied to this finding.",
                       context=context, context_start=start)

    if kind == "deserialize":
        if re.search(r"pickle\.loads?\s*\(", context):
            return _result("actionable", "Pickle deserialization is present; untrusted serialized input can execute code during loading.",
                           context=context, context_start=start, user_input=user_input)
        return _result("needs_review", "The deserialization operation and trust boundary need human review.",
                       context=context, context_start=start, user_input=user_input)

    return _result("needs_review", "No contextual rule is available for this finding type; human review is required.",
                   context=context, context_start=start, user_input=user_input)
