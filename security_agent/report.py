"""Write the final Markdown and JSON reports only below security_reports/.

The Markdown report is meant to be read by a human reviewer (and pasted into a PR comment), so:
  * findings that need a decision come first, sorted by severity;
  * human-approved suppressions stay visible in their own section;
  * likely false positives stay in the report but are collapsed, so they never drown real issues;
  * text that originates from the scanned code is escaped or fenced, so a malicious PR cannot inject
    HTML or Markdown into the report.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

ORDER = {"high": 3, "medium": 2, "low": 1, "unknown": 0}
SUPPRESSED = "suppressed (human-approved)"


def _line_range(finding):
    start = finding.get("line_start", "?")
    end = finding.get("line_end", start)
    return str(start) if start == end else f"{start}-{end}"


def _text(value):
    """Escape text that may come from scanned code so it renders as plain text."""
    value = str(value if value is not None else "")
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _inline(value):
    return _text(value).replace("\n", " ").replace("|", "\\|")


def _fence(content):
    """Return the content inside a code fence that the content itself cannot close."""
    longest = max((len(m) for m in re.findall(r"`+", content)), default=0)
    ticks = "`" * max(3, longest + 1)
    return [ticks, content, ticks]


def _sort_key(finding):
    return (-ORDER.get(str(finding.get("severity", "unknown")).lower(), 0),
            str(finding.get("file", "")), int(finding.get("line_start", 0) or 0))


def _finding_lines(f):
    lines = [
        f"- **File and lines:** `{_inline(f.get('file', '?'))}:{_line_range(f)}`",
        f"- **Rule / CWE:** {_inline(f.get('rule_id', '?'))} / {_inline(f.get('cwe') or 'n/a')}",
        f"- **Reported by:** {_inline(', '.join(f.get('sources') or [f.get('tool', '?')]))}",
        f"- **Severity:** {f.get('severity', 'unknown')}",
        f"- **Confidence:** {f.get('confidence', 'unknown')}",
        f"- **Verdict:** {f.get('verdict', 'needs_review')}",
        f"- **Human-review status:** {_inline(f.get('status', 'pending'))}",
        f"- **STRIDE:** {_inline(f.get('stride', 'Unmapped'))} — "
        f"{_inline(f.get('stride_reason', 'No mapping explanation available.'))}",
        f"- **Potential impact:** {_inline(f.get('potential_impact', 'Requires human assessment.'))}",
        f"- **Recommended remediation:** {_inline(f.get('recommended_remediation', 'Requires human assessment.'))}",
        "", "**Evidence and explanation:**", "",
        _text(f.get("evidence") or f.get("message") or "No contextual evidence available."),
    ]
    if f.get("context"):
        lines += ["", "**Code context reviewed:**", "", *_fence(str(f["context"]))]
    if f.get("message"):
        lines += ["", f"**Scanner explanation:** {_text(f['message'])}"]
    if f.get("status") == SUPPRESSED:
        lines += ["", f"**Approved by:** {_inline(f.get('approved_by', 'Unknown'))}"
                      f" (scope: {_inline(f.get('suppression_scope', 'n/a'))})",
                  f"**Approval reason:** {_inline(f.get('suppression_reason', 'Not supplied.'))}"]
    return lines


def _block(f, collapsed=False):
    title = f"{_inline(f.get('id', 'N/A'))} — {_inline(f.get('title', 'Untitled'))}"
    if collapsed:
        summary = f"{title} · `{_inline(f.get('file', '?'))}:{_line_range(f)}` · {_inline(f.get('rule_id', '?'))}"
        return ["<details>", f"<summary>{summary}</summary>", "", *_finding_lines(f), "", "</details>", ""]
    return [f"### {title}", *_finding_lines(f), ""]


def write_reports(findings, not_scanned=None, out_dir="security_reports", repo_dir=".",
                  scanner_statuses=None, meta=None):
    repo_root = Path(repo_dir).resolve()
    allowed_root = (repo_root / "security_reports").resolve()
    output = Path(out_dir)
    if not output.is_absolute():
        output = repo_root / output
    output = output.resolve()
    try:
        output.relative_to(allowed_root)
    except ValueError as exc:
        raise ValueError("Reports may only be written inside the repository security_reports/ directory.") from exc
    output.mkdir(parents=True, exist_ok=True)

    items = sorted([dict(x) for x in findings], key=_sort_key)
    skipped = list(not_scanned or [])
    statuses = list(scanner_statuses or [])
    meta = dict(meta or {})

    suppressed = [x for x in items if x.get("status") == SUPPRESSED]
    live = [x for x in items if x.get("status") != SUPPRESSED]
    to_review = [x for x in live if x.get("verdict") != "likely_false_positive"]
    likely_fp = [x for x in live if x.get("verdict") == "likely_false_positive"]
    pending = sum(x.get("status") == "pending" for x in items)
    by_verdict = {v: sum(x.get("verdict") == v for x in items)
                  for v in ("actionable", "needs_review", "likely_false_positive")}

    data = {
        "summary": {"total": len(items), "suppressed": len(suppressed), "pending_review": pending,
                    "by_verdict": by_verdict, "not_scanned": skipped},
        "meta": meta,
        "scanner_statuses": statuses,
        "findings": items,
    }
    json_path = output / "report.json"
    md_path = output / "report.md"
    json_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    lines = ["# Security Review Report", ""]
    if meta.get("base") or meta.get("head"):
        lines += [f"Reviewed changes: `{_inline(meta.get('base', '?'))}` → `{_inline(meta.get('head', '?'))}`"
                  + (f" · generated {_inline(meta['generated_at'])}" if meta.get("generated_at") else ""), ""]
    lines += [
        "> This report is advisory. Nothing here was changed, committed or merged by the agent: "
        "every finding needs a human decision.", "",
        "## Summary", "",
        "| Total | Actionable | Needs review | Likely false positive | Suppressed (human-approved) | Pending human review |",
        "|---|---|---|---|---|---|",
        f"| {len(items)} | {by_verdict['actionable']} | {by_verdict['needs_review']} | "
        f"{by_verdict['likely_false_positive']} | {len(suppressed)} | {pending} |",
        "",
    ]
    if statuses:
        lines += ["## Scanner status", "", "| Scanner | Status | Message |", "|---|---|---|"]
        for s in statuses:
            lines.append(f"| {_inline(s.get('name', '?'))} | {_inline(s.get('status', '?'))} | {_inline(s.get('message', ''))} |")
        lines.append("")
    lines += ["## Not scanned", ""]
    if skipped:
        for item in skipped:
            lines.append(f"- **{_inline(item.get('tool', item.get('name', 'Unknown')))}** "
                         f"({_inline(item.get('target', 'target not specified'))}): "
                         f"{_inline(item.get('reason', item.get('message', 'No reason supplied.')))}")
    else:
        lines.append("No tools or targets were marked as not scanned.")

    lines += ["", "## Findings requiring review", ""]
    if not to_review:
        lines += ["No actionable or needs-review findings on the changed lines.", ""]
    for f in to_review:
        lines += _block(f)

    if suppressed:
        lines += ["## Suppressed (human-approved)", "",
                  "These match a false-positive record approved by a named reviewer. They are shown, not hidden.", ""]
        for f in suppressed:
            lines += _block(f)

    if likely_fp:
        lines += ["## Likely false positives", "",
                  f"{len(likely_fp)} finding(s) look safe from the surrounding code. Expand to check the reasoning; "
                  "approve one with `approve-fp` only after you agree.", ""]
        groups = {}
        for f in likely_fp:
            groups.setdefault((str(f.get("file", "?")), str(f.get("rule_id", "?"))), []).append(f)
        for (file_name, rule), members in groups.items():
            ids = ", ".join(_inline(m.get("id", "?")) for m in members)
            lines += ["<details>",
                      f"<summary><code>{_inline(file_name)}</code> · {_inline(rule)} · {len(members)} finding(s) "
                      f"({ids}) · {_inline(members[0].get('title', ''))}</summary>", ""]
            for f in members:
                lines += _block(f, collapsed=True)
            lines += ["</details>", ""]

    md_path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    return md_path, json_path
