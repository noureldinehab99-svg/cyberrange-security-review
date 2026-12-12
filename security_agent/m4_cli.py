"""Member 4 commands layered on top of Member 3's unchanged agent core.

Examples:
  python -m security_agent.m4_cli pipeline --base BASE --head HEAD
  python -m security_agent.m4_cli approve-fp --finding-id SA-001 --approved-by NAME --scope file --reason "..."
  (--scope rule additionally needs --confirm-rule-scope)
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .cli import run_review
from .diff import DiffError


def _report_dir(repo, out):
    repo_root = os.path.realpath(repo)
    allowed = os.path.realpath(os.path.join(repo_root, "security_reports"))
    target = os.path.realpath(out if os.path.isabs(out) else os.path.join(repo_root, out))
    try:
        if os.path.commonpath([allowed, target]) != allowed:
            raise ValueError
    except ValueError as exc:
        raise ValueError("output must be inside the repository security_reports/ directory") from exc
    return target


def _pipeline(argv):
    parser = argparse.ArgumentParser(prog="security_agent.m4_cli pipeline")
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--out", default="security_reports")
    parser.add_argument("--repo", default=".")
    args = parser.parse_args(argv)
    try:
        out_dir = _report_dir(args.repo, args.out)  # fail fast, before any scanner runs
        intermediate_data = run_review(args.base, args.head, args.repo)
        os.makedirs(out_dir, exist_ok=True)
        intermediate_path = os.path.join(out_dir, "intermediate.json")
        with open(intermediate_path, "w", encoding="utf-8") as handle:
            json.dump(intermediate_data, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        from .finalize import finalize_intermediate
        fp_store = os.path.join(os.path.realpath(args.repo), "security_agent", "false_positives.json")
        findings, markdown_path, json_path = finalize_intermediate(
            intermediate_path, out_dir, args.repo, fp_store=fp_store)
    except DiffError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"{len(findings)} finding(s) -> {markdown_path} and {json_path}")
    return 0


def _finalize(argv):
    parser = argparse.ArgumentParser(prog="security_agent.m4_cli finalize")
    parser.add_argument("--input", default="security_reports/intermediate.json")
    parser.add_argument("--out", default="security_reports")
    parser.add_argument("--repo", default=".")
    args = parser.parse_args(argv)
    try:
        from .finalize import finalize_intermediate
        fp_store = os.path.join(os.path.realpath(args.repo), "security_agent", "false_positives.json")
        findings, markdown_path, json_path = finalize_intermediate(
            args.input, args.out, args.repo, fp_store=fp_store)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"{len(findings)} finding(s) finalized -> {markdown_path} and {json_path}")
    return 0


def _approve_fp(argv):
    parser = argparse.ArgumentParser(prog="security_agent.m4_cli approve-fp")
    parser.add_argument("--input", default="security_reports/intermediate.json")
    parser.add_argument("--finding-id", "--finding", dest="finding_id", required=True)
    parser.add_argument("--approved-by", required=True)
    parser.add_argument("--scope", choices=("file", "rule"), default="file")
    parser.add_argument("--reason", required=True)
    parser.add_argument("--repo", default=".")
    parser.add_argument("--confirm-rule-scope", action="store_true",
                        help="required with --scope rule: the approval then suppresses EVERY finding "
                             "of that rule in every file, now and in future PRs")
    args = parser.parse_args(argv)
    if args.scope == "rule" and not args.confirm_rule_scope:
        print("error: --scope rule suppresses every finding of this rule in every file. "
              "Re-run with --confirm-rule-scope if that is intended; otherwise use --scope file.",
              file=sys.stderr)
        return 2
    try:
        from .finalize import approve_from_intermediate
        fp_store = os.path.join(os.path.realpath(args.repo), "security_agent", "false_positives.json")
        record = approve_from_intermediate(
            args.input, args.finding_id, args.reason, args.approved_by,
            args.scope, fp_store=fp_store)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"Human-approved false positive recorded ({record['scope']} scope).")
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print("usage: python -m security_agent.m4_cli {pipeline|finalize|approve-fp} ...", file=sys.stderr)
        return 2
    command, *rest = argv
    if command == "pipeline":
        return _pipeline(rest)
    if command == "finalize":
        return _finalize(rest)
    if command == "approve-fp":
        return _approve_fp(rest)
    print(f"unknown Member 4 command: {command}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
