"""Lynis-inspired CLI for aegis-open Secure-by-Default Auditor (Windows & Linux)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .collectors import collect_local_snapshot, load_snapshot_file
from .diff import diff_reports, render_diff_terminal
from .hardening import render_hardening_script, render_hardening_terminal
from .models import AuditReport
from .rules import evaluate_snapshot
from .storage import AuditStore


def _render_terminal_report(report: AuditReport) -> str:
    sep = "=" * 72
    lines = [
        sep,
        f"  aegis-open v{__version__} — Secure-by-Default Auditor (Lynis-style)",
        sep,
        f"  Run ID          : {report.run_id}",
        f"  Timestamp (UTC) : {report.timestamp_utc}",
        f"  Host / OS       : {report.hostname_label} ({report.os_family})",
        f"  Hardening Index : {report.hardening_index} / 100",
        (f"  Summary         : {report.passed_count} PASS | {report.warnings_count} WARNINGS | "
        f"{report.suggestions_count} SUGGESTIONS | {report.skipped_count} SKIPPED"),
        sep,
    ]

    warnings = [f for f in report.findings if f.status == "WARNING"]
    suggestions = [f for f in report.findings if f.status == "SUGGESTION"]
    passed = [f for f in report.findings if f.status == "PASS"]
    skipped = [f for f in report.findings if f.status == "SKIPPED"]

    lines.append("\n[WARNINGS — Actionable Security Risks]")
    if not warnings:
        lines.append("  None.")
    for f in warnings:
        mitre_part = f" | MITRE {f.mitre}" if f.mitre else ""
        lines.append(f"  ! [{f.check_id}] ({f.severity.upper()}) {f.title}")
        lines.append(f"      Detail  : {f.detail}")
        lines.append(f"      Dry-run : {f.remediation_dry_run}")
        lines.append(f"      Mapping : {f.cis} | ISO 27001 {f.iso27001} | NIS2 {f.nis2}{mitre_part}")

    lines.append("\n[SUGGESTIONS — Recommended Hardening]")
    if not suggestions:
        lines.append("  None.")
    for f in suggestions:
        mitre_part = f" | MITRE {f.mitre}" if f.mitre else ""
        lines.append(f"  * [{f.check_id}] ({f.severity.upper()}) {f.title}")
        lines.append(f"      Detail  : {f.detail}")
        lines.append(f"      Dry-run : {f.remediation_dry_run}")
        lines.append(f"      Mapping : {f.cis} | ISO 27001 {f.iso27001} | NIS2 {f.nis2}{mitre_part}")

    lines.append(f"\n[PASS] ({len(passed)})")
    for f in passed:
        lines.append(f"  + [{f.check_id}] {f.title} — {f.detail}")

    if skipped:
        lines.append(f"\n[SKIPPED / UNPRIVILEGED] ({len(skipped)})")
        for f in skipped:
            lines.append(f"  ? [{f.check_id}] {f.title} — {f.detail}")

    lines.append("")
    lines.append("Note: Read-only audit. Verify all dry-run remediation commands in staging before applying.")
    return "\n".join(lines) + "\n"


def _render_markdown_report(report: AuditReport) -> str:
    lines = [
        f"# `aegis-open` Security Audit Report — `{report.hostname_label}`",
        "",
        f"- **Run ID:** `{report.run_id}`",
        f"- **Timestamp (UTC):** `{report.timestamp_utc}`",
        f"- **OS Family:** `{report.os_family}`",
        f"- **Hardening Index:** **{report.hardening_index} / 100**",
        (f"- **Counts:** `{report.passed_count}` PASS · `{report.warnings_count}` WARNINGS · "
        f"`{report.suggestions_count}` SUGGESTIONS · `{report.skipped_count}` SKIPPED"),
        "",
        "## Findings",
        "| ID | Status | Severity | Title | CIS | ISO 27001 | NIS2 | Dry-Run Remediation |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for f in report.findings:
        lines.append(
            f"| `{f.check_id}` | **{f.status}** | {f.severity} | {f.title} | {f.cis} | {f.iso27001} | {f.nis2} | `{f.remediation_dry_run}` |"
        )
    lines.append("")
    lines.append("> Read-only guidance. Does not by itself certify GDPR, NIS2, or ISO/IEC 27001 compliance.")
    return "\n".join(lines) + "\n"


def _cmd_audit(args: argparse.Namespace) -> int:
    try:
        snapshot = load_snapshot_file(Path(args.snapshot)) if args.snapshot else collect_local_snapshot()
        report = evaluate_snapshot(snapshot)
    except ValueError as exc:
        sys.stderr.write(f"[ERROR] {exc}\n")
        return 1

    if not args.no_save:
        store = AuditStore(Path(args.db) if args.db else None)
        store.save_report(report)

    if args.out_json:
        out_j = Path(args.out_json)
        out_j.parent.mkdir(parents=True, exist_ok=True)
        out_j.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.out_md:
        out_m = Path(args.out_md)
        out_m.parent.mkdir(parents=True, exist_ok=True)
        out_m.write_text(_render_markdown_report(report), encoding="utf-8")

    sys.stdout.write(_render_terminal_report(report))
    return 0


def _cmd_harden(args: argparse.Namespace) -> int:
    try:
        snapshot = load_snapshot_file(Path(args.snapshot)) if args.snapshot else collect_local_snapshot()
        report = evaluate_snapshot(snapshot)
    except ValueError as exc:
        sys.stderr.write(f"[ERROR] {exc}\n")
        return 1

    if args.out_script:
        out_s = Path(args.out_script)
        out_s.parent.mkdir(parents=True, exist_ok=True)
        out_s.write_text(render_hardening_script(report), encoding="utf-8", newline="\n")

    sys.stdout.write(render_hardening_terminal(report))
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    store = AuditStore(Path(args.db) if args.db else None)
    if args.from_run and args.to_run:
        older = store.get_report(args.from_run)
        newer = store.get_report(args.to_run)
    else:
        rows = store.list_reports(limit=2)
        if len(rows) < 2:
            sys.stderr.write("[ERROR] At least 2 saved audit runs are required to compute a diff.\n")
            return 1
        newer = store.get_report(rows[0]["run_id"])
        older = store.get_report(rows[1]["run_id"])

    if not older or not newer:
        sys.stderr.write("[ERROR] Could not find one or both specified run IDs.\n")
        return 1

    d = diff_reports(older, newer)
    sys.stdout.write(render_diff_terminal(d))
    return 0


def _cmd_history(args: argparse.Namespace) -> int:
    store = AuditStore(Path(args.db) if args.db else None)
    rows = store.list_reports(limit=args.limit)
    if not rows:
        sys.stdout.write("No audit runs recorded yet.\n")
        return 0
    for r in rows:
        sys.stdout.write(
            f"- {r['run_id']} | {r['timestamp_utc']} | {r['hostname_label']} ({r['os_family']}) "
            f"| Index: {r['hardening_index']}/100 | W:{r['warnings_count']} S:{r['suggestions_count']} "
            f"P:{r['passed_count']} SK:{r['skipped_count']}\n"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis-open",
        description="Lightweight, offline-first Secure-by-Default auditor (Lynis-style for Windows & Linux).",
    )
    parser.add_argument("--version", action="version", version=f"aegis-open {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Run a read-only Secure-by-Default host or snapshot audit.")
    p_audit.add_argument("--snapshot", default=None, help="Audit an offline JSON snapshot instead of local host.")
    p_audit.add_argument("--out-json", default=None, help="Write full audit report as JSON.")
    p_audit.add_argument("--out-md", default=None, help="Write audit report as Markdown.")
    p_audit.add_argument("--db", default=None, help="Custom SQLite database path.")
    p_audit.add_argument("--no-save", action="store_true", help="Do not persist this run in SQLite.")
    p_audit.set_defaults(func=_cmd_audit)

    p_harden = sub.add_parser("harden", help="Generate prioritized dry-run hardening suggestions & commented script.")
    p_harden.add_argument("--snapshot", default=None, help="Generate hardening plan from an offline JSON snapshot.")
    p_harden.add_argument("--out-script", default=None, help="Write commented dry-run script (.ps1 or .sh).")
    p_harden.set_defaults(func=_cmd_harden)

    p_diff = sub.add_parser("diff", help="Compare two saved audit runs (defaults to the 2 most recent).")
    p_diff.add_argument("--db", default=None, help="Custom SQLite database path.")
    p_diff.add_argument("--from", dest="from_run", default=None, help="Older run_id.")
    p_diff.add_argument("--to", dest="to_run", default=None, help="Newer run_id.")
    p_diff.set_defaults(func=_cmd_diff)

    p_hist = sub.add_parser("history", help="List previous audit runs from local SQLite store.")
    p_hist.add_argument("--db", default=None, help="Custom SQLite database path.")
    p_hist.add_argument("--limit", type=int, default=20, help="Maximum number of runs to list.")
    p_hist.set_defaults(func=_cmd_history)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
