"""Lynis-inspired CLI for aegis-open Secure-by-Default Auditor (Windows & Linux)."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .ai_guard import (
    render_ai_guard_markdown,
    render_ai_guard_terminal,
    run_ai_guard,
)
from .allowlist import (
    UserAllowlistStore,
    discover_local_safe_ips,
    render_allowlist_terminal,
)
from .code_audit import (
    render_code_audit_markdown,
    render_code_audit_terminal,
    run_code_audit,
)
from .collectors import collect_local_snapshot, load_snapshot_file
from .dfir_triage import (
    create_forensic_bundle,
    render_triage_markdown,
    render_triage_terminal,
    run_dfir_triage,
)
from .diff import diff_reports, render_diff_terminal
from .fim import (
    FIMStore,
    check_fim_baseline,
    deploy_deception_canaries,
    init_fim_baseline,
    render_fim_markdown,
    render_fim_terminal,
    watch_fim_baseline,
)
from .fleet_report import (
    build_fleet_report,
    render_fleet_html,
    render_fleet_terminal,
)
from .grc_report import (
    build_grc_dossier,
    render_dossier_html,
    render_dossier_markdown,
    render_dossier_terminal,
)
from .hardening import render_hardening_script, render_hardening_terminal
from .ips_engine import (
    build_ips_plan,
    generate_monitor_setup,
    record_ips_audit,
    render_ips_rollback_script,
    render_ips_script,
    render_ips_terminal,
    render_suricata_drop_rules,
)
from .live_ids import collect_live_host_events
from .models import AuditReport
from .navigator import build_navigator_layer, build_navigator_layer_from_dicts
from .ndr_baseline import NDRBaselineStore
from .ndr_engine import analyze_ndr_events
from .ndr_models import NDRReport
from .ndr_parsers import load_events_from_files, load_events_incremental
from .rbvm import (
    AssetContext,
    load_intel_cache,
    prioritize_packages,
    render_rbvm_terminal,
)
from .rootkit_hunt import (
    load_hunt_snapshot,
    render_hunt_markdown,
    render_hunt_terminal,
    run_local_hunt,
)
from .rules import evaluate_snapshot
from .sarif import build_sarif_log
from .sbom import (
    build_sbom_from_project,
    build_sbom_from_snapshot,
    render_sbom_terminal,
)
from .sentinel import (
    SentinelStateStore,
    render_sentinel_terminal,
    run_sentinel_loop,
)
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

    if args.out_navigator:
        out_n = Path(args.out_navigator)
        out_n.parent.mkdir(parents=True, exist_ok=True)
        layer = build_navigator_layer(
            audit_report=report,
            layer_name=f"aegis-open Audit ({report.hostname_label})",
        )
        out_n.write_text(json.dumps(layer, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.out_sarif:
        out_s = Path(args.out_sarif)
        out_s.parent.mkdir(parents=True, exist_ok=True)
        sarif_doc = build_sarif_log(audit_dict=report.to_dict())
        out_s.write_text(json.dumps(sarif_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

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
        with open(out_s, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(render_hardening_script(report))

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
    if args.fail_on_regression and (d["index_delta"] < 0 or len(d["regressed"]) > 0):
        return 2
    return 0


def _cmd_rbvm(args: argparse.Namespace) -> int:
    try:
        snapshot = load_snapshot_file(Path(args.snapshot)) if args.snapshot else collect_local_snapshot()
        intel = load_intel_cache(Path(args.intel_cache))
        context = AssetContext(
            tier=args.asset_tier,
            internet_facing=bool(args.internet_facing),
            handles_pii=bool(args.handles_pii),
        )
    except ValueError as exc:
        sys.stderr.write(f"[ERROR] {exc}\n")
        return 1

    results = prioritize_packages(snapshot.packages, intel, context)
    if args.out_json:
        out_j = Path(args.out_json)
        out_j.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "hostname_label": snapshot.hostname_label,
            "asset_context": {
                "tier": context.tier,
                "internet_facing": context.internet_facing,
                "handles_pii": context.handles_pii,
            },
            "total_packages": len(snapshot.packages),
            "vulnerabilities": [v.to_dict() for v in results],
        }
        out_j.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    sys.stdout.write(render_rbvm_terminal(results, context, len(snapshot.packages)))
    if args.fail_on_p0 and any(v.priority == "P0" for v in results):
        return 2
    return 0


def _render_ndr_terminal(report: NDRReport) -> str:
    sep = "=" * 72
    sources_str = ", ".join(f"{k}={v}" for k, v in sorted(report.sources_ingested.items())) or "none"
    lines = [
        sep,
        f"  aegis-open v{__version__} — Lightweight Behavioral NDR & Correlator",
        sep,
        f"  Run ID          : {report.run_id}",
        f"  Mode            : {report.mode.upper()}",
        f"  Sources         : {sources_str} (total={report.total_events}, skipped={report.skipped_lines})",
        f"  Alerts / Risk   : {len(report.alerts)} alert(s) | Max Risk Score: {report.max_risk_score}/100",
        sep,
    ]
    if report.mode == "learn":
        lines.append("\n  [BASELINE UPDATED] Host destinations and Welford volume statistics stored in SQLite.")
        return "\n".join(lines) + "\n"

    if not report.alerts:
        lines.append("\n  [OK] No behavioral anomalies or correlated incidents detected.")
        return "\n".join(lines) + "\n"

    for a in report.alerts:
        lines.append(f"\n  ! [{a.rule_id}] ({a.severity.upper()} | Risk {a.risk_score}/100 | Conf: {a.confidence}) {a.title}")
        lines.append(f"      Entity  : {a.src_entity}  ->  {a.target}  |  MITRE: {a.mitre}")
        lines.append(f"      Why     : {a.explanation}")
        lines.append(f"      Window  : {a.first_seen_utc} .. {a.last_seen_utc} ({a.evidence_count} evidence item(s))")
        lines.append(f"      Action  : {a.recommended_action}")
        if a.iocs:
            lines.append(f"      IoCs    : {', '.join(a.iocs[:8])}")

    if report.extracted_iocs:
        lines.append(f"\n[EXTRACTED EXTERNAL IoCs] ({len(report.extracted_iocs)}) — review before blocking:")
        for ioc in report.extracted_iocs[:15]:
            lines.append(f"  - {ioc}")

    lines.append("")
    lines.append("Note: Human-in-the-loop required before firewall blocking or host isolation.")
    return "\n".join(lines) + "\n"


def _render_ndr_markdown(report: NDRReport) -> str:
    lines = [
        f"# `aegis-open` Behavioral NDR Report (`{report.run_id}`)",
        "",
        f"- **Timestamp (UTC):** `{report.timestamp_utc}`",
        f"- **Mode:** `{report.mode}`",
        f"- **Total Events:** `{report.total_events}` (skipped: `{report.skipped_lines}`)",
        f"- **Max Risk Score:** **{report.max_risk_score} / 100** (`{len(report.alerts)}` alert(s))",
        "",
        "## Alerts",
        "| Rule | Severity | Risk | MITRE | Entity | Target | Explanation |",
        "|---|---|---|---|---|---|---|",
    ]
    for a in report.alerts:
        lines.append(
            f"| `{a.rule_id}` | **{a.severity.upper()}** | {a.risk_score} | `{a.mitre}` | `{a.src_entity}` | `{a.target}` | {a.explanation} |"
        )
    if report.extracted_iocs:
        lines.append("")
        lines.append("## Extracted External IoCs (Review Before Blocking)")
        for ioc in report.extracted_iocs:
            lines.append(f"- `{ioc}`")
    return "\n".join(lines) + "\n"


def _run_ndr_cycle(
    input_paths: list[Path],
    args: argparse.Namespace,
    store: NDRBaselineStore | None,
    use_incremental: bool,
) -> NDRReport:
    if getattr(args, "live", False):
        events, sources = collect_live_host_events()
        skipped = 0
    elif use_incremental:
        if store is None:
            raise RuntimeError("Incremental mode requires a SQLite baseline store.")
        offsets: dict[str, tuple[str, int]] = {}
        for p in input_paths:
            prev = store.get_file_offset(p)
            if prev is not None:
                offsets[str(p.resolve())] = prev
        events, sources, skipped, new_offsets = load_events_incremental(
            input_paths, offsets, forced_source=args.source
        )
        now_utc = datetime.now(timezone.utc).isoformat()
        for fpath_str, (inode, byte_off) in new_offsets.items():
            store.set_file_offset(Path(fpath_str), inode, byte_off, now_utc)
    else:
        events, sources, skipped = load_events_from_files(input_paths, forced_source=args.source)

    ioc_feeds = [Path(p) for p in (getattr(args, "ioc_feed", None) or [])]
    report = analyze_ndr_events(
        events,
        sources,
        skipped_lines=skipped,
        store=store,
        learn=args.learn,
        protected_domains=getattr(args, "protected_domains", None),
        ioc_feed_paths=ioc_feeds or None,
        profile=getattr(args, "profile", "server"),
    )

    if args.out_json:
        out_j = Path(args.out_json)
        out_j.parent.mkdir(parents=True, exist_ok=True)
        out_j.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.out_md:
        out_m = Path(args.out_md)
        out_m.parent.mkdir(parents=True, exist_ok=True)
        out_m.write_text(_render_ndr_markdown(report), encoding="utf-8")

    if args.out_iocs:
        out_i = Path(args.out_iocs)
        out_i.parent.mkdir(parents=True, exist_ok=True)
        out_i.write_text("\n".join(report.extracted_iocs) + ("\n" if report.extracted_iocs else ""), encoding="utf-8")

    if args.out_navigator:
        out_n = Path(args.out_navigator)
        out_n.parent.mkdir(parents=True, exist_ok=True)
        layer = build_navigator_layer(
            ndr_report=report,
            layer_name=f"aegis-open NDR ({report.run_id})",
        )
        out_n.write_text(json.dumps(layer, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return report


def _cmd_ndr(args: argparse.Namespace) -> int:
    is_live = bool(getattr(args, "live", False))
    input_paths = [Path(p) for p in (args.input or [])]
    if not is_live and not input_paths:
        sys.stderr.write("[ERROR] Provide --input <log files> or --live for zero-Suricata host IDS mode.\n")
        return 1
    for p in input_paths:
        if not p.is_file():
            sys.stderr.write(f"[ERROR] Input file not found: {p}\n")
            return 1

    use_incremental = bool((args.incremental or args.watch) and not is_live)
    store = None if args.no_save else NDRBaselineStore(Path(args.db) if args.db else None)
    if (args.learn or use_incremental) and store is None:
        sys.stderr.write("[ERROR] --learn, --incremental, and --watch cannot be combined with --no-save.\n")
        return 1

    if not args.watch:
        report = _run_ndr_cycle(input_paths, args, store, use_incremental)
        sys.stdout.write(_render_ndr_terminal(report))
        return 0

    cycle = 0
    max_cycles = args.max_cycles
    interval = max(0.0, float(args.interval))
    try:
        while True:
            cycle += 1
            report = _run_ndr_cycle(input_paths, args, store, use_incremental=True)
            if report.total_events > 0 or cycle == 1:
                sys.stdout.write(_render_ndr_terminal(report))
                sys.stdout.flush()
            if max_cycles is not None and cycle >= max_cycles:
                break
            if interval > 0:
                time.sleep(interval)
    except KeyboardInterrupt:
        sys.stdout.write("\n[INFO] aegis-open NDR watch stopped cleanly.\n")
    return 0


def _cmd_fim(args: argparse.Namespace) -> int:
    store = FIMStore(Path(args.db) if args.db else None)
    action = args.fim_action

    if action == "list":
        rows = store.list_baselines()
        if not rows:
            sys.stdout.write("No FIM baselines recorded yet.\n")
            return 0
        for r in rows:
            sys.stdout.write(
                f"- {r['baseline_name']} | created={r['created_utc']} | files={r['file_count']} | roots={r['roots_json']}\n"
            )
        return 0

    if action == "init":
        targets = [Path(p) for p in args.paths]
        if getattr(args, "create_canaries", False):
            canary_target = targets[0] if targets and targets[0].is_dir() else (targets[0].parent if targets else Path.cwd())
            created = deploy_deception_canaries(canary_target)
            sys.stdout.write(f"[DECEPTION] Deployed {len(created)} synthetic anti-ransomware/infostealer canary file(s) in {canary_target}.\n")
        report = init_fim_baseline(args.name, targets, store, max_files=args.max_files)
        sys.stdout.write(render_fim_terminal(report))
        return 0

    if action == "check":
        override = [Path(p) for p in args.paths] if args.paths else None
        try:
            report = check_fim_baseline(args.name, store, override_targets=override, max_files=args.max_files)
        except ValueError as exc:
            sys.stderr.write(f"[ERROR] {exc}\n")
            return 1

        if args.out_json:
            out_j = Path(args.out_json)
            out_j.parent.mkdir(parents=True, exist_ok=True)
            out_j.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        if args.out_md:
            out_m = Path(args.out_md)
            out_m.parent.mkdir(parents=True, exist_ok=True)
            out_m.write_text(render_fim_markdown(report), encoding="utf-8")

        if args.out_navigator:
            out_n = Path(args.out_navigator)
            out_n.parent.mkdir(parents=True, exist_ok=True)
            layer = build_navigator_layer(
                fim_report=report,
                layer_name=f"aegis-open FIM ({report.baseline_name})",
            )
            out_n.write_text(json.dumps(layer, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        if args.out_sarif:
            out_s = Path(args.out_sarif)
            out_s.parent.mkdir(parents=True, exist_ok=True)
            out_s.write_text(
                json.dumps(build_sarif_log(fim_dict=report.to_dict()), indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )

        sys.stdout.write(render_fim_terminal(report))
        if args.fail_on_change and report.changes:
            return 2
        return 0

    if action == "watch":
        try:
            reports = watch_fim_baseline(
                args.name,
                store,
                interval_seconds=float(args.interval),
                max_cycles=args.max_cycles,
                notify=bool(args.notify),
                alert_log=Path(args.alert_log) if args.alert_log else None,
                max_files=int(args.max_files),
            )
        except ValueError as exc:
            sys.stderr.write(f"[ERROR] {exc}\n")
            return 1
        except KeyboardInterrupt:
            sys.stdout.write("\n[STOPPED] aegis-open fim watch terminated cleanly.\n")
            return 0
        if reports:
            sys.stdout.write(render_fim_terminal(reports[-1]))
        return 0

    sys.stderr.write(f"[ERROR] Unknown fim action: {action}\n")
    return 1


def _cmd_hunt(args: argparse.Namespace) -> int:
    try:
        report = load_hunt_snapshot(Path(args.snapshot)) if args.snapshot else run_local_hunt()
    except ValueError as exc:
        sys.stderr.write(f"[ERROR] {exc}\n")
        return 1

    if args.out_json:
        out_j = Path(args.out_json)
        out_j.parent.mkdir(parents=True, exist_ok=True)
        out_j.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.out_md:
        out_m = Path(args.out_md)
        out_m.parent.mkdir(parents=True, exist_ok=True)
        out_m.write_text(render_hunt_markdown(report), encoding="utf-8")

    if args.out_navigator:
        out_n = Path(args.out_navigator)
        out_n.parent.mkdir(parents=True, exist_ok=True)
        layer = build_navigator_layer(
            hunt_report=report,
            layer_name=f"aegis-open Hunt ({report.hostname_label})",
        )
        out_n.write_text(json.dumps(layer, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.out_sarif:
        out_s = Path(args.out_sarif)
        out_s.parent.mkdir(parents=True, exist_ok=True)
        out_s.write_text(
            json.dumps(build_sarif_log(hunt_dict=report.to_dict()), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    sys.stdout.write(render_hunt_terminal(report))
    if args.fail_on_finding and report.findings:
        return 2
    return 0


def _cmd_triage(args: argparse.Namespace) -> int:
    targets = [Path(p) for p in args.paths] if args.paths else None
    report = run_dfir_triage(
        scan_paths=targets,
        check_host_antiforensics=not bool(args.no_host_checks),
        max_files=int(args.max_files),
    )

    if args.out_json:
        out_j = Path(args.out_json)
        out_j.parent.mkdir(parents=True, exist_ok=True)
        out_j.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.out_md:
        out_m = Path(args.out_md)
        out_m.parent.mkdir(parents=True, exist_ok=True)
        out_m.write_text(render_triage_markdown(report), encoding="utf-8")

    sys.stdout.write(render_triage_terminal(report) + "\n")
    if args.fail_on_finding and report.findings:
        return 2
    return 0


def _cmd_forensic_bundle(args: argparse.Namespace) -> int:
    artifacts = [Path(p) for p in args.artifacts]
    try:
        summary = create_forensic_bundle(
            Path(args.out),
            artifacts,
            case_id=args.case,
            notes=args.notes or "",
        )
    except ValueError as exc:
        sys.stderr.write(f"[ERROR] {exc}\n")
        return 1

    sep = "=" * 72
    sys.stdout.write(
        "\n".join(
            [
                sep,
                f"  aegis-open v{__version__} — ISO/IEC 27037 Sealed Forensic Evidence Bundle",
                sep,
                f"  Bundle ID        : {summary['bundle_id']}",
                f"  Case ID          : {summary['case_id']}",
                f"  Output Archive   : {summary['bundle_path']}",
                f"  Bundle SHA-256   : {summary['bundle_sha256']}",
                f"  Artifacts Sealed : {summary['artifact_count']} | Autopsy Hashes: {summary['autopsy_hash_count']}",
                sep,
                "  Includes: artifacts/*, manifest.sha256, chain_of_custody.json, autopsy_hashset.txt",
            ]
        )
        + "\n"
    )
    return 0


def _load_optional_json(path_str: str | None, label: str) -> dict[str, object] | None:
    if not path_str:
        return None
    p = Path(path_str)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Unable to read {label} JSON '{p}': {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{label} JSON '{p}' must be a JSON object.")  # noqa: TRY004
    return data


def _cmd_ai_guard(args: argparse.Namespace) -> int:
    targets = [Path(p) for p in args.paths] if args.paths else None
    report = run_ai_guard(
        scan_paths=targets,
        agent_log=Path(args.agent_log) if args.agent_log else None,
        check_local_ports=not bool(args.no_port_check),
        max_files=int(args.max_files),
    )
    if args.out_json:
        out_j = Path(args.out_json)
        out_j.parent.mkdir(parents=True, exist_ok=True)
        out_j.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.out_md:
        out_m = Path(args.out_md)
        out_m.parent.mkdir(parents=True, exist_ok=True)
        out_m.write_text(render_ai_guard_markdown(report), encoding="utf-8")
    sys.stdout.write(render_ai_guard_terminal(report))
    if args.fail_on_finding and report.findings:
        return 2
    return 0


def _cmd_sentinel(args: argparse.Namespace) -> int:
    state_store = SentinelStateStore(Path(args.db) if args.db else None)
    fim_store = FIMStore(state_store.db_path)
    try:
        reports = run_sentinel_loop(
            state_store,
            interval_seconds=float(args.interval),
            max_cycles=args.max_cycles,
            triage_paths=[Path(p) for p in args.paths] if args.paths else None,
            fim_baseline_name=args.fim_baseline,
            fim_store=fim_store,
            ai_paths=[Path(p) for p in args.ai_paths] if args.ai_paths else None,
            agent_log=Path(args.agent_log) if args.agent_log else None,
            include_hunt=not bool(args.no_hunt),
            check_host_antiforensics=not bool(args.no_host_checks),
            notify=bool(args.notify),
            alert_log=Path(args.alert_log) if args.alert_log else None,
            auto_bundle_dir=Path(args.auto_bundle) if args.auto_bundle else None,
        )
    except KeyboardInterrupt:
        sys.stdout.write("\n[STOPPED] aegis-open sentinel terminated cleanly.\n")
        return 0

    last_rep = reports[-1]
    if args.out_json:
        out_j = Path(args.out_json)
        out_j.parent.mkdir(parents=True, exist_ok=True)
        out_j.write_text(json.dumps(last_rep.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    sys.stdout.write(render_sentinel_terminal(last_rep))
    if args.fail_on_finding and last_rep.new_alerts:
        return 2
    return 0


def _open_local_file_in_browser(path: Path) -> bool:
    """Open a local HTML dossier in the OS default browser without network/webbrowser imports."""
    resolved = str(path.resolve())
    try:
        if sys.platform.startswith("win") and hasattr(os, "startfile"):
            os.startfile(resolved)  # nosec B606
            return True
        if sys.platform == "darwin":
            opener = shutil.which("open")
            if opener:
                subprocess.Popen([opener, resolved])  # nosec B603
                return True
        else:
            opener = shutil.which("xdg-open")
            if opener:
                subprocess.Popen([opener, resolved])  # nosec B603
                return True
    except OSError:
        return False
    return False


def _maybe_open_html(html_path: Path, *, open_now: bool = False, no_open: bool = False) -> None:
    if no_open:
        return
    should_open = open_now
    if not should_open and sys.stdin.isatty() and sys.stdout.isatty():
        try:
            ans = input(f"\nOpen HTML dossier in default browser now? ({html_path}) [y/N]: ").strip().lower()
            should_open = ans in {"y", "yes", "s", "sim"}
        except (EOFError, KeyboardInterrupt):
            should_open = False
    if should_open:
        if _open_local_file_in_browser(html_path):
            sys.stdout.write(f"[OPENED] {html_path.resolve()}\n")
        else:
            sys.stdout.write(f"[INFO] Open manually in your browser: {html_path.resolve()}\n")


def _cmd_allowlist(args: argparse.Namespace) -> int:
    store = UserAllowlistStore(Path(args.file) if args.file else None)
    try:
        if args.allowlist_action == "add":
            data = store.add(ip=args.ip, domain=args.domain, path_str=args.path)
        elif args.allowlist_action == "remove":
            data = store.remove(ip=args.ip, domain=args.domain, path_str=args.path)
        else:
            data = store.load()
    except ValueError as exc:
        sys.stderr.write(f"[ERROR] Invalid allowlist value: {exc}\n")
        return 1
    auto_safe = discover_local_safe_ips()
    sys.stdout.write(render_allowlist_terminal(data, auto_safe, store.path))
    return 0


def _cmd_ips(args: argparse.Namespace) -> int:
    try:
        ndr_d = _load_optional_json(args.ndr_json, "ndr")
    except ValueError as exc:
        sys.stderr.write(f"[ERROR] {exc}\n")
        return 1
    if ndr_d is None:
        sys.stderr.write("[ERROR] Provide --ndr-json <ndr_report.json>.\n")
        return 1

    plan = build_ips_plan(
        ndr_d,
        target=args.target,
        min_risk_score=int(args.min_risk),
        ttl_minutes=int(args.ttl),
        allow_lan=bool(args.allow_lan_containment),
        extra_allowlist=args.allowlist or [],
    )
    if not args.no_save:
        record_ips_audit(plan, Path(args.db) if args.db else None)

    if args.out_script:
        out_s = Path(args.out_script)
        out_s.parent.mkdir(parents=True, exist_ok=True)
        with open(out_s, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(render_ips_script(plan))
    if args.out_rollback:
        out_r = Path(args.out_rollback)
        out_r.parent.mkdir(parents=True, exist_ok=True)
        with open(out_r, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(render_ips_rollback_script(plan))
    if args.out_suricata:
        out_su = Path(args.out_suricata)
        out_su.parent.mkdir(parents=True, exist_ok=True)
        with open(out_su, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(render_suricata_drop_rules(plan))
    if args.out_json:
        out_j = Path(args.out_json)
        out_j.parent.mkdir(parents=True, exist_ok=True)
        out_j.write_text(json.dumps(plan.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    sys.stdout.write(render_ips_terminal(plan))
    return 0


def _cmd_monitor_setup(args: argparse.Namespace) -> int:
    res = generate_monitor_setup(
        os_family=args.os,
        watch_path=args.watch_path,
        profile=args.profile,
        interval_seconds=int(args.interval),
    )
    if args.out_script:
        out_s = Path(args.out_script)
        out_s.parent.mkdir(parents=True, exist_ok=True)
        with open(out_s, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(res["script"])
        sys.stdout.write(f"[WRITTEN] 24/7 dry-run monitor setup script ({res['os_family']}) -> {out_s.resolve()}\n")
    else:
        sys.stdout.write(res["script"])
    return 0


def _cmd_fleet_report(args: argparse.Namespace) -> int:
    inputs = [Path(p) for p in args.inputs]
    report = build_fleet_report(inputs, organization=args.org)
    out_h: Path | None = None
    if args.out_html:
        out_h = Path(args.out_html)
        out_h.parent.mkdir(parents=True, exist_ok=True)
        out_h.write_text(render_fleet_html(report), encoding="utf-8")
    if args.out_json:
        out_j = Path(args.out_json)
        out_j.parent.mkdir(parents=True, exist_ok=True)
        out_j.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    sys.stdout.write(render_fleet_terminal(report))
    if out_h is not None:
        _maybe_open_html(out_h, open_now=bool(args.open), no_open=bool(args.no_open))
    if args.fail_on_critical and report.overall_risk == "CRITICAL":
        return 2
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    try:
        audit_d = _load_optional_json(args.audit_json, "audit")
        rbvm_d = _load_optional_json(args.rbvm_json, "rbvm")
        fim_d = _load_optional_json(args.fim_json, "fim")
        hunt_d = _load_optional_json(args.hunt_json, "hunt")
        ndr_d = _load_optional_json(args.ndr_json, "ndr")
        triage_d = _load_optional_json(getattr(args, "triage_json", None), "triage")
    except ValueError as exc:
        sys.stderr.write(f"[ERROR] {exc}\n")
        return 1

    # If no saved JSON artifacts were provided, run a live read-only local audit + hunt automatically
    if not any([audit_d, rbvm_d, fim_d, hunt_d, ndr_d, triage_d]):
        audit_d = evaluate_snapshot(collect_local_snapshot()).to_dict()
        hunt_d = run_local_hunt().to_dict()

    dossier = build_grc_dossier(
        organization=args.org,
        asset_tier=args.asset_tier,
        internet_facing=bool(args.internet_facing),
        handles_pii=bool(args.handles_pii),
        audit_dict=audit_d,
        rbvm_dict=rbvm_d,
        fim_dict=fim_d,
        hunt_dict=hunt_d,
        ndr_dict=ndr_d,
        triage_dict=triage_d,
    )

    out_h: Path | None = None
    if args.out_html:
        out_h = Path(args.out_html)
        out_h.parent.mkdir(parents=True, exist_ok=True)
        out_h.write_text(render_dossier_html(dossier), encoding="utf-8")

    if args.out_md:
        out_m = Path(args.out_md)
        out_m.parent.mkdir(parents=True, exist_ok=True)
        out_m.write_text(render_dossier_markdown(dossier), encoding="utf-8")

    if args.out_json:
        out_j = Path(args.out_json)
        out_j.parent.mkdir(parents=True, exist_ok=True)
        out_j.write_text(json.dumps(dossier.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.out_sarif:
        out_s = Path(args.out_sarif)
        out_s.parent.mkdir(parents=True, exist_ok=True)
        sarif_doc = build_sarif_log(
            audit_dict=audit_d,
            rbvm_dict=rbvm_d,
            fim_dict=fim_d,
            hunt_dict=hunt_d,
            ndr_dict=ndr_d,
        )
        out_s.write_text(json.dumps(sarif_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.out_navigator:
        out_n = Path(args.out_navigator)
        out_n.parent.mkdir(parents=True, exist_ok=True)
        layer = build_navigator_layer_from_dicts(
            audit_dict=audit_d,
            ndr_dict=ndr_d,
            fim_dict=fim_d,
            hunt_dict=hunt_d,
            layer_name=f"aegis-open Unified Layer ({dossier.hostname_label})",
        )
        out_n.write_text(json.dumps(layer, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    sys.stdout.write(render_dossier_terminal(dossier))
    if out_h is not None:
        _maybe_open_html(out_h, open_now=bool(args.open), no_open=bool(args.no_open))
    if args.fail_on_critical and dossier.risk_level == "CRITICAL":
        return 2
    return 0


def _cmd_code_audit(args: argparse.Namespace) -> int:
    try:
        report = run_code_audit(Path(args.path), max_files=args.max_files)
    except ValueError as exc:
        sys.stderr.write(f"[ERROR] {exc}\n")
        return 1

    if args.out_json:
        out_j = Path(args.out_json)
        out_j.parent.mkdir(parents=True, exist_ok=True)
        out_j.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.out_md:
        out_m = Path(args.out_md)
        out_m.parent.mkdir(parents=True, exist_ok=True)
        out_m.write_text(render_code_audit_markdown(report), encoding="utf-8")

    if args.out_sarif:
        out_s = Path(args.out_sarif)
        out_s.parent.mkdir(parents=True, exist_ok=True)
        out_s.write_text(
            json.dumps(build_sarif_log(code_audit_dict=report.to_dict()), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    sys.stdout.write(render_code_audit_terminal(report))
    if args.fail_on_high and any(f.severity in {"critical", "high"} for f in report.findings):
        return 2
    return 0


def _cmd_sbom(args: argparse.Namespace) -> int:
    try:
        if args.project:
            sbom = build_sbom_from_project(Path(args.project))
        else:
            snap = load_snapshot_file(Path(args.snapshot)) if args.snapshot else collect_local_snapshot()
            sbom = build_sbom_from_snapshot(snap)
    except ValueError as exc:
        sys.stderr.write(f"[ERROR] {exc}\n")
        return 1

    if args.out_json:
        out_j = Path(args.out_json)
        out_j.parent.mkdir(parents=True, exist_ok=True)
        out_j.write_text(json.dumps(sbom, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    sys.stdout.write(render_sbom_terminal(sbom))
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
    p_audit.add_argument("--out-navigator", default=None, help="Export MITRE ATT&CK / DeTT&CT Navigator layer JSON.")
    p_audit.add_argument("--out-sarif", default=None, help="Export findings as OASIS SARIF 2.1.0 JSON (GitHub Code Scanning).")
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
    p_diff.add_argument("--fail-on-regression", action="store_true", help="Exit with code 2 if posture regressed.")
    p_diff.set_defaults(func=_cmd_diff)

    p_rbvm = sub.add_parser("rbvm", help="Risk-Based Vulnerability Management (CVSS + EPSS + CISA KEV + Asset Context).")
    p_rbvm.add_argument("--intel-cache", required=True, help="Local JSON cache of CVE/CVSS/EPSS/KEV records.")
    p_rbvm.add_argument("--snapshot", default=None, help="Offline host snapshot JSON (defaults to local host inventory).")
    p_rbvm.add_argument("--asset-tier", choices=["workstation", "server", "tier0"], default="workstation", help="Asset criticality tier.")
    p_rbvm.add_argument("--internet-facing", action="store_true", help="Mark asset as internet-exposed.")
    p_rbvm.add_argument("--handles-pii", action="store_true", help="Mark asset as processing personal/GDPR data.")
    p_rbvm.add_argument("--out-json", default=None, help="Write prioritized RBVM results as JSON.")
    p_rbvm.add_argument("--fail-on-p0", action="store_true", help="Exit with code 2 if any P0 (KEV / urgent) vulnerability is found.")
    p_rbvm.set_defaults(func=_cmd_rbvm)

    p_ndr = sub.add_parser("ndr", help="Run lightweight behavioral IDS/NDR (Suricata/Wazuh/DLP or zero-Suricata --live host mode).")
    p_ndr.add_argument("--input", nargs="*", default=None, help="One or more JSON/NDJSON log files (eve.json, alerts.json, dlp_events.json).")
    p_ndr.add_argument("--live", action="store_true", help="Zero-Suricata live host IDS mode (read-only OS sockets + auth failure logs).")
    p_ndr.add_argument("--source", choices=["auto", "suricata", "wazuh", "dlp"], default="auto", help="Force parser type or auto-detect.")
    p_ndr.add_argument("--profile", choices=["personal", "server"], default="server", help="Alert profile: 'personal' (low-noise citizen defaults) or 'server' (full SOC visibility).")
    p_ndr.add_argument("--ioc-feed", nargs="*", default=None, help="Optional offline Threat-Intel IoC files (.txt or .json) for NDR-INTEL-01 matching.")
    p_ndr.add_argument("--learn", action="store_true", help="Learn normal host baseline into SQLite without alerting.")
    p_ndr.add_argument("--incremental", action="store_true", help="Read only newly appended bytes using SQLite offset bookmarks (logrotate-safe).")
    p_ndr.add_argument("--watch", action="store_true", help="Run continuously in 24/7 incremental watch mode (implies --incremental).")
    p_ndr.add_argument("--interval", type=float, default=60.0, help="Polling interval in seconds for --watch mode (default: 60).")
    p_ndr.add_argument("--max-cycles", type=int, default=None, help="Optional maximum cycle count for --watch mode (useful for testing/cron).")
    p_ndr.add_argument("--out-json", default=None, help="Write full NDR report as JSON.")
    p_ndr.add_argument("--out-md", default=None, help="Write NDR report as Markdown.")
    p_ndr.add_argument("--out-iocs", default=None, help="Export external IoCs (1 per line, ready for aegis-ioc-portal review).")
    p_ndr.add_argument("--out-navigator", default=None, help="Export MITRE ATT&CK / DeTT&CT Navigator layer JSON.")
    p_ndr.add_argument("--protected-domains", nargs="*", default=None, help="Organization domains to defend against PhaaS/AiTM typosquatting (e.g., example.org).")
    p_ndr.add_argument("--db", default=None, help="Custom SQLite database path.")
    p_ndr.add_argument("--no-save", action="store_true", help="Do not read/write SQLite baseline or run history.")
    p_ndr.set_defaults(func=_cmd_ndr)

    p_fim = sub.add_parser("fim", help="Cryptographic File Integrity Monitoring (SHA-256 baselines & drift detection).")
    fim_sub = p_fim.add_subparsers(dest="fim_action", required=True)

    p_fim_init = fim_sub.add_parser("init", help="Create or update a named SHA-256 baseline for files/directories.")
    p_fim_init.add_argument("--name", required=True, help="Baseline name (e.g., etc-critical, system-bins).")
    p_fim_init.add_argument("--paths", nargs="+", required=True, help="Files or directories to hash recursively.")
    p_fim_init.add_argument("--create-canaries", action="store_true", help="Plant opt-in synthetic decoy canary files (anti-ransomware/infostealer deception) in the first target directory.")
    p_fim_init.add_argument("--max-files", type=int, default=10_000, help="Maximum files to hash (default: 10000).")
    p_fim_init.add_argument("--db", default=None, help="Custom SQLite database path.")
    p_fim_init.set_defaults(func=_cmd_fim)

    p_fim_check = fim_sub.add_parser("check", help="Verify current files against a stored SHA-256 baseline.")
    p_fim_check.add_argument("--name", required=True, help="Baseline name to check against.")
    p_fim_check.add_argument("--paths", nargs="*", default=None, help="Optional override paths instead of saved roots.")
    p_fim_check.add_argument("--max-files", type=int, default=10_000, help="Maximum files to hash (default: 10000).")
    p_fim_check.add_argument("--db", default=None, help="Custom SQLite database path.")
    p_fim_check.add_argument("--out-json", default=None, help="Write FIM drift report as JSON.")
    p_fim_check.add_argument("--out-md", default=None, help="Write FIM drift report as Markdown.")
    p_fim_check.add_argument("--out-navigator", default=None, help="Export MITRE ATT&CK Navigator layer JSON.")
    p_fim_check.add_argument("--out-sarif", default=None, help="Export FIM drift as OASIS SARIF 2.1.0 JSON.")
    p_fim_check.add_argument("--fail-on-change", action="store_true", help="Exit with code 2 if any change is detected.")
    p_fim_check.set_defaults(func=_cmd_fim)

    p_fim_list = fim_sub.add_parser("list", help="List stored cryptographic FIM baselines.")
    p_fim_list.add_argument("--db", default=None, help="Custom SQLite database path.")
    p_fim_list.set_defaults(func=_cmd_fim)

    p_fim_watch = fim_sub.add_parser("watch", help="Continuously watch a FIM baseline (native offline --notify + SIEM --alert-log).")
    p_fim_watch.add_argument("--name", required=True, help="Baseline name to watch continuously.")
    p_fim_watch.add_argument("--interval", type=float, default=15.0, help="Polling interval in seconds (default: 15).")
    p_fim_watch.add_argument("--max-cycles", type=int, default=None, help="Optional max cycle count (useful for testing/scheduled tasks).")
    p_fim_watch.add_argument("--notify", action="store_true", help="Send native offline OS desktop notifications on NEW CRITICAL alerts.")
    p_fim_watch.add_argument("--alert-log", default=None, help="Append NEW drift alerts as NDJSON for SIEM/Wazuh ingestion.")
    p_fim_watch.add_argument("--max-files", type=int, default=10_000, help="Maximum files to hash per cycle (default: 10000).")
    p_fim_watch.add_argument("--db", default=None, help="Custom SQLite database path.")
    p_fim_watch.set_defaults(func=_cmd_fim)

    p_hunt = sub.add_parser("hunt", help="Read-only persistence & rootkit anomaly hunter (Windows, Linux, macOS & snapshots).")
    p_hunt.add_argument("--snapshot", default=None, help="Evaluate an offline hunt JSON snapshot instead of local host.")
    p_hunt.add_argument("--out-json", default=None, help="Write hunt report as JSON.")
    p_hunt.add_argument("--out-md", default=None, help="Write hunt report as Markdown.")
    p_hunt.add_argument("--out-navigator", default=None, help="Export MITRE ATT&CK Navigator layer JSON.")
    p_hunt.add_argument("--out-sarif", default=None, help="Export hunt findings as OASIS SARIF 2.1.0 JSON.")
    p_hunt.add_argument("--fail-on-finding", action="store_true", help="Exit with code 2 if any persistence/rootkit indicator is found.")
    p_hunt.set_defaults(func=_cmd_hunt)

    p_rep = sub.add_parser(
        "report",
        help="Build unified GRC Risk Assessment Dossier (ISO 27001, NIS2, MaGMa), offline HTML report & SARIF 2.1.0.",
    )
    p_rep.add_argument("--org", default="Local Organization", help="Organization or municipality name for the executive dossier.")
    p_rep.add_argument("--asset-tier", choices=["workstation", "server", "tier0"], default="workstation", help="Asset criticality tier.")
    p_rep.add_argument("--internet-facing", action="store_true", help="Mark asset as internet-exposed.")
    p_rep.add_argument("--handles-pii", action="store_true", help="Mark asset as processing GDPR/personal data.")
    p_rep.add_argument("--audit-json", default=None, help="Optional saved audit JSON report.")
    p_rep.add_argument("--rbvm-json", default=None, help="Optional saved RBVM JSON report.")
    p_rep.add_argument("--fim-json", default=None, help="Optional saved FIM JSON report.")
    p_rep.add_argument("--hunt-json", default=None, help="Optional saved hunt JSON report.")
    p_rep.add_argument("--ndr-json", default=None, help="Optional saved NDR JSON report.")
    p_rep.add_argument("--triage-json", default=None, help="Optional saved DFIR triage JSON report (6th pillar).")
    p_rep.add_argument("--out-html", default=None, help="Write self-contained offline HTML executive dossier (zero external JS).")
    p_rep.add_argument("--open", action="store_true", help="Automatically open generated HTML dossier in default browser.")
    p_rep.add_argument("--no-open", action="store_true", help="Never prompt to open generated HTML dossier (CI/automation friendly).")
    p_rep.add_argument("--out-md", default=None, help="Write Markdown executive dossier.")
    p_rep.add_argument("--out-json", default=None, help="Write structured GRC dossier JSON.")
    p_rep.add_argument("--out-sarif", default=None, help="Write consolidated OASIS SARIF 2.1.0 JSON across all pillars.")
    p_rep.add_argument("--out-navigator", default=None, help="Write unified MITRE ATT&CK Navigator JSON layer across all pillars.")
    p_rep.add_argument("--fail-on-critical", action="store_true", help="Exit with code 2 if overall GRC risk level is CRITICAL.")
    p_rep.set_defaults(func=_cmd_report)

    p_code = sub.add_parser(
        "code-audit",
        help="Offline white-box Secure-by-Default auditor for Dockerfiles, Compose, Nginx, SSH, CI workflows & OWASP hygiene.",
    )
    p_code.add_argument("--path", default=".", help="Local file or repository directory to audit (default: current dir).")
    p_code.add_argument("--max-files", type=int, default=2000, help="Maximum text files to scan (default: 2000).")
    p_code.add_argument("--out-json", default=None, help="Write code-audit report as JSON.")
    p_code.add_argument("--out-md", default=None, help="Write code-audit report as Markdown.")
    p_code.add_argument("--out-sarif", default=None, help="Write OASIS SARIF 2.1.0 JSON with file & line locations.")
    p_code.add_argument("--fail-on-high", action="store_true", help="Exit with code 2 if any HIGH or CRITICAL finding is detected.")
    p_code.set_defaults(func=_cmd_code_audit)

    p_sbom = sub.add_parser(
        "sbom",
        help="Generate a zero-dependency CycloneDX 1.5 SBOM (EU CRA & NIS2 supply-chain compliance).",
    )
    p_sbom.add_argument("--project", default=None, help="Generate project SBOM from a local repo directory (pyproject.toml / requirements*.txt).")
    p_sbom.add_argument("--snapshot", default=None, help="Generate host inventory SBOM from an offline snapshot JSON (defaults to local host).")
    p_sbom.add_argument("--out-json", default=None, help="Write CycloneDX 1.5 SBOM JSON file (e.g., sbom.cdx.json).")
    p_sbom.set_defaults(func=_cmd_sbom)

    p_triage = sub.add_parser(
        "triage",
        help="Live read-only DFIR triage (magic-bytes masquerading, Windows NTFS ADS, timestomping & pre-ransomware/anti-forensics).",
    )
    p_triage.add_argument("--paths", nargs="*", default=None, help="Optional directories/files to inspect (defaults to user Downloads/Desktop).")
    p_triage.add_argument("--no-host-checks", action="store_true", help="Skip host-wide Event Log / shell history / /etc/passwd checks.")
    p_triage.add_argument("--max-files", type=int, default=2000, help="Maximum files to inspect (default: 2000).")
    p_triage.add_argument("--out-json", default=None, help="Write DFIR triage report as JSON.")
    p_triage.add_argument("--out-md", default=None, help="Write DFIR triage report as Markdown.")
    p_triage.add_argument("--fail-on-finding", action="store_true", help="Exit with code 2 if any DFIR indicator is detected.")
    p_triage.set_defaults(func=_cmd_triage)

    p_bundle = sub.add_parser(
        "forensic-bundle",
        help="Create an ISO/IEC 27037 sealed forensic .zip bundle (manifest.sha256, chain_of_custody.json & autopsy_hashset.txt).",
    )
    p_bundle.add_argument("--case", required=True, help="Incident or investigation ID (e.g., INC-2027-001).")
    p_bundle.add_argument("--artifacts", nargs="+", required=True, help="One or more evidence/report files to seal.")
    p_bundle.add_argument("--out", required=True, help="Output .zip path (e.g., incident_bundle.zip).")
    p_bundle.add_argument("--notes", default="", help="Optional chain-of-custody notes.")
    p_bundle.set_defaults(func=_cmd_forensic_bundle)

    p_ai = sub.add_parser(
        "ai-guard",
        help="Deterministic AI & MCP security supervisor (insecure MCP configs, Shadow AI ports, leaked AI keys, Prompt Injection & agent log audit).",
    )
    p_ai.add_argument("--paths", nargs="*", default=None, help="Files or directories to audit for MCP configs, AI keys & Prompt Injection.")
    p_ai.add_argument("--agent-log", default=None, help="Optional AI agent tool-call NDJSON/JSON log to supervise deterministically.")
    p_ai.add_argument("--no-port-check", action="store_true", help="Skip checking local wildcard AI/LLM ports (Ollama/LM Studio/Gradio).")
    p_ai.add_argument("--max-files", type=int, default=1000, help="Maximum files to inspect (default: 1000).")
    p_ai.add_argument("--out-json", default=None, help="Write ai-guard report as JSON.")
    p_ai.add_argument("--out-md", default=None, help="Write ai-guard report as Markdown.")
    p_ai.add_argument("--fail-on-finding", action="store_true", help="Exit with code 2 if any AI security risk is found.")
    p_ai.set_defaults(func=_cmd_ai_guard)

    p_sent = sub.add_parser(
        "sentinel",
        help="Continuous multi-pillar dwell-time reducer (deduplicated SQLite deltas, --notify, --alert-log & --auto-bundle ISO 27037).",
    )
    p_sent.add_argument("--paths", nargs="*", default=None, help="Optional DFIR triage directories.")
    p_sent.add_argument("--fim-baseline", default=None, help="Optional FIM baseline name to monitor in each cycle.")
    p_sent.add_argument("--ai-paths", nargs="*", default=None, help="Optional paths for deterministic ai-guard checks.")
    p_sent.add_argument("--agent-log", default=None, help="Optional AI agent action log to monitor.")
    p_sent.add_argument("--no-hunt", action="store_true", help="Skip persistence/memory hunt in sentinel cycles.")
    p_sent.add_argument("--no-host-checks", action="store_true", help="Skip host-wide anti-forensics/IAB checks.")
    p_sent.add_argument("--interval", type=float, default=300.0, help="Cycle interval in seconds (default: 300).")
    p_sent.add_argument("--max-cycles", type=int, default=1, help="Number of cycles (default: 1; omit/set high for continuous daemon).")
    p_sent.add_argument("--notify", action="store_true", help="Send offline desktop notifications on NEW CRITICAL alerts.")
    p_sent.add_argument("--alert-log", default=None, help="Append NEW deduplicated alerts as NDJSON for SIEM ingestion.")
    p_sent.add_argument("--auto-bundle", default=None, help="Directory to automatically seal ISO/IEC 27037 forensic bundles on NEW CRITICAL signals.")
    p_sent.add_argument("--db", default=None, help="Custom SQLite database path.")
    p_sent.add_argument("--out-json", default=None, help="Write latest sentinel cycle report as JSON.")
    p_sent.add_argument("--fail-on-finding", action="store_true", help="Exit with code 2 if NEW alerts were triggered.")
    p_sent.set_defaults(func=_cmd_sentinel)

    p_fleet = sub.add_parser(
        "fleet-report",
        help="Consolidate saved aegis-open JSON reports across multiple Windows/Linux/macOS hosts into one Executive Fleet HTML Dossier.",
    )
    p_fleet.add_argument("--inputs", nargs="+", required=True, help="Directories or JSON report files from multiple hosts.")
    p_fleet.add_argument("--org", default="Enterprise Fleet", help="Organization name for the executive fleet dossier.")
    p_fleet.add_argument("--out-html", default=None, help="Write self-contained offline Fleet HTML Dossier.")
    p_fleet.add_argument("--open", action="store_true", help="Automatically open generated Fleet HTML dossier in default browser.")
    p_fleet.add_argument("--no-open", action="store_true", help="Never prompt to open generated Fleet HTML dossier (CI/automation friendly).")
    p_fleet.add_argument("--out-json", default=None, help="Write consolidated Fleet JSON report.")
    p_fleet.add_argument("--fail-on-critical", action="store_true", help="Exit with code 2 if overall fleet risk is CRITICAL.")
    p_fleet.set_defaults(func=_cmd_fleet_report)

    p_al = sub.add_parser(
        "allowlist",
        help="Inspect Zero-Config Auto-Allowlist (gateway, DNS, SSH) and manage trusted user IPs/domains/paths.",
    )
    al_sub = p_al.add_subparsers(dest="allowlist_action", required=True)
    p_al_show = al_sub.add_parser("show", help="Show auto-protected infrastructure IPs and user exclusions.")
    p_al_show.add_argument("--file", default=None, help="Custom allowlist JSON file path.")
    p_al_show.set_defaults(func=_cmd_allowlist)
    for act in ("add", "remove"):
        p_al_act = al_sub.add_parser(act, help=f"{act.title()} a trusted IP/CIDR, domain, or FIM path exclusion.")
        p_al_act.add_argument("--ip", default=None, help="Trusted IP or CIDR (e.g., 203.0.113.10 or 10.0.0.0/24).")
        p_al_act.add_argument("--domain", default=None, help="Trusted domain (e.g., internal.example.org).")
        p_al_act.add_argument("--path", default=None, help="Trusted directory/file excluded from FIM.")
        p_al_act.add_argument("--file", default=None, help="Custom allowlist JSON file path.")
        p_al_act.set_defaults(func=_cmd_allowlist)

    p_ips = sub.add_parser(
        "ips",
        help="Guarded IPS containment planner (fail2ban-style dry-run + rollback + Suricata drop.rules with Auto-Allowlist).",
    )
    p_ips.add_argument("--ndr-json", required=True, help="Saved NDR JSON report to evaluate for high-confidence containment.")
    p_ips.add_argument("--target", choices=["auto", "windows", "linux-nft", "linux-ufw", "macos-pf", "suricata"], default="auto", help="Firewall/IPS output format.")
    p_ips.add_argument("--min-risk", type=int, default=80, help="Minimum alert risk score required before proposing block (default: 80).")
    p_ips.add_argument("--ttl", type=int, default=60, help="Suggested block timeout in minutes for nftables/fail2ban-style expiry (default: 60).")
    p_ips.add_argument("--allow-lan-containment", action="store_true", help="Permit proposing blocks for RFC1918 LAN IPs (off by default).")
    p_ips.add_argument("--allowlist", nargs="*", default=None, help="Additional trusted IPs/CIDRs that must never be blocked.")
    p_ips.add_argument("--out-script", default=None, help="Write dry-run firewall containment script.")
    p_ips.add_argument("--out-rollback", default=None, help="Write immediate 1-step rollback ('panic undo') script.")
    p_ips.add_argument("--out-suricata", default=None, help="Write Suricata IPS drop rules (aegis_drop.rules).")
    p_ips.add_argument("--out-json", default=None, help="Write structured IPS plan JSON.")
    p_ips.add_argument("--db", default=None, help="Custom SQLite database path for IPS audit trail.")
    p_ips.add_argument("--no-save", action="store_true", help="Do not record IPS plan in SQLite audit log.")
    p_ips.set_defaults(func=_cmd_ips)

    p_mon = sub.add_parser(
        "monitor-setup",
        help="Generate ready-to-review 24/7 continuous monitoring setup (Windows Task Scheduler / macOS launchd / Linux systemd).",
    )
    p_mon.add_argument("--os", choices=["auto", "windows", "linux", "macos"], default="auto", help="Target OS (default: auto).")
    p_mon.add_argument("--watch-path", default=None, help="Directory to protect with FIM 2.0 + canaries.")
    p_mon.add_argument("--profile", choices=["personal", "server"], default="personal", help="Monitoring profile (default: personal).")
    p_mon.add_argument("--interval", type=int, default=300, help="Sentinel sweep interval in seconds (default: 300).")
    p_mon.add_argument("--out-script", default=None, help="Write dry-run setup script to file instead of stdout.")
    p_mon.set_defaults(func=_cmd_monitor_setup)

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
