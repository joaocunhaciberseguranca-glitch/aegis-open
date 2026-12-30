"""Temporal diff engine comparing two persisted AuditReport snapshots."""

from __future__ import annotations

from typing import Any

STATUS_RANK: dict[str, int] = {
    "WARNING": 0,
    "SUGGESTION": 1,
    "SKIPPED": 2,
    # Audit check status label, not a password
    "PASS": 3,  # nosec B105
}


def diff_reports(older: dict[str, Any], newer: dict[str, Any]) -> dict[str, Any]:
    """Compare two audit report dicts and classify regressions vs improvements."""
    old_map = {f["check_id"]: f for f in older.get("findings", [])}
    new_map = {f["check_id"]: f for f in newer.get("findings", [])}

    regressed: list[dict[str, Any]] = []
    improved: list[dict[str, Any]] = []
    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []

    for cid, nf in sorted(new_map.items()):
        of = old_map.get(cid)
        if of is None:
            added.append({"check_id": cid, "title": nf["title"], "status": nf["status"], "severity": nf["severity"]})
            continue
        old_s, new_s = of["status"], nf["status"]
        if old_s != new_s:
            entry = {
                "check_id": cid,
                "title": nf["title"],
                "severity": nf["severity"],
                "from_status": old_s,
                "to_status": new_s,
            }
            if STATUS_RANK.get(new_s, 0) < STATUS_RANK.get(old_s, 0):
                regressed.append(entry)
            else:
                improved.append(entry)

    for cid, of in sorted(old_map.items()):
        if cid not in new_map:
            removed.append({"check_id": cid, "title": of["title"], "status": of["status"]})

    old_idx = int(older.get("hardening_index", 0))
    new_idx = int(newer.get("hardening_index", 0))
    return {
        "from_run_id": older.get("run_id", "?"),
        "to_run_id": newer.get("run_id", "?"),
        "from_timestamp": older.get("timestamp_utc", "?"),
        "to_timestamp": newer.get("timestamp_utc", "?"),
        "from_index": old_idx,
        "to_index": new_idx,
        "index_delta": new_idx - old_idx,
        "regressed": regressed,
        "improved": improved,
        "added": added,
        "removed": removed,
    }


def render_diff_terminal(d: dict[str, Any]) -> str:
    sign = "+" if d["index_delta"] > 0 else ""
    sep = "=" * 72
    lines = [
        sep,
        "  aegis-open — Posture Diff Report",
        sep,
        f"  From : {d['from_run_id']} ({d['from_timestamp']}) | Index: {d['from_index']}/100",
        f"  To   : {d['to_run_id']} ({d['to_timestamp']}) | Index: {d['to_index']}/100",
        f"  Delta: {sign}{d['index_delta']} points",
        sep,
    ]

    lines.append(f"\n[REGRESSED — Worse Security Posture] ({len(d['regressed'])})")
    if not d["regressed"]:
        lines.append("  None.")
    for item in d["regressed"]:
        lines.append(f"  ! [{item['check_id']}] {item['title']}: {item['from_status']} -> {item['to_status']} ({item['severity'].upper()})")

    lines.append(f"\n[IMPROVED — Resolved / Hardened] ({len(d['improved'])})")
    if not d["improved"]:
        lines.append("  None.")
    for item in d["improved"]:
        lines.append(f"  + [{item['check_id']}] {item['title']}: {item['from_status']} -> {item['to_status']}")

    if d["added"]:
        lines.append(f"\n[NEW CHECKS ADDED] ({len(d['added'])})")
        for item in d["added"]:
            lines.append(f"  * [{item['check_id']}] {item['title']}: {item['status']}")

    return "\n".join(lines) + "\n"
