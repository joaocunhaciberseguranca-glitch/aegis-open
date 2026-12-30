"""MITRE ATT&CK Navigator / DeTT&CT Layer JSON exporter driven by empirical audit & NDR evidence."""

from __future__ import annotations

from typing import Any

from .fim import FIMReport
from .models import AuditReport
from .ndr_models import NDRReport
from .rootkit_hunt import HuntReport

COLOR_RED = "#e74c3c"     # Active WARNING or HIGH/CRITICAL NDR alert
COLOR_YELLOW = "#f1c40f"  # Pending SUGGESTION or MEDIUM NDR alert
COLOR_GREEN = "#2ecc71"   # Verified PASS control with no open alert


def build_navigator_layer(
    audit_report: AuditReport | None = None,
    ndr_report: NDRReport | None = None,
    fim_report: FIMReport | None = None,
    hunt_report: HuntReport | None = None,
    layer_name: str = "aegis-open Empirical Coverage & Risk Layer",
) -> dict[str, Any]:
    """Build a MITRE ATT&CK Navigator v4.5 compatible Enterprise layer from real findings."""
    tech_state: dict[str, dict[str, Any]] = {}

    def _update(tid: str, score: int, color: str, comment: str) -> None:
        clean_tid = tid.strip().upper()
        if not clean_tid.startswith("T"):
            return
        cur = tech_state.get(clean_tid)
        if cur is None:
            tech_state[clean_tid] = {
                "techniqueID": clean_tid,
                "score": score,
                "color": color,
                "comment": comment,
                "enabled": True,
            }
        else:
            # Escalate to highest risk score (5 > 3 > 1)
            if score > cur["score"]:
                cur["score"] = score
                cur["color"] = color
            if comment not in cur["comment"]:
                cur["comment"] = f"{cur['comment']} | {comment}"

    if audit_report is not None:
        for f in audit_report.findings:
            if not f.mitre or f.status == "SKIPPED":
                continue
            if f.status == "WARNING":
                _update(f.mitre, 5, COLOR_RED, f"[{f.check_id}] WARNING: {f.title}")
            elif f.status == "SUGGESTION":
                _update(f.mitre, 3, COLOR_YELLOW, f"[{f.check_id}] SUGGESTION: {f.title}")
            elif f.status == "PASS":
                _update(f.mitre, 1, COLOR_GREEN, f"[{f.check_id}] PASS: {f.title}")

    if ndr_report is not None:
        for a in ndr_report.alerts:
            if not a.mitre:
                continue
            if a.severity in {"critical", "high"}:
                _update(a.mitre, 5, COLOR_RED, f"[{a.rule_id}] NDR {a.severity.upper()} ({a.risk_score}/100): {a.title}")
            else:
                _update(a.mitre, 3, COLOR_YELLOW, f"[{a.rule_id}] NDR {a.severity.upper()} ({a.risk_score}/100): {a.title}")

    if fim_report is not None:
        for c in fim_report.changes:
            if not c.mitre:
                continue
            if c.severity in {"critical", "high"}:
                _update(c.mitre, 5, COLOR_RED, f"[FIM:{c.change_type}] {c.severity.upper()}: {c.path}")
            else:
                _update(c.mitre, 3, COLOR_YELLOW, f"[FIM:{c.change_type}] {c.severity.upper()}: {c.path}")

    if hunt_report is not None:
        for hf in hunt_report.findings:
            if not hf.mitre:
                continue
            if hf.severity in {"critical", "high"}:
                _update(hf.mitre, 5, COLOR_RED, f"[{hf.rule_id}] HUNT {hf.severity.upper()}: {hf.title}")
            else:
                _update(hf.mitre, 3, COLOR_YELLOW, f"[{hf.rule_id}] HUNT {hf.severity.upper()}: {hf.title}")

    return {
        "name": layer_name,
        "versions": {
            "attack": "16",
            "navigator": "5.1.0",
            "layer": "4.5",
        },
        "domain": "enterprise-attack",
        "description": "Generated empirically by aegis-open (Red=Warning/NDR Alert, Yellow=Suggestion, Green=Verified Pass).",
        "gradient": {
            "colors": [COLOR_GREEN, COLOR_YELLOW, COLOR_RED],
            "minValue": 1,
            "maxValue": 5,
        },
        "legendItems": [
            {"label": "Verified Hardened / PASS (Score 1)", "color": COLOR_GREEN},
            {"label": "Hardening Suggestion / Medium NDR (Score 3)", "color": COLOR_YELLOW},
            {"label": "Active Warning / High-Critical NDR (Score 5)", "color": COLOR_RED},
        ],
        "techniques": sorted(tech_state.values(), key=lambda t: (-t["score"], t["techniqueID"])),
    }


def build_navigator_layer_from_dicts(
    *,
    audit_dict: dict[str, Any] | None = None,
    ndr_dict: dict[str, Any] | None = None,
    fim_dict: dict[str, Any] | None = None,
    hunt_dict: dict[str, Any] | None = None,
    layer_name: str = "aegis-open Unified Empirical Coverage & Risk Layer",
) -> dict[str, Any]:
    """Build a unified ATT&CK Navigator v4.5 layer directly from serialized JSON report dicts."""
    tech_state: dict[str, dict[str, Any]] = {}

    def _update(tid: str, score: int, color: str, comment: str) -> None:
        clean_tid = tid.strip().upper()
        if not clean_tid.startswith("T"):
            return
        cur = tech_state.get(clean_tid)
        if cur is None:
            tech_state[clean_tid] = {
                "techniqueID": clean_tid,
                "score": score,
                "color": color,
                "comment": comment,
                "enabled": True,
            }
        else:
            if score > cur["score"]:
                cur["score"] = score
                cur["color"] = color
            if comment not in cur["comment"]:
                cur["comment"] = f"{cur['comment']} | {comment}"

    for f in (audit_dict or {}).get("findings") or []:
        tid = str(f.get("mitre") or "")
        st = str(f.get("status") or "").upper()
        if not tid or st == "SKIPPED":
            continue
        if st == "WARNING":
            _update(tid, 5, COLOR_RED, f"[{f.get('check_id')}] WARNING: {f.get('title')}")
        elif st == "SUGGESTION":
            _update(tid, 3, COLOR_YELLOW, f"[{f.get('check_id')}] SUGGESTION: {f.get('title')}")
        elif st == "PASS":
            _update(tid, 1, COLOR_GREEN, f"[{f.get('check_id')}] PASS: {f.get('title')}")

    for a in (ndr_dict or {}).get("alerts") or []:
        tid = str(a.get("mitre") or "")
        if not tid:
            continue
        sev = str(a.get("severity") or "").lower()
        sc, col = (5, COLOR_RED) if sev in {"critical", "high"} else (3, COLOR_YELLOW)
        _update(tid, sc, col, f"[{a.get('rule_id')}] NDR {sev.upper()}: {a.get('title')}")

    for c in (fim_dict or {}).get("changes") or []:
        tid = str(c.get("mitre") or "")
        if not tid:
            continue
        sev = str(c.get("severity") or "").lower()
        sc, col = (5, COLOR_RED) if sev in {"critical", "high"} else (3, COLOR_YELLOW)
        _update(tid, sc, col, f"[FIM:{c.get('change_type')}] {sev.upper()}: {c.get('path')}")

    for h in (hunt_dict or {}).get("findings") or []:
        tid = str(h.get("mitre") or "")
        if not tid:
            continue
        sev = str(h.get("severity") or "").lower()
        sc, col = (5, COLOR_RED) if sev in {"critical", "high"} else (3, COLOR_YELLOW)
        _update(tid, sc, col, f"[{h.get('rule_id')}] HUNT {sev.upper()}: {h.get('title')}")

    return {
        "name": layer_name,
        "versions": {"attack": "16", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Unified empirical layer across Audit, FIM, Hunt, and NDR generated by aegis-open.",
        "gradient": {"colors": [COLOR_GREEN, COLOR_YELLOW, COLOR_RED], "minValue": 1, "maxValue": 5},
        "legendItems": [
            {"label": "Verified Hardened / PASS (Score 1)", "color": COLOR_GREEN},
            {"label": "Hardening Suggestion / Medium Alert (Score 3)", "color": COLOR_YELLOW},
            {"label": "Active Warning / High-Critical Alert (Score 5)", "color": COLOR_RED},
        ],
        "techniques": sorted(tech_state.values(), key=lambda t: (-t["score"], t["techniqueID"])),
    }
