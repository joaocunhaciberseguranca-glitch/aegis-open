"""OASIS SARIF 2.1.0 exporter for aegis-open (GitHub Code Scanning, Azure DevOps, DefectDojo).

100% Python stdlib, zero network. Converts findings from audit, rbvm, fim, hunt, and ndr
into a single valid SARIF 2.1.0 document with deduplicated rule metadata.
"""

from __future__ import annotations

from typing import Any

from . import __version__

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def _sarif_level(severity: str, status: str = "") -> str:
    sev = severity.strip().lower()
    st = status.strip().upper()
    if st == "SUGGESTION":
        return "warning"
    if sev in {"critical", "high"} or st == "WARNING":
        return "error"
    if sev == "medium":
        return "warning"
    return "note"


def build_sarif_log(
    *,
    audit_dict: dict[str, Any] | None = None,
    rbvm_dict: dict[str, Any] | None = None,
    fim_dict: dict[str, Any] | None = None,
    hunt_dict: dict[str, Any] | None = None,
    ndr_dict: dict[str, Any] | None = None,
    code_audit_dict: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a valid SARIF 2.1.0 log from any combination of aegis-open JSON reports."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    def _add_rule(rule_id: str, name: str, short_desc: str, tags: list[str], default_level: str) -> None:
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": name,
                "shortDescription": {"text": short_desc},
                "defaultConfiguration": {"level": default_level},
                "properties": {"tags": sorted({t for t in tags if t})},
            }

    def _add_result(
        rule_id: str,
        level: str,
        message: str,
        artifact_uri: str,
        props: dict[str, Any],
        start_line: int | None = None,
    ) -> None:
        clean_uri = artifact_uri.replace("\\", "/") or "host-posture"
        phys: dict[str, Any] = {"artifactLocation": {"uri": clean_uri}}
        if start_line is not None and start_line >= 1:
            phys["region"] = {"startLine": int(start_line)}
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": message},
                "locations": [{"physicalLocation": phys}],
                "properties": props,
            }
        )

    if audit_dict:
        host = str(audit_dict.get("hostname_label") or "local-host")
        for f in audit_dict.get("findings") or []:
            status = str(f.get("status") or "").upper()
            if status not in {"WARNING", "SUGGESTION"}:
                continue
            rid = str(f.get("check_id") or "AUDIT-UNKNOWN")
            title = str(f.get("title") or rid)
            sev = str(f.get("severity") or "medium")
            lvl = _sarif_level(sev, status)
            tags = [
                "security",
                "audit",
                str(f.get("cis") or ""),
                f"ISO27001:{f.get('iso27001')}" if f.get("iso27001") else "",
                f"NIS2:{f.get('nis2')}" if f.get("nis2") else "",
                f"MITRE:{f.get('mitre')}" if f.get("mitre") else "",
            ]
            _add_rule(rid, title, title, tags, lvl)
            msg = f"[{status}] {f.get('detail', '')} | Dry-run: {f.get('remediation_dry_run', '')}"
            _add_result(
                rid,
                lvl,
                msg,
                f"host://{host}/audit/{rid}",
                {
                    "source": "audit",
                    "status": status,
                    "severity": sev,
                    "mitre": f.get("mitre", ""),
                    "iso27001": f.get("iso27001", ""),
                    "nis2": f.get("nis2", ""),
                },
            )

    if rbvm_dict:
        host = str(rbvm_dict.get("hostname_label") or "local-host")
        for v in rbvm_dict.get("vulnerabilities") or []:
            rid = str(v.get("cve") or "RBVM-CVE")
            pkg = str(v.get("package") or "package")
            prio = str(v.get("priority") or "P2")
            lvl = "error" if prio in {"P0", "P1"} else "warning"
            tags = ["security", "rbvm", prio]
            if v.get("in_kev"):
                tags.append("CISA-KEV")
            _add_rule(rid, f"Vulnerable package {pkg} ({rid})", str(v.get("summary") or rid), tags, lvl)
            msg = (
                f"[{prio} | Score {v.get('risk_score')}/100] {pkg}=={v.get('installed_version')} "
                f"(CVSS={v.get('cvss')}, EPSS={v.get('epss')}, KEV={v.get('in_kev')}). "
                f"Fix: {v.get('fixed_version') or 'review vendor advisory'}."
            )
            _add_result(
                rid,
                lvl,
                msg,
                f"host://{host}/packages/{pkg}",
                {
                    "source": "rbvm",
                    "priority": prio,
                    "risk_score": v.get("risk_score"),
                    "in_kev": bool(v.get("in_kev")),
                    "sla": v.get("sla", ""),
                },
            )

    if fim_dict:
        bname = str(fim_dict.get("baseline_name") or "default")
        for c in fim_dict.get("changes") or []:
            ctype = str(c.get("change_type") or "MODIFIED")
            rid = f"FIM-{ctype}"
            sev = str(c.get("severity") or "high")
            lvl = _sarif_level(sev)
            mitre = str(c.get("mitre") or "")
            _add_rule(
                rid,
                f"Cryptographic FIM {ctype}",
                f"SHA-256 baseline drift detected ({ctype}).",
                ["security", "fim", f"MITRE:{mitre}" if mitre else ""],
                lvl,
            )
            msg = f"[FIM:{bname}] {ctype}: {c.get('detail', '')} (old={str(c.get('old_sha256', ''))[:16]}, new={str(c.get('new_sha256', ''))[:16]})"
            _add_result(
                rid,
                lvl,
                msg,
                str(c.get("path") or f"fim://{bname}"),
                {"source": "fim", "severity": sev, "mitre": mitre, "baseline": bname},
            )

    if hunt_dict:
        host = str(hunt_dict.get("hostname_label") or "local-host")
        for hf in hunt_dict.get("findings") or []:
            rid = str(hf.get("rule_id") or "HUNT-RULE")
            title = str(hf.get("title") or rid)
            sev = str(hf.get("severity") or "high")
            lvl = _sarif_level(sev)
            mitre = str(hf.get("mitre") or "")
            _add_rule(rid, title, title, ["security", "hunt", f"MITRE:{mitre}" if mitre else ""], lvl)
            ev_preview = "; ".join(str(x) for x in (hf.get("evidence") or [])[:3])
            msg = f"{hf.get('detail', '')} Evidence: {ev_preview} | Guidance: {hf.get('response_guidance', '')}"
            _add_result(
                rid,
                lvl,
                msg,
                f"host://{host}/hunt/{rid}",
                {"source": "hunt", "severity": sev, "mitre": mitre},
            )

    if ndr_dict:
        for a in ndr_dict.get("alerts") or []:
            rid = str(a.get("rule_id") or "NDR-RULE")
            title = str(a.get("title") or rid)
            sev = str(a.get("severity") or "high")
            lvl = _sarif_level(sev)
            mitre = str(a.get("mitre") or "")
            _add_rule(rid, title, title, ["security", "ndr", f"MITRE:{mitre}" if mitre else ""], lvl)
            entity = str(a.get("src_entity") or "unknown")
            target = str(a.get("target") or "unknown")
            msg = f"[{entity} -> {target}] (Risk {a.get('risk_score')}/100) {a.get('explanation', '')}"
            _add_result(
                rid,
                lvl,
                msg,
                f"network://{entity}/{rid}",
                {"source": "ndr", "severity": sev, "mitre": mitre, "risk_score": a.get("risk_score")},
            )

    if code_audit_dict:
        for cf in code_audit_dict.get("findings") or []:
            rid = str(cf.get("rule_id") or "CFG-RULE")
            title = str(cf.get("title") or rid)
            sev = str(cf.get("severity") or "medium")
            lvl = _sarif_level(sev)
            cat = str(cf.get("category") or "config")
            _add_rule(rid, title, title, ["security", "code-audit", cat], lvl)
            msg = f"{cf.get('detail', '')} | Fix: {cf.get('remediation', '')}"
            _add_result(
                rid,
                lvl,
                msg,
                str(cf.get("file_path") or "config"),
                {"source": "code-audit", "severity": sev, "category": cat, "mapping": cf.get("owasp_or_cis", "")},
                start_line=int(cf.get("line") or 1),
            )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "aegis-open",
                        "version": __version__,
                        "informationUri": "https://github.com/joaocunhaciberseguranca-glitch/aegis-open",
                        "rules": [rules_map[k] for k in sorted(rules_map)],
                    }
                },
                "results": results,
            }
        ],
    }
