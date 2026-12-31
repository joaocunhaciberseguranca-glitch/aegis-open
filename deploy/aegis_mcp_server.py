"""Read-Only, Privacy-Preserving Defensive MCP Server ("The Anti-HexStrike").

Pure Python 3.11+ stdlib JSON-RPC 2.0 over stdio (MCP protocol 2024-11-05).
Zero external dependencies, zero open network ports, strictly read-only allowlisted tools.
Never executes arbitrary shell commands and automatically sanitizes sensitive hostnames,
usernames, private IPs, emails, and tokens before returning results to any LLM.

Placeholders are scoped to the active MCP session or explicit ``investigation_id`` so
identical hosts, users, and private IPs correlate consistently across multiple alerts
within the same investigation while remaining unlinkable across unrelated cases.

Run:
    python deploy/aegis_mcp_server.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

# Allow running directly via `python deploy/aegis_mcp_server.py`
REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from aegis_open import __version__
from aegis_open.code_audit import run_code_audit
from aegis_open.collectors import collect_local_snapshot, load_snapshot_file
from aegis_open.fim import FIMStore
from aegis_open.grc_report import build_grc_dossier
from aegis_open.hardening import build_hardening_plan
from aegis_open.mcp_privacy import InvestigationSanitizerRegistry
from aegis_open.rootkit_hunt import load_hunt_snapshot, run_local_hunt
from aegis_open.rules import evaluate_snapshot

PROTOCOL_VERSION = "2024-11-05"

_INVESTIGATION_ID_PROP: dict[str, Any] = {
    "type": "string",
    "description": (
        "Optional investigation/case ID (e.g., 'INC-2026-042'). Keeps host, user, and "
        "private IP placeholders consistent across alerts in the same investigation "
        "while isolating them with an ephemeral salt from unrelated cases."
    ),
}

TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "aegis_audit_local",
        "description": (
            "Run a strictly read-only Secure-by-Default host audit (or offline snapshot) "
            "returning Hardening Index, warnings, suggestions, and CIS/ISO27001/NIS2/MITRE mappings."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "snapshot_path": {"type": "string", "description": "Optional path to an offline audit JSON snapshot."},
                "sanitize": {"type": "boolean", "default": True, "description": "Redact hostnames, usernames, private IPs & secrets (default: true)."},
                "investigation_id": _INVESTIGATION_ID_PROP,
            },
        },
    },
    {
        "name": "aegis_hunt_local",
        "description": (
            "Run the read-only Persistence, Volatile Memory & Rootkit Anomaly Hunter (or offline hunt snapshot). "
            "Never modifies the host and explicitly reports privilege blind spots."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "snapshot_path": {"type": "string", "description": "Optional path to an offline hunt JSON snapshot."},
                "sanitize": {"type": "boolean", "default": True},
                "investigation_id": _INVESTIGATION_ID_PROP,
            },
        },
    },
    {
        "name": "aegis_harden_plan",
        "description": "Generate a prioritized, human-in-the-loop dry-run hardening plan with estimated score gains and rollback commands.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "snapshot_path": {"type": "string", "description": "Optional path to an offline audit JSON snapshot."},
                "sanitize": {"type": "boolean", "default": True},
                "investigation_id": _INVESTIGATION_ID_PROP,
            },
        },
    },
    {
        "name": "aegis_code_audit",
        "description": (
            "Run offline white-box static security audit on a local project directory or file "
            "(Dockerfile, docker-compose, Nginx, sshd_config, CI workflows, secrets & OWASP auth hygiene)."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["target_path"],
            "properties": {
                "target_path": {"type": "string", "description": "Local file or directory path to inspect (read-only)."},
                "sanitize": {"type": "boolean", "default": True},
                "investigation_id": _INVESTIGATION_ID_PROP,
            },
        },
    },
    {
        "name": "aegis_fim_list",
        "description": "List stored SHA-256 cryptographic File Integrity Monitoring (FIM) baselines from local SQLite store.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "db_path": {"type": "string", "description": "Optional custom SQLite DB path."},
                "sanitize": {"type": "boolean", "default": True},
                "investigation_id": _INVESTIGATION_ID_PROP,
            },
        },
    },
    {
        "name": "aegis_grc_summary",
        "description": (
            "Build a unified ISO/IEC 27001:2022, NIS2 Art. 21(2) & MaGMa 4-layer GRC risk assessment summary "
            "from live read-only audit + hunt or offline snapshots."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "organization": {"type": "string", "default": "Local Organization"},
                "asset_tier": {"type": "string", "enum": ["workstation", "server", "tier0"], "default": "workstation"},
                "internet_facing": {"type": "boolean", "default": False},
                "handles_pii": {"type": "boolean", "default": False},
                "audit_snapshot_path": {"type": "string"},
                "hunt_snapshot_path": {"type": "string"},
                "sanitize": {"type": "boolean", "default": True},
                "investigation_id": _INVESTIGATION_ID_PROP,
            },
        },
    },
]

_DEFAULT_REGISTRY = InvestigationSanitizerRegistry()


def execute_tool(
    name: str,
    arguments: dict[str, Any] | None = None,
    *,
    registry: InvestigationSanitizerRegistry | None = None,
) -> dict[str, Any]:
    """Execute one strictly allowlisted read-only defensive tool and return sanitized JSON payload."""
    args = arguments if isinstance(arguments, dict) else {}
    do_sanitize = bool(args.get("sanitize", True))
    raw_inv_id = args.get("investigation_id")
    if raw_inv_id is not None and not isinstance(raw_inv_id, str):
        raise ValueError("'investigation_id' must be a string.")
    investigation_id = raw_inv_id.strip() if isinstance(raw_inv_id, str) else None

    if name == "aegis_audit_local":
        snap_p = args.get("snapshot_path")
        snap = load_snapshot_file(Path(snap_p)) if snap_p else collect_local_snapshot()
        payload: dict[str, Any] = evaluate_snapshot(snap).to_dict()
        extra_hosts = [snap.hostname_label]

    elif name == "aegis_hunt_local":
        snap_p = args.get("snapshot_path")
        rep = load_hunt_snapshot(Path(snap_p)) if snap_p else run_local_hunt()
        payload = rep.to_dict()
        extra_hosts = [rep.hostname_label]

    elif name == "aegis_harden_plan":
        snap_p = args.get("snapshot_path")
        snap = load_snapshot_file(Path(snap_p)) if snap_p else collect_local_snapshot()
        rep = evaluate_snapshot(snap)
        steps = build_hardening_plan(rep)
        payload = {
            "hostname_label": rep.hostname_label,
            "os_family": rep.os_family,
            "hardening_index": rep.hardening_index,
            "steps": [
                {
                    "check_id": s.check_id,
                    "status": s.status,
                    "severity": s.severity,
                    "title": s.title,
                    "estimated_gain_pts": s.estimated_gain_pts,
                    "apply_command": s.apply_command,
                    "rollback_command": s.rollback_command,
                    "caution": s.caution,
                }
                for s in steps
            ],
        }
        extra_hosts = [rep.hostname_label]

    elif name == "aegis_code_audit":
        target_p = args.get("target_path")
        if not target_p or not isinstance(target_p, str):
            raise ValueError("'target_path' string is required for aegis_code_audit.")
        payload = run_code_audit(Path(target_p)).to_dict()
        extra_hosts = []

    elif name == "aegis_fim_list":
        db_p = args.get("db_path")
        store = FIMStore(Path(db_p) if db_p else None)
        payload = {"baselines": store.list_baselines()}
        extra_hosts = []

    elif name == "aegis_grc_summary":
        a_snap = args.get("audit_snapshot_path")
        h_snap = args.get("hunt_snapshot_path")
        audit_d = evaluate_snapshot(load_snapshot_file(Path(a_snap)) if a_snap else collect_local_snapshot()).to_dict()
        hunt_d = (load_hunt_snapshot(Path(h_snap)) if h_snap else run_local_hunt()).to_dict()
        dossier = build_grc_dossier(
            organization=str(args.get("organization") or "Local Organization"),
            asset_tier=str(args.get("asset_tier") or "workstation"),
            internet_facing=bool(args.get("internet_facing", False)),
            handles_pii=bool(args.get("handles_pii", False)),
            audit_dict=audit_d,
            hunt_dict=hunt_d,
        )
        payload = dossier.to_dict()
        extra_hosts = [dossier.hostname_label]

    else:
        raise ValueError(f"Unknown or forbidden MCP tool: {name!r}")

    if do_sanitize:
        active_registry = registry or _DEFAULT_REGISTRY
        sanitizer = active_registry.get(investigation_id, extra_hostnames=extra_hosts)
        payload = sanitizer.sanitize_obj(payload)
        payload["_privacy_sanitized"] = True
        payload["_privacy_scope"] = sanitizer.scope_id
        payload["_redaction_counts"] = sanitizer.stats()
    else:
        payload["_privacy_sanitized"] = False

    return payload


def handle_jsonrpc_request(
    req: dict[str, Any],
    *,
    registry: InvestigationSanitizerRegistry | None = None,
) -> dict[str, Any] | None:
    """Handle a single MCP JSON-RPC 2.0 message and return response dict (or None for notifications)."""
    method = req.get("method")
    req_id = req.get("id")

    # Notifications have no id and require no response
    if req_id is None and isinstance(method, str) and method.startswith("notifications/"):
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {
                    "name": "aegis-open-defensive-mcp",
                    "version": __version__,
                },
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SPEC}}

    if method == "tools/call":
        params = req.get("params") or {}
        tool_name = str(params.get("name") or "")
        tool_args = params.get("arguments") or {}
        try:
            result_obj = execute_tool(tool_name, tool_args, registry=registry)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(result_obj, indent=2, ensure_ascii=False)}],
                    "isError": False,
                },
            }
        except ValueError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"[ERROR] {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> int:
    """Run newline-delimited JSON-RPC 2.0 MCP loop on stdin/stdout (zero network ports)."""
    session_registry = InvestigationSanitizerRegistry()
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            if not isinstance(req, dict):
                raise ValueError("JSON-RPC payload must be an object.")  # noqa: TRY004
        except (json.JSONDecodeError, ValueError) as exc:
            resp: dict[str, Any] | None = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
        else:
            resp = handle_jsonrpc_request(req, registry=session_registry)

        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(serve_stdio())
