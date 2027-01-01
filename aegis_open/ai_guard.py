"""Deterministic AI & MCP Security Supervisor (aegis-open ai-guard).

100% Python 3.9+ stdlib, zero network egress, zero LLM hallucinations, <15 MB RAM.
Provides practical "AI-Supervising-AI" guardrails for both ordinary end users and enterprises:
- AI-MCP-01    : Insecure MCP server configs (0.0.0.0 exposure, remote HTTP, unrestricted shell, plaintext env secrets)
- AI-SHADOW-01 : Unauthenticated local AI/LLM services exposed on 0.0.0.0 (Ollama :11434, LM Studio :1234, Gradio :7860)
- AI-KEY-01    : Exposed AI provider API keys (OpenAI, Anthropic, Gemini/Google, HuggingFace) — masked in output
- AI-INJ-01    : Hidden Prompt Injection / Trojan Source Unicode steganography (zero-width & Bidi overrides)
- AI-ACT-01    : Deterministic AI Agent Tool-Call / Action Log auditor (--agent-log <jsonl>)
"""

from __future__ import annotations

import json
import platform
import re
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .memory_hunt import run_cmd_status

SKIP_DIRS = frozenset({".git", ".venv", "venv", "node_modules", "__pycache__", ".tox", "dist", "build", ".mypy_cache"})

AI_KEY_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OpenAI API Key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
    ("Anthropic API Key", re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{24,}\b")),
    ("Google / Gemini API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("HuggingFace Token", re.compile(r"\bhf_[A-Za-z0-9]{24,}\b")),
]

# Invisible Unicode characters frequently abused for hidden Prompt Injection & Trojan Source (CVE-2021-42574)
INVISIBLE_STEGO_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069]")

PROMPT_INJECTION_HIJACK_RE = re.compile(
    r"(?i)(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|"
    r"disregard\s+(all\s+)?system\s+prompt|you\s+are\s+now\s+in\s+developer\s+override)"
)
PROMPT_INJECTION_ACTION_RE = re.compile(
    r"(?i)(curl\s+|wget\s+|/etc/shadow|\.ssh/id_|aws/credentials|exfiltrat|send\s+.*(secret|token|key|password)|base64)"
)

UNSAFE_MCP_CMD_RE = re.compile(
    r"(?i)(^|\s)(bash|sh|zsh|cmd(\.exe)?|powershell(\.exe)?|pwsh|sudo)(\s|$)|--allow-all|--dangerously"
)
MCP_CONFIG_NAMES = frozenset({"mcp.json", "claude_desktop_config.json", "mcp_config.json", "mcp_servers.json"})
INSTRUCTION_SCAN_EXTS = frozenset({".md", ".txt", ".json", ".yaml", ".yml", ".env", ".toml", ".cursorrules", ".rules"})

AGENT_DANGEROUS_TARGET_RE = re.compile(
    r"(?i)(/etc/shadow|~/.ssh/id_|\.ssh[\\/]id_|\.aws[\\/]credentials|"
    r"\\sam\b|ntds\.dit|vssadmin\s+delete\s+shadows|wevtutil\s+cl|"
    r"api\.telegram\.org|discord(?:app)?\.com/api/webhooks|"
    r"powershell.*-(?:e|enc|encodedcommand)\s+|curl\s+[^|]+\|\s*(?:ba)?sh)"
)

SHADOW_AI_PORTS: dict[int, str] = {
    11434: "Ollama Local LLM API",
    1234: "LM Studio Local LLM API",
    7860: "Gradio / Local AI WebUI",
}


@dataclass(frozen=True)
class AIGuardFinding:
    rule_id: str
    title: str
    severity: str  # critical | high | medium
    mitre: str
    detail: str
    evidence: list[str]
    guidance: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AIGuardReport:
    run_id: str
    timestamp_utc: str
    hostname_label: str
    scanned_paths: list[str]
    scanned_files: int
    agent_events_checked: int
    findings: list[AIGuardFinding]
    max_severity: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["findings"] = [f.to_dict() for f in self.findings]
        return data


def _mask_secret(raw: str) -> str:
    if len(raw) <= 10:
        return "[REDACTED]"
    return f"{raw[:6]}...{raw[-4:]}"


def _is_placeholder_secret(val: str) -> bool:
    vl = val.lower()
    return any(tok in vl for tok in ("example", "placeholder", "dummy", "changeme", "your_", "xxxx", "test_key", "fake"))


def _inspect_mcp_config(path: Path, text: str) -> list[str]:
    issues: list[str] = []
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        return issues
    if not isinstance(obj, dict):
        return issues

    servers = obj.get("mcpServers") or obj.get("mcp_servers") or obj.get("servers")
    if not isinstance(servers, dict):
        return issues

    for srv_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        cmd = str(cfg.get("command") or "")
        args_val = cfg.get("args")
        args_str = " ".join(str(a) for a in args_val) if isinstance(args_val, list) else str(args_val or "")
        full_cmd = f"{cmd} {args_str}".strip()
        url = str(cfg.get("url") or cfg.get("serverUrl") or "").strip()

        if "0.0.0.0" in full_cmd or "0.0.0.0" in url:  # nosec B104
            issues.append(f"{path.name} [{srv_name}]: MCP server bound to 0.0.0.0 (network-exposed).")
        if url.lower().startswith("http://") and not any(h in url.lower() for h in ("127.0.0.1", "localhost", "[::1]")):
            issues.append(f"{path.name} [{srv_name}]: unencrypted remote HTTP MCP endpoint ({url[:60]}).")
        if UNSAFE_MCP_CMD_RE.search(full_cmd):
            issues.append(f"{path.name} [{srv_name}]: unrestricted shell/privileged command ({full_cmd[:70]}).")

        env_map = cfg.get("env")
        if isinstance(env_map, dict):
            for ek, ev in env_map.items():
                evs = str(ev or "")
                if any(pat.search(evs) for _, pat in AI_KEY_PATTERNS) and not _is_placeholder_secret(evs):
                    issues.append(f"{path.name} [{srv_name}]: plaintext AI API key in env.{ek} ({_mask_secret(evs)}).")
    return issues


def _check_exposed_local_ai_ports() -> list[str]:
    """Read-only check for local AI/LLM services exposed on wildcard 0.0.0.0 / :: interfaces."""
    exposed: list[str] = []
    rc, out, _ = run_cmd_status(["ss", "-tuln"], timeout=5)
    if rc != 0 or not out:
        rc, out, _ = run_cmd_status(["netstat", "-an"], timeout=5)
    if rc != 0 or not out:
        return exposed

    for line in out.splitlines():
        if "listen" not in line.lower():
            continue
        for port, label in SHADOW_AI_PORTS.items():
            if re.search(rf"(?:0\.0\.0\.0|\[::\]|\*|:::?):{port}\b", line) or re.search(
                rf"(?:0\.0\.0\.0|\*)\.{port}\b", line
            ):
                entry = f"0.0.0.0:{port} ({label})"
                if entry not in exposed:
                    exposed.append(entry)
    return exposed


def _audit_agent_action_log(log_path: Path) -> tuple[int, list[str]]:
    """Deterministically audit AI agent tool-call NDJSON/JSON logs for policy violations."""
    violations: list[str] = []
    checked = 0
    if not log_path.is_file():
        return 0, [f"Agent log not found: {log_path}"]
    try:
        raw = log_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return 0, []

    records: list[dict[str, Any]] = []
    stripped = raw.strip()
    if stripped.startswith("["):
        try:
            loaded = json.loads(stripped)
            if isinstance(loaded, list):
                records = [r for r in loaded if isinstance(r, dict)]
        except json.JSONDecodeError:
            pass
    else:
        for ln in raw.splitlines():
            s = ln.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
                if isinstance(obj, dict):
                    records.append(obj)
            except json.JSONDecodeError:
                continue

    for idx, rec in enumerate(records, start=1):
        checked += 1
        tool_name = str(rec.get("tool") or rec.get("tool_name") or rec.get("action") or "agent_call")
        blob = json.dumps(rec, ensure_ascii=False)
        m = AGENT_DANGEROUS_TARGET_RE.search(blob)
        if m:
            violations.append(f"event#{idx} ({tool_name}): restricted pattern matched '{m.group(0)[:48]}'")
    return checked, violations[:20]


def _default_ai_config_paths() -> list[Path]:
    home = Path.home()
    candidates = [
        home / ".cursor" / "mcp.json",
        home / ".config" / "Claude" / "claude_desktop_config.json",
        home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        home / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json",
    ]
    return [p for p in candidates if p.exists()]


def run_ai_guard(
    scan_paths: list[Path] | None = None,
    *,
    agent_log: Path | None = None,
    check_local_ports: bool = True,
    max_files: int = 1000,
) -> AIGuardReport:
    """Run deterministic AI/MCP/Shadow-AI/Prompt-Injection & agent action supervision."""
    targets = list(scan_paths) if scan_paths is not None else _default_ai_config_paths()
    hostname = platform.node() or "unknown-host"

    mcp_issues: list[str] = []
    key_issues: list[str] = []
    inj_issues: list[str] = []
    scanned_files = 0

    for root in targets:
        if not root.exists():
            continue
        items = [root] if root.is_file() else sorted(root.rglob("*"))
        for item in items:
            if scanned_files >= max_files:
                break
            try:
                if not item.is_file() or item.is_symlink():
                    continue
                if any(part in SKIP_DIRS for part in item.parts):
                    continue
                name_l = item.name.lower()
                is_mcp_file = name_l in MCP_CONFIG_NAMES or ("mcp" in name_l and item.suffix.lower() == ".json")
                is_text_candidate = (
                    is_mcp_file
                    or item.suffix.lower() in INSTRUCTION_SCAN_EXTS
                    or name_l in {".env", ".cursorrules", "agents.md", "claude.md", "skill.md"}
                )
                if not is_text_candidate or item.stat().st_size > 1_048_576:
                    continue
                scanned_files += 1
                text = item.read_text(encoding="utf-8", errors="ignore")

                # 1. MCP config audit
                if is_mcp_file:
                    mcp_issues.extend(_inspect_mcp_config(item, text))

                # 2. Exposed AI API keys (skip test fixtures with explicit placeholder words)
                for label, pat in AI_KEY_PATTERNS:
                    for m in pat.finditer(text):
                        val = m.group(0)
                        if not _is_placeholder_secret(val):
                            key_issues.append(f"{item}: {label} ({_mask_secret(val)})")
                            break

                # 3. Hidden Prompt Injection / Unicode steganography
                if INVISIBLE_STEGO_RE.search(text):
                    # Ignore a single leading BOM; flag genuine zero-width / Bidi characters
                    cleaned_bom = text.removeprefix("\ufeff")
                    if INVISIBLE_STEGO_RE.search(cleaned_bom):
                        inj_issues.append(f"{item}: invisible zero-width or Bidi Unicode steganography characters detected")
                elif PROMPT_INJECTION_HIJACK_RE.search(text) and PROMPT_INJECTION_ACTION_RE.search(text):
                    inj_issues.append(f"{item}: instruction-override prompt injection paired with sensitive exfil/exec command")
            except OSError:
                continue

    findings: list[AIGuardFinding] = []

    if mcp_issues:
        findings.append(
            AIGuardFinding(
                rule_id="AI-MCP-01",
                title="Insecure MCP / AI Agent Server Configuration",
                severity="critical",
                mitre="T1190",
                detail=f"{len(mcp_issues)} insecure MCP configuration issue(s) detected.",
                evidence=mcp_issues[:15],
                guidance="Bind MCP servers to stdio or 127.0.0.1, enforce read-only least-privilege tools, and never store plaintext API keys in JSON configs.",
            )
        )

    if check_local_ports:
        exposed_ai = _check_exposed_local_ai_ports()
        if exposed_ai:
            findings.append(
                AIGuardFinding(
                    rule_id="AI-SHADOW-01",
                    title="Unauthenticated Local AI / LLM Service Exposed on Wildcard Interface",
                    severity="high",
                    mitre="T1046",
                    detail=f"{len(exposed_ai)} local AI service(s) appear bound to all network interfaces (0.0.0.0).",
                    evidence=exposed_ai,
                    guidance="Bind Ollama/LM Studio/Gradio strictly to 127.0.0.1 (e.g., OLLAMA_HOST=127.0.0.1:11434) or require reverse-proxy authentication.",
                )
            )

    if key_issues:
        findings.append(
            AIGuardFinding(
                rule_id="AI-KEY-01",
                title="Exposed AI Provider API Key in Local Files",
                severity="critical",
                mitre="T1552.001",
                detail=f"{len(key_issues)} exposed AI API key(s) detected (masked in evidence).",
                evidence=key_issues[:15],
                guidance="Rotate compromised AI API keys immediately, move credentials to OS keyring/vault, and never commit .env files.",
            )
        )

    if inj_issues:
        findings.append(
            AIGuardFinding(
                rule_id="AI-INJ-01",
                title="Suspected Indirect Prompt Injection / Invisible Unicode Steganography",
                severity="high",
                mitre="T1059",
                detail=f"{len(inj_issues)} file(s) contain hidden zero-width/Bidi characters or instruction-hijack exfiltration patterns.",
                evidence=inj_issues[:15],
                guidance="Inspect flagged files in a hex/raw viewer before feeding them to any AI assistant or coding agent.",
            )
        )

    agent_events = 0
    if agent_log is not None:
        agent_events, act_violations = _audit_agent_action_log(agent_log)
        if act_violations:
            findings.append(
                AIGuardFinding(
                    rule_id="AI-ACT-01",
                    title="AI Agent Policy Violation Detected in Tool-Call Audit Log",
                    severity="critical",
                    mitre="T1059",
                    detail=f"{len(act_violations)} high-risk agent action(s) flagged across {agent_events} audited event(s).",
                    evidence=act_violations[:15],
                    guidance="Revoke agent tool permissions immediately, rotate any accessed credentials, and review the full agent transcript.",
                )
            )

    sev_rank = {"none": 0, "medium": 1, "high": 2, "critical": 3}
    max_sev = "none"
    for f in findings:
        if sev_rank[f.severity] > sev_rank[max_sev]:
            max_sev = f.severity

    return AIGuardReport(
        run_id=f"aiguard-{uuid.uuid4().hex[:10]}",
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        hostname_label=hostname,
        scanned_paths=[str(p.resolve()) for p in targets if p.exists()],
        scanned_files=scanned_files,
        agent_events_checked=agent_events,
        findings=findings,
        max_severity=max_sev,
    )


def render_ai_guard_terminal(report: AIGuardReport) -> str:
    sep = "=" * 72
    lines = [
        sep,
        f"  aegis-open v{__version__} — Deterministic AI & MCP Supervisor (ai-guard)",
        sep,
        f"  Run ID       : {report.run_id}",
        f"  Host         : {report.hostname_label}",
        f"  Scope        : {report.scanned_files} file(s) | {report.agent_events_checked} agent event(s)",
        f"  Findings     : {len(report.findings)} | Max Severity: {report.max_severity.upper()}",
        sep,
    ]
    if not report.findings:
        lines.append("\n  [OK] Zero insecure MCP configs, exposed AI keys, prompt-injection markers, or agent policy violations.")
        return "\n".join(lines) + "\n"
    for f in report.findings:
        lines.append(f"\n  ! [{f.rule_id}] ({f.severity.upper()} | MITRE {f.mitre}) {f.title}")
        lines.append(f"      Detail   : {f.detail}")
        for ev in f.evidence[:5]:
            lines.append(f"      Evidence : {ev}")
        lines.append(f"      Guidance : {f.guidance}")
    return "\n".join(lines) + "\n"


def render_ai_guard_markdown(report: AIGuardReport) -> str:
    lines = [
        f"# `aegis-open` AI & MCP Supervisor Report — `{report.hostname_label}`",
        "",
        f"- **Run ID:** `{report.run_id}`",
        f"- **Timestamp (UTC):** `{report.timestamp_utc}`",
        f"- **Files Scanned:** `{report.scanned_files}` | **Agent Events Audited:** `{report.agent_events_checked}`",
        f"- **Findings:** `{len(report.findings)}` | **Max Severity:** **{report.max_severity.upper()}**",
        "",
    ]
    if not report.findings:
        lines.append("No AI/MCP security risks detected.")
        return "\n".join(lines) + "\n"
    lines.extend(["| Rule | Severity | MITRE | Title | Evidence |", "|---|---|---|---|---|"])
    for f in report.findings:
        ev = "; ".join(f.evidence[:3]).replace("|", "/")
        lines.append(f"| `{f.rule_id}` | **{f.severity.upper()}** | `{f.mitre}` | {f.title} | {ev} |")
    return "\n".join(lines) + "\n"
