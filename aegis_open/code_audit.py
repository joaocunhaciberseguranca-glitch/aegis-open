"""Offline White-Box Secure-by-Default Config, IaC & OWASP Code Hygiene Auditor.

100% Python stdlib, zero network, strictly read-only.
Audits local project repositories BEFORE deployment for insecure defaults across:
- Dockerfiles & docker-compose YAML
- Nginx reverse proxy configs & OpenSSH sshd_config
- .env / config secrets, private keys & debug/TLS-verify flags
- GitHub Actions workflows (unsafe pull_request_target, write-all permissions)
- OWASP Auth Account Enumeration patterns (Holehe-style enumeration defense)
"""

from __future__ import annotations

import ast
import re
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
}

PRIVATE_KEY_RE = re.compile(r"-----BEGIN\s+(?:RSA|EC|OPENSSH|DSA|PGP)?\s*PRIVATE KEY-----")
AWS_ACCESS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
GH_TOKEN_RE = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")
DOCKER_ENV_CRED_RE = re.compile(
    r"(?i)^\s*(?:ENV|ARG)\s+[A-Z0-9_]*(?:PASS|PWD|SECRET|API_KEY|TOKEN)[A-Z0-9_]*\s*(?:=|\s+)\s*['\"]?([^\s'\"]{4,})"
)
DEBUG_OR_TLS_OFF_RE = re.compile(
    r"(?i)^\s*(?:DEBUG\s*=\s*(?:true|1|yes)|FLASK_DEBUG\s*=\s*(?:1|true)|"
    r"SSL_VERIFY\s*=\s*(?:false|0)|VERIFY_SSL\s*=\s*(?:false|0)|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0)\b"
)
# Holehe-style account enumeration messages returned directly in auth handlers
AUTH_ENUM_RE = re.compile(
    r"(?i)(['\"])(?:user\s+not\s+found|email\s+(?:not\s+found|does\s+not\s+exist|already\s+registered)|"
    r"account\s+does\s+not\s+exist|no\s+account\s+with\s+that\s+email)\1"
)
PLACEHOLDER_HINTS = ("example", "changeme", "placeholder", "your_", "dummy", "test", "<", "${")


@dataclass(frozen=True)
class CodeAuditFinding:
    rule_id: str
    severity: str  # critical | high | medium | low
    category: str  # docker | compose | nginx | ssh | secrets | ci | owasp
    file_path: str
    line: int
    title: str
    detail: str
    remediation: str
    owasp_or_cis: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class CodeAuditReport:
    run_id: str
    timestamp_utc: str
    target_path: str
    scanned_files: int
    findings: list[CodeAuditFinding]
    max_severity: str  # none | low | medium | high | critical
    files_by_category: dict[str, int] = field(default_factory=dict)
    rules_evaluated: int = 24
    duration_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["findings"] = [f.to_dict() for f in self.findings]
        return data


def _is_placeholder(val: str) -> bool:
    low = val.strip().lower()
    return any(h in low for h in PLACEHOLDER_HINTS)


def _audit_dockerfile(rel: str, lines: list[str], findings: list[CodeAuditFinding]) -> None:
    has_non_root_user = False
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        up = s.upper()
        if up.startswith("USER "):
            user_val = s.split(None, 1)[1].strip().lower()
            if user_val not in {"root", "0", "0:0"}:
                has_non_root_user = True
        if up.startswith("FROM ") and (":latest" in s.lower() or (":" not in s.split()[1] and "@" not in s.split()[1] and s.split()[1].lower() != "scratch")):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-DCK-02",
                    severity="medium",
                    category="docker",
                    file_path=rel,
                    line=idx,
                    title="Unpinned Container Base Image (:latest or untagged)",
                    detail=f"Base image '{s[:90]}' is not pinned to a specific version or digest.",
                    remediation="Pin the base image to an explicit version tag or SHA-256 digest.",
                    owasp_or_cis="CIS Docker 4.1 | ISO A.8.9",
                )
            )
        if up.startswith("RUN ") and re.search(r"(?i)(curl|wget).*\|\s*(sh|bash)", s):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-DCK-03",
                    severity="high",
                    category="docker",
                    file_path=rel,
                    line=idx,
                    title="Remote Pipe-to-Shell in Container Build",
                    detail="Dockerfile executes unverified remote script via curl/wget piped to shell.",
                    remediation="Download artifacts explicitly, verify SHA-256 checksums, and execute deterministically.",
                    owasp_or_cis="OWASP SC-04 | ISO A.8.25",
                )
            )
        m_cred = DOCKER_ENV_CRED_RE.match(s)
        if m_cred and not _is_placeholder(m_cred.group(1)):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-DCK-04",
                    severity="critical",
                    category="docker",
                    file_path=rel,
                    line=idx,
                    title="Hardcoded Credential in Dockerfile ENV/ARG",
                    detail="Sensitive credential appears hardcoded in container build layer.",
                    remediation="Inject secrets at runtime via secret mounts or environment vaults, never bake into image layers.",
                    owasp_or_cis="OWASP A07 | CIS Docker 4.10",
                )
            )

    if lines and not has_non_root_user:
        findings.append(
            CodeAuditFinding(
                rule_id="CFG-DCK-01",
                severity="high",
                category="docker",
                file_path=rel,
                line=1,
                title="Container Runs as Root (Missing Non-Root USER)",
                detail="Dockerfile does not switch to a non-root USER instruction.",
                remediation="Create a dedicated non-privileged user and add 'USER appuser' before ENTRYPOINT/CMD.",
                owasp_or_cis="CIS Docker 4.1 | ISO A.8.2",
            )
        )


def _audit_compose(rel: str, lines: list[str], findings: list[CodeAuditFinding]) -> None:
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        low = s.lower()
        if re.match(r"^privileged\s*:\s*true\b", low):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-CMP-01",
                    severity="critical",
                    category="compose",
                    file_path=rel,
                    line=idx,
                    title="Privileged Container Enabled in Compose",
                    detail="'privileged: true' grants near-root host capabilities and breaks container isolation.",
                    remediation="Remove 'privileged: true', use 'cap_drop: [ALL]', and add only minimal required capabilities.",
                    owasp_or_cis="CIS Docker 5.4 | ISO A.8.9",
                )
            )
        if re.match(r"^network_mode\s*:\s*['\"]?host['\"]?", low):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-CMP-02",
                    severity="high",
                    category="compose",
                    file_path=rel,
                    line=idx,
                    title="Host Network Namespace Shared (network_mode: host)",
                    detail="Container shares the host network stack, bypassing network namespace isolation.",
                    remediation="Use an isolated bridge network and expose only required ports bound to 127.0.0.1.",
                    owasp_or_cis="CIS Docker 5.9 | ISO A.8.20",
                )
            )
        if "/var/run/docker.sock" in low:
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-CMP-03",
                    severity="critical",
                    category="compose",
                    file_path=rel,
                    line=idx,
                    title="Docker Control Socket Mounted Inside Container",
                    detail="Mounting /var/run/docker.sock grants host-root-equivalent control to the container.",
                    remediation="Remove docker.sock mount or isolate behind a strictly read-only proxy.",
                    owasp_or_cis="CIS Docker 5.31 | MITRE T1611",
                )
            )


def _audit_nginx(rel: str, lines: list[str], findings: list[CodeAuditFinding]) -> None:
    text = "\n".join(lines)
    low_text = text.lower()
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip().lower()
        if s.startswith("#"):
            continue
        if "ssl_protocols" in s and re.search(r"\btlsv1(?:\.0|\.1)?\b", s):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-NGX-01",
                    severity="high",
                    category="nginx",
                    file_path=rel,
                    line=idx,
                    title="Legacy Weak TLS Protocol Enabled in Nginx (TLS 1.0/1.1)",
                    detail=f"Directive '{raw.strip()[:90]}' allows deprecated TLS versions.",
                    remediation="Restrict to 'ssl_protocols TLSv1.2 TLSv1.3;'.",
                    owasp_or_cis="OWASP A02 | ISO A.8.24",
                )
            )
        if re.search(r"\bautoindex\s+on\s*;", s):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-NGX-02",
                    severity="medium",
                    category="nginx",
                    file_path=rel,
                    line=idx,
                    title="Nginx Directory Listing Enabled (autoindex on)",
                    detail="Exposes internal files and structure via HTTP directory browsing.",
                    remediation="Set 'autoindex off;'.",
                    owasp_or_cis="OWASP A05 | ISO A.8.9",
                )
            )
    if "server {" in low_text or "http {" in low_text:
        if "server_tokens off" not in low_text:
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-NGX-03",
                    severity="low",
                    category="nginx",
                    file_path=rel,
                    line=1,
                    title="Nginx Server Version Disclosure (Missing server_tokens off)",
                    detail="Nginx emits exact version banners by default.",
                    remediation="Add 'server_tokens off;' inside the http/server block.",
                    owasp_or_cis="OWASP A05 | CIS Nginx 2.5.1",
                )
            )
        if "strict-transport-security" not in low_text:
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-NGX-04",
                    severity="medium",
                    category="nginx",
                    file_path=rel,
                    line=1,
                    title="Missing HSTS Security Header in Nginx Config",
                    detail="Strict-Transport-Security header not configured.",
                    remediation="Add: add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;",
                    owasp_or_cis="OWASP A05 | ISO A.8.20",
                )
            )
        if "limit_req_zone" not in low_text and "limit_req " not in low_text:
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-NGX-05",
                    severity="medium",
                    category="nginx",
                    file_path=rel,
                    line=1,
                    title="Missing L7 Anti-DDoS Rate Limiting in Nginx (limit_req_zone)",
                    detail="Nginx server/http block has no limit_req_zone or limit_req directive.",
                    remediation="Configure 'limit_req_zone $binary_remote_addr zone=req_limit:10m rate=10r/s;' and apply 'limit_req zone=req_limit burst=20 nodelay;'.",
                    owasp_or_cis="OWASP API4 | CIS Nginx 5.2 | ISO A.8.20",
                )
            )
        if "content-security-policy" not in low_text:
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-WEB-02",
                    severity="medium",
                    category="web-security",
                    file_path=rel,
                    line=1,
                    title="Missing Content-Security-Policy (CSP) Header in Nginx Config",
                    detail="No Content-Security-Policy header found to mitigate XSS & token/cookie theft.",
                    remediation="Add: add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; frame-ancestors 'none'\" always;",
                    owasp_or_cis="OWASP A03 (XSS) | ISO A.8.28",
                )
            )
        if "proxy_cookie_flags" not in low_text and "set-cookie" in low_text and ("httponly" not in low_text or "secure" not in low_text):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-WEB-01",
                    severity="high",
                    category="web-security",
                    file_path=rel,
                    line=1,
                    title="Insecure Cookie Flags (Missing HttpOnly / Secure)",
                    detail="Cookie directive lacks HttpOnly and/or Secure flags, exposing session tokens to XSS or downgrade theft.",
                    remediation="Enforce 'proxy_cookie_flags ~ secure httponly samesite=lax;' (or HttpOnly; Secure; SameSite=Lax).",
                    owasp_or_cis="OWASP A07 | CWE-614 / CWE-1004 | ISO A.8.24",
                )
            )


def _audit_sshd(rel: str, lines: list[str], findings: list[CodeAuditFinding]) -> None:
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        low = s.lower()
        if re.match(r"^permitrootlogin\s+yes\b", low):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-SSH-01",
                    severity="critical",
                    category="ssh",
                    file_path=rel,
                    line=idx,
                    title="SSH PermitRootLogin Enabled",
                    detail="Direct root SSH login is permitted in sshd_config.",
                    remediation="Set 'PermitRootLogin no'.",
                    owasp_or_cis="CIS Linux 5.2 | ISO A.8.5",
                )
            )
        if re.match(r"^passwordauthentication\s+yes\b", low):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-SSH-02",
                    severity="high",
                    category="ssh",
                    file_path=rel,
                    line=idx,
                    title="SSH PasswordAuthentication Enabled",
                    detail="Password-based SSH login exposes host to brute-force attacks.",
                    remediation="Set 'PasswordAuthentication no' and enforce SSH key authentication.",
                    owasp_or_cis="CIS Linux 5.2 | ISO A.8.5",
                )
            )
        if re.match(r"^permitemptypasswords\s+yes\b", low):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-SSH-03",
                    severity="critical",
                    category="ssh",
                    file_path=rel,
                    line=idx,
                    title="SSH PermitEmptyPasswords Enabled",
                    detail="Accounts with empty passwords are allowed to authenticate over SSH.",
                    remediation="Set 'PermitEmptyPasswords no'.",
                    owasp_or_cis="CIS Linux 5.2 | ISO A.8.5",
                )
            )


def _audit_github_workflow(rel: str, lines: list[str], findings: list[CodeAuditFinding]) -> None:
    full = "\n".join(lines)
    has_permissions_block = False
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip().lower()
        if s.startswith("#"):
            continue
        if re.match(r"^permissions\s*:", s):
            has_permissions_block = True
        if "permissions:" in s and "write-all" in s:
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-CI-01",
                    severity="high",
                    category="ci",
                    file_path=rel,
                    line=idx,
                    title="Overly Permissive GitHub Actions Token (permissions: write-all)",
                    detail="Workflow grants full write permissions to GITHUB_TOKEN.",
                    remediation="Apply least privilege (e.g., 'permissions: { contents: read }').",
                    owasp_or_cis="OWASP CICD-SEC-2 | ISO A.8.2",
                )
            )
        if "pull_request_target" in s and "github.event.pull_request.head" in full.lower():
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-CI-02",
                    severity="critical",
                    category="ci",
                    file_path=rel,
                    line=idx,
                    title="Dangerous pull_request_target Checkout of Untrusted PR Head",
                    detail="Checking out untrusted fork code under pull_request_target enables CI secret theft / RCE.",
                    remediation="Use 'pull_request' trigger or never checkout/execute untrusted PR head code with privileged tokens.",
                    owasp_or_cis="OWASP CICD-SEC-4 | ISO A.8.25",
                )
            )
    if not has_permissions_block and "jobs:" in full.lower():
        findings.append(
            CodeAuditFinding(
                rule_id="CFG-CI-03",
                severity="medium",
                category="ci",
                file_path=rel,
                line=1,
                title="GitHub Actions Workflow Missing Explicit Least-Privilege permissions Block",
                detail="Workflow does not explicitly restrict GITHUB_TOKEN permissions (CWE-275 / CodeQL).",
                remediation="Add 'permissions:\\n  contents: read' at workflow root and grant write scopes per job only when needed.",
                owasp_or_cis="OWASP CICD-SEC-2 | CWE-275",
            )
        )


def _audit_generic_secrets_and_owasp(
    rel: str,
    name_low: str,
    lines: list[str],
    findings: list[CodeAuditFinding],
    check_auth_enum: bool,
) -> None:
    for idx, raw in enumerate(lines, start=1):
        if PRIVATE_KEY_RE.search(raw):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-SEC-01",
                    severity="critical",
                    category="secrets",
                    file_path=rel,
                    line=idx,
                    title="Embedded Private Cryptographic Key Detected",
                    detail="A PEM private key header was found committed inside project files.",
                    remediation="Revoke/rotate the compromised key immediately and store keys outside version control.",
                    owasp_or_cis="OWASP A02 | ISO A.8.24",
                )
            )
        if AWS_ACCESS_KEY_RE.search(raw) or GH_TOKEN_RE.search(raw):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-SEC-02",
                    severity="critical",
                    category="secrets",
                    file_path=rel,
                    line=idx,
                    title="Potential Cloud / GitHub API Token Committed",
                    detail="High-confidence cloud or GitHub token pattern matched in source/config file.",
                    remediation="Rotate token immediately, purge from Git history, and use a secret manager.",
                    owasp_or_cis="OWASP A07 | ISO A.8.5",
                )
            )
        if (name_low.startswith(".env") or name_low.endswith((".ini", ".cfg", ".conf", ".yaml", ".yml", ".toml"))) and DEBUG_OR_TLS_OFF_RE.match(raw):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-SEC-03",
                    severity="high",
                    category="secrets",
                    file_path=rel,
                    line=idx,
                    title="Insecure Debug Mode or TLS Verification Disabled in Config",
                    detail=f"Dangerous production default found: '{raw.strip()[:80]}'.",
                    remediation="Disable DEBUG and enforce TLS certificate verification in all production configurations.",
                    owasp_or_cis="OWASP A05 | ISO A.8.9",
                )
            )
        if check_auth_enum and AUTH_ENUM_RE.search(raw):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-AUTH-01",
                    severity="medium",
                    category="owasp",
                    file_path=rel,
                    line=idx,
                    title="Potential Account Enumeration Message (Holehe / OSINT Risk)",
                    detail="Explicit user/email existence error string may allow automated account enumeration.",
                    remediation="Return generic auth/recovery responses ('If the account exists...') and enforce per-IP rate limiting.",
                    owasp_or_cis="OWASP A07 | CWE-204",
                )
            )


def _audit_python_ast(rel: str, text: str, findings: list[CodeAuditFinding]) -> None:
    """White-box Python AST SAST checks for injection, unsafe deserialization, and TLS bypass."""
    try:
        tree = ast.parse(text, filename=rel)
    except SyntaxError:
        return

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        lineno = getattr(node, "lineno", 1)

        # Resolve simple call name (func or obj.attr)
        func_name = ""
        attr_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            attr_name = node.func.attr
            if isinstance(node.func.value, ast.Name):
                func_name = f"{node.func.value.id}.{attr_name}"

        # CFG-PY-01: eval() / exec()
        if func_name in {"eval", "exec"}:
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-PY-01",
                    severity="critical",
                    category="python-sast",
                    file_path=rel,
                    line=lineno,
                    title=f"Dynamic Code Execution via {func_name}()",
                    detail=f"Direct call to {func_name}() enables arbitrary code execution if reached by untrusted input.",
                    remediation="Replace with ast.literal_eval() for data parsing or explicit dispatch tables.",
                    owasp_or_cis="OWASP A03 | CWE-95",
                )
            )

        # CFG-PY-02: pickle.loads/load or yaml.load without SafeLoader
        if func_name in {"pickle.loads", "pickle.load"}:
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-PY-02",
                    severity="critical",
                    category="python-sast",
                    file_path=rel,
                    line=lineno,
                    title=f"Unsafe Deserialization ({func_name})",
                    detail="Python pickle executes arbitrary code during deserialization of untrusted bytes.",
                    remediation="Use JSON or strictly validated schemas instead of pickle.",
                    owasp_or_cis="OWASP A08 | CWE-502",
                )
            )
        if func_name == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader"
                and isinstance(kw.value, (ast.Name, ast.Attribute))
                and ("SafeLoader" in ast.dump(kw.value))
                for kw in node.keywords
            )
            if not has_safe_loader:
                findings.append(
                    CodeAuditFinding(
                        rule_id="CFG-PY-02",
                        severity="critical",
                        category="python-sast",
                        file_path=rel,
                        line=lineno,
                        title="Unsafe YAML Deserialization (yaml.load without SafeLoader)",
                        detail="yaml.load() without SafeLoader can instantiate arbitrary Python objects.",
                        remediation="Use yaml.safe_load() instead.",
                        owasp_or_cis="OWASP A08 | CWE-502",
                    )
                )

        # CFG-PY-03: os.system() or subprocess.*(..., shell=True)
        if func_name == "os.system":
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-PY-03",
                    severity="high",
                    category="python-sast",
                    file_path=rel,
                    line=lineno,
                    title="Shell Command Execution via os.system()",
                    detail="os.system() invokes a system shell and is vulnerable to command injection.",
                    remediation="Use subprocess.run([...], shell=False) with an explicit argument list.",
                    owasp_or_cis="OWASP A03 | CWE-78",
                )
            )
        if any(
            kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in node.keywords
        ):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-PY-03",
                    severity="high",
                    category="python-sast",
                    file_path=rel,
                    line=lineno,
                    title="Subprocess Invoked with shell=True (Command Injection Risk)",
                    detail="Passing shell=True invokes a shell interpreter and risks command injection.",
                    remediation="Pass an argument list with shell=False (the default).",
                    owasp_or_cis="OWASP A03 | CWE-78",
                )
            )

        # CFG-PY-04: verify=False or ssl._create_unverified_context
        if func_name == "ssl._create_unverified_context" or any(
            kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False
            for kw in node.keywords
        ):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-PY-04",
                    severity="high",
                    category="python-sast",
                    file_path=rel,
                    line=lineno,
                    title="TLS Certificate Verification Disabled in Python Code",
                    detail="Disabling TLS verification exposes outbound connections to MITM attacks.",
                    remediation="Remove verify=False / _create_unverified_context and verify against trusted CAs.",
                    owasp_or_cis="OWASP A02 | CWE-295",
                )
            )

        # CFG-PY-05: Potential SQL Injection in .execute(f"..." / "..." + var / "..." % var)
        if attr_name == "execute" and node.args:
            first_arg = node.args[0]
            if isinstance(first_arg, (ast.JoinedStr, ast.BinOp)):
                findings.append(
                    CodeAuditFinding(
                        rule_id="CFG-PY-05",
                        severity="high",
                        category="python-sast",
                        file_path=rel,
                        line=lineno,
                        title="Potential SQL Injection (Dynamic String Passed to .execute())",
                        detail="SQL statement appears built via f-string, concatenation, or % formatting.",
                        remediation="Use parameterized queries (e.g., cursor.execute('SELECT ... WHERE id=?', (val,))).",
                        owasp_or_cis="OWASP A03 | CWE-89",
                    )
                )

        # CFG-PY-06: Binding server directly to host="0.0.0.0"
        if any(
            kw.arg == "host" and isinstance(kw.value, ast.Constant) and kw.value.value == "0.0.0.0"  # nosec B104
            for kw in node.keywords
        ):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-PY-06",
                    severity="medium",
                    category="python-sast",
                    file_path=rel,
                    line=lineno,
                    title="Network Service Bound to All Interfaces (host='0.0.0.0')",
                    detail="Binding directly to 0.0.0.0 exposes the service on all network interfaces.",
                    remediation="Bind to 127.0.0.1 behind a hardened TLS reverse proxy unless intentional.",
                    owasp_or_cis="OWASP A05 | CWE-605",
                )
            )


def _audit_kubernetes(rel: str, lines: list[str], findings: list[CodeAuditFinding]) -> None:
    """Enterprise Kubernetes manifest security checks (CIS K8s Benchmark)."""
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        low = s.lower()
        if re.match(r"^privileged\s*:\s*true\b", low):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-K8S-01",
                    severity="critical",
                    category="kubernetes",
                    file_path=rel,
                    line=idx,
                    title="Privileged Kubernetes Container (privileged: true)",
                    detail="Container runs in privileged mode with full host kernel capabilities.",
                    remediation="Set 'securityContext.privileged: false' and drop unnecessary Linux capabilities.",
                    owasp_or_cis="CIS K8s 5.2.1 | ISO A.8.9",
                )
            )
        if re.match(r"^(hostnetwork|hostpid|hostipc)\s*:\s*true\b", low):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-K8S-02",
                    severity="high",
                    category="kubernetes",
                    file_path=rel,
                    line=idx,
                    title="Kubernetes Pod Shares Host Namespace (hostNetwork/hostPID/hostIPC)",
                    detail=f"Pod shares host isolation boundary via '{s[:60]}'.",
                    remediation="Disable hostNetwork/hostPID/hostIPC unless strictly required for CNI/daemonsets.",
                    owasp_or_cis="CIS K8s 5.2.2-5.2.4 | ISO A.8.20",
                )
            )
        if re.match(r"^runasuser\s*:\s*0\b", low) or re.match(r"^runasnonroot\s*:\s*false\b", low):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-K8S-03",
                    severity="high",
                    category="kubernetes",
                    file_path=rel,
                    line=idx,
                    title="Kubernetes Container Configured to Run as Root",
                    detail=f"Insecure container user policy: '{s[:60]}'.",
                    remediation="Enforce 'runAsNonRoot: true' and a non-zero 'runAsUser' (e.g., 10001).",
                    owasp_or_cis="CIS K8s 5.2.6 | ISO A.8.2",
                )
            )


def _audit_terraform(rel: str, lines: list[str], findings: list[CodeAuditFinding]) -> None:
    """Enterprise Terraform IaC security checks (CIS Cloud Foundations)."""
    full_low = "\n".join(lines).lower()
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s.startswith(("#", "//")):
            continue
        low = s.lower()
        if (
            "0.0.0.0/0" in low
            and ("ingress" in full_low or "cidr_blocks" in low or "source_ranges" in low)
            and any(p in full_low for p in ("22", "3389", "445", "from_port = 0", "from_port   = 0"))
        ):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-TF-01",
                    severity="critical",
                    category="terraform",
                    file_path=rel,
                    line=idx,
                    title="Terraform Security Group Exposes Admin/All Ports to 0.0.0.0/0",
                    detail="Ingress rule allows unrestricted internet access (0.0.0.0/0) to sensitive ports.",
                    remediation="Restrict cidr_blocks to corporate VPN/bastion CIDR ranges instead of 0.0.0.0/0.",
                    owasp_or_cis="CIS AWS/GCP 5.2 | ISO A.8.20",
                )
            )
        if re.search(r"\b(storage_encrypted|encrypted)\s*=\s*false\b", low):
            findings.append(
                CodeAuditFinding(
                    rule_id="CFG-TF-02",
                    severity="high",
                    category="terraform",
                    file_path=rel,
                    line=idx,
                    title="Terraform Storage / Database Encryption Explicitly Disabled",
                    detail=f"Encryption-at-rest disabled via '{s[:70]}'.",
                    remediation="Set 'encrypted = true' / 'storage_encrypted = true' with KMS key management.",
                    owasp_or_cis="CIS Cloud 2.1 | ISO A.8.24 | NIS2 Art. 21(2)(h)",
                )
            )


def run_code_audit(target: Path, max_files: int = 2000) -> CodeAuditReport:
    """Recursively scan a local file or repository directory for insecure defaults and OWASP hygiene issues."""
    t0 = time.perf_counter()
    resolved = target.resolve()
    if not resolved.exists():
        raise ValueError(f"Code audit target does not exist: '{target}'")

    files: list[Path] = []
    if resolved.is_file():
        files = [resolved]
        base_dir = resolved.parent
    else:
        base_dir = resolved
        for item in sorted(resolved.rglob("*")):
            if len(files) >= max_files:
                break
            if any(part in SKIP_DIRS for part in item.parts):
                continue
            if item.is_file() and not item.is_symlink():
                files.append(item)

    findings: list[CodeAuditFinding] = []
    files_by_cat: dict[str, int] = {}
    scanned = 0

    for fp in files:
        try:
            if fp.stat().st_size > 1_048_576:  # 1 MB cap per text config/source file
                continue
            text = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        scanned += 1
        lines = text.splitlines()
        rel = str(fp.relative_to(base_dir)).replace("\\", "/")
        name_low = fp.name.lower()
        rel_low = rel.lower()

        cat_label = "other"
        if name_low == "dockerfile" or name_low.startswith("dockerfile.") or name_low.endswith(".dockerfile"):
            cat_label = "dockerfile"
            _audit_dockerfile(rel, lines, findings)
        elif "docker-compose" in name_low or name_low in {"compose.yml", "compose.yaml"}:
            cat_label = "compose"
            _audit_compose(rel, lines, findings)
        elif "nginx" in name_low and name_low.endswith(".conf"):
            cat_label = "nginx"
            _audit_nginx(rel, lines, findings)
        elif name_low == "sshd_config" or name_low.endswith("sshd_config"):
            cat_label = "ssh"
            _audit_sshd(rel, lines, findings)
        elif ".github/workflows/" in rel_low and name_low.endswith((".yml", ".yaml")):
            cat_label = "ci-workflow"
            _audit_github_workflow(rel, lines, findings)
        elif name_low.endswith((".yml", ".yaml")) and ("apiversion:" in text.lower() and "kind:" in text.lower()):
            cat_label = "kubernetes"
            _audit_kubernetes(rel, lines, findings)
        elif name_low.endswith(".tf"):
            cat_label = "terraform"
            _audit_terraform(rel, lines, findings)
        elif name_low.endswith(".py"):
            cat_label = "python-ast"

        files_by_cat[cat_label] = files_by_cat.get(cat_label, 0) + 1

        # Skip scanning test fixtures/code_audit itself for synthetic vuln patterns
        is_code = name_low.endswith((".py", ".js", ".ts", ".php", ".rb", ".go", ".java"))
        is_test_or_self = "test_" in name_low or "/tests/" in f"/{rel_low}" or name_low == "code_audit.py"
        if not is_test_or_self:
            _audit_generic_secrets_and_owasp(rel, name_low, lines, findings, check_auth_enum=is_code)
            if name_low.endswith(".py"):
                _audit_python_ast(rel, text, findings)
                for idx_c, raw_c in enumerate(lines, start=1):
                    low_c = raw_c.strip().lower()
                    if low_c.startswith("#"):
                        continue
                    if re.search(r"\b(session_cookie_httponly|session_cookie_secure)\s*=\s*false\b", low_c) or (
                        "set_cookie(" in low_c and ("httponly=false" in low_c or "secure=false" in low_c)
                    ):
                        findings.append(
                            CodeAuditFinding(
                                rule_id="CFG-WEB-01",
                                severity="high",
                                category="web-security",
                                file_path=rel,
                                line=idx_c,
                                title="Insecure Python Web Cookie Flag (HttpOnly/Secure Disabled)",
                                detail=f"Session/cookie security flag explicitly disabled: '{raw_c.strip()[:80]}'.",
                                remediation="Set httponly=True, secure=True, and samesite='Lax' (or 'Strict') on all auth/session cookies.",
                                owasp_or_cis="OWASP A07 | CWE-614 / CWE-1004 | ISO A.8.28",
                            )
                        )

    sev_rank = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    max_sev = "none"
    for f in findings:
        if sev_rank[f.severity] > sev_rank[max_sev]:
            max_sev = f.severity
    findings.sort(key=lambda f: (-sev_rank[f.severity], f.file_path, f.line, f.rule_id))

    return CodeAuditReport(
        run_id=f"code-{uuid.uuid4().hex[:10]}",
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        target_path=str(resolved),
        scanned_files=scanned,
        findings=findings,
        max_severity=max_sev,
        files_by_category=dict(sorted(files_by_cat.items())),
        rules_evaluated=33,
        duration_ms=round((time.perf_counter() - t0) * 1000.0, 1),
    )


def render_code_audit_terminal(report: CodeAuditReport) -> str:
    sep = "=" * 72
    cov_str = ", ".join(f"{k}={v}" for k, v in report.files_by_category.items()) or "none"
    lines = [
        sep,
        f"  aegis-open v{__version__} — White-Box Config, IaC & Python AST Auditor",
        sep,
        f"  Run ID        : {report.run_id}",
        f"  Target        : {report.target_path}",
        f"  Scanned Files : {report.scanned_files} ({cov_str})",
        f"  Rules / Speed : {report.rules_evaluated} rules evaluated in {report.duration_ms:.1f} ms | Findings: {len(report.findings)} | Max: {report.max_severity.upper()}",
        sep,
    ]
    if not report.findings:
        lines.append("\n  [OK] Zero insecure defaults, leaked secrets, or OWASP config issues detected.")
        return "\n".join(lines) + "\n"
    for f in report.findings:
        lines.append(f"\n  ! [{f.rule_id}] ({f.severity.upper()} | {f.category}) {f.title}")
        lines.append(f"      Location : {f.file_path}:{f.line}")
        lines.append(f"      Detail   : {f.detail}")
        lines.append(f"      Fix      : {f.remediation}")
        lines.append(f"      Mapping  : {f.owasp_or_cis}")
    return "\n".join(lines) + "\n"


def render_code_audit_markdown(report: CodeAuditReport) -> str:
    lines = [
        "# `aegis-open` White-Box Config & IaC Audit Report",
        "",
        f"- **Run ID:** `{report.run_id}`",
        f"- **Timestamp (UTC):** `{report.timestamp_utc}`",
        f"- **Scanned Files:** `{report.scanned_files}` · Findings: `{len(report.findings)}` · Max Severity: **{report.max_severity.upper()}**",
        "",
    ]
    if not report.findings:
        lines.append("Zero insecure defaults detected.")
        return "\n".join(lines) + "\n"
    lines.extend(
        [
            "## Findings",
            "| Rule ID | Severity | Location | Title | Remediation | Mapping |",
            "|---|---|---|---|---|---|",
        ]
    )
    for f in report.findings:
        lines.append(
            f"| `{f.rule_id}` | **{f.severity.upper()}** | `{f.file_path}:{f.line}` | {f.title} | {f.remediation} | `{f.owasp_or_cis}` |"
        )
    return "\n".join(lines) + "\n"
