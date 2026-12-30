# `aegis-open` Phase 1 (Foundation + Secure-by-Default Auditor) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the offline-first, cross-platform foundation of `aegis-open` and **Module 1 ("Lynis for Windows & Linux")** — a read-only Secure-by-Default host & snapshot auditor producing a 0–100 Hardening Index, Warnings/Suggestions mapped to CIS / ISO 27001:2022 / NIS2, dry-run remediation guidance, and SQLite audit history.

**Architecture:** Pure Python 3.11+ stdlib core (`aegis_open/`) with strict zero-network default, clean separation between immutable data models (`models.py`), deterministic rule evaluation (`rules.py`), read-only OS/snapshot collectors (`collectors.py`), POSIX-safe SQLite WAL storage (`storage.py`), and a Lynis-style CLI (`cli.py`).

**Tech Stack:** Python 3.11+ (stdlib only for Phase 1 core: `sqlite3`, `dataclasses`, `json`, `argparse`, `subprocess` read-only in collectors, `unittest`).

**Spec:** `docs/specs/2026-12-29-aegis-open-design.md`

## Global Constraints
- Python 3.11+ compatible; zero third-party packages required for Phase 1 core.
- Core memory footprint `< 256 MB` RAM; runs on modest hardware (i5 / 16 GB RAM, 0 VMs required).
- Strictly **read-only**: never mutates OS settings, firewall rules, or registry keys (dry-run remediation commands only).
- **Zero-network by default** in `aegis_open/` (enforced by static AST test; `--online-osv` deferred to later opt-in module).
- POSIX permissions: directories `0o700`, database/files `0o600` (safe on both Linux CI and Windows).
- Honest compliance boundaries: outputs reference CIS / ISO 27001:2022 / NIS2 controls as guidance, never claiming legal certification.

## Review Focus
- **Partial/unprivileged OS collection:** running `aegis audit` without Administrator/root rights must mark unreadable checks as `SKIPPED`/`UNKNOWN` rather than crashing or falsely reporting `PASS`.
- **Malformed offline snapshot JSON:** invalid JSON or missing keys in `--snapshot` must raise a clear `ValueError` / exit code `1` without writing a corrupt SQLite record.
- **Zero-check / all-skipped score edge case:** if all checks are skipped, Hardening Index must be `0` (not `ZeroDivisionError` or false `100`).
- **Linux POSIX permissions on SQLite dir:** creating the SQLite parent directory must set `0o700` (never `0o600`) so `sqlite3.connect` succeeds on Linux CI.
- **Subprocess timeout / missing binary on collector:** a slow or missing OS utility (e.g., `ufw`, `manage-bde`) must time out cleanly and degrade to `None` (unknown), never hang the audit.

---

### Task 1: Core Data Models, Hardening Index Scoring & SQLite WAL Storage

**Files:**
- Create: `aegis_open/__init__.py`
- Create: `aegis_open/models.py`
- Create: `aegis_open/storage.py`
- Test: `tests/test_models_and_storage.py`

**Interfaces:**
- Produces in `aegis_open/models.py`:
  - `Finding(check_id: str, title: str, status: str, severity: str, category: str, detail: str, remediation_dry_run: str, cis: str, iso27001: str, nis2: str)` where `status in {"PASS", "WARNING", "SUGGESTION", "SKIPPED"}`
  - `HostSnapshot(os_family: str, hostname_label: str, os_version: str, checks: dict[str, object], packages: list[dict[str, str]])`
  - `AuditReport(run_id: str, timestamp_utc: str, os_family: str, hostname_label: str, hardening_index: int, warnings_count: int, suggestions_count: int, passed_count: int, skipped_count: int, findings: list[Finding])`
  - `compute_hardening_index(findings: list[Finding]) -> int` (weighted 0–100; returns `0` if zero evaluated checks)
- Produces in `aegis_open/storage.py`:
  - `AuditStore(db_path: Path)` with `save_report(report: AuditReport) -> None`, `list_reports(limit: int = 20) -> list[dict]`, `get_report(run_id: str) -> dict | None`

- [ ] **Step 1: Write failing tests** in `tests/test_models_and_storage.py` covering `compute_hardening_index` (all pass=100, mixed warnings/suggestions, all skipped=0) and `AuditStore` round-trip persistence + directory mode `0o700` on POSIX.
- [ ] **Step 2: Run test to verify it fails:** `python -m unittest tests/test_models_and_storage.py -v` (expected: `ModuleNotFoundError`).
- [ ] **Step 3: Implement** `aegis_open/__init__.py`, `aegis_open/models.py`, and `aegis_open/storage.py` with SQLite WAL mode and `_restrict_permissions` (`0o700` dir / `0o600` file).
- [ ] **Step 4: Run test to verify it passes:** `python -m unittest tests/test_models_and_storage.py -v` (expected: PASS).

---

### Task 2: Secure-by-Default Rule Engine (Windows & Linux) + CIS/ISO 27001/NIS2 Mapping

**Files:**
- Create: `aegis_open/rules.py`
- Test: `tests/test_rules.py`

**Interfaces:**
- Consumes: `HostSnapshot`, `Finding`, `AuditReport`, `compute_hardening_index` from `aegis_open/models.py`.
- Produces in `aegis_open/rules.py`:
  - `evaluate_snapshot(snapshot: HostSnapshot) -> AuditReport`
  - Windows checks: `WIN-DEF-01` (Defender Real-Time Protection), `WIN-FW-01` (Firewall all profiles), `WIN-SMB-01` (SMBv1 disabled), `WIN-RDP-01` (RDP NLA or RDP disabled), `WIN-UAC-01` (UAC enabled), `WIN-PS-01` (PowerShell ExecutionPolicy not Unrestricted/Bypass), `WIN-ENC-01` (BitLocker/disk encryption active).
  - Linux checks: `LNX-SSH-01` (PermitRootLogin disabled), `LNX-SSH-02` (PasswordAuthentication disabled), `LNX-FW-01` (Firewall active), `LNX-PERM-01` (`/etc/shadow` safe permissions), `LNX-NET-01` (unexpected wildcard `0.0.0.0` listeners).
  - Cross-platform offline CVE/hygiene check: `SW-EOL-01` (flags known insecure/deprecated package patterns in `snapshot.packages`, e.g., Python <3.10, OpenSSL <3.0, outdated `werkzeug <3.1.9`).

- [ ] **Step 1: Write failing tests** in `tests/test_rules.py` testing hardened Windows snapshot (score=100), insecure-by-default Windows snapshot (warnings + dry-run commands + CIS/ISO/NIS2 fields), Linux insecure SSH/firewall snapshot, and `None`/missing check values producing `SKIPPED` (never false `PASS`).
- [ ] **Step 2: Run test to verify it fails:** `python -m unittest tests/test_rules.py -v`.
- [ ] **Step 3: Implement** `aegis_open/rules.py`.
- [ ] **Step 4: Run test to verify it passes:** `python -m unittest tests/test_rules.py -v`.

---

### Task 3: Read-Only OS Collectors (Windows & Linux) + Offline Snapshot Loader

**Files:**
- Create: `aegis_open/collectors.py`
- Test: `tests/test_collectors.py`

**Interfaces:**
- Consumes: `HostSnapshot` from `aegis_open/models.py`.
- Produces in `aegis_open/collectors.py`:
  - `load_snapshot_file(path: Path) -> HostSnapshot` (validates schema, raises `ValueError` on malformed JSON or missing `os_family`).
  - `collect_local_snapshot() -> HostSnapshot` (dispatches to read-only Windows or Linux collector; all subprocess calls have `timeout=8`, `shell=False`, and degrade cleanly to `None` on timeout/PermissionError/FileNotFoundError).

- [ ] **Step 1: Write failing tests** in `tests/test_collectors.py` testing valid snapshot loading, malformed JSON / missing `os_family` raising `ValueError`, timeout/missing-binary resilience via mocked subprocess, and live read-only `collect_local_snapshot()` smoke test on current OS.
- [ ] **Step 2: Run test to verify it fails:** `python -m unittest tests/test_collectors.py -v`.
- [ ] **Step 3: Implement** `aegis_open/collectors.py`.
- [ ] **Step 4: Run test to verify it passes:** `python -m unittest tests/test_collectors.py -v`.

---

### Task 4: Lynis-Style CLI, Reports (Terminal / JSON / Markdown), Static Zero-Network Test & CI

**Files:**
- Create: `aegis_open/cli.py`
- Create: `samples/sample_windows_insecure.json`
- Create: `samples/sample_linux_insecure.json`
- Create: `pyproject.toml`, `.gitignore`, `LICENSE`, `README.md`, `.github/workflows/ci.yml`
- Test: `tests/test_cli_and_security.py`

**Interfaces:**
- Consumes: `collect_local_snapshot`, `load_snapshot_file`, `evaluate_snapshot`, `AuditStore`.
- Produces CLI commands:
  - `python -m aegis_open.cli audit [--snapshot FILE] [--out-json FILE] [--out-md FILE] [--db PATH] [--no-save]`
  - `python -m aegis_open.cli history [--db PATH] [--limit N]`

- [ ] **Step 1: Write failing tests** in `tests/test_cli_and_security.py` testing end-to-end CLI on both sample snapshots (terminal output contains `Hardening Index`, `WARNINGS`, `SUGGESTIONS`; JSON & Markdown files generated; `history` lists saved runs) AND a static AST test ensuring zero network imports (`socket`, `urllib.request`, `http.client`, `requests`, `httpx`) in `aegis_open/`.
- [ ] **Step 2: Run test to verify it fails:** `python -m unittest tests/test_cli_and_security.py -v`.
- [ ] **Step 3: Implement** `aegis_open/cli.py`, synthetic sample snapshots, packaging files, and `.github/workflows/ci.yml`.
- [ ] **Step 4: Run full suite + SAST/linter:** `python -m unittest discover -s tests -v`, `bandit -r aegis_open`, `ruff check .` (expected: all PASS, 0 issues).
