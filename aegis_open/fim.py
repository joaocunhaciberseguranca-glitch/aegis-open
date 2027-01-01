"""Cryptographic File Integrity Monitoring (FIM) with SHA-256 streaming and SQLite WAL baselines.

Strictly read-only on monitored targets. Uses 64 KB chunked hashing so memory stays O(1)
even when scanning large OS binaries or directories.
"""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import uuid
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .storage import _restrict_permissions, default_db_path

HASH_CHUNK_BYTES = 65_536
DEFAULT_MAX_FILE_BYTES = 100 * 1024 * 1024  # 100 MB safety cap per file
RANSOMWARE_HIGH_ENTROPY_THRESHOLD = 7.5
RANSOMWARE_LOW_ENTROPY_CEILING = 6.5

CANARY_TEMPLATES: dict[str, str] = {
    "00_aegis_canary_passwords_backup.txt": (
        "# AEGIS-OPEN DECEPTION CANARY — SYNTHETIC FAKE DATA (DO NOT MODIFY OR DELETE)\n"
        "# If a ransomware or infostealer modifies/encrypts this file, aegis-open fim triggers CRITICAL (T1486).\n"
        + ("service=demo-portal-canary  account=decoy_operator_00  note=synthetic_canary_record_not_real\n" * 18)
    ),
    "00_aegis_canary_finance_ledger.csv": (
        "record_id,department,iban_placeholder,status,notes\n"
        + ("CANARY-001,Finance-Decoy,PT50000000000000000000000,SYNTHETIC,AEGIS_DECEPTION_CANARY_NOT_REAL_DATA\n" * 18)
    ),
    "00_aegis_canary_wallet_seed.txt": (
        "# AEGIS-OPEN DECEPTION CANARY — SYNTHETIC HONEYCRED (NOT A REAL CRYPTO WALLET)\n"
        + ("decoy_wallet_entry=alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu\n" * 18)
    ),
}


def _byte_shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte (0.0..8.0) on a bounded sample."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return round(ent, 3)


def deploy_deception_canaries(canary_dir: Path) -> list[Path]:
    """Create opt-in synthetic low-entropy decoy files for zero-day ransomware & infostealer detection."""
    target = canary_dir.resolve()
    target.mkdir(parents=True, exist_ok=True)
    created: list[Path] = []
    for fname, content in sorted(CANARY_TEMPLATES.items()):
        p = target / fname
        if not p.exists():
            with open(p, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(content)
        created.append(p)
    return created


def _is_canary_path(path_str: str) -> bool:
    return "aegis_canary" in Path(path_str).name.lower()


@dataclass(frozen=True)
class FileRecord:
    path: str
    sha256: str
    size_bytes: int
    mode_octal: str
    mtime_ns: int
    entropy_bits: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class FIMChange:
    path: str
    change_type: str  # MODIFIED | DELETED | ADDED | PERMISSIONS_CHANGED
    severity: str     # critical | high | medium
    mitre: str
    detail: str
    old_sha256: str = ""
    new_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class FIMReport:
    run_id: str
    timestamp_utc: str
    baseline_name: str
    mode: str  # init | check
    scanned_files: int
    skipped_files: int
    changes: list[FIMChange]
    max_severity: str  # none | medium | high | critical

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["changes"] = [c.to_dict() for c in self.changes]
        return data


def hash_file_sha256(path: Path, max_bytes: int = DEFAULT_MAX_FILE_BYTES) -> FileRecord | None:
    """Compute SHA-256 and stat metadata for a single regular file; return None if unreadable/too large."""
    try:
        if not path.is_file() or path.is_symlink():
            return None
        st = path.stat()
        if st.st_size > max_bytes:
            return None
        h = hashlib.sha256()
        first_chunk = b""
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(HASH_CHUNK_BYTES)
                if not chunk:
                    break
                if not first_chunk:
                    first_chunk = chunk
                h.update(chunk)
        return FileRecord(
            path=str(path.resolve()),
            sha256=h.hexdigest(),
            size_bytes=int(st.st_size),
            mode_octal=oct(st.st_mode & 0o777),
            mtime_ns=int(st.st_mtime_ns),
            entropy_bits=_byte_shannon_entropy(first_chunk),
        )
    except OSError:
        return None


def scan_paths(
    targets: list[Path],
    max_files: int = 10_000,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> tuple[dict[str, FileRecord], int]:
    """Recursively hash files under given file/directory targets."""
    records: dict[str, FileRecord] = {}
    skipped = 0

    for target in targets:
        if not target.exists():
            skipped += 1
            continue
        if target.is_file():
            rec = hash_file_sha256(target, max_bytes=max_file_bytes)
            if rec is not None:
                records[rec.path] = rec
            else:
                skipped += 1
            continue
        if target.is_dir():
            try:
                items = sorted(target.rglob("*"))
            except OSError:
                skipped += 1
                continue
            for item in items:
                if len(records) >= max_files:
                    break
                if not item.is_file():
                    continue
                rec = hash_file_sha256(item, max_bytes=max_file_bytes)
                if rec is not None:
                    records[rec.path] = rec
                else:
                    skipped += 1
    return records, skipped


class FIMStore:
    """SQLite WAL store for named cryptographic SHA-256 baselines and verification runs."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = (db_path or default_db_path()).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        _restrict_permissions(self.db_path.parent)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS fim_baselines (
                    baseline_name TEXT PRIMARY KEY,
                    created_utc TEXT NOT NULL,
                    roots_json TEXT NOT NULL,
                    file_count INTEGER NOT NULL,
                    records_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS fim_runs (
                    run_id TEXT PRIMARY KEY,
                    timestamp_utc TEXT NOT NULL,
                    baseline_name TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    scanned_files INTEGER NOT NULL,
                    changes_count INTEGER NOT NULL,
                    max_severity TEXT NOT NULL,
                    report_json TEXT NOT NULL
                )
                """
            )
        _restrict_permissions(self.db_path)

    def save_baseline(self, name: str, roots: list[Path], records: dict[str, FileRecord]) -> None:
        now = datetime.now(timezone.utc).isoformat()
        roots_list = [str(r.resolve()) for r in roots]
        rec_payload = {k: v.to_dict() for k, v in sorted(records.items())}
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO fim_baselines (baseline_name, created_utc, roots_json, file_count, records_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (name, now, json.dumps(roots_list), len(records), json.dumps(rec_payload, sort_keys=True)),
            )
        _restrict_permissions(self.db_path)

    def load_baseline(self, name: str) -> tuple[list[Path], dict[str, FileRecord]] | None:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT roots_json, records_json FROM fim_baselines WHERE baseline_name=?",
                (name,),
            ).fetchone()
        if row is None:
            return None
        roots = [Path(p) for p in json.loads(row["roots_json"])]
        raw_recs = json.loads(row["records_json"])
        records = {
            k: FileRecord(
                path=v["path"],
                sha256=v["sha256"],
                size_bytes=int(v["size_bytes"]),
                mode_octal=str(v["mode_octal"]),
                mtime_ns=int(v["mtime_ns"]),
                entropy_bits=float(v.get("entropy_bits", 0.0)),
            )
            for k, v in raw_recs.items()
        }
        return roots, records

    def list_baselines(self) -> list[dict[str, Any]]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT baseline_name, created_utc, file_count, roots_json FROM fim_baselines ORDER BY created_utc DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def save_run(self, report: FIMReport) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO fim_runs (
                    run_id, timestamp_utc, baseline_name, mode,
                    scanned_files, changes_count, max_severity, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.run_id,
                    report.timestamp_utc,
                    report.baseline_name,
                    report.mode,
                    report.scanned_files,
                    len(report.changes),
                    report.max_severity,
                    json.dumps(report.to_dict(), sort_keys=True),
                ),
            )
        _restrict_permissions(self.db_path)


def init_fim_baseline(
    name: str,
    targets: list[Path],
    store: FIMStore,
    max_files: int = 10_000,
) -> FIMReport:
    records, skipped = scan_paths(targets, max_files=max_files)
    store.save_baseline(name, targets, records)
    report = FIMReport(
        run_id=f"fim-{uuid.uuid4().hex[:10]}",
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        baseline_name=name,
        mode="init",
        scanned_files=len(records),
        skipped_files=skipped,
        changes=[],
        max_severity="none",
    )
    store.save_run(report)
    return report


def check_fim_baseline(
    name: str,
    store: FIMStore,
    override_targets: list[Path] | None = None,
    max_files: int = 10_000,
) -> FIMReport:
    loaded = store.load_baseline(name)
    if loaded is None:
        raise ValueError(f"FIM baseline '{name}' not found. Run 'fim init --name {name} --paths ...' first.")
    saved_roots, baseline_recs = loaded
    targets = override_targets if override_targets else saved_roots
    current_recs, skipped = scan_paths(targets, max_files=max_files)

    changes: list[FIMChange] = []
    for path_str, old_rec in sorted(baseline_recs.items()):
        new_rec = current_recs.get(path_str)
        is_canary = _is_canary_path(path_str)
        if new_rec is None:
            changes.append(
                FIMChange(
                    path=path_str,
                    change_type="DELETED",
                    severity="critical" if is_canary else "high",
                    mitre="T1486" if is_canary else "T1070.004",
                    detail=(
                        "CANARY DECOY TRIGGERED: deception canary was deleted (suspected ransomware/infostealer activity)."
                        if is_canary
                        else "Baseline file was removed or became unreadable."
                    ),
                    old_sha256=old_rec.sha256,
                )
            )
        elif new_rec.sha256 != old_rec.sha256:
            ransomware_jump = (
                old_rec.entropy_bits < RANSOMWARE_LOW_ENTROPY_CEILING
                and new_rec.entropy_bits >= RANSOMWARE_HIGH_ENTROPY_THRESHOLD
                and new_rec.size_bytes >= 256
            )
            if ransomware_jump:
                prefix = "CANARY TRIGGERED — " if is_canary else ""
                changes.append(
                    FIMChange(
                        path=path_str,
                        change_type="RANSOMWARE_ENTROPY",
                        severity="critical",
                        mitre="T1486",
                        detail=(
                            f"{prefix}Zero-day ransomware encryption suspected! Shannon entropy jumped "
                            f"{old_rec.entropy_bits:.2f} -> {new_rec.entropy_bits:.2f} bits/byte "
                            f"(size {old_rec.size_bytes} -> {new_rec.size_bytes} bytes)."
                        ),
                        old_sha256=old_rec.sha256,
                        new_sha256=new_rec.sha256,
                    )
                )
            else:
                prefix = "CANARY DECOY TRIGGERED — " if is_canary else ""
                changes.append(
                    FIMChange(
                        path=path_str,
                        change_type="MODIFIED",
                        severity="critical",
                        mitre="T1554",
                        detail=(
                            f"{prefix}SHA-256 mismatch (size {old_rec.size_bytes} -> {new_rec.size_bytes} bytes, "
                            f"entropy {old_rec.entropy_bits:.2f} -> {new_rec.entropy_bits:.2f} bits/byte)."
                        ),
                        old_sha256=old_rec.sha256,
                        new_sha256=new_rec.sha256,
                    )
                )
        elif new_rec.mode_octal != old_rec.mode_octal:
            changes.append(
                FIMChange(
                    path=path_str,
                    change_type="PERMISSIONS_CHANGED",
                    severity="medium",
                    mitre="T1222",
                    detail=f"File permissions changed ({old_rec.mode_octal} -> {new_rec.mode_octal}).",
                    old_sha256=old_rec.sha256,
                    new_sha256=new_rec.sha256,
                )
            )

    for path_str, new_rec in sorted(current_recs.items()):
        if path_str not in baseline_recs:
            changes.append(
                FIMChange(
                    path=path_str,
                    change_type="ADDED",
                    severity="high",
                    mitre="T1105",
                    detail=f"New untracked file added ({new_rec.size_bytes} bytes).",
                    new_sha256=new_rec.sha256,
                )
            )

    sev_rank = {"none": 0, "medium": 1, "high": 2, "critical": 3}
    max_sev = "none"
    for c in changes:
        if sev_rank[c.severity] > sev_rank[max_sev]:
            max_sev = c.severity

    report = FIMReport(
        run_id=f"fim-{uuid.uuid4().hex[:10]}",
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        baseline_name=name,
        mode="check",
        scanned_files=len(current_recs),
        skipped_files=skipped,
        changes=changes,
        max_severity=max_sev,
    )
    store.save_run(report)
    return report


def render_fim_terminal(report: FIMReport) -> str:
    sep = "=" * 72
    lines = [
        sep,
        "  aegis-open — Cryptographic File Integrity Monitoring (SHA-256)",
        sep,
        f"  Run ID        : {report.run_id}",
        f"  Baseline      : {report.baseline_name} ({report.mode.upper()})",
        f"  Scanned Files : {report.scanned_files} (skipped: {report.skipped_files})",
        f"  Drift Status  : {len(report.changes)} change(s) | Max Severity: {report.max_severity.upper()}",
        sep,
    ]
    if report.mode == "init":
        lines.append("\n  [BASELINE CREATED] SHA-256 cryptographic hashes stored in SQLite WAL.")
        return "\n".join(lines) + "\n"
    if not report.changes:
        lines.append("\n  [OK] 100% integrity verified — zero modified, deleted, or unexpected files.")
        return "\n".join(lines) + "\n"
    for c in report.changes:
        lines.append(f"\n  ! [{c.change_type}] ({c.severity.upper()} | MITRE {c.mitre}) {c.path}")
        lines.append(f"      Detail   : {c.detail}")
        if c.old_sha256:
            lines.append(f"      Old Hash : {c.old_sha256}")
        if c.new_sha256:
            lines.append(f"      New Hash : {c.new_sha256}")
    return "\n".join(lines) + "\n"


def render_fim_markdown(report: FIMReport) -> str:
    lines = [
        f"# `aegis-open` Cryptographic FIM Report — `{report.baseline_name}`",
        "",
        f"- **Run ID:** `{report.run_id}`",
        f"- **Timestamp (UTC):** `{report.timestamp_utc}`",
        f"- **Mode:** `{report.mode}`",
        f"- **Scanned Files:** `{report.scanned_files}` (skipped: `{report.skipped_files}`)",
        f"- **Drift Status:** `{len(report.changes)}` change(s) · Max Severity: **{report.max_severity.upper()}**",
        "",
    ]
    if not report.changes:
        lines.append("No integrity drift detected.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "## Detected Changes",
            "| Type | Severity | MITRE | Path | Detail | Old SHA-256 | New SHA-256 |",
            "|---|---|---|---|---|---|---|",
        ]
    )
    for c in report.changes:
        old_short = f"`{c.old_sha256[:16]}...`" if c.old_sha256 else "—"
        new_short = f"`{c.new_sha256[:16]}...`" if c.new_sha256 else "—"
        lines.append(
            f"| `{c.change_type}` | **{c.severity.upper()}** | `{c.mitre}` | `{c.path}` | {c.detail} | {old_short} | {new_short} |"
        )
    return "\n".join(lines) + "\n"
