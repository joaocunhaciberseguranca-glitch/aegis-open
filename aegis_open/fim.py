"""Cryptographic File Integrity Monitoring (FIM) with SHA-256 streaming and SQLite WAL baselines.

Strictly read-only on monitored targets. Uses 64 KB chunked hashing so memory stays O(1)
even when scanning large OS binaries or directories.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import time
import uuid
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .allowlist import UserAllowlistStore, is_temp_or_excluded_path
from .notifier import append_alert_jsonl, send_local_desktop_notification
from .storage import _restrict_permissions, default_db_path

HASH_CHUNK_BYTES = 65_536
HEADER_ENTROPY_BYTES = 4_096
DEFAULT_MAX_FILE_BYTES = 100 * 1024 * 1024  # 100 MB safety cap per file
RANSOMWARE_HIGH_ENTROPY_THRESHOLD = 7.5
RANSOMWARE_LOW_ENTROPY_CEILING = 6.5

RANSOMWARE_EXTENSIONS = frozenset(
    {
        ".locked",
        ".enc",
        ".encrypted",
        ".crypt",
        ".crypted",
        ".akira",
        ".lockbit",
        ".blackcat",
        ".ransom",
        ".rhysida",
        ".play",
        ".royal",
    }
)
RANSOM_NOTE_RE = re.compile(
    r"(?i)(readme[_-]?decrypt|how[_-]?to[_-]?(decrypt|recover|restore)|"
    r"restore[_-]?my[_-]?files|decrypt[_-]?instructions|your[_-]?files[_-]?are[_-]?encrypted)"
)


def _detect_document_magic(header: bytes) -> str:
    """Identify standard structured/compressed file headers to catch intermittent or Base64 ransomware."""
    if not header or len(header) < 4:
        return ""
    if header.startswith(b"%PDF-"):
        return "pdf"
    if header.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip_ooxml"
    if header.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if header.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if header.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    if header.startswith(b"\x1f\x8b"):
        return "gzip"
    return ""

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
    "00_aegis_honeycred_aws_env.txt": (
        "# AEGIS-OPEN HONEYCRED DECOY — SYNTHETIC PLACEHOLDER (NOT REAL CREDENTIALS)\n"
        "# Planted to trigger CRITICAL (T1552/T1486) if an infostealer or ransomware tampers with .env-style files.\n"
        + ("AEGIS_HONEYCRED_SERVICE=decoy-prod-vault  AEGIS_HONEYCRED_KEY=EXAMPLE_DECOY_NOT_A_REAL_SECRET_0000\n" * 18)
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
    header_entropy_bits: float = 0.0
    magic_kind: str = ""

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
            header_entropy_bits=_byte_shannon_entropy(first_chunk[:HEADER_ENTROPY_BYTES]),
            magic_kind=_detect_document_magic(first_chunk[:16]),
        )
    except OSError:
        return None


def scan_paths(
    targets: list[Path],
    max_files: int = 10_000,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    user_excluded_paths: list[str] | None = None,
) -> tuple[dict[str, FileRecord], int]:
    """Recursively hash files under given file/directory targets, skipping benign temp & allowlisted paths."""
    records: dict[str, FileRecord] = {}
    skipped = 0
    ex_paths = (
        user_excluded_paths
        if user_excluded_paths is not None
        else UserAllowlistStore().load().get("paths", [])
    )

    for target in targets:
        if not target.exists():
            skipped += 1
            continue
        if target.is_file():
            if is_temp_or_excluded_path(target, ex_paths):
                continue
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
                if is_temp_or_excluded_path(item, ex_paths):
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
                header_entropy_bits=float(v.get("header_entropy_bits", v.get("entropy_bits", 0.0))),
                magic_kind=str(v.get("magic_kind", "")),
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
            header_corrupted = bool(old_rec.magic_kind) and (new_rec.magic_kind != old_rec.magic_kind)
            global_entropy_jump = (
                old_rec.entropy_bits < RANSOMWARE_LOW_ENTROPY_CEILING
                and new_rec.entropy_bits >= RANSOMWARE_HIGH_ENTROPY_THRESHOLD
                and new_rec.size_bytes >= 256
            )
            header_entropy_jump = (
                old_rec.header_entropy_bits < RANSOMWARE_LOW_ENTROPY_CEILING
                and new_rec.header_entropy_bits >= RANSOMWARE_HIGH_ENTROPY_THRESHOLD
                and new_rec.size_bytes >= 256
            )
            if header_corrupted:
                prefix = "CANARY TRIGGERED — " if is_canary else ""
                changes.append(
                    FIMChange(
                        path=path_str,
                        change_type="RANSOMWARE_HEADER_CORRUPTED",
                        severity="critical",
                        mitre="T1486",
                        detail=(
                            f"{prefix}Document magic-byte header corrupted ({old_rec.magic_kind} -> "
                            f"{new_rec.magic_kind or 'unrecognized/encrypted'}) — strong indicator of "
                            f"full, intermittent, or Base64 ransomware encryption! "
                            f"(size {old_rec.size_bytes} -> {new_rec.size_bytes} bytes)."
                        ),
                        old_sha256=old_rec.sha256,
                        new_sha256=new_rec.sha256,
                    )
                )
            elif global_entropy_jump or header_entropy_jump:
                prefix = "CANARY TRIGGERED — " if is_canary else ""
                mode_note = (
                    f"first-4KB header entropy jumped {old_rec.header_entropy_bits:.2f} -> "
                    f"{new_rec.header_entropy_bits:.2f} bits/byte (intermittent/header-only encryption suspected)"
                    if (header_entropy_jump and not global_entropy_jump)
                    else f"Shannon entropy jumped {old_rec.entropy_bits:.2f} -> {new_rec.entropy_bits:.2f} bits/byte"
                )
                changes.append(
                    FIMChange(
                        path=path_str,
                        change_type="RANSOMWARE_ENTROPY",
                        severity="critical",
                        mitre="T1486",
                        detail=(
                            f"{prefix}Zero-day ransomware encryption suspected! {mode_note} "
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
                        mitre="T1486" if is_canary else "T1554",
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

    ransom_ext_added = 0
    ransom_notes_added = 0
    for path_str, new_rec in sorted(current_recs.items()):
        if path_str not in baseline_recs:
            p_obj = Path(path_str)
            is_ransom_ext = p_obj.suffix.lower() in RANSOMWARE_EXTENSIONS
            is_ransom_note = bool(RANSOM_NOTE_RE.search(p_obj.name))
            if is_ransom_ext:
                ransom_ext_added += 1
            if is_ransom_note:
                ransom_notes_added += 1
            changes.append(
                FIMChange(
                    path=path_str,
                    change_type="ADDED",
                    severity="critical" if (is_ransom_ext or is_ransom_note) else "high",
                    mitre="T1486" if (is_ransom_ext or is_ransom_note) else "T1105",
                    detail=(
                        f"Suspicious ransomware {'extension' if is_ransom_ext else 'ransom note'} file created ({new_rec.size_bytes} bytes)."
                        if (is_ransom_ext or is_ransom_note)
                        else f"New untracked file added ({new_rec.size_bytes} bytes)."
                    ),
                    new_sha256=new_rec.sha256,
                )
            )

    # Burst correlation: mass deletions + encrypted extensions/ransom notes or >=3 ransomware-extension files
    deleted_cnt = sum(1 for c in changes if c.change_type == "DELETED")
    if ransom_ext_added >= 3 or (deleted_cnt >= 3 and (ransom_ext_added >= 1 or ransom_notes_added >= 1)):
        changes.insert(
            0,
            FIMChange(
                path=str(targets[0]) if targets else name,
                change_type="RANSOMWARE_BURST",
                severity="critical",
                mitre="T1486",
                detail=(
                    f"Mass ransomware rename/encryption burst detected ({deleted_cnt} deleted, "
                    f"{ransom_ext_added} encrypted-extension file(s), {ransom_notes_added} ransom note(s)). "
                    "Disconnect network immediately and preserve ISO/IEC 27037 forensic bundle."
                ),
            ),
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


def watch_fim_baseline(
    name: str,
    store: FIMStore,
    *,
    interval_seconds: float = 15.0,
    max_cycles: int | None = None,
    notify: bool = False,
    alert_log: Path | None = None,
    max_files: int = 10_000,
) -> list[FIMReport]:
    """Continuously watch a FIM baseline (zero alert fatigue: alerts only on new drift events)."""
    seen_events: set[tuple[str, str, str]] = set()
    reports: list[FIMReport] = []
    cycles = 0
    while True:
        cycles += 1
        rep = check_fim_baseline(name, store, max_files=max_files)
        reports.append(rep)
        new_changes = []
        for c in rep.changes:
            sig = (c.path, c.change_type, c.new_sha256 or c.old_sha256)
            if sig not in seen_events:
                seen_events.add(sig)
                new_changes.append(c)

        if new_changes and alert_log is not None:
            for c in new_changes:
                append_alert_jsonl(
                    alert_log,
                    {
                        "source": "aegis-open:fim-watch",
                        "timestamp_utc": rep.timestamp_utc,
                        "run_id": rep.run_id,
                        "baseline": rep.baseline_name,
                        "change_type": c.change_type,
                        "severity": c.severity,
                        "mitre": c.mitre,
                        "path": c.path,
                        "detail": c.detail,
                    },
                )

        critical_new = [c for c in new_changes if c.severity == "critical"]
        if notify and critical_new:
            top = critical_new[0]
            send_local_desktop_notification(
                f"AEGIS CRITICAL ({top.change_type})",
                f"{Path(top.path).name}: {top.detail} Disconnect network if unauthorized.",
                severity="critical",
            )

        if max_cycles is not None and cycles >= max_cycles:
            break
        time.sleep(max(0.1, float(interval_seconds)))
    return reports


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
