"""Local SQLite WAL storage for audit history with POSIX-safe permissions."""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from .models import AuditReport


def _restrict_permissions(path: Path) -> None:
    try:
        mode = 0o700 if path.is_dir() else 0o600
        os.chmod(path, mode)
    except OSError:
        pass


def default_db_path() -> Path:
    env_override = os.environ.get("AEGIS_OPEN_DB")
    if env_override:
        return Path(env_override).expanduser().resolve()
    return (Path.home() / ".aegis-open" / "aegis.db").resolve()


class AuditStore:
    """Lightweight local SQLite store for Secure-by-Default audit runs."""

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
                CREATE TABLE IF NOT EXISTS audit_runs (
                    run_id TEXT PRIMARY KEY,
                    timestamp_utc TEXT NOT NULL,
                    os_family TEXT NOT NULL,
                    hostname_label TEXT NOT NULL,
                    hardening_index INTEGER NOT NULL,
                    warnings_count INTEGER NOT NULL,
                    suggestions_count INTEGER NOT NULL,
                    passed_count INTEGER NOT NULL,
                    skipped_count INTEGER NOT NULL,
                    report_json TEXT NOT NULL
                )
                """
            )
        _restrict_permissions(self.db_path)

    def save_report(self, report: AuditReport) -> None:
        payload = json.dumps(report.to_dict(), ensure_ascii=False, sort_keys=True)
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO audit_runs (
                    run_id, timestamp_utc, os_family, hostname_label,
                    hardening_index, warnings_count, suggestions_count,
                    passed_count, skipped_count, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.run_id,
                    report.timestamp_utc,
                    report.os_family,
                    report.hostname_label,
                    report.hardening_index,
                    report.warnings_count,
                    report.suggestions_count,
                    report.passed_count,
                    report.skipped_count,
                    payload,
                ),
            )
        _restrict_permissions(self.db_path)

    def list_reports(self, limit: int = 20) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 500))
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT run_id, timestamp_utc, os_family, hostname_label,
                       hardening_index, warnings_count, suggestions_count,
                       passed_count, skipped_count
                FROM audit_runs
                ORDER BY timestamp_utc DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_report(self, run_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT report_json FROM audit_runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
        if row is None:
            return None
        return json.loads(row["report_json"])
