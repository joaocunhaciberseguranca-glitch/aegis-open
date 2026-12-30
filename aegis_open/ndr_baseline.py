"""SQLite WAL behavioral baseline store using Welford online statistics (O(1) memory per host)."""

from __future__ import annotations

import json
import math
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from .ndr_models import NDRReport, NormalizedEvent
from .storage import _restrict_permissions, default_db_path


class NDRBaselineStore:
    """Stores per-host known external destinations, Welford outbound volume stats, and NDR runs."""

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
                CREATE TABLE IF NOT EXISTS ndr_host_destinations (
                    src_id TEXT NOT NULL,
                    destination TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    hit_count INTEGER NOT NULL,
                    PRIMARY KEY (src_id, destination)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ndr_host_volume (
                    src_id TEXT PRIMARY KEY,
                    sample_count INTEGER NOT NULL,
                    mean_bytes_out REAL NOT NULL,
                    m2_bytes_out REAL NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ndr_runs (
                    run_id TEXT PRIMARY KEY,
                    timestamp_utc TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    total_events INTEGER NOT NULL,
                    alerts_count INTEGER NOT NULL,
                    max_risk_score INTEGER NOT NULL,
                    report_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ndr_file_offsets (
                    file_path TEXT PRIMARY KEY,
                    file_inode TEXT NOT NULL,
                    byte_offset INTEGER NOT NULL,
                    updated_utc TEXT NOT NULL
                )
                """
            )
        _restrict_permissions(self.db_path)

    def learn_events(self, events: list[NormalizedEvent]) -> dict[str, int]:
        """Update behavioral baseline (known destinations + Welford outbound volume) from events."""
        dest_updates = 0
        vol_updates = 0
        with closing(self._connect()) as conn, conn:
            for ev in events:
                src_id = ev.src_ip or ev.host
                if not src_id:
                    continue
                target = ev.domain or ev.dst_ip
                if target:
                    row = conn.execute(
                        "SELECT hit_count FROM ndr_host_destinations WHERE src_id=? AND destination=?",
                        (src_id, target),
                    ).fetchone()
                    if row is None:
                        conn.execute(
                            "INSERT INTO ndr_host_destinations(src_id, destination, first_seen, last_seen, hit_count) "
                            "VALUES (?, ?, ?, ?, 1)",
                            (src_id, target, ev.timestamp_utc, ev.timestamp_utc),
                        )
                    else:
                        conn.execute(
                            "UPDATE ndr_host_destinations SET last_seen=?, hit_count=hit_count+1 "
                            "WHERE src_id=? AND destination=?",
                            (ev.timestamp_utc, src_id, target),
                        )
                    dest_updates += 1

                if ev.bytes_out > 0:
                    row = conn.execute(
                        "SELECT sample_count, mean_bytes_out, m2_bytes_out FROM ndr_host_volume WHERE src_id=?",
                        (src_id,),
                    ).fetchone()
                    x = float(ev.bytes_out)
                    if row is None:
                        conn.execute(
                            "INSERT INTO ndr_host_volume(src_id, sample_count, mean_bytes_out, m2_bytes_out) "
                            "VALUES (?, 1, ?, 0.0)",
                            (src_id, x),
                        )
                    else:
                        n = int(row["sample_count"]) + 1
                        mean = float(row["mean_bytes_out"])
                        m2 = float(row["m2_bytes_out"])
                        delta = x - mean
                        mean += delta / n
                        delta2 = x - mean
                        m2 += delta * delta2
                        conn.execute(
                            "UPDATE ndr_host_volume SET sample_count=?, mean_bytes_out=?, m2_bytes_out=? WHERE src_id=?",
                            (n, mean, m2, src_id),
                        )
                    vol_updates += 1

        _restrict_permissions(self.db_path)
        return {"destination_updates": dest_updates, "volume_updates": vol_updates}

    def get_known_destinations(self, src_id: str) -> set[str]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT destination FROM ndr_host_destinations WHERE src_id=?",
                (src_id,),
            ).fetchall()
        return {str(r["destination"]) for r in rows}

    def get_volume_stats(self, src_id: str) -> tuple[int, float, float] | None:
        """Return (sample_count, mean_bytes_out, stddev_bytes_out) or None if unseen."""
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT sample_count, mean_bytes_out, m2_bytes_out FROM ndr_host_volume WHERE src_id=?",
                (src_id,),
            ).fetchone()
        if row is None:
            return None
        n = int(row["sample_count"])
        mean = float(row["mean_bytes_out"])
        m2 = float(row["m2_bytes_out"])
        stddev = math.sqrt(m2 / (n - 1)) if n > 1 else 0.0
        return n, mean, stddev

    def save_run(self, report: NDRReport) -> None:
        payload = json.dumps(report.to_dict(), ensure_ascii=False, sort_keys=True)
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO ndr_runs (
                    run_id, timestamp_utc, mode, total_events,
                    alerts_count, max_risk_score, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.run_id,
                    report.timestamp_utc,
                    report.mode,
                    report.total_events,
                    len(report.alerts),
                    report.max_risk_score,
                    payload,
                ),
            )
        _restrict_permissions(self.db_path)

    def get_file_offset(self, file_path: Path) -> tuple[str, int] | None:
        key = str(file_path.resolve())
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT file_inode, byte_offset FROM ndr_file_offsets WHERE file_path=?",
                (key,),
            ).fetchone()
        if row is None:
            return None
        return str(row["file_inode"]), int(row["byte_offset"])

    def set_file_offset(self, file_path: Path, file_inode: str, byte_offset: int, updated_utc: str) -> None:
        key = str(file_path.resolve())
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO ndr_file_offsets (file_path, file_inode, byte_offset, updated_utc)
                VALUES (?, ?, ?, ?)
                """,
                (key, file_inode, int(byte_offset), updated_utc),
            )
        _restrict_permissions(self.db_path)

    def list_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 500))
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT run_id, timestamp_utc, mode, total_events, alerts_count, max_risk_score
                FROM ndr_runs
                ORDER BY timestamp_utc DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        return [dict(r) for r in rows]
