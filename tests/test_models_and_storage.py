import os
import tempfile
import unittest
from pathlib import Path

from aegis_open.models import AuditReport, Finding, compute_hardening_index
from aegis_open.storage import AuditStore


def _make_finding(cid: str, status: str, severity: str = "high") -> Finding:
    return Finding(
        check_id=cid,
        title=f"Check {cid}",
        status=status,
        severity=severity,
        category="system",
        detail="detail",
        remediation_dry_run="dry-run cmd",
        cis="CIS 4.1",
        iso27001="A.8.9",
        nis2="Art. 21(2)(a)",
    )


class TestModelsAndStorage(unittest.TestCase):
    def test_hardening_index_all_pass(self) -> None:
        findings = [_make_finding("C1", "PASS"), _make_finding("C2", "PASS", "medium")]
        self.assertEqual(compute_hardening_index(findings), 100)

    def test_hardening_index_all_skipped_returns_zero(self) -> None:
        findings = [_make_finding("C1", "SKIPPED"), _make_finding("C2", "SKIPPED")]
        self.assertEqual(compute_hardening_index(findings), 0)
        self.assertEqual(compute_hardening_index([]), 0)

    def test_hardening_index_mixed_warnings_and_suggestions(self) -> None:
        findings = [
            _make_finding("C1", "PASS", "high"),       # weight 3, earned 3
            _make_finding("C2", "WARNING", "high"),    # weight 3, earned 0
            _make_finding("C3", "SUGGESTION", "medium"),  # weight 2, earned 1
            _make_finding("C4", "SKIPPED", "low"),     # ignored
        ]
        # earned=4 / total=8 -> 50
        self.assertEqual(compute_hardening_index(findings), 50)

    def test_sqlite_store_roundtrip_and_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "nested" / "aegis.db"
            store = AuditStore(db_path)
            findings = [_make_finding("WIN-DEF-01", "PASS"), _make_finding("WIN-SMB-01", "WARNING")]
            report = AuditReport(
                run_id="run-001",
                timestamp_utc="2026-12-29T23:00:00+00:00",
                os_family="windows",
                hostname_label="HOST_LOCAL",
                hardening_index=50,
                warnings_count=1,
                suggestions_count=0,
                passed_count=1,
                skipped_count=0,
                findings=findings,
            )
            store.save_report(report)

            history = store.list_reports(limit=10)
            self.assertEqual(len(history), 1)
            self.assertEqual(history[0]["run_id"], "run-001")
            self.assertEqual(history[0]["hardening_index"], 50)

            loaded = store.get_report("run-001")
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(len(loaded["findings"]), 2)
            self.assertEqual(loaded["findings"][1]["check_id"], "WIN-SMB-01")

            if os.name != "nt":
                dir_mode = db_path.parent.stat().st_mode & 0o777
                self.assertEqual(dir_mode, 0o700)


if __name__ == "__main__":
    unittest.main()
