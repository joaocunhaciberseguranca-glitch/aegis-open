import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aegis_open.diff import diff_reports
from aegis_open.models import HostSnapshot
from aegis_open.rules import evaluate_snapshot

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class TestV02DeepAuditAndDiff(unittest.TestCase):
    def test_deep_windows_checks_and_mitre_mapping(self) -> None:
        snap = HostSnapshot(
            os_family="windows",
            hostname_label="WIN-DEEP-TEST",
            os_version="Windows 11",
            checks={
                "wdigest_disabled": False,
                "lsa_runasppl_enabled": False,
                "defender_asr_rules_count": 0,
                "guest_account_disabled": False,
                "local_admins_count": 5,
                "wildcard_listeners": ["0.0.0.0:445", "0.0.0.0:8080"],
                "non_default_smb_shares": ["PublicShare"],
                "suspicious_startup_entries": ["EvilRun=powershell.exe -enc ZGVtbw=="],
                "installed_apps_count": 55,
            },
            packages=[],
        )
        report = evaluate_snapshot(snap)
        by_id = {f.check_id: f for f in report.findings}
        self.assertEqual(by_id["WIN-CRED-01"].status, "WARNING")
        self.assertEqual(by_id["WIN-CRED-01"].mitre, "T1003.001")
        self.assertEqual(by_id["WIN-CRED-02"].status, "SUGGESTION")
        self.assertEqual(by_id["WIN-ASR-01"].status, "SUGGESTION")
        self.assertEqual(by_id["WIN-ACC-01"].status, "WARNING")
        self.assertEqual(by_id["WIN-ACC-02"].status, "SUGGESTION")
        self.assertEqual(by_id["WIN-NET-01"].status, "SUGGESTION")
        self.assertEqual(by_id["WIN-SMB-02"].status, "SUGGESTION")
        self.assertEqual(by_id["WIN-RUN-01"].status, "WARNING")
        self.assertEqual(by_id["WIN-RUN-01"].mitre, "T1547.001")
        self.assertEqual(by_id["WIN-APP-01"].status, "PASS")

    def test_diff_detects_improvements_and_regressions(self) -> None:
        s1 = HostSnapshot(
            os_family="windows",
            hostname_label="WIN-DIFF",
            os_version="Windows 11",
            checks={"uac_enabled": True, "wdigest_disabled": False, "smbv1_enabled": True},
        )
        s2 = HostSnapshot(
            os_family="windows",
            hostname_label="WIN-DIFF",
            os_version="Windows 11",
            checks={"uac_enabled": False, "wdigest_disabled": True, "smbv1_enabled": False},
        )
        r1 = evaluate_snapshot(s1).to_dict()
        r2 = evaluate_snapshot(s2).to_dict()
        d = diff_reports(r1, r2)
        self.assertGreater(d["index_delta"], 0)
        imp_ids = {x["check_id"] for x in d["improved"]}
        reg_ids = {x["check_id"] for x in d["regressed"]}
        self.assertIn("WIN-CRED-01", imp_ids)
        self.assertIn("WIN-SMB-01", imp_ids)
        self.assertIn("WIN-UAC-01", reg_ids)

    def test_cli_diff_command_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "aegis.db"
            s1 = Path(tmp) / "s1.json"
            s2 = Path(tmp) / "s2.json"
            s1.write_text(
                json.dumps({"os_family": "windows", "hostname_label": "H1", "checks": {"smbv1_enabled": True}}),
                encoding="utf-8",
            )
            s2.write_text(
                json.dumps({"os_family": "windows", "hostname_label": "H1", "checks": {"smbv1_enabled": False}}),
                encoding="utf-8",
            )
            for s in (s1, s2):
                r = subprocess.run(
                    [sys.executable, "-m", "aegis_open.cli", "audit", "--snapshot", str(s), "--db", str(db_path)],
                    cwd=str(PROJECT_ROOT),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r.returncode, 0, r.stderr)

            rd = subprocess.run(
                [sys.executable, "-m", "aegis_open.cli", "diff", "--db", str(db_path)],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(rd.returncode, 0, rd.stderr)
            self.assertIn("Posture Diff Report", rd.stdout)
            self.assertIn("WIN-SMB-01", rd.stdout)
            self.assertIn("WARNING -> PASS", rd.stdout)


if __name__ == "__main__":
    unittest.main()
