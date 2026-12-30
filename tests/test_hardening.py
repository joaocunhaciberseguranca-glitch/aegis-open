import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aegis_open.collectors import load_snapshot_file
from aegis_open.hardening import build_hardening_plan, render_hardening_script
from aegis_open.rules import evaluate_snapshot

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class TestHardeningAdvisor(unittest.TestCase):
    def test_hardening_plan_prioritizes_critical_warnings_first(self) -> None:
        snap = load_snapshot_file(PROJECT_ROOT / "samples" / "sample_windows_insecure.json")
        report = evaluate_snapshot(snap)
        steps = build_hardening_plan(report)
        self.assertGreaterEqual(len(steps), 4)
        self.assertEqual(steps[0].check_id, "WIN-SMB-01")
        self.assertEqual(steps[0].status, "WARNING")
        self.assertEqual(steps[0].severity, "critical")
        self.assertTrue(steps[0].caution)
        self.assertTrue(steps[0].verify_cmd)

    def test_hardening_script_is_commented_dry_run_by_default(self) -> None:
        snap = load_snapshot_file(PROJECT_ROOT / "samples" / "sample_linux_insecure.json")
        report = evaluate_snapshot(snap)
        script = render_hardening_script(report)
        self.assertIn("#!/usr/bin/env bash", script)
        self.assertIn("DRY-RUN ONLY", script)
        # Ensure remediation commands are commented out (never auto-executing)
        for line in script.splitlines():
            stripped = line.strip()
            if stripped and stripped != "set -euo pipefail":
                self.assertTrue(stripped.startswith("#"), f"Uncommented command found: {stripped}")

    def test_cli_harden_command_exports_script(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_script = Path(tmp) / "harden_win.ps1"
            sample = PROJECT_ROOT / "samples" / "sample_windows_insecure.json"
            res = subprocess.run(
                [
                    sys.executable, "-m", "aegis_open.cli", "harden",
                    "--snapshot", str(sample),
                    "--out-script", str(out_script),
                ],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("Hardening Plan", res.stdout)
            self.assertIn("WIN-SMB-01", res.stdout)
            self.assertTrue(out_script.is_file())
            self.assertIn("DRY-RUN ONLY", out_script.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
