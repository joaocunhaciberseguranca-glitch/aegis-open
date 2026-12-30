import ast
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN_NET_MODULES = {
    "socket",
    "ssl",
    "http",
    "urllib",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
}


class TestCLIAndZeroNetwork(unittest.TestCase):
    def test_zero_network_imports_in_core_package(self) -> None:
        pkg_dir = PROJECT_ROOT / "aegis_open"
        for py_file in pkg_dir.glob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        base = alias.name.split(".")[0]
                        self.assertNotIn(base, FORBIDDEN_NET_MODULES, f"Forbidden network import {alias.name} in {py_file.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    base = node.module.split(".")[0]
                    self.assertNotIn(base, FORBIDDEN_NET_MODULES, f"Forbidden network import {node.module} in {py_file.name}")

    def test_cli_audit_windows_and_linux_snapshots_and_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "aegis.db"
            out_json = Path(tmp) / "win_report.json"
            out_md = Path(tmp) / "win_report.md"

            win_sample = PROJECT_ROOT / "samples" / "sample_windows_insecure.json"
            r1 = subprocess.run(
                [
                    sys.executable, "-m", "aegis_open.cli", "audit",
                    "--snapshot", str(win_sample),
                    "--db", str(db_path),
                    "--out-json", str(out_json),
                    "--out-md", str(out_md),
                ],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertIn("Hardening Index", r1.stdout)
            self.assertIn("WARNINGS", r1.stdout)
            self.assertIn("SUGGESTIONS", r1.stdout)
            self.assertTrue(out_json.is_file())
            self.assertTrue(out_md.is_file())

            parsed = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(parsed["os_family"], "windows")
            self.assertGreaterEqual(parsed["warnings_count"], 3)

            lnx_sample = PROJECT_ROOT / "samples" / "sample_linux_insecure.json"
            r2 = subprocess.run(
                [
                    sys.executable, "-m", "aegis_open.cli", "audit",
                    "--snapshot", str(lnx_sample),
                    "--db", str(db_path),
                ],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertIn("LNX-SSH-01", r2.stdout)

            r_hist = subprocess.run(
                [sys.executable, "-m", "aegis_open.cli", "history", "--db", str(db_path)],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_hist.returncode, 0, r_hist.stderr)
            self.assertIn("WIN-DEMO-WORKSTATION", r_hist.stdout)
            self.assertIn("UBUNTU-DEMO-SERVER", r_hist.stdout)


if __name__ == "__main__":
    unittest.main()
