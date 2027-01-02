import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aegis_open.collectors import collect_local_snapshot, load_snapshot_file


class TestCollectors(unittest.TestCase):
    def test_load_valid_snapshot_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "snap.json"
            p.write_text(
                json.dumps(
                    {
                        "os_family": "linux",
                        "hostname_label": "UBUNTU-LAB-01",
                        "os_version": "Ubuntu 24.04",
                        "checks": {"firewall_active": True},
                        "packages": [{"name": "openssl", "version": "3.0.13"}],
                    }
                ),
                encoding="utf-8",
            )
            snap = load_snapshot_file(p)
            self.assertEqual(snap.os_family, "linux")
            self.assertEqual(snap.hostname_label, "UBUNTU-LAB-01")
            self.assertTrue(snap.checks["firewall_active"])

    def test_load_malformed_snapshot_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_json = Path(tmp) / "bad.json"
            bad_json.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_snapshot_file(bad_json)

            missing_os = Path(tmp) / "no_os.json"
            missing_os.write_text(json.dumps({"checks": {}}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_snapshot_file(missing_os)

    def test_collector_degrades_gracefully_on_subprocess_timeout(self) -> None:
        with patch("aegis_open.collectors.subprocess.run", side_effect=subprocess.TimeoutExpired("cmd", 8)):
            snap = collect_local_snapshot()
            self.assertIn(snap.os_family, {"windows", "linux", "macos"})
            self.assertIsInstance(snap.checks, dict)

    def test_live_local_snapshot_smoke(self) -> None:
        snap = collect_local_snapshot()
        self.assertIn(snap.os_family, {"windows", "linux", "macos"})
        self.assertTrue(len(snap.hostname_label) > 0)
        self.assertIsInstance(snap.checks, dict)


if __name__ == "__main__":
    unittest.main()
