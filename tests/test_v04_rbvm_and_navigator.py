import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aegis_open.hardening import build_hardening_plan
from aegis_open.models import HostSnapshot
from aegis_open.navigator import (
    COLOR_GREEN,
    COLOR_RED,
    COLOR_YELLOW,
    build_navigator_layer,
)
from aegis_open.rbvm import AssetContext, load_intel_cache, prioritize_packages
from aegis_open.rules import evaluate_snapshot

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class TestV04RBVMAndNavigator(unittest.TestCase):
    def test_rbvm_kev_and_high_epss_outrank_high_cvss_low_epss(self) -> None:
        intel = load_intel_cache(PROJECT_ROOT / "samples" / "sample_intel_cache.json")
        packages = [
            {"name": "sample-low-epss-lib", "version": "1.0.0"},  # CVSS 8.8, EPSS 0.2%, not KEV
            {"name": "openssl", "version": "3.0.10"},              # CVSS 7.5, EPSS 94%, KEV=True
        ]
        ctx = AssetContext(tier="workstation", internet_facing=False, handles_pii=False)
        results = prioritize_packages(packages, intel, ctx)
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0].cve_id, "CVE-2023-44487")
        self.assertEqual(results[0].priority, "P0")
        self.assertTrue(results[0].in_kev)
        self.assertNotEqual(results[1].priority, "P0")
        self.assertGreater(results[0].rbvm_score, results[1].rbvm_score)

    def test_rbvm_asset_context_escalates_tier0_internet_facing(self) -> None:
        intel = load_intel_cache(PROJECT_ROOT / "samples" / "sample_intel_cache.json")
        pkgs = [{"name": "werkzeug", "version": "3.1.8"}]
        r_ws = prioritize_packages(pkgs, intel, AssetContext(tier="workstation"))[0]
        r_t0 = prioritize_packages(pkgs, intel, AssetContext(tier="tier0", internet_facing=True, handles_pii=True))[0]
        self.assertGreater(r_t0.rbvm_score, r_ws.rbvm_score)

    def test_navigator_layer_colors_warnings_suggestions_and_pass(self) -> None:
        snap = HostSnapshot(
            os_family="linux",
            hostname_label="LNX-NAV",
            os_version="Ubuntu 24.04",
            checks={
                "ssh_permit_root_login": "yes",        # WARNING -> T1021.004 (Red, 5)
                "ssh_password_auth": "yes",            # SUGGESTION -> T1110 (Yellow, 3)
                "shadow_perms_safe": True,             # PASS -> T1003.008 (Green, 1)
                "kernel_aslr_full": False,             # WARNING -> T1068 (Red, 5)
                "kernel_rp_filter_enabled": False,     # SUGGESTION -> T1557 (Yellow, 3)
                "unattended_upgrades_enabled": True,   # PASS -> T1190 (Green, 1)
                "auditd_active": False,                # SUGGESTION -> T1562.001 (Yellow, 3)
            },
        )
        rep = evaluate_snapshot(snap)
        layer = build_navigator_layer(audit_report=rep)
        self.assertEqual(layer["domain"], "enterprise-attack")
        by_tid = {t["techniqueID"]: t for t in layer["techniques"]}
        self.assertEqual(by_tid["T1021.004"]["color"], COLOR_RED)
        self.assertEqual(by_tid["T1068"]["color"], COLOR_RED)
        self.assertEqual(by_tid["T1110"]["color"], COLOR_YELLOW)
        self.assertEqual(by_tid["T1562.001"]["color"], COLOR_YELLOW)
        self.assertEqual(by_tid["T1003.008"]["color"], COLOR_GREEN)

    def test_macos_new_checks_and_harden_rollback_and_gain(self) -> None:
        snap = HostSnapshot(
            os_family="macos",
            hostname_label="MAC-V04",
            os_version="macOS 15",
            checks={
                "filevault_enabled": False,
                "auto_updates_enabled": False,
                "screen_lock_enabled": False,
            },
        )
        rep = evaluate_snapshot(snap)
        by_id = {f.check_id: f for f in rep.findings}
        self.assertEqual(by_id["MAC-UPD-01"].status, "SUGGESTION")
        self.assertEqual(by_id["MAC-LOCK-01"].status, "SUGGESTION")

        steps = build_hardening_plan(rep)
        self.assertGreater(steps[0].estimated_gain_pts, 0)
        self.assertTrue(len(steps[0].rollback_cmd) > 0)

    def test_cli_rbvm_fail_on_p0_navigator_and_diff_regression_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "aegis.db"
            nav_path = Path(tmp) / "layer.json"
            s_good = Path(tmp) / "good.json"
            s_bad = Path(tmp) / "bad.json"
            s_good.write_text(
                json.dumps({
                    "os_family": "windows",
                    "hostname_label": "SRV-01",
                    "checks": {"smbv1_enabled": False},
                    "packages": [{"name": "openssl", "version": "3.0.10"}],
                }),
                encoding="utf-8",
            )
            s_bad.write_text(
                json.dumps({
                    "os_family": "windows",
                    "hostname_label": "SRV-01",
                    "checks": {"smbv1_enabled": True},
                    "packages": [{"name": "openssl", "version": "3.0.10"}],
                }),
                encoding="utf-8",
            )

            # Audit good then bad -> regression!
            r1 = subprocess.run(
                [
                    sys.executable, "-m", "aegis_open.cli", "audit",
                    "--snapshot", str(s_good), "--db", str(db_path), "--out-navigator", str(nav_path),
                ],
                cwd=str(PROJECT_ROOT), capture_output=True, text=True, check=False,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertTrue(nav_path.is_file())
            self.assertEqual(json.loads(nav_path.read_text(encoding="utf-8"))["domain"], "enterprise-attack")

            r2 = subprocess.run(
                [sys.executable, "-m", "aegis_open.cli", "audit", "--snapshot", str(s_bad), "--db", str(db_path)],
                cwd=str(PROJECT_ROOT), capture_output=True, text=True, check=False,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)

            # diff --fail-on-regression must exit 2
            r_diff = subprocess.run(
                [sys.executable, "-m", "aegis_open.cli", "diff", "--db", str(db_path), "--fail-on-regression"],
                cwd=str(PROJECT_ROOT), capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_diff.returncode, 2)

            # rbvm --fail-on-p0 must exit 2 because openssl 3.0.10 hits KEV CVE-2023-44487
            r_rbvm = subprocess.run(
                [
                    sys.executable, "-m", "aegis_open.cli", "rbvm",
                    "--intel-cache", str(PROJECT_ROOT / "samples" / "sample_intel_cache.json"),
                    "--snapshot", str(s_bad),
                    "--asset-tier", "tier0", "--internet-facing", "--fail-on-p0",
                ],
                cwd=str(PROJECT_ROOT), capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_rbvm.returncode, 2)
            self.assertIn("[P0]", r_rbvm.stdout)
            self.assertIn("[CISA KEV]", r_rbvm.stdout)


if __name__ == "__main__":
    unittest.main()
