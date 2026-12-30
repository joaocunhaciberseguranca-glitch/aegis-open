import unittest

from aegis_open.models import HostSnapshot
from aegis_open.rules import evaluate_snapshot


class TestRulesEngine(unittest.TestCase):
    def test_windows_hardened_snapshot_scores_100(self) -> None:
        snap = HostSnapshot(
            os_family="windows",
            hostname_label="WIN-HARDENED-01",
            os_version="Windows 11",
            checks={
                "defender_realtime_enabled": True,
                "firewall_all_profiles_enabled": True,
                "smbv1_enabled": False,
                "rdp_enabled": True,
                "rdp_nla_required": True,
                "uac_enabled": True,
                "powershell_execution_policy": "RemoteSigned",
                "bitlocker_enabled": True,
                "ps_scriptblock_logging": True,
                "cmdline_process_auditing": True,
                "sysmon_installed": True,
                "llmnr_disabled": True,
                "wdigest_disabled": True,
                "lsa_runasppl_enabled": True,
                "defender_asr_rules_count": 5,
                "guest_account_disabled": True,
                "local_admins_count": 1,
                "wildcard_listeners": [],
                "non_default_smb_shares": [],
                "suspicious_startup_entries": [],
                "installed_apps_count": 42,
            },
            packages=[{"name": "cryptography", "version": "50.0.2"}],
        )
        report = evaluate_snapshot(snap)
        self.assertEqual(report.hardening_index, 100)
        self.assertEqual(report.warnings_count, 0)
        self.assertEqual(report.suggestions_count, 0)
        self.assertEqual(report.skipped_count, 0)

    def test_windows_insecure_defaults_raise_warnings_and_mappings(self) -> None:
        snap = HostSnapshot(
            os_family="windows",
            hostname_label="WIN-INSECURE-01",
            os_version="Windows 11",
            checks={
                "defender_realtime_enabled": False,
                "firewall_all_profiles_enabled": False,
                "smbv1_enabled": True,
                "rdp_enabled": True,
                "rdp_nla_required": False,
                "uac_enabled": False,
                "powershell_execution_policy": "Unrestricted",
                "bitlocker_enabled": False,
            },
            packages=[{"name": "werkzeug", "version": "3.1.8"}],
        )
        report = evaluate_snapshot(snap)
        self.assertLess(report.hardening_index, 25)
        self.assertGreaterEqual(report.warnings_count, 6)
        by_id = {f.check_id: f for f in report.findings}
        self.assertEqual(by_id["WIN-SMB-01"].status, "WARNING")
        self.assertIn("Disable-WindowsOptionalFeature", by_id["WIN-SMB-01"].remediation_dry_run)
        self.assertTrue(by_id["WIN-SMB-01"].cis)
        self.assertTrue(by_id["WIN-SMB-01"].iso27001)
        self.assertTrue(by_id["WIN-SMB-01"].nis2)
        self.assertEqual(by_id["SW-EOL-01"].status, "WARNING")

    def test_linux_insecure_ssh_and_firewall(self) -> None:
        snap = HostSnapshot(
            os_family="linux",
            hostname_label="LNX-SRV-01",
            os_version="Ubuntu 24.04",
            checks={
                "ssh_permit_root_login": "yes",
                "ssh_password_auth": "yes",
                "firewall_active": False,
                "shadow_perms_safe": False,
                "wildcard_listeners": ["0.0.0.0:23", "0.0.0.0:3306"],
            },
            packages=[],
        )
        report = evaluate_snapshot(snap)
        by_id = {f.check_id: f for f in report.findings}
        self.assertEqual(by_id["LNX-SSH-01"].status, "WARNING")
        self.assertEqual(by_id["LNX-SSH-02"].status, "SUGGESTION")
        self.assertEqual(by_id["LNX-FW-01"].status, "WARNING")
        self.assertEqual(by_id["LNX-PERM-01"].status, "WARNING")
        self.assertEqual(by_id["LNX-NET-01"].status, "SUGGESTION")

    def test_macos_insecure_snapshot(self) -> None:
        snap = HostSnapshot(
            os_family="macos",
            hostname_label="MAC-LAB-01",
            os_version="macOS 15",
            checks={
                "filevault_enabled": False,
                "firewall_enabled": False,
                "sip_enabled": True,
                "gatekeeper_enabled": True,
                "remote_login_enabled": True,
            },
            packages=[],
        )
        report = evaluate_snapshot(snap)
        by_id = {f.check_id: f for f in report.findings}
        self.assertEqual(by_id["MAC-FV-01"].status, "WARNING")
        self.assertEqual(by_id["MAC-FW-01"].status, "WARNING")
        self.assertEqual(by_id["MAC-SIP-01"].status, "PASS")
        self.assertEqual(by_id["MAC-SSH-01"].status, "SUGGESTION")

    def test_missing_unprivileged_checks_marked_skipped_never_pass(self) -> None:
        snap = HostSnapshot(
            os_family="windows",
            hostname_label="WIN-UNPRIV",
            os_version="Windows 11",
            checks={
                "defender_realtime_enabled": None,
                "bitlocker_enabled": None,
            },
            packages=[],
        )
        report = evaluate_snapshot(snap)
        self.assertEqual(report.passed_count, 0)
        self.assertEqual(report.hardening_index, 0)
        self.assertGreaterEqual(report.skipped_count, 7)


if __name__ == "__main__":
    unittest.main()
