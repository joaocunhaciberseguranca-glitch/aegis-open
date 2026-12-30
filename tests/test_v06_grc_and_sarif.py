import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aegis_open.grc_report import (
    build_grc_dossier,
    render_dossier_html,
    render_dossier_markdown,
    render_dossier_terminal,
)
from aegis_open.sarif import SARIF_SCHEMA, build_sarif_log

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class TestV06GRCAndSARIF(unittest.TestCase):
    def test_sarif_210_structure_and_rule_deduplication(self) -> None:
        audit_d = {
            "hostname_label": "SRV-01",
            "findings": [
                {
                    "check_id": "WIN-ENC-01",
                    "status": "WARNING",
                    "severity": "high",
                    "title": "BitLocker off",
                    "detail": "Not encrypted",
                    "remediation_dry_run": "Enable-BitLocker",
                    "cis": "CIS 3.6",
                    "iso27001": "A.8.24",
                    "nis2": "Art. 21(2)(h)",
                    "mitre": "T1005",
                },
                {
                    "check_id": "WIN-UAC-01",
                    "status": "PASS",
                    "severity": "high",
                    "title": "UAC on",
                },
            ],
        }
        rbvm_d = {
            "hostname_label": "SRV-01",
            "vulnerabilities": [
                {
                    "cve": "CVE-2026-0001",
                    "package": "openssl",
                    "installed_version": "3.0.1",
                    "fixed_version": "3.0.15",
                    "priority": "P0",
                    "risk_score": 96,
                    "cvss": 9.8,
                    "epss": 0.91,
                    "in_kev": True,
                    "sla": "24-48h",
                    "summary": "Critical RCE",
                }
            ],
        }
        fim_d = {
            "baseline_name": "etc",
            "changes": [
                {
                    "path": "/etc/passwd",
                    "change_type": "MODIFIED",
                    "severity": "critical",
                    "mitre": "T1554",
                    "detail": "SHA-256 mismatch",
                    "old_sha256": "aaaa" * 16,
                    "new_sha256": "bbbb" * 16,
                }
            ],
        }
        hunt_d = {
            "hostname_label": "SRV-01",
            "findings": [
                {
                    "rule_id": "PERS-WIN-WMI",
                    "title": "WMI EventConsumer",
                    "severity": "critical",
                    "mitre": "T1546.003",
                    "detail": "Consumer detected",
                    "evidence": ["EvilConsumer"],
                    "response_guidance": "Isolate host",
                }
            ],
        }
        ndr_d = {
            "alerts": [
                {
                    "rule_id": "NDR-BEACON-01",
                    "title": "C2 Beaconing",
                    "severity": "high",
                    "mitre": "T1071",
                    "src_entity": "10.0.0.5",
                    "target": "c2.example.net",
                    "risk_score": 85,
                    "explanation": "Periodic callback",
                }
            ]
        }

        doc = build_sarif_log(
            audit_dict=audit_d,
            rbvm_dict=rbvm_d,
            fim_dict=fim_d,
            hunt_dict=hunt_d,
            ndr_dict=ndr_d,
        )
        self.assertEqual(doc["$schema"], SARIF_SCHEMA)
        self.assertEqual(doc["version"], "2.1.0")
        run = doc["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "aegis-open")
        rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        self.assertEqual(rule_ids, {"WIN-ENC-01", "CVE-2026-0001", "FIM-MODIFIED", "PERS-WIN-WMI", "NDR-BEACON-01"})
        # PASS audit findings must not appear in SARIF results
        self.assertEqual(len(run["results"]), 5)

    def test_grc_dossier_xss_escaping_and_magma_iso_nis2(self) -> None:
        xss = "<script>alert('xss')</script>"
        dossier = build_grc_dossier(
            organization=f"Municipality {xss}",
            asset_tier="tier0",
            internet_facing=True,
            handles_pii=True,
            audit_dict={
                "hostname_label": f"HOST-{xss}",
                "os_family": "windows",
                "hardening_index": 72,
                "findings": [
                    {
                        "check_id": "WIN-ENC-01",
                        "status": "WARNING",
                        "severity": "high",
                        "title": f"BitLocker {xss}",
                        "remediation_dry_run": "Enable-BitLocker",
                        "cis": "CIS 3.6",
                        "iso27001": "A.8.24",
                        "nis2": "Art. 21(2)(h)",
                        "mitre": "T1005",
                    }
                ],
            },
            hunt_dict={
                "hostname_label": f"HOST-{xss}",
                "os_family": "windows",
                "findings": [
                    {
                        "rule_id": "MEM-WIN-MASQ",
                        "title": "Masquerading",
                        "severity": "critical",
                        "mitre": "T1036.005",
                        "response_guidance": "Isolate",
                    }
                ],
                "skipped_checks": ["PERS-WIN-WMI: Access denied"],
            },
        )
        self.assertEqual(dossier.risk_level, "CRITICAL")
        self.assertEqual(len(dossier.compliance_domains), 6)
        self.assertEqual(len(dossier.magma_layers), 4)
        self.assertGreaterEqual(len(dossier.blind_spots), 1)

        html_out = render_dossier_html(dossier)
        self.assertNotIn("<script>alert('xss')</script>", html_out)
        self.assertIn("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;", html_out)
        self.assertIn("<svg", html_out)
        self.assertIn("NOT RUN", html_out)
        # Bezier curves must originate from Audit (y1=60) and Hunt (y1=210), NOT unrun FIM (y1=160)
        self.assertIn("M 530 60 C", html_out)
        self.assertIn("M 530 210 C", html_out)
        self.assertNotIn("M 530 160 C", html_out)
        self.assertIn("MaGMa 4-Layer", html_out)

    def test_svg_scales_dynamically_for_many_mitre_techniques(self) -> None:
        many_findings = [
            {
                "check_id": f"CHK-{i:02d}",
                "status": "WARNING",
                "severity": "high",
                "title": f"Finding {i}",
                "remediation_dry_run": "Fix",
                "cis": "CIS 1",
                "iso27001": "A.8.9",
                "nis2": "Art. 21(2)(a)",
                "mitre": f"T10{i:02d}",
            }
            for i in range(24)
        ]
        dossier = build_grc_dossier(
            audit_dict={
                "hostname_label": "BIG-HOST",
                "os_family": "linux",
                "hardening_index": 20,
                "findings": many_findings,
            }
        )
        html_out = render_dossier_html(dossier)
        # True auto-fit for 24 techniques (compact 28px pitch: 62 + 24*28 = 734px), ZERO truncation
        self.assertIn('viewBox="0 0 920 734"', html_out)
        self.assertIn('preserveAspectRatio="xMidYMid meet"', html_out)
        self.assertIn("MITRE: T1000", html_out)
        self.assertIn("MITRE: T1023", html_out)
        self.assertNotIn("additional item(s)", html_out)
        self.assertIn("chip-mitre", html_out)
        self.assertIn("ISO/IEC 27001:2022", html_out)

        self.assertIn("Unified GRC", render_dossier_terminal(dossier))
        self.assertIn("MaGMa 4-Layer", render_dossier_markdown(dossier))

    def test_cli_report_consolidates_all_five_pillars(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            audit_j = root / "audit.json"
            rbvm_j = root / "rbvm.json"
            fim_j = root / "fim.json"
            hunt_j = root / "hunt.json"
            ndr_j = root / "ndr.json"
            db_path = root / "aegis.db"

            # 1. Audit snapshot
            r1 = subprocess.run(
                [
                    sys.executable, "-m", "aegis_open.cli", "audit",
                    "--snapshot", str(PROJECT_ROOT / "samples" / "sample_windows_insecure.json"),
                    "--out-json", str(audit_j),
                    "--no-save",
                ],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)

            # 2. RBVM snapshot
            r2 = subprocess.run(
                [
                    sys.executable, "-m", "aegis_open.cli", "rbvm",
                    "--snapshot", str(PROJECT_ROOT / "samples" / "sample_windows_insecure.json"),
                    "--intel-cache", str(PROJECT_ROOT / "samples" / "sample_intel_cache.json"),
                    "--asset-tier", "tier0",
                    "--internet-facing",
                    "--handles-pii",
                    "--out-json", str(rbvm_j),
                ],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)

            # 3. FIM init -> tamper -> check
            watched = root / "watched"
            watched.mkdir()
            f_cfg = watched / "app.conf"
            f_cfg.write_text("mode=safe\n", encoding="utf-8")
            subprocess.run(
                [
                    sys.executable, "-m", "aegis_open.cli", "fim", "init",
                    "--name", "demo", "--paths", str(watched), "--db", str(db_path),
                ],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                check=True,
            )
            f_cfg.write_text("mode=tampered\n", encoding="utf-8")
            subprocess.run(
                [
                    sys.executable, "-m", "aegis_open.cli", "fim", "check",
                    "--name", "demo", "--db", str(db_path), "--out-json", str(fim_j),
                ],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                check=True,
            )

            # 4. Hunt snapshot
            r4 = subprocess.run(
                [
                    sys.executable, "-m", "aegis_open.cli", "hunt",
                    "--snapshot", str(PROJECT_ROOT / "samples" / "sample_hunt_windows_suspicious.json"),
                    "--out-json", str(hunt_j),
                ],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r4.returncode, 0, r4.stderr)

            # 5. NDR attack sample
            r5 = subprocess.run(
                [
                    sys.executable, "-m", "aegis_open.cli", "ndr",
                    "--input",
                    str(PROJECT_ROOT / "samples" / "ndr_attack_suricata.jsonl"),
                    str(PROJECT_ROOT / "samples" / "ndr_attack_wazuh_and_dlp.jsonl"),
                    "--out-json", str(ndr_j),
                    "--no-save",
                ],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r5.returncode, 0, r5.stderr)

            # 6. Unified GRC Report across ALL 5 pillars
            out_html = root / "dossier.html"
            out_md = root / "dossier.md"
            out_json = root / "dossier.json"
            out_sarif = root / "aegis.sarif"
            out_nav = root / "unified_nav.json"

            r_rep = subprocess.run(
                [
                    sys.executable, "-m", "aegis_open.cli", "report",
                    "--org", "Demo Municipality",
                    "--asset-tier", "tier0",
                    "--internet-facing",
                    "--handles-pii",
                    "--audit-json", str(audit_j),
                    "--rbvm-json", str(rbvm_j),
                    "--fim-json", str(fim_j),
                    "--hunt-json", str(hunt_j),
                    "--ndr-json", str(ndr_j),
                    "--out-html", str(out_html),
                    "--out-md", str(out_md),
                    "--out-json", str(out_json),
                    "--out-sarif", str(out_sarif),
                    "--out-navigator", str(out_nav),
                    "--fail-on-critical",
                ],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_rep.returncode, 2, r_rep.stderr)
            self.assertTrue(out_html.is_file())
            self.assertTrue(out_md.is_file())
            self.assertTrue(out_json.is_file())
            self.assertTrue(out_sarif.is_file())
            self.assertTrue(out_nav.is_file())

            dossier_data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(dossier_data["pillars_loaded"], ["audit", "rbvm", "fim", "hunt", "ndr"])
            self.assertEqual(dossier_data["risk_level"], "CRITICAL")

            sarif_data = json.loads(out_sarif.read_text(encoding="utf-8"))
            self.assertEqual(sarif_data["version"], "2.1.0")
            self.assertGreaterEqual(len(sarif_data["runs"][0]["results"]), 10)

            nav_data = json.loads(out_nav.read_text(encoding="utf-8"))
            tids = {t["techniqueID"] for t in nav_data["techniques"]}
            self.assertIn("T1055", tids)
            self.assertIn("T1554", tids)
            self.assertIn("T1071", tids)


if __name__ == "__main__":
    unittest.main()
