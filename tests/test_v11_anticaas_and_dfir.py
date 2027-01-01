"""Unit and CLI tests for v1.1.0 Anti-CaaS NDR detectors, Ransomware FIM Canaries, DFIR Triage & Forensic Bundle."""

from __future__ import annotations

import json
import os
import secrets
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

from aegis_open.code_audit import run_code_audit
from aegis_open.dfir_triage import (
    _detect_os_family,
    create_forensic_bundle,
    detect_executable_magic,
    run_dfir_triage,
)
from aegis_open.fim import (
    FIMStore,
    check_fim_baseline,
    deploy_deception_canaries,
    init_fim_baseline,
)
from aegis_open.ndr_engine import analyze_ndr_events
from aegis_open.ndr_models import NormalizedEvent

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class TestV11AntiCaaSAndDFIR(unittest.TestCase):
    def test_anti_caas_ndr_detectors_stealer_typo_crypto_and_proxy(self) -> None:
        base_ts = 1_767_220_000.0
        events: list[NormalizedEvent] = [
            # 1. Infostealer-as-a-Service C2 (Telegram API upload)
            NormalizedEvent(
                source="suricata",
                event_type="http",
                timestamp_utc="2027-01-01T12:00:00+00:00",
                epoch_ts=base_ts,
                src_ip="10.10.0.15",
                dst_ip="149.154.167.220",
                dst_port=443,
                domain="api.telegram.org",
                bytes_out=120_000,
                bytes_in=500,
            ),
            # 2. Phishing-as-a-Service Punycode homoglyph + typosquatting
            NormalizedEvent(
                source="suricata",
                event_type="dns",
                timestamp_utc="2027-01-01T12:01:00+00:00",
                epoch_ts=base_ts + 60,
                src_ip="10.10.0.16",
                dst_ip="203.0.113.10",
                dst_port=53,
                domain="login.xn--albufeira-4ca.pt",
            ),
            NormalizedEvent(
                source="suricata",
                event_type="dns",
                timestamp_utc="2027-01-01T12:01:10+00:00",
                epoch_ts=base_ts + 70,
                src_ip="10.10.0.16",
                dst_ip="203.0.113.11",
                dst_port=53,
                domain="portal.cm-a1bufeira.pt",
            ),
            # 3. Cryptojacking Stratum mining pool
            NormalizedEvent(
                source="suricata",
                event_type="flow",
                timestamp_utc="2027-01-01T12:02:00+00:00",
                epoch_ts=base_ts + 120,
                src_ip="10.10.0.17",
                dst_ip="198.51.100.88",
                dst_port=4444,
                domain="pool.supportxmr.com",
            ),
        ]
        # 4. Residential proxy / botnet fan-out (26 distinct external IPs on non-standard port in 52s)
        for idx in range(26):
            events.append(
                NormalizedEvent(
                    source="suricata",
                    event_type="flow",
                    timestamp_utc="2027-01-01T12:03:00+00:00",
                    epoch_ts=base_ts + 180 + idx * 2,
                    src_ip="10.10.0.18",
                    dst_ip=f"203.0.113.{idx + 20}",
                    dst_port=8888,
                )
            )

        rep = analyze_ndr_events(
            events,
            {"suricata": len(events)},
            skipped_lines=0,
            store=None,
            learn=False,
            protected_domains=["cm-albufeira.pt"],
        )
        rule_ids = {a.rule_id for a in rep.alerts}
        self.assertIn("NDR-STEALER-01", rule_ids)
        self.assertIn("NDR-TYPO-01", rule_ids)
        self.assertIn("NDR-CRYPTO-01", rule_ids)
        self.assertIn("NDR-PROXY-01", rule_ids)
        self.assertIn("cm-a1bufeira.pt", rep.extracted_iocs)
        self.assertIn("api.telegram.org", rep.extracted_iocs)

    def test_discord_webhook_strict_domain_matching_avoids_substring_fp(self) -> None:
        base_ts = 1_767_220_000.0
        events = [
            # Legitimate substring lookalikes must NOT trigger NDR-STEALER-01
            NormalizedEvent(
                source="suricata",
                event_type="http",
                timestamp_utc="2027-01-01T12:10:00+00:00",
                epoch_ts=base_ts,
                src_ip="10.10.0.21",
                dst_ip="203.0.113.50",
                dst_port=443,
                domain="notdiscord.com",
                bytes_out=250_000,
                bytes_in=500,
            ),
            NormalizedEvent(
                source="suricata",
                event_type="http",
                timestamp_utc="2027-01-01T12:10:05+00:00",
                epoch_ts=base_ts + 5,
                src_ip="10.10.0.22",
                dst_ip="203.0.113.51",
                dst_port=443,
                domain="discord.com.example.org",
                bytes_out=250_000,
                bytes_in=500,
            ),
            # Strict Discord subdomain + webhook drop MUST trigger NDR-STEALER-01
            NormalizedEvent(
                source="suricata",
                event_type="http",
                timestamp_utc="2027-01-01T12:10:10+00:00",
                epoch_ts=base_ts + 10,
                src_ip="10.10.0.23",
                dst_ip="162.159.135.232",
                dst_port=443,
                domain="ptb.discordapp.com",
                rule_name="POST /api/webhooks/12345/token",
                bytes_out=4_096,
                bytes_in=200,
            ),
        ]
        rep = analyze_ndr_events(events, {"suricata": len(events)})
        stealer_alerts = [a for a in rep.alerts if a.rule_id == "NDR-STEALER-01"]
        self.assertEqual(len(stealer_alerts), 1)
        self.assertEqual(stealer_alerts[0].src_entity, "10.10.0.23")
        self.assertEqual(stealer_alerts[0].target, "ptb.discordapp.com")

    def test_fim_ransomware_shannon_entropy_and_deception_canaries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            watch_dir = root / "docs"
            db_path = root / "fim.db"
            created = deploy_deception_canaries(watch_dir)
            self.assertEqual(len(created), 3)

            store = FIMStore(db_path)
            init_rep = init_fim_baseline("canary-test", [watch_dir], store)
            self.assertEqual(init_rep.scanned_files, 3)

            # Simulate zero-day AI ransomware encrypting canary #1 (low entropy -> ~7.95 bits/byte)
            created[0].write_bytes(secrets.token_bytes(4096))
            # Simulate infostealer deleting canary #2
            created[1].unlink()

            chk = check_fim_baseline("canary-test", store)
            self.assertEqual(chk.max_severity, "critical")
            by_type = {c.change_type: c for c in chk.changes}
            self.assertIn("RANSOMWARE_ENTROPY", by_type)
            self.assertEqual(by_type["RANSOMWARE_ENTROPY"].mitre, "T1486")
            self.assertIn("CANARY TRIGGERED", by_type["RANSOMWARE_ENTROPY"].detail)
            self.assertIn("DELETED", by_type)
            self.assertEqual(by_type["DELETED"].severity, "critical")
            self.assertEqual(by_type["DELETED"].mitre, "T1486")

    def test_dfir_triage_magic_bytes_timestomp_and_iso27037_forensic_bundle(self) -> None:
        # Build minimal valid PE header (MZ + e_lfanew=0x80 + PE\0\0)
        pe_bytes = bytearray(256)
        pe_bytes[0:2] = b"MZ"
        struct.pack_into("<I", pe_bytes, 60, 0x80)
        pe_bytes[0x80:0x84] = b"PE\x00\x00"
        self.assertIn("PE/MZ", detect_executable_magic(bytes(pe_bytes)) or "")
        self.assertIsNone(detect_executable_magic(b"MZ plain text document that is definitely not a PE binary" * 3))
        # macOS OS-family mapping must never confuse 'darwin' with 'windows'
        self.assertEqual(_detect_os_family("Darwin"), "macos")
        self.assertEqual(_detect_os_family("Windows"), "windows")
        self.assertEqual(_detect_os_family("Linux"), "linux")
        # macOS Universal/Fat Mach-O (2 slices) vs Java 17 .class (major version 61)
        fat_macho = b"\xca\xfe\xba\xbe" + struct.pack(">I", 2) + b"\x00" * 64
        java_class = b"\xca\xfe\xba\xbe" + struct.pack(">HH", 0, 61) + b"\x00" * 64
        self.assertIn("Mach-O", detect_executable_magic(fat_macho) or "")
        self.assertIsNone(detect_executable_magic(java_class))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage = root / "staging"
            stage.mkdir()

            # 1. PE disguised as .pdf + ELF disguised as .jpg + benign text starting with 'MZ'
            (stage / "invoice.pdf").write_bytes(bytes(pe_bytes))
            (stage / "photo.jpg").write_bytes(b"\x7fELF" + b"\x00" * 128)
            (stage / "notes.txt").write_text("MZ notes from meeting\n" * 10, encoding="utf-8")

            # 2. Future timestomped file (+10 days)
            future_file = stage / "future.log"
            future_file.write_text("log entry\n", encoding="utf-8")
            future_ts = time.time() + 10 * 86_400
            os.utime(future_file, (future_ts, future_ts))

            rep = run_dfir_triage(scan_paths=[stage], check_host_antiforensics=False)
            rids = {f.rule_id for f in rep.findings}
            self.assertIn("DFIR-MAGIC-01", rids)
            self.assertIn("DFIR-TIME-01", rids)
            self.assertEqual(rep.max_severity, "critical")
            self.assertEqual(len(rep.suspicious_hashes), 2)
            # Plain text 'notes.txt' must NOT be flagged
            magic_ev = " ".join(f.evidence[0] for f in rep.findings if f.rule_id == "DFIR-MAGIC-01")
            self.assertNotIn("notes.txt", magic_ev)

            # 3. CLI triage + --fail-on-finding (exit code 2) + JSON export
            triage_json = root / "triage.json"
            r_tri = subprocess.run(
                [
                    sys.executable, "-m", "aegis_open.cli", "triage",
                    "--paths", str(stage),
                    "--no-host-checks",
                    "--out-json", str(triage_json),
                    "--fail-on-finding",
                ],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_tri.returncode, 2, r_tri.stderr)
            self.assertTrue(triage_json.is_file())

            # 4. ISO/IEC 27037 Forensic Bundle (.zip + manifest.sha256 + chain_of_custody.json + autopsy_hashset.txt)
            bundle_zip = root / "incident_bundle.zip"
            summary = create_forensic_bundle(
                bundle_zip,
                [triage_json, stage / "invoice.pdf"],
                case_id="INC-2027-001",
                notes="Lab DFIR preservation test",
            )
            self.assertEqual(summary["artifact_count"], 2)
            self.assertGreaterEqual(summary["autopsy_hash_count"], 2)
            with zipfile.ZipFile(bundle_zip, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("manifest.sha256", names)
                self.assertIn("chain_of_custody.json", names)
                self.assertIn("autopsy_hashset.txt", names)
                self.assertIn("artifacts/triage.json", names)
                coc = json.loads(zf.read("chain_of_custody.json").decode("utf-8"))
                self.assertIn("ISO/IEC 27037", coc["standard_alignment"])
                hashset = zf.read("autopsy_hashset.txt").decode("utf-8")
                for h in rep.suspicious_hashes:
                    self.assertIn(h, hashset)

    def test_code_audit_cfg_ci_03_flags_missing_workflow_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "no_perms.yml").write_text(
                "name: Test\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v6\n",
                encoding="utf-8",
            )
            rep = run_code_audit(root)
            self.assertIn("CFG-CI-03", {f.rule_id for f in rep.findings})


if __name__ == "__main__":
    unittest.main()
