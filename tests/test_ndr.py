import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aegis_open.ndr_baseline import NDRBaselineStore
from aegis_open.ndr_engine import analyze_ndr_events, is_external_ip, shannon_entropy
from aegis_open.ndr_models import NormalizedEvent
from aegis_open.ndr_parsers import load_events_from_files

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class TestBehavioralNDR(unittest.TestCase):
    def test_normal_baseline_traffic_produces_zero_false_positives(self) -> None:
        base_file = PROJECT_ROOT / "samples" / "ndr_baseline_normal.jsonl"
        events, sources, skipped = load_events_from_files([base_file])
        self.assertEqual(skipped, 0)
        self.assertEqual(sources.get("suricata"), 6)
        report = analyze_ndr_events(events, sources, skipped_lines=skipped, store=None, learn=False)
        self.assertEqual(len(report.alerts), 0)
        self.assertEqual(report.max_risk_score, 0)

    def test_shannon_entropy_distinguishes_normal_vs_tunnel_label(self) -> None:
        self.assertLess(shannon_entropy("updates"), 3.0)
        self.assertGreater(shannon_entropy("a9f3k2m8q7x1z4v6b0n5c8d2r9t1"), 4.0)

    def test_learn_baseline_then_detect_all_six_behavioral_detectors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "ndr.db"
            store = NDRBaselineStore(db_path)

            # 1. Learn normal baseline
            base_events, base_src, _ = load_events_from_files([PROJECT_ROOT / "samples" / "ndr_baseline_normal.jsonl"])
            learn_rep = analyze_ndr_events(base_events, base_src, store=store, learn=True)
            self.assertEqual(learn_rep.mode, "learn")
            self.assertEqual(len(learn_rep.alerts), 0)
            self.assertIn("192.0.2.10", store.get_known_destinations("10.20.0.15"))

            # 2. Detect multi-source attack (Suricata + Wazuh + USB DLP)
            atk_files = [
                PROJECT_ROOT / "samples" / "ndr_attack_suricata.jsonl",
                PROJECT_ROOT / "samples" / "ndr_attack_wazuh_and_dlp.jsonl",
            ]
            atk_events, atk_src, skipped = load_events_from_files(atk_files)
            self.assertEqual(skipped, 0)
            self.assertEqual(set(atk_src.keys()), {"suricata", "wazuh", "dlp"})

            report = analyze_ndr_events(atk_events, atk_src, store=store, learn=False)
            rule_ids = {a.rule_id for a in report.alerts}
            self.assertIn("NDR-BEACON-01", rule_ids)
            self.assertIn("NDR-EXFIL-01", rule_ids)
            self.assertIn("NDR-DNS-01", rule_ids)
            self.assertIn("NDR-DEST-01", rule_ids)
            self.assertIn("NDR-SCAN-01", rule_ids)
            self.assertIn("NDR-CORR-01", rule_ids)
            self.assertGreaterEqual(report.max_risk_score, 90)
            self.assertIn("c2-sync.example.net", report.extracted_iocs)
            self.assertIn("203.0.113.55", report.extracted_iocs)
            self.assertIn("exfil-demo.example", report.extracted_iocs)

            runs = store.list_runs(limit=5)
            self.assertEqual(len(runs), 2)

    def test_cli_ndr_end_to_end_and_ioc_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "ndr.db"
            out_json = Path(tmp) / "ndr.json"
            out_md = Path(tmp) / "ndr.md"
            out_iocs = Path(tmp) / "iocs.txt"

            # Learn first
            r_learn = subprocess.run(
                [
                    sys.executable, "-m", "aegis_open.cli", "ndr",
                    "--input", str(PROJECT_ROOT / "samples" / "ndr_baseline_normal.jsonl"),
                    "--learn", "--db", str(db_path),
                ],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_learn.returncode, 0, r_learn.stderr)
            self.assertIn("BASELINE UPDATED", r_learn.stdout)

            # Detect + export JSON, Markdown, and IoCs
            r_det = subprocess.run(
                [
                    sys.executable, "-m", "aegis_open.cli", "ndr",
                    "--input",
                    str(PROJECT_ROOT / "samples" / "ndr_attack_suricata.jsonl"),
                    str(PROJECT_ROOT / "samples" / "ndr_attack_wazuh_and_dlp.jsonl"),
                    "--db", str(db_path),
                    "--out-json", str(out_json),
                    "--out-md", str(out_md),
                    "--out-iocs", str(out_iocs),
                ],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_det.returncode, 0, r_det.stderr)
            self.assertIn("NDR-CORR-01", r_det.stdout)
            self.assertTrue(out_json.is_file())
            self.assertTrue(out_md.is_file())
            self.assertTrue(out_iocs.is_file())
            parsed = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertGreaterEqual(len(parsed["alerts"]), 6)
            iocs_lines = [ln.strip() for ln in out_iocs.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertIn("203.0.113.55", iocs_lines)

    def test_multicast_and_broadcast_traffic_ignored_as_external_c2(self) -> None:
        # Multicast (SSDP 239.255.255.250, LLMNR 224.0.0.252, IPv6 mDNS ff02::fb) and broadcast must NOT fire external C2/DEST/IoC alerts
        for non_ext in ("239.255.255.250", "224.0.0.252", "255.255.255.255", "ff02::fb", "192.168.1.70"):
            self.assertFalse(is_external_ip(non_ext))
        self.assertTrue(is_external_ip("203.0.113.55"))

        events = []
        base_ts = 1_767_212_800.0
        for i in range(10):
            ts = base_ts + i * 120.0
            events.append(
                NormalizedEvent(
                    source="suricata",
                    event_type="flow",
                    timestamp_utc="2026-12-31T20:30:00+00:00",
                    epoch_ts=ts,
                    src_ip="192.168.1.70",
                    dst_ip="239.255.255.250",
                    dst_port=1900,
                    bytes_out=1500,
                    bytes_in=0,
                )
            )
            events.append(
                NormalizedEvent(
                    source="suricata",
                    event_type="flow",
                    timestamp_utc="2026-12-31T20:30:00+00:00",
                    epoch_ts=ts,
                    src_ip="fe80::1",
                    dst_ip="ff02::fb",
                    dst_port=5353,
                    bytes_out=400,
                    bytes_in=0,
                )
            )
        events.append(
            NormalizedEvent(
                source="suricata",
                event_type="flow",
                timestamp_utc="2026-12-31T20:30:00+00:00",
                epoch_ts=base_ts,
                src_ip="192.168.1.70",
                dst_ip="224.0.0.252",
                dst_port=5355,
                bytes_out=150,
                bytes_in=0,
            )
        )

        report = analyze_ndr_events(events, {"suricata": len(events)}, skipped_lines=0, store=None, learn=False)
        self.assertEqual(report.alerts, [])
        self.assertEqual(report.extracted_iocs, [])

        # Standard OS connectivity checks (e.g. Ubuntu NetworkManager 5-min beacon) must not trigger C2 beacon FP
        os_beacon_events = [
            NormalizedEvent(
                source="suricata",
                event_type="http",
                timestamp_utc="2026-12-31T20:30:00+00:00",
                epoch_ts=base_ts + i * 300.0,
                src_ip="192.168.1.120",
                dst_ip="91.189.91.59",
                dst_port=80,
                domain="connectivity-check.ubuntu.com",
            )
            for i in range(7)
        ]
        os_report = analyze_ndr_events(
            os_beacon_events, {"suricata": len(os_beacon_events)}, skipped_lines=0, store=None, learn=False
        )
        self.assertEqual(os_report.alerts, [])


if __name__ == "__main__":
    unittest.main()
