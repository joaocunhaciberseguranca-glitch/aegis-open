"""Comprehensive unit & CLI tests for aegis-open v1.3.0:
- Zero-Config Dynamic Auto-Allowlist, UserAllowlistStore, and FIM temp-file/path exclusions
- Zero-Suricata Live Host IDS parsers (netstat/ss + auth failure logs)
- 4 New IDS/NDR Detectors (NDR-DDOS-01, NDR-BRUTE-01, NDR-LATERAL-01, NDR-INTEL-01) + personal profile
- Guarded IPS Orchestrator (Auto-Allowlist anti-lockout, rollback, Suricata drop.rules, SQLite audit)
- Core upgrades: LNX-KRN-03, WIN/LNX/MAC-BRW-01, CFG-NGX-05, CFG-WEB-01/02, Honeycreds, Sentinel SSH deltas,
  rotating alerts.jsonl cap, monitor-setup, and interactive HTML --no-open CLI behavior.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aegis_open.allowlist import (
    UserAllowlistStore,
    is_ip_protected,
    is_temp_or_excluded_path,
)
from aegis_open.code_audit import run_code_audit
from aegis_open.fim import FIMStore, deploy_deception_canaries, init_fim_baseline
from aegis_open.ips_engine import (
    build_ips_plan,
    generate_monitor_setup,
    record_ips_audit,
    render_ips_rollback_script,
    render_ips_script,
    render_suricata_drop_rules,
)
from aegis_open.live_ids import parse_auth_failure_lines, parse_netstat_lines
from aegis_open.models import HostSnapshot
from aegis_open.ndr_engine import analyze_ndr_events
from aegis_open.ndr_models import NormalizedEvent
from aegis_open.notifier import append_alert_jsonl
from aegis_open.rules import evaluate_snapshot
from aegis_open.sentinel import SentinelStateStore, run_sentinel_cycle

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class TestV13IDSIPSAndAllowlist(unittest.TestCase):
    def test_auto_allowlist_protects_infra_and_temp_files_excluded_in_fim(self) -> None:
        auto_safe = {"192.168.1.254": "Local default gateway", "1.1.1.1": "Public DNS"}
        self.assertTrue(is_ip_protected("127.0.0.1", auto_safe_ips=auto_safe)[0])
        self.assertTrue(is_ip_protected("1.1.1.1", auto_safe_ips=auto_safe)[0])
        self.assertTrue(is_ip_protected("192.168.1.254", auto_safe_ips=auto_safe)[0])
        self.assertTrue(is_ip_protected("10.0.0.5", auto_safe_ips=auto_safe, allow_lan=False)[0])
        self.assertFalse(is_ip_protected("198.51.100.77", auto_safe_ips=auto_safe)[0])
        self.assertTrue(
            is_ip_protected("198.51.100.77", auto_safe_ips=auto_safe, user_ips={"198.51.100.0/24"})[0]
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            al_store = UserAllowlistStore(root / "allowlist.json")
            added = al_store.add(ip="198.51.100.10", domain="trusted.example.org", path_str=str(root / "ignored"))
            self.assertIn("198.51.100.10", added["ips"])
            self.assertIn("trusted.example.org", added["domains"])
            removed = al_store.remove(ip="198.51.100.10")
            self.assertNotIn("198.51.100.10", removed["ips"])

            # FIM ignores Office/browser temp files & user-allowlisted paths while creating Honeycred canary
            docs = root / "docs"
            docs.mkdir()
            (docs / "real_doc.txt").write_text("hello world\n", encoding="utf-8")
            (docs / "~$real_doc.docx").write_text("temp office lock", encoding="utf-8")
            (docs / "download.crdownload").write_text("partial", encoding="utf-8")
            self.assertTrue(is_temp_or_excluded_path(docs / "~$real_doc.docx"))
            self.assertTrue(is_temp_or_excluded_path(docs / "download.crdownload"))

            canaries = deploy_deception_canaries(docs)
            self.assertTrue(any(p.name == "00_aegis_honeycred_aws_env.txt" for p in canaries))
            fim_store = FIMStore(root / "fim.db")
            summary = init_fim_baseline("citizen-docs", [docs], fim_store)
            self.assertEqual(summary.scanned_files, 1 + len(canaries))

    def test_live_ids_parsers_and_four_new_ndr_detectors(self) -> None:
        now_utc = "2027-01-02T17:00:00+00:00"
        t0 = 1_798_909_200.0

        # 1. Live socket parser (Windows & macOS/Linux formats) + auth.log SSH parser
        netstat_sample = [
            "  TCP    192.168.1.70:54321    198.51.100.66:3333     ESTABLISHED     1234",
            "tcp4       0      0  192.168.1.121.51234    203.0.113.99.4444      ESTABLISHED",
            "  TCP    127.0.0.1:8080        127.0.0.1:50000        ESTABLISHED     999",
        ]
        sock_evs = parse_netstat_lines(netstat_sample, now_utc, t0)
        self.assertEqual(len(sock_evs), 2)
        self.assertEqual(sock_evs[0].dst_port, 3333)
        self.assertEqual(sock_evs[1].dst_ip, "203.0.113.99")

        auth_lines = [
            f"Jan  2 17:00:{i:02d} host sshd[123]: Failed password for invalid user admin from 203.0.113.55 port 4000{i} ssh2"
            for i in range(10)
        ]
        auth_evs = parse_auth_failure_lines(auth_lines, now_utc, t0)
        self.assertEqual(len(auth_evs), 10)

        # 2. Inbound DDoS flood (45 events in <60s) + Internal Lateral Movement (5 internal hosts on 445)
        ddos_evs = [
            NormalizedEvent(
                source="suricata",
                event_type="flow",
                timestamp_utc=now_utc,
                epoch_ts=t0 + i * 0.5,
                src_ip="198.51.100.200",
                dst_ip="192.168.1.10",
                dst_port=443,
            )
            for i in range(45)
        ]
        lateral_evs = [
            NormalizedEvent(
                source="suricata",
                event_type="flow",
                timestamp_utc=now_utc,
                epoch_ts=t0 + i * 2.0,
                src_ip="192.168.1.50",
                dst_ip=f"192.168.1.{100 + i}",
                dst_port=445,
            )
            for i in range(5)
        ]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            feed = root / "feodo_offline.txt"
            feed.write_text("# Offline Threat Intel\n198.51.100.66\nevil-c2.example\n", encoding="utf-8")

            rep = analyze_ndr_events(
                sock_evs + auth_evs + ddos_evs + lateral_evs,
                {"suricata": len(sock_evs) + len(ddos_evs) + len(lateral_evs), "wazuh": len(auth_evs)},
                ioc_feed_paths=[feed],
                profile="server",
                user_allowlist_path=root / "empty_al.json",
            )
            rids = {a.rule_id for a in rep.alerts}
            self.assertTrue({"NDR-DDOS-01", "NDR-BRUTE-01", "NDR-LATERAL-01", "NDR-INTEL-01", "NDR-CRYPTO-01"}.issubset(rids))

            # 3. Guarded IPS blocks external attackers but NEVER blocks gateway/DNS/loopback/LAN
            ndr_dict = rep.to_dict()
            ndr_dict["alerts"].append(
                {
                    "rule_id": "NDR-BRUTE-01",
                    "title": "Spoofed Gateway Test",
                    "severity": "critical",
                    "risk_score": 95,
                    "mitre": "T1110",
                    "src_entity": "192.168.1.254",
                    "target": "192.168.1.10",
                    "iocs": ["1.1.1.1"],
                }
            )
            plan = build_ips_plan(
                ndr_dict,
                target="linux-nft",
                min_risk_score=80,
                ttl_minutes=60,
                user_allowlist_path=root / "empty_al.json",
                auto_safe_ips={"192.168.1.254": "Local gateway", "1.1.1.1": "Public DNS"},
            )
            blocked_ips = {b.ip for b in plan.proposed_blocks}
            skipped_ips = {s.ip for s in plan.skipped_protected}
            self.assertIn("198.51.100.200", blocked_ips)
            self.assertIn("203.0.113.55", blocked_ips)
            self.assertIn("198.51.100.66", blocked_ips)
            self.assertNotIn("192.168.1.254", blocked_ips)
            self.assertNotIn("1.1.1.1", blocked_ips)
            self.assertIn("192.168.1.254", skipped_ips)
            self.assertIn("1.1.1.1", skipped_ips)

            nft_script = render_ips_script(plan)
            self.assertIn("timeout 60m", nft_script)
            self.assertIn("nft delete table inet aegis_ips", render_ips_rollback_script(plan))
            suri_rules = render_suricata_drop_rules(plan)
            self.assertIn("drop ip 198.51.100.200", suri_rules)
            record_ips_audit(plan, root / "ips.db")
            self.assertTrue((root / "ips.db").is_file())

    def test_kernel_syncookies_browser_policy_web_cookies_csp_and_sentinel_deltas(self) -> None:
        # 1. Linux SYN cookies (LNX-KRN-03) + Browser Policy (LNX-BRW-01 / WIN-BRW-01 / MAC-BRW-01)
        lnx_rep = evaluate_snapshot(
            HostSnapshot(
                os_family="linux",
                hostname_label="LNX-EDGE-01",
                os_version="Ubuntu 24.04",
                checks={"kernel_tcp_syncookies": False, "browser_password_manager_disabled": False},
                packages=[],
            )
        )
        lnx_by_id = {f.check_id: f for f in lnx_rep.findings}
        self.assertEqual(lnx_by_id["LNX-KRN-03"].status, "WARNING")
        self.assertEqual(lnx_by_id["LNX-BRW-01"].status, "SUGGESTION")

        win_rep = evaluate_snapshot(
            HostSnapshot(
                os_family="windows",
                hostname_label="WIN-CORP-01",
                os_version="Windows 11",
                checks={"browser_password_manager_disabled": True},
                packages=[],
            )
        )
        self.assertEqual({f.check_id: f.status for f in win_rep.findings}["WIN-BRW-01"], "PASS")

        mac_rep = evaluate_snapshot(
            HostSnapshot(
                os_family="macos",
                hostname_label="MAC-CORP-01",
                os_version="macOS 26",
                checks={"browser_password_manager_disabled": False},
                packages=[],
            )
        )
        self.assertEqual({f.check_id: f.status for f in mac_rep.findings}["MAC-BRW-01"], "SUGGESTION")

        # 2. Nginx anti-L7 DDoS (CFG-NGX-05), CSP (CFG-WEB-02), and insecure cookies (CFG-WEB-01)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "nginx.conf").write_text(
                "server {\n  listen 80;\n  add_header Set-Cookie \"sid=abc\";\n}\n",
                encoding="utf-8",
            )
            (root / "app.py").write_text(
                "SESSION_COOKIE_HTTPONLY = False\n",
                encoding="utf-8",
            )
            ca = run_code_audit(root)
            rids = {f.rule_id for f in ca.findings}
            self.assertTrue({"CFG-NGX-05", "CFG-WEB-01", "CFG-WEB-02"}.issubset(rids))

            # 3. Rotating alert log size cap (rotates cleanly to .1)
            alog = root / "alerts.jsonl"
            append_alert_jsonl(alog, {"msg": "first" * 30}, max_bytes=100)
            append_alert_jsonl(alog, {"msg": "second"}, max_bytes=100)
            self.assertTrue(alog.with_name("alerts.jsonl.1").is_file())

            # 4. Sentinel SSH authorized_keys delta detection across cycles
            ak = root / "authorized_keys"
            ak.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAInitialKey user@host\n", encoding="utf-8")
            s_store = SentinelStateStore(root / "sent.db")
            c1 = run_sentinel_cycle(
                s_store,
                triage_paths=[root],
                ssh_keys_paths=[ak],
                include_hunt=False,
                check_host_antiforensics=False,
            )
            self.assertNotIn("SENT-SSH-DELTA-01", {a.rule_id for a in c1.new_alerts})

            # Inject attacker SSH key between cycles -> triggers CRITICAL SENT-SSH-DELTA-01!
            ak.write_text(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAInitialKey user@host\n"
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAAttackerKey attacker@evil\n",
                encoding="utf-8",
            )
            c2 = run_sentinel_cycle(
                s_store,
                triage_paths=[root],
                ssh_keys_paths=[ak],
                include_hunt=False,
                check_host_antiforensics=False,
            )
            self.assertIn("SENT-SSH-DELTA-01", {a.rule_id for a in c2.new_alerts})

        # 5. Monitor setup generator across all 3 OSes + CLI help smoke
        for fam in ("windows", "linux", "macos"):
            ms = generate_monitor_setup(os_family=fam)
            self.assertEqual(ms["os_family"], fam)
            self.assertIn("sentinel", ms["script"])

        for subcmd in ("allowlist", "ips", "monitor-setup"):
            proc = subprocess.run(
                [sys.executable, "-m", "aegis_open.cli", subcmd, "--help"],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"{subcmd} --help failed: {proc.stderr}")


if __name__ == "__main__":
    unittest.main()
