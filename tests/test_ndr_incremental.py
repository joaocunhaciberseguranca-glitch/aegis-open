import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aegis_open.ndr_baseline import NDRBaselineStore
from aegis_open.ndr_parsers import load_events_incremental

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class TestNDRIncrementalAndWatch(unittest.TestCase):
    def test_incremental_reads_only_new_lines_and_handles_logrotate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "eve.json"
            line1 = json.dumps({
                "timestamp": "2026-12-30T00:00:00+0000",
                "event_type": "flow",
                "src_ip": "10.20.0.15",
                "dest_ip": "192.0.2.10",
                "dest_port": 443,
                "flow": {"bytes_toserver": 1000, "bytes_toclient": 2000},
            }) + "\n"
            line2 = json.dumps({
                "timestamp": "2026-12-30T00:01:00+0000",
                "event_type": "flow",
                "src_ip": "10.20.0.15",
                "dest_ip": "192.0.2.11",
                "dest_port": 443,
                "flow": {"bytes_toserver": 1500, "bytes_toclient": 3000},
            }) + "\n"

            # 1. First read: 1 event
            log_file.write_text(line1, encoding="utf-8")
            ev1, _, _, offsets1 = load_events_incremental([log_file], {})
            self.assertEqual(len(ev1), 1)

            # 2. Second read with no new bytes: 0 events
            ev2, _, _, offsets2 = load_events_incremental([log_file], offsets1)
            self.assertEqual(len(ev2), 0)

            # 3. Append new line + incomplete trailing partial line: reads only complete line2
            with open(log_file, "a", encoding="utf-8") as fh:
                fh.write(line2)
                fh.write('{"timestamp":"2026-12-30T00:02:00')
            ev3, _, _, offsets3 = load_events_incremental([log_file], offsets2)
            self.assertEqual(len(ev3), 1)
            self.assertEqual(ev3[0].dst_ip, "192.0.2.11")

            # 4. Simulate logrotate (file truncated / smaller than stored offset): resets to byte 0
            log_file.write_text(line1, encoding="utf-8")
            ev4, _, _, offsets4 = load_events_incremental([log_file], offsets3)
            self.assertEqual(len(ev4), 1)
            self.assertEqual(ev4[0].dst_ip, "192.0.2.10")
            self.assertEqual(offsets4[str(log_file.resolve())][1], log_file.stat().st_size)

    def test_cli_ndr_incremental_and_watch_max_cycles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "aegis.db"
            eve = Path(tmp) / "eve.json"
            sample = (PROJECT_ROOT / "samples" / "ndr_baseline_normal.jsonl").read_text(encoding="utf-8")
            eve.write_text(sample, encoding="utf-8")

            # Run watch for 2 cycles with interval 0: cycle 1 reads 6 events, cycle 2 reads 0
            res = subprocess.run(
                [
                    sys.executable, "-m", "aegis_open.cli", "ndr",
                    "--input", str(eve),
                    "--learn", "--watch", "--interval", "0", "--max-cycles", "2",
                    "--db", str(db_path),
                ],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("BASELINE UPDATED", res.stdout)

            store = NDRBaselineStore(db_path)
            off = store.get_file_offset(eve)
            self.assertIsNotNone(off)
            assert off is not None
            self.assertEqual(off[1], eve.stat().st_size)


if __name__ == "__main__":
    unittest.main()
