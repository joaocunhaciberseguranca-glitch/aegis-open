import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class TestV08ReusableActionAndDocs(unittest.TestCase):
    def test_action_yml_exists_and_avoids_shell_injection(self) -> None:
        action_path = PROJECT_ROOT / "action.yml"
        self.assertTrue(action_path.is_file())
        text = action_path.read_text(encoding="utf-8")
        self.assertIn('using: "composite"', text)
        self.assertIn("INPUT_PATH:", text)
        self.assertIn("aegis_open.cli code-audit", text)
        # Ensure inputs are passed via env vars and NEVER interpolated raw inside run: script
        run_section = text.split("run: |", 1)[1]
        self.assertNotIn("${{ inputs.", run_section)

    def test_action_pythonpath_execution_generates_valid_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_sarif = Path(tmp) / "action.sarif"
            env = os.environ.copy()
            env["PYTHONPATH"] = str(PROJECT_ROOT)
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "aegis_open.cli",
                    "code-audit",
                    "--path",
                    str(PROJECT_ROOT),
                    "--out-sarif",
                    str(out_sarif),
                    "--fail-on-high",
                ],
                cwd=tmp,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(out_sarif.is_file())
            sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["results"], [])

    def test_lab_validation_doc_present(self) -> None:
        doc = PROJECT_ROOT / "docs" / "LAB_VALIDATION_AND_BENCHMARK.md"
        self.assertTrue(doc.is_file())
        content = doc.read_text(encoding="utf-8")
        self.assertIn("< 256 MB", content)
        self.assertIn("LAB-01", content)


if __name__ == "__main__":
    unittest.main()
