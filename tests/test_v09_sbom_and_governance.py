import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aegis_open.sbom import build_sbom_from_project, render_sbom_terminal

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class TestV09SBOMAndGovernance(unittest.TestCase):
    def test_project_sbom_for_aegis_open_reports_zero_runtime_deps_and_hashes(self) -> None:
        sbom = build_sbom_from_project(PROJECT_ROOT)
        self.assertEqual(sbom["bomFormat"], "CycloneDX")
        self.assertEqual(sbom["specVersion"], "1.5")
        self.assertTrue(sbom["serialNumber"].startswith("urn:uuid:"))
        self.assertEqual(sbom["metadata"]["component"]["name"], "aegis-open")
        self.assertEqual(sbom["components"], [])
        prop_names = {p["name"] for p in sbom["metadata"]["component"]["properties"]}
        self.assertIn("aegis:sha256:pyproject.toml", prop_names)
        self.assertIn("aegis:sha256:action.yml", prop_names)
        self.assertIn("ZERO EXTERNAL DEPENDENCIES", render_sbom_terminal(sbom))

    def test_cli_sbom_project_and_snapshot_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "sample_app"
            proj.mkdir()
            (proj / "requirements.txt").write_text("flask==3.1.3\ncryptography==46.0.0\n", encoding="utf-8")
            out_proj = root / "proj.cdx.json"
            r1 = subprocess.run(
                [sys.executable, "-m", "aegis_open.cli", "sbom", "--project", str(proj), "--out-json", str(out_proj)],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            d1 = json.loads(out_proj.read_text(encoding="utf-8"))
            names = {c["name"] for c in d1["components"]}
            self.assertEqual(names, {"flask", "cryptography"})

            out_snap = root / "host.cdx.json"
            r2 = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "aegis_open.cli",
                    "sbom",
                    "--snapshot",
                    str(PROJECT_ROOT / "samples" / "sample_windows_insecure.json"),
                    "--out-json",
                    str(out_snap),
                ],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)
            d2 = json.loads(out_snap.read_text(encoding="utf-8"))
            self.assertEqual(d2["bomFormat"], "CycloneDX")
            self.assertGreaterEqual(len(d2["components"]), 1)

    def test_openssf_and_cra_governance_files_exist(self) -> None:
        for rel in (
            "SECURITY.md",
            "CHANGELOG.md",
            "CONTRIBUTING.md",
            "docs/EXECUTIVE_ARCHITECTURE_CISO_BOARD.md",
        ):
            p = PROJECT_ROOT / rel
            self.assertTrue(p.is_file(), f"Missing required governance doc: {rel}")
            self.assertGreater(len(p.read_text(encoding="utf-8")), 200)


if __name__ == "__main__":
    unittest.main()
