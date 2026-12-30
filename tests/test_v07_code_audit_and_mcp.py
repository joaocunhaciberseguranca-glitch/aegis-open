import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aegis_open.code_audit import (
    render_code_audit_markdown,
    render_code_audit_terminal,
    run_code_audit,
)
from aegis_open.mcp_privacy import PrivacySanitizer

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class TestV07CodeAuditAndDefensiveMCP(unittest.TestCase):
    def test_code_audit_detects_insecure_defaults_across_all_categories(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Dockerfile").write_text(
                "FROM python:latest\n"
                "ENV APP_SECRET=SuperRealProdKey9999\n"
                "RUN curl -fsSL https://example.com/install.sh | bash\n",
                encoding="utf-8",
            )
            (root / "docker-compose.yml").write_text(
                "services:\n"
                "  app:\n"
                "    privileged: true\n"
                "    network_mode: host\n"
                "    volumes:\n"
                "      - /var/run/docker.sock:/var/run/docker.sock\n",
                encoding="utf-8",
            )
            (root / "nginx.conf").write_text(
                "server {\n"
                "    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n"
                "    autoindex on;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "sshd_config").write_text(
                "PermitRootLogin yes\n"
                "PasswordAuthentication yes\n"
                "PermitEmptyPasswords yes\n",
                encoding="utf-8",
            )
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "bad.yml").write_text(
                "on: pull_request_target\n"
                "permissions: write-all\n"
                "jobs:\n"
                "  t:\n"
                "    steps:\n"
                "      - uses: actions/checkout@v6\n"
                "        with:\n"
                "          ref: ${{ github.event.pull_request.head.sha }}\n",
                encoding="utf-8",
            )
            (root / ".env.prod").write_text(
                "DEBUG=True\n"
                "SSL_VERIFY=False\n",
                encoding="utf-8",
            )
            (root / "auth_handler.py").write_text(
                'import os, pickle, subprocess, yaml\n'
                'def reset_pw(email, user_input, cur, app):\n'
                '    eval(user_input)\n'
                '    pickle.loads(b"123")\n'
                '    yaml.load("a: 1")\n'
                '    os.system("ls")\n'
                '    subprocess.run("echo hi", shell=True)\n'
                '    cur.execute(f"SELECT * FROM users WHERE email={email}")\n'
                '    app.run(host="0.0.0.0", verify=False)\n'
                '    return {"error": "email does not exist"}\n',
                encoding="utf-8",
            )

            rep = run_code_audit(root)
            rule_ids = {f.rule_id for f in rep.findings}
            expected = {
                "CFG-DCK-01",
                "CFG-DCK-02",
                "CFG-DCK-03",
                "CFG-DCK-04",
                "CFG-CMP-01",
                "CFG-CMP-02",
                "CFG-CMP-03",
                "CFG-NGX-01",
                "CFG-NGX-02",
                "CFG-NGX-03",
                "CFG-NGX-04",
                "CFG-SSH-01",
                "CFG-SSH-02",
                "CFG-SSH-03",
                "CFG-CI-01",
                "CFG-CI-02",
                "CFG-SEC-03",
                "CFG-AUTH-01",
                "CFG-PY-01",
                "CFG-PY-02",
                "CFG-PY-03",
                "CFG-PY-04",
                "CFG-PY-05",
                "CFG-PY-06",
            }
            self.assertTrue(expected.issubset(rule_ids), f"Missing rules: {expected - rule_ids}")
            self.assertGreaterEqual(rep.files_by_category.get("python-ast", 0), 1)
            self.assertEqual(rep.rules_evaluated, 24)
            self.assertEqual(rep.max_severity, "critical")
            self.assertIn("White-Box Config", render_code_audit_terminal(rep))
            self.assertIn("Findings", render_code_audit_markdown(rep))

            # CLI integration with SARIF + --fail-on-high (exit code 2)
            out_sarif = root / "code.sarif"
            r = subprocess.run(
                [
                    sys.executable, "-m", "aegis_open.cli", "code-audit",
                    "--path", str(root),
                    "--out-sarif", str(out_sarif),
                    "--fail-on-high",
                ],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 2, r.stderr)
            sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertGreaterEqual(sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"], 1)

    def test_code_audit_dogfooding_aegis_open_repo_has_zero_high_or_critical(self) -> None:
        rep = run_code_audit(PROJECT_ROOT)
        severe = [f for f in rep.findings if f.severity in {"critical", "high"}]
        self.assertEqual(severe, [], f"Own repo failed dogfooding audit: {severe}")

    def test_privacy_sanitizer_redacts_host_user_ip_email_iban_and_tokens(self) -> None:
        san = PrivacySanitizer(extra_hostnames=["SRV-FINANCE-01"])
        raw = {
            "host": "SRV-FINANCE-01",
            "path": r"C:\Users\joao.silva\Desktop\report.txt",
            "linux_path": "/home/maria/secret.txt",
            "ip": "10.20.30.40",
            "email": "ciso@municipality.pt",
            "iban": "PT50000201231234567890154",
            "token": "AKIAIOSFODNN7EXAMPLE",
        }
        clean = san.sanitize_obj(raw)
        serialized = json.dumps(clean)
        self.assertNotIn("SRV-FINANCE-01", serialized)
        self.assertNotIn("joao.silva", serialized)
        self.assertNotIn("maria", serialized)
        self.assertNotIn("10.20.30.40", serialized)
        self.assertNotIn("ciso@municipality.pt", serialized)
        self.assertNotIn("PT50000201231234567890154", serialized)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", serialized)
        self.assertIn("[HOST_1]", clean["host"])
        self.assertIn("[PRIV_IP_1]", clean["ip"])
        self.assertIn("[SECRET_REDACTED]", clean["token"])

    def test_defensive_mcp_server_stdio_jsonrpc_and_sanitization(self) -> None:
        sample_snap = str(PROJECT_ROOT / "samples" / "sample_windows_insecure.json")
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "aegis_audit_local",
                    "arguments": {"snapshot_path": sample_snap, "sanitize": True},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "exec_arbitrary_shell", "arguments": {"cmd": "whoami"}},
            },
        ]
        stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n"
        proc = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "deploy" / "aegis_mcp_server.py")],
            input=stdin_payload,
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        responses = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
        self.assertEqual(len(responses), 4)  # notification yields no response

        # 1. initialize
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "aegis-open-defensive-mcp")

        # 2. tools/list has strictly 6 read-only defensive tools
        tool_names = {t["name"] for t in responses[1]["result"]["tools"]}
        self.assertEqual(
            tool_names,
            {
                "aegis_audit_local",
                "aegis_hunt_local",
                "aegis_harden_plan",
                "aegis_code_audit",
                "aegis_fim_list",
                "aegis_grc_summary",
            },
        )

        # 3. tools/call aegis_audit_local returns sanitized report (hostname redacted!)
        self.assertFalse(responses[2]["result"]["isError"])
        audit_payload = json.loads(responses[2]["result"]["content"][0]["text"])
        self.assertTrue(audit_payload["_privacy_sanitized"])
        self.assertNotIn("WIN-DEMO-WORKSTATION", json.dumps(audit_payload))
        self.assertEqual(audit_payload["hostname_label"], "[HOST_1]")

        # 4. Forbidden/unknown tool is rejected cleanly
        self.assertTrue(responses[3]["result"]["isError"])
        self.assertIn("Unknown or forbidden MCP tool", responses[3]["result"]["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
