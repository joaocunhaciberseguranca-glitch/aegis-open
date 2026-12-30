# Contributing to `aegis-open`

Thank you for helping build free, transparent, privacy-first open-source cyber defense software!

## Non-Negotiable Engineering Rules
Before opening a Pull Request, every contribution MUST uphold these core invariants:
1. **Zero Network & Zero Third-Party Dependencies in `aegis_open/`:**
   - The core package (`aegis_open/`) must use **Python 3.11+ standard library only** and contain **zero network imports** (enforced automatically by `tests/test_cli_and_security.py::TestCLIAndZeroNetwork`).
   - Any opt-in network integration (e.g., threat feed sync) belongs strictly in `deploy/` with explicit HTTPS verification and host allowlists.
2. **Read-Only & Human-in-the-Loop:**
   - Audits, hunts, FIM checks, and code audits must never modify monitored targets.
   - Remediation scripts must be commented dry-runs by default with verification and rollback guidance.
3. **Never Hide Blind Spots:**
   - Unprivileged or inaccessible checks must report `SKIPPED` or appear in `BLIND SPOTS`, never silent `PASS`.
4. **No Real Host/Org Data:**
   - Use strictly synthetic fixtures and RFC 5737 test IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) in `samples/` and `tests/`.

## Mandatory Local Verification Before Submitting a PR
```powershell
# 1. Full unit test suite (including static zero-network AST test)
python -m unittest discover -s tests -v

# 2. Static security analysis (Bandit SAST)
python -m bandit -r aegis_open deploy -ll

# 3. Linter (Ruff)
ruff check .

# 4. White-box self-audit (dogfooding)
python -m aegis_open.cli code-audit --path . --fail-on-high
```

All four checks must pass with **0 errors** before merge.
