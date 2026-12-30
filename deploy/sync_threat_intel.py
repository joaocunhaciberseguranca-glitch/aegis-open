#!/usr/bin/env python3
"""Opt-in Open Threat Intel Sync (CISA KEV + FIRST.org EPSS) for aegis-open RBVM.

Lives outside aegis_open/ so the core package remains strictly zero-network.
Fetches ONLY public feeds (never sends hostnames, IPs, or personal data).
"""

from __future__ import annotations

import argparse
import json
import ssl
import sys
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"


def _fetch_json(url: str, timeout: int = 20) -> dict[str, Any]:
    if not url.startswith("https://"):
        raise ValueError("Only HTTPS URLs are permitted for intel sync.")
    req = urllib.request.Request(url, headers={"User-Agent": "aegis-open-intel-sync/0.4"})
    ctx = ssl.create_default_context()
    # URL scheme is explicitly restricted to https:// above
    with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:  # nosec B310
        return json.loads(resp.read().decode("utf-8"))


def fetch_epss_scores(cve_ids: list[str]) -> dict[str, float]:
    """Fetch EPSS probabilities (0.0-1.0) from FIRST.org public API for given CVE IDs."""
    if not cve_ids:
        return {}
    scores: dict[str, float] = {}
    batch_size = 50
    for i in range(0, len(cve_ids), batch_size):
        batch = cve_ids[i : i + batch_size]
        query = urllib.parse.urlencode({"cve": ",".join(batch)})
        data = _fetch_json(f"{FIRST_EPSS_URL}?{query}")
        for row in data.get("data", []):
            cid = str(row.get("cve") or "").strip()
            if cid:
                try:
                    scores[cid] = float(row.get("epss", 0.0))
                except (TypeError, ValueError):
                    continue
    return scores


def fetch_cisa_kev_cves(limit: int = 200) -> dict[str, dict[str, str]]:
    """Download public CISA KEV catalog and return {cve_id: metadata}."""
    data = _fetch_json(CISA_KEV_URL)
    vulns = data.get("vulnerabilities", [])
    out: dict[str, dict[str, str]] = {}
    for item in vulns[:limit]:
        cid = str(item.get("cveID") or "").strip()
        if cid:
            out[cid] = {
                "vendor": str(item.get("vendorProject") or ""),
                "product": str(item.get("product") or ""),
                "summary": str(item.get("vulnerabilityName") or ""),
            }
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="Opt-in sync of CISA KEV & FIRST.org EPSS into a local RBVM cache.")
    parser.add_argument("--base-cache", required=True, help="Existing local JSON cache of package/CVE mappings to enrich.")
    parser.add_argument("--out", required=True, help="Output enriched JSON cache path.")
    args = parser.parse_args()

    raw = json.loads(Path(args.base_cache).read_text(encoding="utf-8"))
    vulns = raw.get("vulnerabilities", [])
    cve_ids = sorted({str(v.get("cve_id")) for v in vulns if v.get("cve_id")})

    kev_map = fetch_cisa_kev_cves(limit=2000)
    epss_map = fetch_epss_scores(cve_ids)

    for v in vulns:
        cid = str(v.get("cve_id") or "")
        if cid in kev_map:
            v["in_kev"] = True
        if cid in epss_map:
            v["epss"] = round(epss_map[cid], 5)

    out_payload = {
        "updated_utc": datetime.now(UTC).isoformat(),
        "sources": ["CISA KEV", "FIRST.org EPSS"],
        "vulnerabilities": vulns,
    }
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    sys.stdout.write(f"[OK] Enriched {len(vulns)} record(s) (KEV matched: {sum(1 for v in vulns if v.get('in_kev'))}) -> {out_path}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
