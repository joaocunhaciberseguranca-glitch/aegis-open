"""Lightweight Behavioral NDR & Cross-Source Correlation Engine (Suricata + Wazuh + DLP).

Implements 6 explainable, deterministic detectors designed to run in <256 MB RAM:
- NDR-BEACON-01: C2 Beaconing periodicity (low coefficient of variation on inter-arrival times)
- NDR-EXFIL-01 : Anomalous outbound volume (Welford z-score vs baseline or asymmetric bulk upload)
- NDR-DNS-01   : DNS tunneling / DGA detection (Shannon entropy + long/high-cardinality subdomains)
- NDR-DEST-01  : First-time rare external destination (when host baseline is trained)
- NDR-SCAN-01  : Internal reconnaissance / lateral port & host sweep
- NDR-CORR-01  : Cross-source kill-chain correlation (combines Suricata + Wazuh + DLP signals)
"""

from __future__ import annotations

import ipaddress
import math
import statistics
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from .allowlist import UserAllowlistStore
from .ndr_baseline import NDRBaselineStore
from .ndr_models import NDRAlert, NDRReport, NormalizedEvent

LATERAL_ADMIN_PORTS = frozenset({22, 135, 445, 3389, 5985, 5986})
AUTH_SERVICE_PORTS = frozenset({22, 445, 3389, 5900})

COMMON_SAFE_PORTS = frozenset({53, 80, 123, 443})

# Standard OS captive-portal / connectivity health checks that beacon periodically by design
OS_CONNECTIVITY_CHECK_DOMAINS = frozenset(
    {
        "connectivity-check.ubuntu.com",
        "nmcheck.gnome.org",
        "msftconnecttest.com",
        "www.msftconnecttest.com",
        "captive.apple.com",
        "connectivitycheck.gstatic.com",
        "detectportal.firefox.com",
    }
)

# High-risk Infostealer-as-a-Service C2 / drop channels (Lumma, RedLine, Vidar, Raccoon)
INFOSTEALER_DROP_DOMAINS = frozenset(
    {
        "api.telegram.org",
        "paste.ee",
        "transfer.sh",
        "anonfiles.com",
    }
)
DISCORD_WEBHOOK_DOMAINS = frozenset({"discord.com", "discordapp.com"})

# Known Stratum cryptojacking ports and mining pool domains
CRYPTO_MINING_PORTS = frozenset({3333, 4444, 5555, 14433, 14444, 45700})
CRYPTO_POOL_DOMAINS = frozenset(
    {
        "supportxmr.com",
        "nanopool.org",
        "minexmr.com",
        "hashvault.pro",
        "2miners.com",
        "f2pool.com",
        "ethermine.org",
        "unmineable.com",
    }
)
CRYPTO_POOL_LABEL_KEYWORDS = frozenset({"minergate", "xmrpool"})


def _domain_matches(domain: str, roots: frozenset[str]) -> bool:
    """Return True iff domain equals or is a strict subdomain of an entry in roots."""
    if not domain:
        return False
    return domain in roots or any(domain.endswith("." + root) for root in roots)


INTERNAL_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
)


def is_internal_ip(ip_str: str) -> bool:
    """Return True only for RFC 1918 / loopback / link-local / ULA addresses.

    Explicitly excludes RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24,
    203.0.113.0/24) which Python's ip.is_private flags as True, so anonymized/demo
    external IPs (e.g. from soc-shield) are analyzed as external targets.
    """
    if not ip_str:
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
        return any(ip in net for net in INTERNAL_NETWORKS)
    except ValueError:
        return False


def is_external_ip(ip_str: str) -> bool:
    if not ip_str:
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.is_multicast or ip.is_unspecified or ip_str == "255.255.255.255":
            return False
        return not is_internal_ip(ip_str)
    except ValueError:
        return False


def _is_external_ioc(value: str) -> bool:
    """Return True for valid domains or routable external IPs (never RFC1918/multicast/broadcast)."""
    if not value:
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return True
    return is_external_ip(value)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _base_domain(domain: str) -> str:
    parts = [p for p in domain.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    return ".".join(parts[-2:])


def _detect_beaconing(events: list[NormalizedEvent]) -> list[NDRAlert]:
    """NDR-BEACON-01: Detect periodic C2-like outbound beaconing via inter-arrival CV."""
    buckets: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)
    for ev in events:
        if ev.source != "suricata" or ev.event_type not in {"flow", "tls", "http", "dns"}:
            continue
        target = ev.domain or ev.dst_ip
        if not ev.src_ip or not target:
            continue
        if ev.domain and ev.domain.lower().strip(".") in OS_CONNECTIVITY_CHECK_DOMAINS:
            continue
        if ev.dst_ip and not is_external_ip(ev.dst_ip) and not ev.domain:
            continue
        buckets[(ev.src_ip, target)].append(ev)

    alerts: list[NDRAlert] = []
    for (src_ip, target), evs in sorted(buckets.items()):
        if len(evs) < 5:
            continue
        evs_sorted = sorted(evs, key=lambda e: e.epoch_ts)
        deltas = [
            evs_sorted[i + 1].epoch_ts - evs_sorted[i].epoch_ts
            for i in range(len(evs_sorted) - 1)
            if evs_sorted[i + 1].epoch_ts > evs_sorted[i].epoch_ts
        ]
        if len(deltas) < 4:
            continue
        mean_dt = statistics.mean(deltas)
        if not (10.0 <= mean_dt <= 3600.0):
            continue
        std_dt = statistics.stdev(deltas)
        cv = std_dt / mean_dt if mean_dt > 0 else 999.0
        if cv <= 0.25:
            iocs = [target] + ([evs_sorted[0].dst_ip] if evs_sorted[0].dst_ip and evs_sorted[0].dst_ip != target else [])
            alerts.append(
                NDRAlert(
                    alert_id=f"ndr-{uuid.uuid4().hex[:8]}",
                    rule_id="NDR-BEACON-01",
                    title="Periodic Outbound C2 Beaconing Detected",
                    severity="high",
                    risk_score=82 if cv <= 0.10 else 74,
                    confidence="high" if len(evs_sorted) >= 6 else "medium",
                    mitre="T1071",
                    src_entity=src_ip,
                    target=target,
                    explanation=(
                        f"{len(evs_sorted)} periodic connections from {src_ip} to {target} "
                        f"(mean interval={mean_dt:.1f}s, stddev={std_dt:.1f}s, CV={cv:.3f} <= 0.25)."
                    ),
                    evidence_count=len(evs_sorted),
                    first_seen_utc=evs_sorted[0].timestamp_utc,
                    last_seen_utc=evs_sorted[-1].timestamp_utc,
                    recommended_action=f"Inspect process on {src_ip} contacting {target}; validate before blocking in firewall/aegis-ioc-portal.",
                    iocs=sorted({x for x in iocs if _is_external_ioc(x)}),
                )
            )
    return alerts


def _detect_exfiltration(events: list[NormalizedEvent], store: NDRBaselineStore | None) -> list[NDRAlert]:
    """NDR-EXFIL-01: Detect anomalous outbound data transfers (Welford z-score or asymmetric upload)."""
    buckets: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)
    for ev in events:
        if ev.bytes_out <= 0 or not ev.src_ip:
            continue
        target = ev.domain or ev.dst_ip
        if not target or (ev.dst_ip and not is_external_ip(ev.dst_ip) and not ev.domain):
            continue
        buckets[(ev.src_ip, target)].append(ev)

    alerts: list[NDRAlert] = []
    for (src_ip, target), evs in sorted(buckets.items()):
        total_out = sum(e.bytes_out for e in evs)
        total_in = sum(e.bytes_in for e in evs)
        ratio = total_out / max(total_in, 1)

        triggered = False
        reason = ""
        risk = 75

        stats = store.get_volume_stats(src_ip) if store else None
        if stats is not None and stats[0] >= 5:
            n, mean_b, std_b = stats
            z = (total_out - mean_b) / std_b if std_b > 0 else (10.0 if total_out > mean_b * 3 else 0.0)
            if total_out >= 1_000_000 and (z >= 3.0 or total_out >= mean_b * 5):
                triggered = True
                risk = 88 if total_out >= 10_000_000 else 80
                reason = (
                    f"Outbound transfer {total_out / 1_000_000:.2f} MB to {target} exceeds host baseline "
                    f"(baseline mean={mean_b / 1_000:.1f} KB over {n} samples, z-score={z:.1f}, out/in ratio={ratio:.1f}x)."
                )

        if not triggered and total_out >= 5_000_000 and ratio >= 4.0:
            triggered = True
            risk = 85 if total_out >= 10_000_000 else 78
            reason = (
                f"Asymmetric bulk outbound upload of {total_out / 1_000_000:.2f} MB to {target} "
                f"(inbound={total_in / 1_000:.1f} KB, out/in ratio={ratio:.1f}x)."
            )

        if triggered:
            evs_sorted = sorted(evs, key=lambda e: e.epoch_ts)
            iocs = [target] + ([evs_sorted[0].dst_ip] if evs_sorted[0].dst_ip and evs_sorted[0].dst_ip != target else [])
            alerts.append(
                NDRAlert(
                    alert_id=f"ndr-{uuid.uuid4().hex[:8]}",
                    rule_id="NDR-EXFIL-01",
                    title="Anomalous Outbound Data Exfiltration Suspected",
                    severity="high" if risk < 86 else "critical",
                    risk_score=risk,
                    confidence="high",
                    mitre="T1041",
                    src_entity=src_ip,
                    target=target,
                    explanation=reason,
                    evidence_count=len(evs_sorted),
                    first_seen_utc=evs_sorted[0].timestamp_utc,
                    last_seen_utc=evs_sorted[-1].timestamp_utc,
                    recommended_action=f"Verify authorized backup/cloud sync on {src_ip}; isolate host or block {target} if unauthorized.",
                    iocs=sorted({x for x in iocs if _is_external_ioc(x)}),
                )
            )
    return alerts


def _detect_dns_tunneling(events: list[NormalizedEvent]) -> list[NDRAlert]:
    """NDR-DNS-01: Detect high-entropy DNS labels or high-cardinality subdomain bursts."""
    by_src_base: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)
    for ev in events:
        if ev.event_type != "dns" or not ev.domain or not ev.src_ip:
            continue
        by_src_base[(ev.src_ip, _base_domain(ev.domain))].append(ev)

    alerts: list[NDRAlert] = []
    for (src_ip, base_dom), evs in sorted(by_src_base.items()):
        unique_subs: set[str] = set()
        high_ent_examples: list[str] = []
        for ev in evs:
            if ev.domain == base_dom:
                continue
            sub = ev.domain[: -(len(base_dom) + 1)] if ev.domain.endswith("." + base_dom) else ev.domain
            unique_subs.add(sub)
            longest_lbl = max((lbl for lbl in sub.split(".") if lbl), key=len, default="")
            if len(longest_lbl) >= 24 and shannon_entropy(longest_lbl) >= 3.8:
                high_ent_examples.append(ev.domain)

        if len(high_ent_examples) >= 2 or len(unique_subs) >= 6:
            evs_sorted = sorted(evs, key=lambda e: e.epoch_ts)
            alerts.append(
                NDRAlert(
                    alert_id=f"ndr-{uuid.uuid4().hex[:8]}",
                    rule_id="NDR-DNS-01",
                    title="Possible DNS Tunneling / DGA High-Entropy Queries",
                    severity="high",
                    risk_score=80,
                    confidence="high" if high_ent_examples else "medium",
                    mitre="T1071.004",
                    src_entity=src_ip,
                    target=base_dom,
                    explanation=(
                        f"{src_ip} queried {len(unique_subs)} unique subdomain(s) under {base_dom} "
                        f"({len(high_ent_examples)} high-entropy label(s) >= 24 chars, H >= 3.8)."
                    ),
                    evidence_count=len(evs_sorted),
                    first_seen_utc=evs_sorted[0].timestamp_utc,
                    last_seen_utc=evs_sorted[-1].timestamp_utc,
                    recommended_action=f"Inspect DNS logs and process on {src_ip}; sinkhole/block {base_dom} if non-business.",
                    iocs=[base_dom],
                )
            )
    return alerts


def _detect_rare_destinations(events: list[NormalizedEvent], store: NDRBaselineStore | None) -> list[NDRAlert]:
    """NDR-DEST-01: Flag first-time external destinations on non-standard ports or notable volume."""
    if store is None:
        return []
    grouped: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)
    for ev in events:
        if ev.source != "suricata" or not ev.src_ip:
            continue
        target = ev.domain or ev.dst_ip
        if not target or (ev.dst_ip and not is_external_ip(ev.dst_ip) and not ev.domain):
            continue
        grouped[(ev.src_ip, target)].append(ev)

    alerts: list[NDRAlert] = []
    cache: dict[str, set[str]] = {}
    for (src_ip, target), evs in sorted(grouped.items()):
        known = cache.setdefault(src_ip, store.get_known_destinations(src_ip))
        if not known or target in known:
            continue
        unusual_port = any(e.dst_port is not None and e.dst_port not in COMMON_SAFE_PORTS for e in evs)
        total_out = sum(e.bytes_out for e in evs)
        if not (unusual_port or total_out >= 500_000):
            continue
        evs_sorted = sorted(evs, key=lambda e: e.epoch_ts)
        ports = sorted({str(e.dst_port) for e in evs if e.dst_port})
        alerts.append(
            NDRAlert(
                alert_id=f"ndr-{uuid.uuid4().hex[:8]}",
                rule_id="NDR-DEST-01",
                title="First-Time External Destination Outside Host Baseline",
                severity="medium",
                risk_score=62,
                confidence="medium",
                mitre="T1102",
                src_entity=src_ip,
                target=target,
                explanation=(
                    f"{src_ip} contacted previously unseen external destination {target} "
                    f"(ports={','.join(ports) or 'n/a'}, bytes_out={total_out}, baseline has {len(known)} known dests)."
                ),
                evidence_count=len(evs_sorted),
                first_seen_utc=evs_sorted[0].timestamp_utc,
                last_seen_utc=evs_sorted[-1].timestamp_utc,
                recommended_action=f"Verify business legitimacy of {target}; run 'ndr --learn' if benign to update baseline.",
                iocs=[target],
            )
        )
    return alerts


def _detect_internal_scan(events: list[NormalizedEvent]) -> list[NDRAlert]:
    """NDR-SCAN-01: Detect internal lateral port sweep or host sweep within a 300s window."""
    by_src: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for ev in events:
        if ev.source == "suricata" and ev.src_ip and ev.dst_ip and is_internal_ip(ev.dst_ip):
            by_src[ev.src_ip].append(ev)

    alerts: list[NDRAlert] = []
    for src_ip, evs in sorted(by_src.items()):
        evs_sorted = sorted(evs, key=lambda e: e.epoch_ts)
        # Sliding 300s window check
        best_ports: set[int] = set()
        best_hosts: set[str] = set()
        best_slice: list[NormalizedEvent] = []
        left = 0
        for right, ev in enumerate(evs_sorted):
            while ev.epoch_ts - evs_sorted[left].epoch_ts > 300.0:
                left += 1
            window = evs_sorted[left : right + 1]
            # Ignore ephemeral high return ports (>=32768) to avoid LAN router/gateway return-traffic FPs
            ports = {e.dst_port for e in window if e.dst_port is not None and e.dst_port < 32768}
            hosts = {e.dst_ip for e in window if e.dst_ip and e.dst_ip != src_ip}
            if len(ports) > len(best_ports) or len(hosts) > len(best_hosts):
                best_ports = ports
                best_hosts = hosts
                best_slice = window

        if len(best_ports) >= 8 or len(best_hosts) >= 5:
            alerts.append(
                NDRAlert(
                    alert_id=f"ndr-{uuid.uuid4().hex[:8]}",
                    rule_id="NDR-SCAN-01",
                    title="Internal Network / Lateral Port Reconnaissance Detected",
                    severity="high",
                    risk_score=76,
                    confidence="high",
                    mitre="T1046",
                    src_entity=src_ip,
                    target=f"{len(best_hosts)} internal host(s)",
                    explanation=(
                        f"Internal host {src_ip} probed {len(best_ports)} distinct port(s) across "
                        f"{len(best_hosts)} internal target(s) within <=300s."
                    ),
                    evidence_count=len(best_slice),
                    first_seen_utc=best_slice[0].timestamp_utc,
                    last_seen_utc=best_slice[-1].timestamp_utc,
                    recommended_action=f"Confirm whether {src_ip} is an authorized vulnerability scanner; otherwise isolate and inspect.",
                    iocs=[],
                )
            )
    return alerts


def _correlate_multi_signal(events: list[NormalizedEvent], base_alerts: list[NDRAlert]) -> list[NDRAlert]:
    """NDR-CORR-01: Escalate when the same entity triggers >=2 distinct sources/signals."""
    entity_signals: dict[str, set[str]] = defaultdict(set)
    entity_details: dict[str, list[str]] = defaultdict(list)
    entity_times: dict[str, list[tuple[float, str]]] = defaultdict(list)
    entity_iocs: dict[str, set[str]] = defaultdict(set)

    entity_first_iso: dict[str, list[str]] = defaultdict(list)
    entity_last_iso: dict[str, list[str]] = defaultdict(list)

    for a in base_alerts:
        entity_signals[a.src_entity].add(f"ndr:{a.rule_id}")
        entity_details[a.src_entity].append(f"{a.rule_id} ({a.target})")
        entity_iocs[a.src_entity].update(a.iocs)
        if a.first_seen_utc:
            entity_first_iso[a.src_entity].append(a.first_seen_utc)
        if a.last_seen_utc:
            entity_last_iso[a.src_entity].append(a.last_seen_utc)

    for ev in events:
        if ev.source == "wazuh" and ev.severity in {"high", "critical"}:
            ent = ev.src_ip or ev.host
            if ent:
                entity_signals[ent].add("wazuh")
                entity_details[ent].append(f"Wazuh: {ev.rule_name}")
                entity_times[ent].append((ev.epoch_ts, ev.timestamp_utc))
                entity_first_iso[ent].append(ev.timestamp_utc)
                entity_last_iso[ent].append(ev.timestamp_utc)
                if ev.dst_ip and is_external_ip(ev.dst_ip):
                    entity_iocs[ent].add(ev.dst_ip)
        elif ev.source == "dlp" and ev.severity in {"high", "critical"}:
            ent = ev.src_ip or ev.host
            if ent:
                entity_signals[ent].add("dlp")
                entity_details[ent].append(f"DLP: {ev.rule_name}")
                entity_times[ent].append((ev.epoch_ts, ev.timestamp_utc))
                entity_first_iso[ent].append(ev.timestamp_utc)
                entity_last_iso[ent].append(ev.timestamp_utc)

    correlated: list[NDRAlert] = []
    for ent, sigs in sorted(entity_signals.items()):
        # Require at least 2 distinct signal families (e.g., ndr + wazuh, ndr + dlp, or 2+ distinct NDR rules)
        if len(sigs) < 2:
            continue
        has_cross_source = ("wazuh" in sigs) or ("dlp" in sigs)
        risk = 96 if (has_cross_source and len(sigs) >= 3) else (92 if has_cross_source else 86)
        all_ts = sorted(set(entity_first_iso.get(ent, []) + entity_last_iso.get(ent, [])))
        first_ts = all_ts[0] if all_ts else datetime.now(timezone.utc).isoformat()
        last_ts = all_ts[-1] if all_ts else first_ts

        correlated.append(
            NDRAlert(
                alert_id=f"ndr-{uuid.uuid4().hex[:8]}",
                rule_id="NDR-CORR-01",
                title="Multi-Signal Kill-Chain Incident Correlated",
                severity="critical",
                risk_score=risk,
                confidence="high",
                mitre="T1041",
                src_entity=ent,
                target=f"{len(sigs)} correlated signal(s)",
                explanation="Correlated signals on entity " + ent + ": " + " + ".join(entity_details[ent][:6]) + ".",
                evidence_count=len(entity_details[ent]),
                first_seen_utc=first_ts,
                last_seen_utc=last_ts,
                recommended_action=(
                    f"PRIORITY INCIDENT on {ent}: isolate endpoint, review forensic timeline, "
                    "sanitize evidence with soc-shield before external review, and evaluate IoC blocking."
                ),
                iocs=sorted(entity_iocs[ent]),
            )
        )
    return correlated


def _levenshtein_distance(a: str, b: str, max_dist: int = 2) -> int:
    """Bounded Levenshtein edit distance for offline typosquatting detection."""
    if a == b:
        return 0
    if abs(len(a) - len(b)) > max_dist:
        return max_dist + 1
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i] + [0] * len(b)
        row_min = i
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr[j] = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
            row_min = min(row_min, curr[j])
        if row_min > max_dist:
            return max_dist + 1
        prev = curr
    return prev[-1]


def _detect_infostealer_channels(events: list[NormalizedEvent]) -> list[NDRAlert]:
    """NDR-STEALER-01: Detect Infostealer-as-a-Service C2/exfiltration channels (Telegram API, Discord webhooks, drop sites)."""
    grouped: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)
    for ev in events:
        if ev.source != "suricata" or not ev.src_ip:
            continue
        dom = (ev.domain or "").lower().strip(".")
        rule_l = (ev.rule_name or "").lower()
        is_stealer_dom = _domain_matches(dom, INFOSTEALER_DROP_DOMAINS)
        is_webhook_drop = _domain_matches(dom, DISCORD_WEBHOOK_DOMAINS) and (
            "/api/webhooks/" in rule_l or ev.bytes_out >= 100_000
        )
        if is_stealer_dom or is_webhook_drop:
            grouped[(ev.src_ip, dom or ev.dst_ip)].append(ev)

    alerts: list[NDRAlert] = []
    for (src_ip, target), evs in sorted(grouped.items()):
        evs_sorted = sorted(evs, key=lambda e: e.epoch_ts)
        total_out = sum(e.bytes_out for e in evs_sorted)
        iocs = [target] + ([evs_sorted[0].dst_ip] if evs_sorted[0].dst_ip and evs_sorted[0].dst_ip != target else [])
        alerts.append(
            NDRAlert(
                alert_id=f"ndr-{uuid.uuid4().hex[:8]}",
                rule_id="NDR-STEALER-01",
                title="Suspected Infostealer-as-a-Service C2 / Exfiltration Channel",
                severity="critical" if total_out >= 50_000 or len(evs_sorted) >= 2 else "high",
                risk_score=88 if total_out >= 50_000 else 80,
                confidence="high" if total_out >= 50_000 else "medium",
                mitre="T1567",
                src_entity=src_ip,
                target=target,
                explanation=(
                    f"{src_ip} communicated with known Infostealer exfiltration channel {target} "
                    f"({len(evs_sorted)} event(s), outbound={total_out / 1000:.1f} KB)."
                ),
                evidence_count=len(evs_sorted),
                first_seen_utc=evs_sorted[0].timestamp_utc,
                last_seen_utc=evs_sorted[-1].timestamp_utc,
                recommended_action=(
                    f"Immediately inspect running processes & browser credential stores on {src_ip}; "
                    "revoke active browser sessions/tokens and rotate exposed credentials."
                ),
                iocs=sorted({x for x in iocs if _is_external_ioc(x)}),
            )
        )
    return alerts


def _detect_typosquatting_and_homoglyphs(
    events: list[NormalizedEvent],
    protected_domains: list[str] | None = None,
) -> list[NDRAlert]:
    """NDR-TYPO-01: Detect PhaaS/AiTM Punycode homoglyphs (xn--) and typosquatting against protected domains."""
    protected_bases = sorted(
        {_base_domain(d) for d in (protected_domains or []) if d and "." in d}
    )
    flagged: dict[tuple[str, str], tuple[str, list[NormalizedEvent]]] = {}

    for ev in events:
        if ev.source != "suricata" or not ev.src_ip or not ev.domain:
            continue
        dom = ev.domain.lower().strip(".")
        base = _base_domain(dom)
        reason = ""

        # 1. Punycode IDN homoglyph label (e.g. xn--...)
        if any(lbl.startswith("xn--") for lbl in dom.split(".")):
            reason = f"Punycode IDN homoglyph domain '{dom}' observed (classic AiTM phishing disguise)"

        # 2. Levenshtein typosquatting against organization's protected domains
        if not reason and protected_bases and base not in protected_bases:
            obs_sld = base.split(".")[0]
            for prot in protected_bases:
                prot_sld = prot.split(".")[0]
                if len(prot_sld) < 4:
                    continue
                dist = _levenshtein_distance(obs_sld, prot_sld, max_dist=2)
                if 1 <= dist <= 2:
                    reason = (
                        f"Domain '{base}' is within edit distance {dist} of protected domain '{prot}' "
                        "(suspected PhaaS / AiTM typosquatting)"
                    )
                    break

        if reason:
            key = (ev.src_ip, base)
            if key not in flagged:
                flagged[key] = (reason, [])
            flagged[key][1].append(ev)

    alerts: list[NDRAlert] = []
    for (src_ip, target), (reason, evs) in sorted(flagged.items()):
        evs_sorted = sorted(evs, key=lambda e: e.epoch_ts)
        alerts.append(
            NDRAlert(
                alert_id=f"ndr-{uuid.uuid4().hex[:8]}",
                rule_id="NDR-TYPO-01",
                title="Suspected Phishing-as-a-Service (Punycode / Typosquatting) Domain",
                severity="high",
                risk_score=78,
                confidence="high",
                mitre="T1583.001",
                src_entity=src_ip,
                target=target,
                explanation=f"{src_ip} resolved/contacted {target}: {reason}.",
                evidence_count=len(evs_sorted),
                first_seen_utc=evs_sorted[0].timestamp_utc,
                last_seen_utc=evs_sorted[-1].timestamp_utc,
                recommended_action=(
                    f"Warn user on {src_ip}, block {target} in DNS/aegis-ioc-portal, and revoke session cookies "
                    "(use FIDO2/Passkeys to prevent AiTM token theft)."
                ),
                iocs=[target],
            )
        )
    return alerts


def _detect_cryptojacking(events: list[NormalizedEvent]) -> list[NDRAlert]:
    """NDR-CRYPTO-01: Detect Cryptojacking / Stratum mining pool connections."""
    grouped: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)
    for ev in events:
        if ev.source != "suricata" or not ev.src_ip:
            continue
        dom = (ev.domain or "").lower().strip(".")
        is_pool_dom = _domain_matches(dom, CRYPTO_POOL_DOMAINS) or any(
            lbl in CRYPTO_POOL_LABEL_KEYWORDS for lbl in dom.split(".")
        )
        is_mining_port = (
            ev.dst_port in CRYPTO_MINING_PORTS
            and bool(ev.dst_ip)
            and is_external_ip(ev.dst_ip)
        )
        if is_pool_dom or is_mining_port:
            grouped[(ev.src_ip, dom or ev.dst_ip)].append(ev)

    alerts: list[NDRAlert] = []
    for (src_ip, target), evs in sorted(grouped.items()):
        evs_sorted = sorted(evs, key=lambda e: e.epoch_ts)
        ports = sorted({str(e.dst_port) for e in evs_sorted if e.dst_port})
        iocs = [target] + ([evs_sorted[0].dst_ip] if evs_sorted[0].dst_ip and evs_sorted[0].dst_ip != target else [])
        alerts.append(
            NDRAlert(
                alert_id=f"ndr-{uuid.uuid4().hex[:8]}",
                rule_id="NDR-CRYPTO-01",
                title="Cryptojacking / Stratum Mining Pool Traffic Suspected",
                severity="high",
                risk_score=76,
                confidence="high",
                mitre="T1496",
                src_entity=src_ip,
                target=target,
                explanation=(
                    f"{src_ip} connected to suspected mining pool {target} "
                    f"(ports={','.join(ports) or 'n/a'}, {len(evs_sorted)} event(s))."
                ),
                evidence_count=len(evs_sorted),
                first_seen_utc=evs_sorted[0].timestamp_utc,
                last_seen_utc=evs_sorted[-1].timestamp_utc,
                recommended_action=(
                    f"Run 'aegis-open hunt' on {src_ip} to check for fileless/cron miners and block {target} in aegis-ioc-portal."
                ),
                iocs=sorted({x for x in iocs if _is_external_ioc(x)}),
            )
        )
    return alerts


def _detect_proxy_botnet_fanout(events: list[NormalizedEvent]) -> list[NDRAlert]:
    """NDR-PROXY-01: Detect residential proxy / botnet fan-out (>=25 distinct external destinations on non-standard ports in 300s)."""
    by_src: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for ev in events:
        if (
            ev.source == "suricata"
            and ev.src_ip
            and is_internal_ip(ev.src_ip)
            and ev.dst_ip
            and is_external_ip(ev.dst_ip)
            and ev.dst_port is not None
            and ev.dst_port not in COMMON_SAFE_PORTS
        ):
            by_src[ev.src_ip].append(ev)

    alerts: list[NDRAlert] = []
    for src_ip, evs in sorted(by_src.items()):
        evs_sorted = sorted(evs, key=lambda e: e.epoch_ts)
        best_dests: set[str] = set()
        best_slice: list[NormalizedEvent] = []
        left = 0
        for right, ev in enumerate(evs_sorted):
            while ev.epoch_ts - evs_sorted[left].epoch_ts > 300.0:
                left += 1
            window = evs_sorted[left : right + 1]
            dests = {e.dst_ip for e in window if e.dst_ip}
            if len(dests) > len(best_dests):
                best_dests = dests
                best_slice = window

        if len(best_dests) >= 25:
            alerts.append(
                NDRAlert(
                    alert_id=f"ndr-{uuid.uuid4().hex[:8]}",
                    rule_id="NDR-PROXY-01",
                    title="Anomalous External Fan-Out (Botnet / Residential Proxy Abuse Suspected)",
                    severity="high",
                    risk_score=78,
                    confidence="high",
                    mitre="T1090",
                    src_entity=src_ip,
                    target=f"{len(best_dests)} external destination(s)",
                    explanation=(
                        f"Internal host {src_ip} contacted {len(best_dests)} distinct external IPs on non-standard "
                        "ports within <=300s (characteristic of botnet or residential proxy malware)."
                    ),
                    evidence_count=len(best_slice),
                    first_seen_utc=best_slice[0].timestamp_utc,
                    last_seen_utc=best_slice[-1].timestamp_utc,
                    recommended_action=(
                        f"Isolate {src_ip} and run 'aegis-open hunt' to identify unauthorized proxy/botnet binaries."
                    ),
                    iocs=[],
                )
            )
    return alerts


def load_offline_ioc_feed(feed_paths: list[Path] | None) -> tuple[set[str], set[str]]:
    """Load local offline Threat-Intel IoC feeds (plain text 1/line or JSON list/dict) into (ips, domains)."""
    ips: set[str] = set()
    domains: set[str] = set()
    for fp in feed_paths or []:
        if not fp.is_file():
            continue
        try:
            raw = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        candidates: list[str] = []
        if fp.suffix.lower() == ".json":
            try:
                import json

                obj = json.loads(raw)
                if isinstance(obj, list):
                    candidates.extend(str(x) for x in obj)
                elif isinstance(obj, dict):
                    for key in ("ips", "domains", "iocs", "indicators"):
                        vals = obj.get(key)
                        if isinstance(vals, list):
                            candidates.extend(str(x) for x in vals)
            except ValueError:
                pass
        else:
            for ln in raw.splitlines():
                s = ln.split("#", 1)[0].strip()
                if s:
                    candidates.append(s)
        for item in candidates:
            val = item.strip().lower().strip(".")
            if not val:
                continue
            try:
                ips.add(str(ipaddress.ip_address(val)))
            except ValueError:
                if "." in val and " " not in val:
                    domains.add(val)
    return ips, domains


def _detect_inbound_ddos_flood(events: list[NormalizedEvent]) -> list[NDRAlert]:
    """NDR-DDOS-01: Detect high-rate inbound connection/HTTP bursts against an internal host (>=40 events in <=60s)."""
    by_pair: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)
    for ev in events:
        if (
            ev.source == "suricata"
            and ev.src_ip
            and ev.dst_ip
            and is_external_ip(ev.src_ip)
            and is_internal_ip(ev.dst_ip)
        ):
            by_pair[(ev.src_ip, ev.dst_ip)].append(ev)

    alerts: list[NDRAlert] = []
    for (src_ip, dst_ip), evs in sorted(by_pair.items()):
        if len(evs) < 40:
            continue
        evs_sorted = sorted(evs, key=lambda e: e.epoch_ts)
        best_slice: list[NormalizedEvent] = []
        left = 0
        for right, ev in enumerate(evs_sorted):
            while ev.epoch_ts - evs_sorted[left].epoch_ts > 60.0:
                left += 1
            if (right - left + 1) > len(best_slice):
                best_slice = evs_sorted[left : right + 1]
        if len(best_slice) >= 40:
            ports = sorted({str(e.dst_port) for e in best_slice if e.dst_port})[:5]
            alerts.append(
                NDRAlert(
                    alert_id=f"ndr-{uuid.uuid4().hex[:8]}",
                    rule_id="NDR-DDOS-01",
                    title="Inbound Volumetric / L7 DoS Flood Suspected",
                    severity="critical" if len(best_slice) >= 120 else "high",
                    risk_score=90 if len(best_slice) >= 120 else 82,
                    confidence="high",
                    mitre="T1498",
                    src_entity=src_ip,
                    target=dst_ip,
                    explanation=(
                        f"External source {src_ip} sent {len(best_slice)} inbound connections/requests to "
                        f"{dst_ip} (ports={','.join(ports) or 'n/a'}) within <=60s."
                    ),
                    evidence_count=len(best_slice),
                    first_seen_utc=best_slice[0].timestamp_utc,
                    last_seen_utc=best_slice[-1].timestamp_utc,
                    recommended_action=(
                        f"Generate guarded IPS block via 'aegis-open ips' for {src_ip} and verify kernel "
                        "tcp_syncookies + Nginx limit_req rate limiting."
                    ),
                    iocs=[src_ip] if _is_external_ioc(src_ip) else [],
                )
            )
    return alerts


def _detect_auth_bruteforce(events: list[NormalizedEvent]) -> list[NDRAlert]:
    """NDR-BRUTE-01: Detect SSH/RDP/SMB/HTTP authentication brute-force bursts (>=8 failures in <=120s)."""
    by_src: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for ev in events:
        if not ev.src_ip or ev.src_ip in {"127.0.0.1", "::1"}:
            continue
        rl = (ev.rule_name or "").lower()
        is_auth_fail = ev.event_type == "auth_fail" or any(
            k in rl for k in ("authentication failed", "failed password", "logon failure", "brute", "invalid user", "4625")
        )
        if is_auth_fail:
            by_src[ev.src_ip].append(ev)

    alerts: list[NDRAlert] = []
    for src_ip, evs in sorted(by_src.items()):
        if len(evs) < 8:
            continue
        evs_sorted = sorted(evs, key=lambda e: e.epoch_ts)
        best_slice: list[NormalizedEvent] = []
        left = 0
        for right, ev in enumerate(evs_sorted):
            while ev.epoch_ts - evs_sorted[left].epoch_ts > 120.0:
                left += 1
            if (right - left + 1) > len(best_slice):
                best_slice = evs_sorted[left : right + 1]
        if len(best_slice) >= 8:
            ports = sorted({str(e.dst_port) for e in best_slice if e.dst_port})[:4]
            alerts.append(
                NDRAlert(
                    alert_id=f"ndr-{uuid.uuid4().hex[:8]}",
                    rule_id="NDR-BRUTE-01",
                    title="Authentication Brute-Force / Credential Stuffing Burst",
                    severity="critical" if len(best_slice) >= 25 else "high",
                    risk_score=88 if len(best_slice) >= 25 else 82,
                    confidence="high",
                    mitre="T1110",
                    src_entity=src_ip,
                    target=best_slice[0].dst_ip or "auth-service",
                    explanation=(
                        f"{src_ip} generated {len(best_slice)} authentication failures within <=120s "
                        f"(ports={','.join(ports) or 'auth'})."
                    ),
                    evidence_count=len(best_slice),
                    first_seen_utc=best_slice[0].timestamp_utc,
                    last_seen_utc=best_slice[-1].timestamp_utc,
                    recommended_action=(
                        f"Block {src_ip} using 'aegis-open ips' (respecting Auto-Allowlist), enforce SSH keys/FIDO2, "
                        "and disable PasswordAuthentication."
                    ),
                    iocs=[src_ip] if _is_external_ioc(src_ip) else [],
                )
            )
    return alerts


def _detect_lateral_movement(events: list[NormalizedEvent]) -> list[NDRAlert]:
    """NDR-LATERAL-01: Detect internal host fanning out to >=4 internal targets on admin ports (SMB/RDP/SSH/WinRM)."""
    by_src: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for ev in events:
        if (
            ev.source == "suricata"
            and ev.src_ip
            and ev.dst_ip
            and ev.src_ip != ev.dst_ip
            and is_internal_ip(ev.src_ip)
            and is_internal_ip(ev.dst_ip)
            and ev.dst_port in LATERAL_ADMIN_PORTS
        ):
            by_src[ev.src_ip].append(ev)

    alerts: list[NDRAlert] = []
    for src_ip, evs in sorted(by_src.items()):
        evs_sorted = sorted(evs, key=lambda e: e.epoch_ts)
        best_targets: set[str] = set()
        best_slice: list[NormalizedEvent] = []
        left = 0
        for right, ev in enumerate(evs_sorted):
            while ev.epoch_ts - evs_sorted[left].epoch_ts > 300.0:
                left += 1
            win = evs_sorted[left : right + 1]
            tgts = {e.dst_ip for e in win if e.dst_ip}
            if len(tgts) > len(best_targets):
                best_targets = tgts
                best_slice = win
        if len(best_targets) >= 4:
            ports = sorted({str(e.dst_port) for e in best_slice if e.dst_port})
            alerts.append(
                NDRAlert(
                    alert_id=f"ndr-{uuid.uuid4().hex[:8]}",
                    rule_id="NDR-LATERAL-01",
                    title="Suspected Internal Lateral Movement (Admin Protocol Fan-Out)",
                    severity="high",
                    risk_score=84,
                    confidence="high",
                    mitre="T1021",
                    src_entity=src_ip,
                    target=f"{len(best_targets)} internal host(s)",
                    explanation=(
                        f"Internal host {src_ip} connected to {len(best_targets)} distinct internal hosts on "
                        f"admin ports ({','.join(ports)}) within <=300s."
                    ),
                    evidence_count=len(best_slice),
                    first_seen_utc=best_slice[0].timestamp_utc,
                    last_seen_utc=best_slice[-1].timestamp_utc,
                    recommended_action=(
                        f"Verify whether {src_ip} is an authorized jump/admin server; if not, isolate immediately "
                        "and run 'aegis-open hunt' + 'aegis-open triage'."
                    ),
                    iocs=[],
                )
            )
    return alerts


def _detect_offline_threat_intel(
    events: list[NormalizedEvent],
    ioc_ips: set[str],
    ioc_domains: set[str],
) -> list[NDRAlert]:
    """NDR-INTEL-01: Match events deterministically against local offline Threat-Intel IoC feeds."""
    if not ioc_ips and not ioc_domains:
        return []
    dom_roots = frozenset(ioc_domains)
    matched: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)
    for ev in events:
        if not ev.src_ip:
            continue
        hit = ""
        if ev.dst_ip and ev.dst_ip in ioc_ips:
            hit = ev.dst_ip
        elif ev.src_ip in ioc_ips:
            hit = ev.src_ip
        elif ev.domain:
            d = ev.domain.lower().strip(".")
            if _domain_matches(d, dom_roots):
                hit = d
        if hit:
            matched[(ev.src_ip, hit)].append(ev)

    alerts: list[NDRAlert] = []
    for (src_ip, hit), evs in sorted(matched.items()):
        evs_sorted = sorted(evs, key=lambda e: e.epoch_ts)
        alerts.append(
            NDRAlert(
                alert_id=f"ndr-{uuid.uuid4().hex[:8]}",
                rule_id="NDR-INTEL-01",
                title="Offline Threat-Intelligence IoC Feed Match",
                severity="critical",
                risk_score=94,
                confidence="high",
                mitre="T1071",
                src_entity=src_ip,
                target=hit,
                explanation=f"Traffic between {src_ip} and known malicious indicator '{hit}' matched local offline IoC feed ({len(evs_sorted)} event(s)).",
                evidence_count=len(evs_sorted),
                first_seen_utc=evs_sorted[0].timestamp_utc,
                last_seen_utc=evs_sorted[-1].timestamp_utc,
                recommended_action=f"Isolate {src_ip}, preserve forensic bundle, and block '{hit}' via 'aegis-open ips' / aegis-ioc-portal.",
                iocs=[hit] if _is_external_ioc(hit) else [],
            )
        )
    return alerts


def analyze_ndr_events(
    events: list[NormalizedEvent],
    sources_ingested: dict[str, int],
    skipped_lines: int = 0,
    store: NDRBaselineStore | None = None,
    learn: bool = False,
    protected_domains: list[str] | None = None,
    ioc_feed_paths: list[Path] | None = None,
    profile: str = "server",
    user_allowlist_path: Path | None = None,
) -> NDRReport:
    """Run lightweight behavioral NDR analysis (14 detectors) or baseline learning over normalized events."""
    mode = "learn" if learn else "detect"
    alerts: list[NDRAlert] = []

    if learn:
        if store is not None:
            store.learn_events(events)
    else:
        ioc_ips, ioc_domains = load_offline_ioc_feed(ioc_feed_paths)
        alerts.extend(_detect_beaconing(events))
        alerts.extend(_detect_exfiltration(events, store))
        alerts.extend(_detect_dns_tunneling(events))
        alerts.extend(_detect_rare_destinations(events, store))
        alerts.extend(_detect_internal_scan(events))
        alerts.extend(_detect_infostealer_channels(events))
        alerts.extend(_detect_typosquatting_and_homoglyphs(events, protected_domains=protected_domains))
        alerts.extend(_detect_cryptojacking(events))
        alerts.extend(_detect_proxy_botnet_fanout(events))
        alerts.extend(_detect_inbound_ddos_flood(events))
        alerts.extend(_detect_auth_bruteforce(events))
        alerts.extend(_detect_lateral_movement(events))
        alerts.extend(_detect_offline_threat_intel(events, ioc_ips, ioc_domains))
        alerts.extend(_correlate_multi_signal(events, alerts))

        # Apply user allowlist exclusions & personal low-noise profile filtering
        user_al = UserAllowlistStore(user_allowlist_path).load()
        trusted_ips = set(user_al.get("ips") or [])
        trusted_doms = frozenset(user_al.get("domains") or [])
        filtered: list[NDRAlert] = []
        for a in alerts:
            if a.target in trusted_ips or a.src_entity in trusted_ips:
                continue
            if trusted_doms and _domain_matches(a.target.lower().strip("."), trusted_doms):
                continue
            if profile == "personal" and a.rule_id in {"NDR-DEST-01", "NDR-SCAN-01"} and a.risk_score < 75:
                continue
            filtered.append(a)
        alerts = filtered
        alerts.sort(key=lambda a: (-a.risk_score, a.rule_id, a.src_entity))

    all_iocs = sorted({ioc for a in alerts for ioc in a.iocs})
    max_risk = max((a.risk_score for a in alerts), default=0)

    report = NDRReport(
        run_id=f"ndr-{uuid.uuid4().hex[:10]}",
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        mode=mode,
        sources_ingested=dict(sources_ingested),
        total_events=len(events),
        skipped_lines=skipped_lines,
        max_risk_score=max_risk,
        alerts=alerts,
        extracted_iocs=all_iocs,
    )
    if store is not None:
        store.save_run(report)
    return report
