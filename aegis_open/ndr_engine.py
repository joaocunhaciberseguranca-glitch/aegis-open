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

from .ndr_baseline import NDRBaselineStore
from .ndr_models import NDRAlert, NDRReport, NormalizedEvent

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
            ports = {e.dst_port for e in window if e.dst_port is not None}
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

    for a in base_alerts:
        entity_signals[a.src_entity].add(f"ndr:{a.rule_id}")
        entity_details[a.src_entity].append(f"{a.rule_id} ({a.target})")
        entity_iocs[a.src_entity].update(a.iocs)

    for ev in events:
        if ev.source == "wazuh" and ev.severity in {"high", "critical"}:
            ent = ev.src_ip or ev.host
            if ent:
                entity_signals[ent].add("wazuh")
                entity_details[ent].append(f"Wazuh: {ev.rule_name}")
                entity_times[ent].append((ev.epoch_ts, ev.timestamp_utc))
                if ev.dst_ip and is_external_ip(ev.dst_ip):
                    entity_iocs[ent].add(ev.dst_ip)
        elif ev.source == "dlp" and ev.severity in {"high", "critical"}:
            ent = ev.src_ip or ev.host
            if ent:
                entity_signals[ent].add("dlp")
                entity_details[ent].append(f"DLP: {ev.rule_name}")
                entity_times[ent].append((ev.epoch_ts, ev.timestamp_utc))

    correlated: list[NDRAlert] = []
    for ent, sigs in sorted(entity_signals.items()):
        # Require at least 2 distinct signal families (e.g., ndr + wazuh, ndr + dlp, or 2+ distinct NDR rules)
        if len(sigs) < 2:
            continue
        has_cross_source = ("wazuh" in sigs) or ("dlp" in sigs)
        risk = 96 if (has_cross_source and len(sigs) >= 3) else (92 if has_cross_source else 86)
        times = sorted(entity_times.get(ent, []))
        first_ts = times[0][1] if times else (base_alerts[0].first_seen_utc if base_alerts else datetime.now(timezone.utc).isoformat())
        last_ts = times[-1][1] if times else (base_alerts[-1].last_seen_utc if base_alerts else first_ts)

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


def analyze_ndr_events(
    events: list[NormalizedEvent],
    sources_ingested: dict[str, int],
    skipped_lines: int = 0,
    store: NDRBaselineStore | None = None,
    learn: bool = False,
) -> NDRReport:
    """Run lightweight behavioral NDR analysis (or baseline learning) over normalized events."""
    mode = "learn" if learn else "detect"
    alerts: list[NDRAlert] = []

    if learn:
        if store is not None:
            store.learn_events(events)
    else:
        alerts.extend(_detect_beaconing(events))
        alerts.extend(_detect_exfiltration(events, store))
        alerts.extend(_detect_dns_tunneling(events))
        alerts.extend(_detect_rare_destinations(events, store))
        alerts.extend(_detect_internal_scan(events))
        alerts.extend(_correlate_multi_signal(events, alerts))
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
