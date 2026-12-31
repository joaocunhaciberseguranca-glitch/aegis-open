"""Multi-source offline/stream log parsers for Suricata eve.json, Wazuh alerts, and USB DLP JSON."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .ndr_models import NormalizedEvent


def parse_timestamp(ts_raw: str | None) -> tuple[str, float]:
    """Parse ISO-8601 / Suricata / Wazuh timestamps into (iso_utc, epoch_seconds)."""
    if not ts_raw or not isinstance(ts_raw, str):
        now = datetime.now(timezone.utc)
        return now.isoformat(), now.timestamp()
    s = ts_raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    # Normalize timezone like +0000 or +0100 to +00:00
    if len(s) >= 5 and s[-5] in {"+", "-"} and s[-4:].isdigit():
        s = s[:-2] + ":" + s[-2:]
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt_utc = dt.astimezone(timezone.utc)
        return dt_utc.isoformat(), dt_utc.timestamp()
    except ValueError:
        now = datetime.now(timezone.utc)
        return now.isoformat(), now.timestamp()


def _safe_int(val: Any, default: int = 0) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _parse_suricata_record(obj: dict[str, Any]) -> NormalizedEvent:
    ts_iso, epoch = parse_timestamp(obj.get("timestamp"))
    etype = str(obj.get("event_type", "flow")).lower()
    src_ip = str(obj.get("src_ip") or "")
    dst_ip = str(obj.get("dest_ip") or obj.get("dst_ip") or "")
    dst_port = _safe_int(obj.get("dest_port") or obj.get("dst_port"), 0) or None
    proto = str(obj.get("proto") or "").upper()
    host = str(obj.get("host") or src_ip)

    bytes_out = 0
    bytes_in = 0
    domain = ""
    severity = "low"
    rule_name = ""
    mitre = ""

    flow = obj.get("flow")
    if isinstance(flow, dict):
        bytes_out = _safe_int(flow.get("bytes_toserver"), 0)
        bytes_in = _safe_int(flow.get("bytes_toclient"), 0)

    dns = obj.get("dns")
    if isinstance(dns, dict):
        domain = str(dns.get("rrname") or dns.get("query") or "").strip().lower().rstrip(".")

    tls = obj.get("tls")
    if isinstance(tls, dict) and not domain:
        domain = str(tls.get("sni") or "").strip().lower().rstrip(".")

    http = obj.get("http")
    if isinstance(http, dict) and not domain:
        domain = str(http.get("hostname") or "").strip().lower().rstrip(".")

    alert = obj.get("alert")
    if isinstance(alert, dict):
        rule_name = str(alert.get("signature") or "Suricata Alert")
        sev_num = _safe_int(alert.get("severity"), 3)
        severity = "critical" if sev_num == 1 else ("high" if sev_num == 2 else "medium")

    return NormalizedEvent(
        timestamp_utc=ts_iso,
        epoch_ts=epoch,
        source="suricata",
        event_type=etype,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=dst_port,
        domain=domain,
        proto=proto,
        bytes_out=bytes_out,
        bytes_in=bytes_in,
        host=host,
        severity=severity,
        rule_name=rule_name,
        mitre=mitre,
        raw_summary=rule_name or domain or f"{src_ip}->{dst_ip}:{dst_port or 0}",
    )


def _parse_wazuh_record(obj: dict[str, Any]) -> NormalizedEvent:
    ts_iso, epoch = parse_timestamp(obj.get("timestamp") or obj.get("@timestamp"))
    rule = obj.get("rule") if isinstance(obj.get("rule"), dict) else {}
    agent = obj.get("agent") if isinstance(obj.get("agent"), dict) else {}
    data = obj.get("data") if isinstance(obj.get("data"), dict) else {}

    level = _safe_int(rule.get("level"), 3)
    if level >= 12:
        severity = "critical"
    elif level >= 9:
        severity = "high"
    elif level >= 6:
        severity = "medium"
    else:
        severity = "low"

    mitre_obj = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}
    mitre_ids = mitre_obj.get("id") if isinstance(mitre_obj.get("id"), list) else []
    mitre = str(mitre_ids[0]) if mitre_ids else ""

    src_ip = str(data.get("srcip") or obj.get("srcip") or "")
    dst_ip = str(data.get("dstip") or obj.get("dstip") or "")
    host = str(agent.get("name") or src_ip or "unknown-agent")
    user = str(data.get("srcuser") or data.get("dstuser") or data.get("user") or "")
    rule_name = str(rule.get("description") or f"Wazuh rule {rule.get('id', '?')}")

    return NormalizedEvent(
        timestamp_utc=ts_iso,
        epoch_ts=epoch,
        source="wazuh",
        event_type="alert",
        src_ip=src_ip,
        dst_ip=dst_ip,
        host=host,
        user=user,
        severity=severity,
        rule_name=rule_name,
        mitre=mitre,
        raw_summary=rule_name,
    )


def _parse_dlp_record(obj: dict[str, Any]) -> NormalizedEvent:
    ts_iso, epoch = parse_timestamp(obj.get("timestamp"))
    ev = str(obj.get("event") or "dlp_event")
    sev = str(obj.get("severity") or "medium").lower()
    if sev not in {"critical", "high", "medium", "low"}:
        sev = "medium"
    matches = obj.get("matches") if isinstance(obj.get("matches"), list) else []
    user = str(obj.get("user") or "")
    host = str(obj.get("host") or obj.get("src_ip") or user or "endpoint")
    src_ip = str(obj.get("src_ip") or "")
    fname = str(obj.get("file") or "")
    action = str(obj.get("action_taken") or "")
    rule_name = f"DLP {ev}" + (f" ({','.join(str(m) for m in matches)})" if matches else "")

    return NormalizedEvent(
        timestamp_utc=ts_iso,
        epoch_ts=epoch,
        source="dlp",
        event_type="dlp_usb",
        src_ip=src_ip,
        host=host,
        user=user,
        severity=sev,
        rule_name=rule_name,
        mitre="T1052.001" if "usb" in ev.lower() else "T1048",
        raw_summary=f"{rule_name} file={fname} action={action}".strip(),
    )


def _detect_source(obj: dict[str, Any], forced: str = "auto") -> str:
    if forced != "auto":
        return forced
    if "event_type" in obj and ("src_ip" in obj or "dest_ip" in obj or "flow" in obj or "dns" in obj):
        return "suricata"
    if isinstance(obj.get("rule"), dict) or isinstance(obj.get("agent"), dict):
        return "wazuh"
    if "event" in obj and ("drive" in obj or "matches" in obj or "action_taken" in obj):
        return "dlp"
    return "suricata"


def parse_record(obj: dict[str, Any], forced_source: str = "auto") -> NormalizedEvent:
    src = _detect_source(obj, forced_source)
    if src == "suricata":
        return _parse_suricata_record(obj)
    if src == "wazuh":
        return _parse_wazuh_record(obj)
    if src == "dlp":
        return _parse_dlp_record(obj)
    raise ValueError(f"Unsupported NDR source type: {src!r}")


def load_events_from_files(
    paths: list[Path],
    forced_source: str = "auto",
) -> tuple[list[NormalizedEvent], dict[str, int], int]:
    """Load and normalize events from JSON, OpenSearch _search, or NDJSON files."""
    events: list[NormalizedEvent] = []
    source_counts: dict[str, int] = {}
    skipped_lines = 0

    for path in paths:
        raw_text = path.read_text(encoding="utf-8", errors="replace").strip()
        if not raw_text:
            continue

        records: list[dict[str, Any]] = []
        parsed_whole = False
        try:
            whole = json.loads(raw_text)
            parsed_whole = True
            if isinstance(whole, dict) and isinstance(whole.get("hits", {}).get("hits"), list):
                records = [
                    h["_source"]
                    for h in whole["hits"]["hits"]
                    if isinstance(h, dict) and isinstance(h.get("_source"), dict)
                ]
            elif isinstance(whole, list):
                records = [x for x in whole if isinstance(x, dict)]
            elif isinstance(whole, dict):
                records = [whole]
        except json.JSONDecodeError:
            parsed_whole = False

        if not parsed_whole:
            for line in raw_text.splitlines():
                s = line.strip()
                if not s:
                    continue
                try:
                    obj = json.loads(s)
                    if isinstance(obj, dict):
                        records.append(obj)
                    else:
                        skipped_lines += 1
                except json.JSONDecodeError:
                    skipped_lines += 1

        for rec in records:
            ev = parse_record(rec, forced_source=forced_source)
            events.append(ev)
            source_counts[ev.source] = source_counts.get(ev.source, 0) + 1

    events.sort(key=lambda e: e.epoch_ts)
    return events, source_counts, skipped_lines


def load_events_incremental(
    paths: list[Path],
    offsets: dict[str, tuple[str, int]],
    forced_source: str = "auto",
) -> tuple[list[NormalizedEvent], dict[str, int], int, dict[str, tuple[str, int]]]:
    """Read ONLY newly appended NDJSON bytes since last offset, handling logrotate safely.

    If a file's inode changes or its size is smaller than the stored byte offset
    (truncation / logrotate), reading automatically resets to byte 0.
    Partial trailing lines without a newline are left unread until completed.
    """
    events: list[NormalizedEvent] = []
    source_counts: dict[str, int] = {}
    skipped_lines = 0
    new_offsets: dict[str, tuple[str, int]] = {}

    for path in paths:
        resolved = path.resolve()
        key = str(resolved)
        st = resolved.stat()
        cur_inode = f"{st.st_dev}:{st.st_ino}"
        cur_size = st.st_size

        prev = offsets.get(key)
        start_offset = 0
        if prev is not None:
            prev_inode, prev_offset = prev
            # Same file & not truncated -> resume from bookmark
            if prev_inode == cur_inode and cur_size >= prev_offset:
                start_offset = prev_offset

        if start_offset >= cur_size:
            new_offsets[key] = (cur_inode, cur_size)
            continue

        with open(resolved, "rb") as fh:
            fh.seek(start_offset)
            chunk = fh.read()

        # Only consume up to the last complete newline (or full chunk if valid JSON)
        last_nl = chunk.rfind(b"\n")
        if last_nl != -1:
            to_parse = chunk[: last_nl + 1]
            consumed = len(to_parse)
        else:
            # Single line without trailing newline: consume only if complete JSON object
            try:
                json.loads(chunk.decode("utf-8", errors="replace"))
                to_parse = chunk
                consumed = len(chunk)
            except json.JSONDecodeError:
                to_parse = b""
                consumed = 0

        new_offsets[key] = (cur_inode, start_offset + consumed)

        for raw_line in to_parse.decode("utf-8", errors="replace").splitlines():
            s = raw_line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
                if isinstance(obj, dict):
                    ev = parse_record(obj, forced_source=forced_source)
                    events.append(ev)
                    source_counts[ev.source] = source_counts.get(ev.source, 0) + 1
                else:
                    skipped_lines += 1
            except json.JSONDecodeError:
                skipped_lines += 1

    events.sort(key=lambda e: e.epoch_ts)
    return events, source_counts, skipped_lines, new_offsets
