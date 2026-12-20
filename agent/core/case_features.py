"""Neutral statistical feature extraction and sliding-window telemetry for SOC cases (stdlib only)."""

from collections import OrderedDict, deque
import ipaddress
import os
import re
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Set


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, int(float(raw)))
    except Exception:
        return default


def _env_float(name: str, default: float, minimum: float = 0.1) -> float:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, float(raw))
    except Exception:
        return default


def get_feature_window_seconds() -> float:
    return _env_float("SOC_FEATURE_WINDOW_SECONDS", 60.0, minimum=1.0)


def get_max_tracked_ips() -> int:
    return _env_int("SOC_FEATURE_MAX_TRACKED_IPS", 500, minimum=1)


def get_max_records_per_ip() -> int:
    return _env_int("SOC_FEATURE_MAX_RECORDS_PER_IP", 500, minimum=1)


def get_max_stored_ports() -> int:
    return _env_int("SOC_FEATURE_MAX_STORED_PORTS", 200, minimum=1)


def get_sample_ports_limit() -> int:
    return _env_int("SOC_FEATURE_SAMPLE_PORTS_LIMIT", 15, minimum=1)


_TRACKER_LOCK = threading.RLock()
_IP_WINDOW_TRACKER: "OrderedDict[str, Deque[Dict[str, Any]]]" = OrderedDict()

_SURICATA_FLOW_RE = re.compile(
    r"(?:\{(?P<proto>[A-Za-z0-9_]+)\}\s*)?"
    r"(?P<src>\d{1,3}(?:\.\d{1,3}){3}):(?P<sport>\d{1,5})\s*->\s*"
    r"(?P<dst>\d{1,3}(?:\.\d{1,3}){3}):(?P<dport>\d{1,5})"
)
_KV_DPORT_RE = re.compile(r"\b(?:DPT|dport|dstport|dest_port)=(\d{1,5})\b", re.IGNORECASE)
_KV_SPORT_RE = re.compile(r"\b(?:SPT|sport|srcport|src_port)=(\d{1,5})\b", re.IGNORECASE)


def _safe_int_port(val: Any) -> int:
    try:
        p = int(str(val).strip())
        return p if 0 < p <= 65535 else 0
    except Exception:
        return 0


def _is_valid_ip_str(val: Any) -> bool:
    s = str(val or "").strip()
    if not s or s.lower() in ("unknown", "none", "n/a", "null", "-"):
        return False
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _is_syn_only_flags(proto: str, tcp_flags: str) -> bool:
    p = (proto or "").strip().lower()
    flags = (tcp_flags or "").strip().upper()
    if p != "tcp" or not flags:
        return False
    return "S" in flags and "A" not in flags


def extract_network_packet_info(data: Optional[Dict[str, Any]] = None, full_log: str = "") -> Dict[str, Any]:
    """Extract normalized packet telemetry from pfSense filterlog CSV, Suricata logs, or JSON fields."""
    info: Dict[str, Any] = {
        "action": "",
        "proto": "",
        "src_ip": "",
        "dest_ip": "",
        "src_port": 0,
        "dest_port": 0,
        "tcp_flags": "",
        "is_tcp_syn": False,
        "is_filterlog": False,
    }

    log_str = str(full_log or "")
    if not log_str and isinstance(data, dict):
        log_str = str(data.get("full_log") or "")

    # 1. pfSense filterlog CSV (IPv4 and IPv6)
    if "filterlog" in log_str:
        after_fl = log_str.split("filterlog", 1)[1]
        if ":" in after_fl:
            csv_part = after_fl.split(":", 1)[1].strip()
            fields = [f.strip() for f in csv_part.split(",")]
            if len(fields) >= 9 and fields[8] in ("4", "6"):
                info["is_filterlog"] = True
                info["action"] = fields[6].lower()
                ip_ver = fields[8]
                if ip_ver == "4" and len(fields) >= 20:
                    info["proto"] = fields[16].lower()
                    if _is_valid_ip_str(fields[18]):
                        info["src_ip"] = fields[18]
                    if _is_valid_ip_str(fields[19]):
                        info["dest_ip"] = fields[19]
                    if info["proto"] in ("tcp", "udp") and len(fields) >= 22:
                        info["src_port"] = _safe_int_port(fields[20])
                        info["dest_port"] = _safe_int_port(fields[21])
                    if info["proto"] == "tcp" and len(fields) >= 24:
                        info["tcp_flags"] = fields[23].upper()
                elif ip_ver == "6" and len(fields) >= 17:
                    info["proto"] = fields[12].lower()
                    if _is_valid_ip_str(fields[15]):
                        info["src_ip"] = fields[15]
                    if _is_valid_ip_str(fields[16]):
                        info["dest_ip"] = fields[16]
                    if info["proto"] in ("tcp", "udp") and len(fields) >= 19:
                        info["src_port"] = _safe_int_port(fields[17])
                        info["dest_port"] = _safe_int_port(fields[18])
                    if info["proto"] == "tcp" and len(fields) >= 21:
                        info["tcp_flags"] = fields[20].upper()

    # 2. Structured dict / nested Wazuh `data` fallbacks
    if isinstance(data, dict):
        nested = data.get("data") if isinstance(data.get("data"), dict) else {}
        if not info["src_ip"]:
            for k in ("srcip", "src_ip"):
                cand = nested.get(k) or data.get(k)
                if _is_valid_ip_str(cand):
                    info["src_ip"] = str(cand).strip()
                    break
        if not info["dest_ip"]:
            for k in ("dstip", "dst_ip", "dest_ip", "victim_ip"):
                cand = nested.get(k) or data.get(k)
                if _is_valid_ip_str(cand):
                    info["dest_ip"] = str(cand).strip()
                    break
        if info["src_port"] == 0:
            for k in ("srcport", "src_port"):
                p = _safe_int_port(nested.get(k) or data.get(k))
                if p:
                    info["src_port"] = p
                    break
        if info["dest_port"] == 0:
            for k in ("dstport", "dst_port", "dest_port"):
                p = _safe_int_port(nested.get(k) or data.get(k))
                if p:
                    info["dest_port"] = p
                    break
        if not info["proto"]:
            for k in ("proto", "protocol"):
                cand = str(nested.get(k) or data.get(k) or "").strip().lower()
                if cand:
                    info["proto"] = cand
                    break
        if not info["action"]:
            cand = str(nested.get("action") or data.get("action") or "").strip().lower()
            if cand:
                info["action"] = cand
        if not info["tcp_flags"]:
            cand = str(nested.get("tcp_flags") or data.get("tcp_flags") or "").strip().upper()
            if cand:
                info["tcp_flags"] = cand

    # 3. Suricata / generic syslog text fallbacks
    if log_str:
        m = _SURICATA_FLOW_RE.search(log_str)
        if m:
            if not info["proto"] and m.group("proto"):
                info["proto"] = m.group("proto").strip().lower()
            if not info["src_ip"] and _is_valid_ip_str(m.group("src")):
                info["src_ip"] = m.group("src")
            if not info["dest_ip"] and _is_valid_ip_str(m.group("dst")):
                info["dest_ip"] = m.group("dst")
            if info["src_port"] == 0:
                info["src_port"] = _safe_int_port(m.group("sport"))
            if info["dest_port"] == 0:
                info["dest_port"] = _safe_int_port(m.group("dport"))
        if info["src_port"] == 0:
            m_sp = _KV_SPORT_RE.search(log_str)
            if m_sp:
                info["src_port"] = _safe_int_port(m_sp.group(1))
        if info["dest_port"] == 0:
            m_dp = _KV_DPORT_RE.search(log_str)
            if m_dp:
                info["dest_port"] = _safe_int_port(m_dp.group(1))

    info["is_tcp_syn"] = _is_syn_only_flags(info["proto"], info["tcp_flags"])
    return info


def reset_feature_tracker() -> None:
    """Clear all in-memory sliding-window feature records (thread-safe)."""
    with _TRACKER_LOCK:
        _IP_WINDOW_TRACKER.clear()


def record_network_event(
    src_ip: str,
    dest_ip: str = "",
    src_port: int = 0,
    dest_port: int = 0,
    proto: str = "",
    tcp_flags: str = "",
    is_tcp_syn: Optional[bool] = None,
    rule_id: str = "",
    action: str = "",
    ts: Optional[float] = None,
) -> Optional[Dict[str, Any]]:
    """Record a single network event into the bounded sliding-window tracker."""
    clean_src = str(src_ip or "").strip()
    if not _is_valid_ip_str(clean_src):
        return None

    now = float(ts) if ts is not None else time.time()
    clean_dst = str(dest_ip or "").strip()
    if not _is_valid_ip_str(clean_dst):
        clean_dst = ""
    sp = _safe_int_port(src_port)
    dp = _safe_int_port(dest_port)
    clean_proto = str(proto or "").strip().lower()
    clean_flags = str(tcp_flags or "").strip().upper()
    syn_flag = bool(is_tcp_syn) if is_tcp_syn is not None else _is_syn_only_flags(clean_proto, clean_flags)

    record = {
        "ts": now,
        "src_ip": clean_src,
        "dest_ip": clean_dst,
        "src_port": sp,
        "dest_port": dp,
        "proto": clean_proto,
        "tcp_flags": clean_flags,
        "is_tcp_syn": syn_flag,
        "rule_id": str(rule_id or "").strip(),
        "action": str(action or "").strip().lower(),
    }

    max_ips = get_max_tracked_ips()
    max_records = get_max_records_per_ip()
    window_secs = get_feature_window_seconds()

    with _TRACKER_LOCK:
        dq = _IP_WINDOW_TRACKER.get(clean_src)
        if dq is None:
            dq = deque(maxlen=max_records)
            _IP_WINDOW_TRACKER[clean_src] = dq
        else:
            if dq.maxlen != max_records:
                dq = deque(dq, maxlen=max_records)
                _IP_WINDOW_TRACKER[clean_src] = dq
            _IP_WINDOW_TRACKER.move_to_end(clean_src)

        dq.append(record)

        # Evict only records strictly outside window relative to the latest recorded timestamp
        latest_ts = max(now, dq[-1]["ts"])
        cutoff = latest_ts - window_secs
        while dq and dq[0]["ts"] < cutoff:
            dq.popleft()

        while len(_IP_WINDOW_TRACKER) > max_ips:
            _IP_WINDOW_TRACKER.popitem(last=False)

    return record


def _read_live_window(src_ip: str, ref_ts: float, window_secs: float) -> List[Dict[str, Any]]:
    clean_src = str(src_ip or "").strip()
    if not _is_valid_ip_str(clean_src):
        return []
    cutoff = ref_ts - window_secs
    with _TRACKER_LOCK:
        dq = _IP_WINDOW_TRACKER.get(clean_src)
        if not dq:
            return []
        return [r for r in dq if cutoff <= float(r.get("ts", 0.0)) <= (ref_ts + 5.0)]


def compute_case_features(
    case_obj: Optional[Dict[str, Any]] = None,
    src_ip: Optional[str] = None,
    now_ts: Optional[float] = None,
) -> Dict[str, Any]:
    """Compute neutral, general statistical features merging live window, persisted features, and incident alerts."""
    ref_ts = float(now_ts) if now_ts is not None else time.time()
    window_secs = get_feature_window_seconds()
    max_stored_ports = get_max_stored_ports()
    sample_limit = get_sample_ports_limit()

    eff_src = str(src_ip or (case_obj.get("src_ip") if isinstance(case_obj, dict) else "") or "").strip()
    if not _is_valid_ip_str(eff_src):
        eff_src = ""

    domain = "UNKNOWN"
    if isinstance(case_obj, dict) and case_obj.get("domain"):
        domain = str(case_obj["domain"]).strip().upper()
    elif eff_src:
        domain = "NETWORK"

    ports_set: Set[int] = set()
    dest_ips_set: Set[str] = set()
    rules_set: Set[str] = set()
    file_paths_set: Set[str] = set()
    hashes_set: Set[str] = set()
    processes_set: Set[str] = set()
    all_timestamps: List[float] = []

    persisted_ports_count = 0
    persisted_dest_ips_count = 0
    persisted_alert_count = 0
    persisted_syn_count = 0
    persisted_file_paths_count = 0
    persisted_hashes_count = 0
    persisted_processes_count = 0
    case_alert_count = 0

    if isinstance(case_obj, dict):
        case_alert_count = int(case_obj.get("alert_count", 0) or 0)
        for rid in (case_obj.get("seen_rule_ids") or []):
            r_s = str(rid or "").strip()
            if r_s:
                rules_set.add(r_s)
        for fp in (case_obj.get("seen_file_paths") or []):
            fp_s = str(fp or "").strip().lower()
            if fp_s:
                file_paths_set.add(fp_s)
        for h in (case_obj.get("seen_hashes") or []):
            h_s = str(h or "").strip().lower()
            if h_s:
                hashes_set.add(h_s)
        for p in (case_obj.get("seen_processes") or []):
            p_s = str(p or "").strip().lower()
            if p_s:
                processes_set.add(p_s)

        for ts_key in ("created_at_ts", "last_alert_ts"):
            ts_val = case_obj.get(ts_key)
            if isinstance(ts_val, (int, float)) and float(ts_val) > 0:
                all_timestamps.append(float(ts_val))

        persisted = case_obj.get("features")
        if isinstance(persisted, dict):
            for p in (persisted.get("unique_dest_ports") or []):
                pi = _safe_int_port(p)
                if pi:
                    ports_set.add(pi)
            for dip in (persisted.get("unique_dest_ips") or []):
                if _is_valid_ip_str(dip):
                    dest_ips_set.add(str(dip).strip())
            for rid in (persisted.get("distinct_rules") or []):
                r_s = str(rid or "").strip()
                if r_s:
                    rules_set.add(r_s)
            persisted_ports_count = int(persisted.get("unique_dest_ports_count", 0) or 0)
            persisted_dest_ips_count = int(persisted.get("unique_dest_ips_count", 0) or 0)
            persisted_alert_count = int(persisted.get("alert_count", 0) or 0)
            persisted_syn_count = int(persisted.get("syn_count", 0) or 0)
            persisted_file_paths_count = int(persisted.get("unique_file_paths_count", 0) or 0)
            persisted_hashes_count = int(persisted.get("unique_hashes_count", 0) or 0)
            persisted_processes_count = int(persisted.get("unique_processes_count", 0) or 0)
            for ts_key in ("first_ts", "last_ts"):
                ts_val = persisted.get(ts_key)
                if isinstance(ts_val, (int, float)) and float(ts_val) > 0:
                    all_timestamps.append(float(ts_val))

    cutoff = ref_ts - window_secs
    hist_outside_count = 0
    hist_inside_count = 0
    hist_outside_syn = 0
    hist_inside_syn = 0

    incident_alerts = (case_obj.get("incident_alerts") or []) if isinstance(case_obj, dict) else []
    for inc_alert in incident_alerts:
        if not isinstance(inc_alert, dict):
            continue
        rid = str(inc_alert.get("rule_id") or "").strip()
        if rid:
            rules_set.add(rid)

        fp = str(inc_alert.get("file_path") or "").strip().lower()
        if fp:
            file_paths_set.add(fp)
        ph = str(inc_alert.get("primary_hash") or "").strip().lower()
        if ph:
            hashes_set.add(ph)
        pn = str(inc_alert.get("process_name") or "").strip().lower()
        if pn:
            processes_set.add(pn)

        a_ts_raw = inc_alert.get("captured_at_ts") or inc_alert.get("ts")
        a_ts = float(a_ts_raw) if isinstance(a_ts_raw, (int, float)) and float(a_ts_raw) > 0 else 0.0
        if a_ts > 0:
            all_timestamps.append(a_ts)

        pkt = extract_network_packet_info(inc_alert, str(inc_alert.get("full_log") or ""))
        if pkt["dest_port"] > 0:
            ports_set.add(pkt["dest_port"])
        chosen_dip = pkt["dest_ip"] or ""
        if not chosen_dip:
            for cand_key in ("dest_ip", "victim_ip"):
                cand_val = inc_alert.get(cand_key)
                if _is_valid_ip_str(cand_val):
                    chosen_dip = str(cand_val).strip()
                    break
        if chosen_dip:
            dest_ips_set.add(chosen_dip)

        is_in_win = (a_ts > 0 and cutoff <= a_ts <= (ref_ts + 5.0))
        if is_in_win:
            hist_inside_count += 1
            if pkt["is_tcp_syn"]:
                hist_inside_syn += 1
        else:
            hist_outside_count += 1
            if pkt["is_tcp_syn"]:
                hist_outside_syn += 1

    if isinstance(case_obj, dict) and not dest_ips_set:
        for vip in (case_obj.get("victim_ips") or []):
            if _is_valid_ip_str(vip):
                dest_ips_set.add(str(vip).strip())

    live_records = _read_live_window(eff_src, ref_ts, window_secs) if eff_src else []
    live_event_count = len(live_records)
    live_syn_count = 0
    for rec in live_records:
        if rec.get("dest_port", 0) > 0:
            ports_set.add(int(rec["dest_port"]))
        if _is_valid_ip_str(rec.get("dest_ip")):
            dest_ips_set.add(str(rec["dest_ip"]).strip())
        if rec.get("rule_id"):
            rules_set.add(str(rec["rule_id"]).strip())
        if rec.get("is_tcp_syn"):
            live_syn_count += 1
        rec_ts = float(rec.get("ts", 0.0) or 0.0)
        if rec_ts > 0:
            all_timestamps.append(rec_ts)

    # Combine counts across outside-window history and max(in-window history, live window) without double-counting
    combined_alert_count = hist_outside_count + max(hist_inside_count, live_event_count)
    alert_count = max(case_alert_count, persisted_alert_count, combined_alert_count)
    syn_count = max(persisted_syn_count, hist_outside_syn + max(hist_inside_syn, live_syn_count))

    net_denom = max(alert_count, live_event_count)
    syn_ratio = round(min(1.0, max(0.0, syn_count / net_denom)), 4) if net_denom > 0 else 0.0

    duration_seconds = 0.0
    first_ts = min(all_timestamps) if all_timestamps else 0.0
    last_ts = max(all_timestamps) if all_timestamps else 0.0
    if len(all_timestamps) >= 2:
        duration_seconds = round(max(0.0, last_ts - first_ts), 2)

    if net_denom <= 0:
        packets_per_second = 0.0
    else:
        effective_dur = (
            duration_seconds
            if (duration_seconds >= 1.0 or (net_denom > 1 and duration_seconds >= 0.25))
            else 1.0
        )
        packets_per_second = round(net_denom / effective_dur, 2)

    sorted_ports = sorted(ports_set)
    unique_dest_ports_count = max(len(sorted_ports), persisted_ports_count)
    unique_dest_ports = sorted_ports[:max_stored_ports]
    sample_dest_ports = sorted_ports[:sample_limit]

    sorted_dest_ips = sorted(dest_ips_set)
    unique_dest_ips_count = max(len(sorted_dest_ips), persisted_dest_ips_count)

    return {
        "domain": domain,
        "unique_dest_ports_count": unique_dest_ports_count,
        "unique_dest_ports": unique_dest_ports,
        "sample_dest_ports": sample_dest_ports,
        "unique_dest_ips_count": unique_dest_ips_count,
        "unique_dest_ips": sorted_dest_ips[:50],
        "alert_count": alert_count,
        "live_event_count": live_event_count,
        "packets_per_second": packets_per_second,
        "duration_seconds": duration_seconds,
        "syn_count": syn_count,
        "syn_ratio": syn_ratio,
        "distinct_rules": sorted(rules_set),
        "window_seconds": int(window_secs) if window_secs == int(window_secs) else window_secs,
        "unique_file_paths_count": max(len(file_paths_set), persisted_file_paths_count),
        "unique_hashes_count": max(len(hashes_set), persisted_hashes_count),
        "unique_processes_count": max(len(processes_set), persisted_processes_count),
        "first_ts": first_ts,
        "last_ts": last_ts,
    }


def format_features_for_prompt(features: Optional[Dict[str, Any]]) -> str:
    """Render strictly neutral factual statistics for LLM prompts without conclusions or MITRE IDs."""
    if not isinstance(features, dict) or not features:
        return ""

    domain = str(features.get("domain") or "UNKNOWN").upper()
    alert_count = int(features.get("alert_count", 0) or 0)
    live_count = int(features.get("live_event_count", 0) or 0)
    port_count = int(features.get("unique_dest_ports_count", 0) or 0)
    ip_count = int(features.get("unique_dest_ips_count", 0) or 0)
    dur = float(features.get("duration_seconds", 0.0) or 0.0)
    pps = float(features.get("packets_per_second", 0.0) or 0.0)
    syn_count = int(features.get("syn_count", 0) or 0)
    syn_pct = round(float(features.get("syn_ratio", 0.0) or 0.0) * 100.0, 1)
    win = features.get("window_seconds", 60)
    rules = features.get("distinct_rules") or []
    rules_str = ", ".join(str(r) for r in rules) if rules else "không rõ"

    if domain == "ENDPOINT":
        fp_cnt = int(features.get("unique_file_paths_count", 0) or 0)
        h_cnt = int(features.get("unique_hashes_count", 0) or 0)
        p_cnt = int(features.get("unique_processes_count", 0) or 0)
        if alert_count == 0 and fp_cnt == 0 and h_cnt == 0 and p_cnt == 0:
            return ""
        return (
            f"- Thống kê sự kiện Endpoint: tổng {alert_count} cảnh báo trong {dur:.1f}s, "
            f"liên quan {fp_cnt} đường dẫn tệp, {h_cnt} mã hash khác nhau, "
            f"{p_cnt} tiến trình khác nhau (Rule IDs: {rules_str})."
        )

    if alert_count == 0 and live_count == 0 and port_count == 0:
        return ""

    sample_ports = features.get("sample_dest_ports") or []
    ports_str = ", ".join(str(p) for p in sample_ports) if sample_ports else "không ghi nhận"
    return (
        f"- Thống kê lưu lượng mạng (cửa sổ {win}s / lịch sử Case): "
        f"IP nguồn đã gửi {alert_count} gói/cảnh báo (live window: {live_count}) "
        f"chạm {port_count} cổng đích khác nhau trên {ip_count} IP đích trong {dur:.1f}s "
        f"(TCP SYN: {syn_count}, tỉ lệ TCP SYN: {syn_pct:.1f}%, tốc độ: {pps:.2f} gói/s).\n"
        f"- Cổng mẫu: {ports_str} | Rule IDs ghi nhận: {rules_str}."
    )
