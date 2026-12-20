import os
import re
import json
import time
import threading
from datetime import datetime
from typing import Optional, Dict, List, Any, Tuple
from core.case_features import compute_case_features
from core.finding_engine import (
    derive_finding_key,
    ensure_case_findings,
    ingest_alert_into_findings,
    record_finding_analysis,
)
from core.models import is_empty_file_hash
from web.state import STATE, log_event, save_persistent_state, format_vn_time

CASE_IDLE_TIMEOUT_SECONDS = int(os.getenv("SOC_CASE_IDLE_TIMEOUT", "1800"))            # 30 phút cho Network
ENDPOINT_CASE_IDLE_TIMEOUT_SECONDS = int(os.getenv("SOC_ENDPOINT_CASE_IDLE_TIMEOUT", "600"))  # 10 phút cho Endpoint
CASE_MAX_DURATION_SECONDS = int(os.getenv("SOC_CASE_MAX_DURATION", "14400"))          # Trần 4 giờ cho mỗi case
CASE_ANALYZING_TIMEOUT_SECONDS = int(os.getenv("SOC_CASE_ANALYZING_TIMEOUT", "90"))   # Tự mở khóa nếu SLM treo > 90s
LINK_TIME_WINDOW_SECONDS = int(os.getenv("SOC_CASE_LINK_WINDOW", "1800"))             # Cửa sổ liên kết 30 phút Mạng -> Endpoint
MAX_INCIDENT_ALERTS_PER_CASE = 200
MAX_STORED_CASES = 100
MAX_STORED_INCIDENTS = 50
COMMON_SERVICE_PORTS = {80, 443, 3000, 3306, 3389, 5000, 5432, 6379, 8000, 8080, 8443, 9000}

VERDICT_RANK = {
    "FALSE POSITIVE": 1,
    "UNKNOWN": 2,
    "SUSPICIOUS": 3,
    "TRUE POSITIVE": 4,
}

SEVERITY_RANK = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

ALERT_TRIAGE_STATUSES = ("NEW", "INVESTIGATING", "CONFIRMED_TP", "FALSE_POSITIVE", "CLOSED")

DEFAULT_AGENT_IP_MAP: Dict[str, List[str]] = {
    "002": ["192.168.214.10"],
    "003": ["192.168.45.10", "192.168.45.17"],
}

DEFAULT_NAT_IP_MAP: Dict[str, List[str]] = {
    "192.168.63.134": ["192.168.214.10"],
}

_CASE_LOCK = threading.RLock()


def _format_ts(ts: float) -> str:
    return format_vn_time(ts)


def _safe_int_port(val: Any) -> int:
    try:
        p = int(str(val).strip())
        return p if 0 < p <= 65535 else 0
    except Exception:
        return 0


def extract_ports_from_alert(data: Optional[Dict[str, Any]] = None, full_log: str = "") -> Tuple[int, int]:
    """Trích xuất (src_port, dest_port) từ JSON alert hoặc từ chuỗi full_log Suricata/filterlog."""
    src_port = 0
    dest_port = 0
    if isinstance(data, dict):
        nested = data.get("data") if isinstance(data.get("data"), dict) else {}
        src_port = (
            _safe_int_port(nested.get("srcport"))
            or _safe_int_port(nested.get("src_port"))
            or _safe_int_port(data.get("srcport"))
            or _safe_int_port(data.get("src_port"))
        )
        dest_port = (
            _safe_int_port(nested.get("dstport"))
            or _safe_int_port(nested.get("dst_port"))
            or _safe_int_port(nested.get("dest_port"))
            or _safe_int_port(data.get("dstport"))
            or _safe_int_port(data.get("dst_port"))
            or _safe_int_port(data.get("dest_port"))
        )

    if (src_port == 0 or dest_port == 0) and full_log:
        m = re.search(
            r'\b\d{1,3}(?:\.\d{1,3}){3}:(\d{1,5})\s*->\s*\d{1,3}(?:\.\d{1,3}){3}:(\d{1,5})\b',
            full_log,
        )
        if m:
            src_port = src_port or _safe_int_port(m.group(1))
            dest_port = dest_port or _safe_int_port(m.group(2))
        elif "filterlog" in full_log:
            after_colon = full_log.split("filterlog", 1)[1]
            if ":" in after_colon:
                csv_part = after_colon.split(":", 1)[1].strip()
                fields = [f.strip() for f in csv_part.split(",")]
                if len(fields) >= 22 and fields[8] == "4" and fields[16].lower() in ("tcp", "udp"):
                    src_port = src_port or _safe_int_port(fields[20])
                    dest_port = dest_port or _safe_int_port(fields[21])
                elif len(fields) >= 19 and fields[8] == "6" and fields[12].lower() in ("tcp", "udp"):
                    src_port = src_port or _safe_int_port(fields[17])
                    dest_port = dest_port or _safe_int_port(fields[18])

    return src_port, dest_port


def is_server_response_flow(
    src_ip: str,
    dest_ip: str,
    src_port: int,
    dest_port: int,
    title: str = "",
    full_log: str = "",
) -> bool:
    """
    Nhận diện linh động gói tin phản hồi từ Server về Client (không hardcode subnet):
    Chỉ coi là gói trả lời khi có bất đối xứng cổng (src_port dịch vụ -> dest_port ephemeral >= 1024)
    VÀ thỏa ngữ cảnh signature phản hồi hoặc dest_ip đang mở Case tấn công vào src_ip.
    """
    clean_src = str(src_ip or "").strip()
    clean_dst = str(dest_ip or "").strip()
    if (
        clean_src.lower() in ["unknown", "none", "n/a", ""]
        or clean_dst.lower() in ["unknown", "none", "n/a", ""]
        or clean_src == clean_dst
    ):
        return False

    is_src_service = (0 < src_port < 1024) or (src_port in COMMON_SERVICE_PORTS)
    is_dst_ephemeral = (dest_port >= 1024) and (dest_port not in COMMON_SERVICE_PORTS)
    if not (is_src_service and is_dst_ephemeral):
        return False

    text = f"{title} {full_log}".lower()
    response_patterns = (
        "web_server 403",
        "web_server 401",
        "web_server 404",
        "web_server 500",
        "attack_response",
        "http response",
        "unable to match response",
    )
    if any(p in text for p in response_patterns):
        return True

    with _CASE_LOCK:
        for c in STATE.get("cases", []):
            if (
                isinstance(c, dict)
                and c.get("status") != "CLOSED"
                and c.get("domain") == "NETWORK"
                and c.get("src_ip") == clean_dst
                and clean_src in (c.get("victim_ips") or [])
            ):
                return True
    return False


def normalize_network_direction(
    src_ip: str,
    dest_ip: str,
    title: str = "",
    full_log: str = "",
    src_port: int = 0,
    dest_port: int = 0,
    data: Optional[Dict[str, Any]] = None,
) -> Tuple[str, str, int, int, bool]:
    """Chuẩn hóa chiều Attacker -> Victim nếu alert bắt trên gói phản hồi từ Server."""
    sp, dp = src_port, dest_port
    if sp == 0 or dp == 0:
        ext_sp, ext_dp = extract_ports_from_alert(data, full_log)
        sp = sp or ext_sp
        dp = dp or ext_dp

    if is_server_response_flow(src_ip, dest_ip, sp, dp, title=title, full_log=full_log):
        return str(dest_ip).strip(), str(src_ip).strip(), dp, sp, True
    return str(src_ip).strip(), str(dest_ip).strip(), sp, dp, False


def _extract_mitre_codes(mitre_items: Any) -> List[str]:
    """Chuẩn hóa danh sách kỹ thuật MITRE về mã ID chuẩn (ví dụ: T1046, T1059.001)."""
    if not mitre_items:
        return []
    if isinstance(mitre_items, str):
        items = [mitre_items]
    elif isinstance(mitre_items, list):
        items = mitre_items
    else:
        return []

    codes: List[str] = []
    for item in items:
        text = str(item or "").strip().upper()
        if not text:
            continue
        found = re.findall(r"T1\d{3}(?:\.\d{3})?", text)
        if found:
            for c in found:
                if c not in codes:
                    codes.append(c)
        elif text not in codes:
            codes.append(text)
    return codes


def get_nat_ip_map() -> Dict[str, List[str]]:
    """Đọc bảng ánh xạ IP NAT/DMZ từ DEFAULT_NAT_IP_MAP và biến môi trường SOC_NAT_IP_MAP."""
    nat_map: Dict[str, List[str]] = {k: list(v) for k, v in DEFAULT_NAT_IP_MAP.items()}
    raw_env = os.getenv("SOC_NAT_IP_MAP", "").strip()
    if not raw_env:
        return nat_map

    if raw_env.startswith("{"):
        try:
            parsed = json.loads(raw_env)
            if isinstance(parsed, dict):
                for ext_ip, int_ips in parsed.items():
                    ext_clean = str(ext_ip).strip()
                    if not ext_clean:
                        continue
                    vals = int_ips if isinstance(int_ips, list) else [int_ips]
                    nat_map[ext_clean] = [str(v).strip() for v in vals if str(v).strip()]
                return nat_map
        except Exception:
            pass

    for pair in raw_env.split(","):
        pair = pair.strip()
        if not pair:
            continue
        sep = "=" if "=" in pair else (":" if ":" in pair else None)
        if not sep:
            continue
        ext_ip, int_ip = [p.strip() for p in pair.split(sep, 1)]
        if ext_ip and int_ip:
            lst = nat_map.setdefault(ext_ip, [])
            if int_ip not in lst:
                lst.append(int_ip)
    return nat_map


def register_agent_ip(agent_id: str, ip: str, agent_name: str = "") -> None:
    """Cập nhật ánh xạ chuẩn hóa agent_id <-> IP vào STATE['agent_ip_registry']."""
    clean_id = str(agent_id or "").strip()
    if not clean_id or clean_id.lower() in ["000", "unknown", "none", "local"]:
        return

    registry = STATE.setdefault("agent_ip_registry", {})
    for def_id, def_ips in DEFAULT_AGENT_IP_MAP.items():
        if def_id not in registry:
            registry[def_id] = list(def_ips)

    ips_for_agent = registry.setdefault(clean_id, list(DEFAULT_AGENT_IP_MAP.get(clean_id, [])))
    clean_ip = str(ip or "").strip()
    if clean_ip and clean_ip.lower() not in ["unknown", "none", "n/a", ""]:
        if clean_ip not in ips_for_agent:
            ips_for_agent.append(clean_ip)


def resolve_agent_ips(agent_id: str) -> List[str]:
    """Trả về toàn bộ IP nội bộ đã biết ứng với agent_id."""
    clean_id = str(agent_id or "").strip()
    if not clean_id or clean_id.lower() in ["000", "unknown", "none", "local"]:
        return []

    resolved: List[str] = []
    for src in (
        STATE.get("agent_ip_registry", {}).get(clean_id, []),
        DEFAULT_AGENT_IP_MAP.get(clean_id, []),
    ):
        for ip in src:
            ip_s = str(ip or "").strip()
            if ip_s and ip_s not in resolved and ip_s.lower() not in ["unknown", "none"]:
                resolved.append(ip_s)

    ep_rec = STATE.get("endpoint_containment", {}).get(clean_id)
    if isinstance(ep_rec, dict):
        v_ip = str(ep_rec.get("victim_ip") or "").strip()
        if v_ip and v_ip not in resolved and v_ip.lower() not in ["unknown", "none"]:
            resolved.append(v_ip)

    return resolved


def is_ip_matching_agent(ip: str, agent_id: str, ep_case: Optional[Dict[str, Any]] = None) -> bool:
    """Kiểm tra một victim_ip (từ cảnh báo mạng/NAT/DMZ) có trùng với agent_id của Endpoint hay không."""
    clean_ip = str(ip or "").strip()
    if not clean_ip or clean_ip.lower() in ["unknown", "none", "n/a", ""]:
        return False

    known_ips = set(resolve_agent_ips(agent_id))
    if ep_case:
        for v in ep_case.get("victim_ips", []):
            if v and str(v).lower() not in ["unknown", "none"]:
                known_ips.add(str(v).strip())

    if clean_ip in known_ips:
        return True

    nat_map = get_nat_ip_map()
    if clean_ip in nat_map:
        if any(mapped in known_ips for mapped in nat_map[clean_ip]):
            return True

    for ext_ip, internal_list in nat_map.items():
        if clean_ip in internal_list and ext_ip in known_ips:
            return True

    return False


def _next_sequence_id(prefix: str, items: List[Dict[str, Any]]) -> str:
    max_num = 0
    for item in items:
        if not isinstance(item, dict):
            continue
        item_id = str(item.get("id") or "")
        if item_id.startswith(f"{prefix}-"):
            try:
                num = int(item_id.split("-", 1)[1])
                if num > max_num:
                    max_num = num
            except ValueError:
                pass
    return f"{prefix}-{max_num + 1:04d}"


def compute_worst_verdict(verdicts: List[str]) -> str:
    """Tính verdict tổng của Case theo nguyên tắc 'xấu nhất' (TP > SUSPICIOUS > UNKNOWN > FP)."""
    if not verdicts:
        return "UNKNOWN"
    best = "FALSE POSITIVE"
    best_rank = 0
    for v in verdicts:
        norm = str(v or "UNKNOWN").strip().upper()
        rank = VERDICT_RANK.get(norm, 2)
        if rank > best_rank:
            best_rank = rank
            best = norm if norm in VERDICT_RANK else "UNKNOWN"
    return best


def _recompute_case_stats() -> None:
    cases = STATE.get("cases", [])
    STATE["stats"]["total_cases"] = len(cases)
    STATE["stats"]["active_cases"] = sum(
        1 for c in cases if isinstance(c, dict) and c.get("status") != "CLOSED"
    )


def evaluate_and_escalate_severity(
    case: Dict[str, Any],
    extra_reason: Optional[str] = None,
    allow_downgrade: bool = False,
) -> str:
    """Tự động tính và nâng mức độ nghiêm trọng của Case kèm ghi nhận lý do."""
    current = str(case.get("severity", "LOW")).upper()
    current_rank = SEVERITY_RANK.get(current, 1)

    target = current
    reasons = case.setdefault("escalation_reasons", [])

    verdict = str(case.get("verdict", "UNKNOWN")).upper()
    max_level = int(case.get("max_level", 0) or 0)
    mitre_count = len(case.get("seen_mitre_ids", []))
    alert_count = int(case.get("alert_count", 0) or 0)
    has_related = bool(case.get("related_case_ids"))

    candidate = "LOW"
    auto_reason = None

    if has_related:
        candidate = "CRITICAL"
        auto_reason = f"Liên kết chuỗi tấn công liên miền với Case {', '.join(case.get('related_case_ids', []))}"
    elif verdict == "TRUE POSITIVE" and (mitre_count >= 2 or max_level >= 12 or alert_count >= 10):
        candidate = "CRITICAL"
        auto_reason = f"Xác nhận TRUE POSITIVE với mức cảnh báo cao (alerts={alert_count}, MITRE={mitre_count}, level={max_level})"
    elif verdict == "TRUE POSITIVE" or max_level >= 10:
        candidate = "HIGH"
        auto_reason = f"Xác nhận mối đe dọa mức HIGH (verdict={verdict}, level={max_level})"
    elif verdict == "SUSPICIOUS" or max_level >= 7 or alert_count >= 5:
        candidate = "MEDIUM"
        auto_reason = f"Hoạt động đáng ngờ gia tăng (alerts={alert_count}, level={max_level})"

    if SEVERITY_RANK.get(candidate, 1) > current_rank:
        target = candidate
        case["severity"] = target
        reason_msg = extra_reason or auto_reason
        if reason_msg and reason_msg not in reasons:
            reasons.append(f"[{_format_ts(time.time())}] {current} -> {target}: {reason_msg}")
    elif allow_downgrade and SEVERITY_RANK.get(candidate, 1) < current_rank:
        target = candidate
        case["severity"] = target
        downgrade_msg = f"[{_format_ts(time.time())}] {current} -> {target}: Cập nhật lại mức độ sau Replay AI (verdict={verdict}, level={max_level})"
        if downgrade_msg not in reasons:
            reasons.append(downgrade_msg)
    elif extra_reason and extra_reason not in reasons:
        reasons.append(f"[{_format_ts(time.time())}] Giữ mức {current}: {extra_reason}")

    return case["severity"]


def close_expired_cases(now_ts: Optional[float] = None) -> int:
    """Đóng các Case vượt quá Idle timeout (10p Endpoint / 30p Network) hoặc Trần thời lượng (4 giờ)."""
    ts = now_ts if now_ts is not None else time.time()
    closed_count = 0
    with _CASE_LOCK:
        for c in STATE.get("cases", []):
            if not isinstance(c, dict) or c.get("status") == "CLOSED":
                continue
            last_ts = float(c.get("last_alert_ts", ts) or ts)
            created_ts = float(c.get("created_at_ts", ts) or ts)
            idle_limit = (
                ENDPOINT_CASE_IDLE_TIMEOUT_SECONDS
                if str(c.get("domain", "")).upper() == "ENDPOINT"
                else CASE_IDLE_TIMEOUT_SECONDS
            )

            if (ts - last_ts) >= idle_limit:
                c["status"] = "CLOSED"
                c["is_analyzing"] = False
                c["closed_at"] = _format_ts(ts)
                c["closed_at_ts"] = min(ts, last_ts + float(idle_limit))
                c["close_reason"] = f"Idle timeout ({max(1, int(idle_limit // 60))} phút không có cảnh báo mới)"
                closed_count += 1
            elif (ts - created_ts) >= CASE_MAX_DURATION_SECONDS:
                c["status"] = "CLOSED"
                c["is_analyzing"] = False
                c["closed_at"] = _format_ts(ts)
                c["closed_at_ts"] = min(ts, created_ts + float(CASE_MAX_DURATION_SECONDS))
                c["close_reason"] = "Đạt trần thời lượng tối đa (4 giờ)"
                closed_count += 1
        if closed_count > 0:
            _recompute_case_stats()
    return closed_count


def _determine_domain_and_key(alert_summary: Dict[str, Any]) -> Tuple[str, str, str, str, str]:
    src_ip = str(alert_summary.get("src_ip") or "unknown").strip()
    agent_id = str(alert_summary.get("agent_id") or "000").strip()
    agent_ip = str(alert_summary.get("agent_ip") or "unknown").strip()
    victim_ip = str(alert_summary.get("victim_ip") or "unknown").strip()
    file_path = alert_summary.get("file_path")
    source_str = str(alert_summary.get("source") or "").lower()
    rule_id = str(alert_summary.get("rule_id") or "")

    is_fim = (
        "syscheck" in source_str
        or bool(file_path)
        or rule_id in ["550", "553", "554", "750"]
    )
    has_valid_src = src_ip.lower() not in ["unknown", "none", "n/a", ""]

    if is_fim or not has_valid_src:
        domain = "ENDPOINT"
        if agent_id and agent_id.lower() not in ["000", "unknown", "none", ""]:
            corr_key = f"EP:{agent_id}"
        else:
            host_key = victim_ip if victim_ip.lower() not in ["unknown", "none", ""] else agent_ip
            corr_key = f"EP_IP:{host_key}"
    else:
        domain = "NETWORK"
        corr_key = f"NET:{src_ip}"

    return domain, corr_key, src_ip, agent_id, victim_ip


def _format_alert_id(case_id: str, seq: int) -> str:
    """Định dạng mã alert đơn gắn theo case: CASE-0001 + 1 -> ALT-0001-001."""
    clean_id = str(case_id or "").strip()
    suffix = clean_id.split("-", 1)[1] if "-" in clean_id else (clean_id or "0000")
    return f"ALT-{suffix}-{int(seq):03d}"


def _parse_alert_seq(alert_id: Any) -> int:
    text = str(alert_id or "").strip()
    m = re.match(r"^ALT-[^-]+-(\d+)$", text, re.IGNORECASE)
    if m:
        try:
            return int(m.group(1))
        except ValueError:
            return 0
    return 0


def _normalize_alert_tags(tags: Any) -> List[str]:
    if tags is None:
        return []
    raw_items = tags.split(",") if isinstance(tags, str) else (list(tags) if isinstance(tags, (list, tuple, set)) else [str(tags)])
    cleaned: List[str] = []
    seen = set()
    for item in raw_items:
        tag = str(item or "").strip()[:40]
        if not tag:
            continue
        key = tag.lower()
        if key not in seen:
            seen.add(key)
            cleaned.append(tag)
        if len(cleaned) >= 20:
            break
    return cleaned


def _iter_case_alert_lists(case: Dict[str, Any]):
    """Lặp qua các danh sách alert của Case (projection + từng Finding)."""
    inc_alerts = case.get("incident_alerts")
    if isinstance(inc_alerts, list):
        yield inc_alerts
    for f in (case.get("findings") or []):
        if isinstance(f, dict) and isinstance(f.get("alerts"), list):
            yield f["alerts"]


def _ensure_case_alert_ids_locked(case: Dict[str, Any]) -> None:
    """Đảm bảo mọi alert trong case đều có alert_id ổn định và trường triage mặc định."""
    if not isinstance(case, dict):
        return
    case.setdefault("analyst_note", "")
    case_id = str(case.get("id") or "CASE-0000")
    alerts = case.get("incident_alerts")
    if not isinstance(alerts, list):
        case["incident_alerts"] = []
        case.setdefault("next_alert_seq", 0)

    max_seq = int(case.get("next_alert_seq", 0) or 0)
    for alert_list in _iter_case_alert_lists(case):
        for a in alert_list:
            if isinstance(a, dict):
                seq = _parse_alert_seq(a.get("alert_id"))
                if seq > max_seq:
                    max_seq = seq

    seen_objs = set()
    for alert_list in _iter_case_alert_lists(case):
        for a in alert_list:
            if not isinstance(a, dict) or id(a) in seen_objs:
                continue
            seen_objs.add(id(a))
            if not str(a.get("alert_id") or "").strip():
                max_seq += 1
                a["alert_id"] = _format_alert_id(case_id, max_seq)
            a.setdefault("note", "")
            if not isinstance(a.get("tags"), list):
                a["tags"] = _normalize_alert_tags(a.get("tags"))
            triage = str(a.get("triage_status") or "NEW").strip().upper()
            a["triage_status"] = triage if triage in ALERT_TRIAGE_STATUSES else "NEW"
            a.setdefault("updated_at", None)

    case["next_alert_seq"] = max_seq


def ensure_all_case_alert_ids() -> None:
    """Backfill idempotent alert_id, metadata mặc định và Findings cho toàn bộ Case."""
    with _CASE_LOCK:
        for c in STATE.get("cases", []):
            if isinstance(c, dict):
                _ensure_case_alert_ids_locked(c)
                ensure_case_findings(c, live_features_fn=compute_case_features, format_ts_fn=_format_ts)


def _build_audit_alert_record(alert_summary: Dict[str, Any], ts: float, alert_id: Optional[str] = None) -> Dict[str, Any]:
    """Chuẩn hóa bản ghi alert gốc lưu vào incident_alerts để kiểm toán và replay."""
    record = dict(alert_summary)
    if alert_id and not str(record.get("alert_id") or "").strip():
        record["alert_id"] = alert_id
    record.setdefault("note", "")
    record["tags"] = _normalize_alert_tags(record.get("tags"))
    triage = str(record.get("triage_status") or "NEW").strip().upper()
    record["triage_status"] = triage if triage in ALERT_TRIAGE_STATUSES else "NEW"
    record.setdefault("updated_at", None)
    record.setdefault("captured_at", _format_ts(ts))
    record["captured_at_ts"] = ts
    return record


def _extract_alert_signature(title: str, rule_id: str) -> str:
    """Trích xuất chữ ký IDS/Suricata chuẩn hóa để phát hiện kỹ thuật mới trên cùng rule_id."""
    raw = str(title or "").strip()
    rid = str(rule_id or "").strip()
    low = raw.lower()
    if rid == "100200" or low.startswith("suricata nids:"):
        sig = re.sub(r"\s*\(\d{1,3}(?:\.\d{1,3}){3}\s*->\s*[^)]+\)\s*$", "", raw).strip()
        sig = re.sub(r"\s*#\d+\s*$", "", sig).strip()
        return sig.lower()[:220]
    return ""


def _is_malicious_redrop_event(
    active_case: Dict[str, Any],
    domain: str,
    agent_id: str,
    file_path_norm: str,
    primary_hash: str,
    rule_id: str,
    alert_summary: Dict[str, Any],
    is_new_case: bool,
    is_empty_hash: bool,
) -> bool:
    """Phát hiện tệp độc hại đã bị cách ly hoặc xác nhận TRUE POSITIVE tái xuất hiện trên cùng máy."""
    if is_new_case or is_empty_hash or domain != "ENDPOINT":
        return False
    ev_type = str(alert_summary.get("event_type") or "").strip().lower()
    if ev_type != "added" and rule_id != "554":
        return False

    clean_agent = str(agent_id or "").strip()
    norm_fp = _normalize_match_path(file_path_norm)
    norm_hash = str(primary_hash or "").strip().lower()

    ep_rec = (STATE.get("endpoint_containment") or {}).get(clean_agent) or {}
    q_files = [_normalize_match_path(p) for p in (ep_rec.get("quarantined_files") or [])]
    was_quarantined_path = bool(norm_fp and norm_fp in q_files)

    seen_hashes = {str(h or "").strip().lower() for h in (active_case.get("seen_hashes") or []) if h}
    hash_known = bool(norm_hash and norm_hash in seen_hashes)

    def _matches_item(item: Dict[str, Any]) -> bool:
        if norm_fp and _normalize_match_path(item.get("file_path")) == norm_fp:
            return True
        if norm_hash and str(item.get("primary_hash") or "").strip().lower() == norm_hash:
            return True
        return False

    findings = [f for f in (active_case.get("findings") or []) if isinstance(f, dict)]
    if findings:
        finding_confirmed_tp = any(
            str(f.get("verdict", "")).upper() == "TRUE POSITIVE"
            and (
                _matches_item(f)
                or any(isinstance(a, dict) and _matches_item(a) for a in (f.get("alerts") or []))
            )
            for f in findings
        )
    else:
        finding_confirmed_tp = str(active_case.get("verdict", "")).upper() == "TRUE POSITIVE"

    hist_tp = any(
        isinstance(h, dict)
        and str(h.get("verdict", "")).upper() == "TRUE POSITIVE"
        and _matches_item(h)
        for h in (active_case.get("analysis_history") or [])
    )
    was_confirmed_malicious = hash_known and (finding_confirmed_tp or hist_tp)
    return was_quarantined_path or was_confirmed_malicious


def ingest_alert_into_case(alert_summary: Dict[str, Any], now_ts: Optional[float] = None) -> Dict[str, Any]:
    """
    Gom cảnh báo mới vào Case phù hợp theo miền (NETWORK theo src_ip, ENDPOINT theo agent_id)
    và quyết định có cần gọi SLM hay chỉ gộp timeline & tăng bộ đếm.
    """
    ts = now_ts if now_ts is not None else time.time()

    with _CASE_LOCK:
        close_expired_cases(ts)
        cases = STATE.setdefault("cases", [])

        normalized_alert = dict(alert_summary)
        domain, corr_key, src_ip, agent_id, victim_ip = _determine_domain_and_key(normalized_alert)
        if domain == "NETWORK":
            raw_dest = str(normalized_alert.get("dest_ip") or normalized_alert.get("victim_ip") or "unknown").strip()
            norm_src, norm_dst, _, _, swapped = normalize_network_direction(
                src_ip,
                raw_dest,
                title=str(normalized_alert.get("title") or ""),
                full_log=str(normalized_alert.get("full_log") or ""),
                src_port=_safe_int_port(normalized_alert.get("src_port")),
                dest_port=_safe_int_port(normalized_alert.get("dest_port")),
                data=normalized_alert,
            )
            if swapped:
                src_ip = norm_src
                victim_ip = norm_dst
                corr_key = f"NET:{norm_src}"
                normalized_alert["src_ip"] = norm_src
                normalized_alert["dest_ip"] = norm_dst
                normalized_alert["victim_ip"] = norm_dst

        agent_name = str(normalized_alert.get("agent") or "unknown").strip()
        agent_ip = str(normalized_alert.get("agent_ip") or "unknown").strip()

        # Đăng ký ánh xạ agent_id <-> IP vào registry toàn cục
        ep_ip_to_register = agent_ip if agent_ip.lower() not in ["unknown", "none", ""] else victim_ip
        if agent_id not in ["000", "unknown", "none", ""]:
            register_agent_ip(agent_id, ep_ip_to_register, agent_name)
        from core.asset_manager import ensure_default_assets
        ensure_default_assets()

        rule_id = str(alert_summary.get("rule_id") or "").strip()
        level = int(alert_summary.get("level", 0) or 0)
        primary_hash = str(alert_summary.get("primary_hash") or "").strip().lower()
        file_path_raw = str(alert_summary.get("file_path") or "").strip()
        file_path_norm = file_path_raw.lower()
        proc_raw = str(alert_summary.get("process_name") or "").strip()
        proc_norm = proc_raw.lower()
        encoded_payload = str(alert_summary.get("encoded_payload") or "").strip()
        sig_norm = _extract_alert_signature(str(alert_summary.get("title") or ""), rule_id)
        mitre_codes = _extract_mitre_codes(alert_summary.get("mitre") or alert_summary.get("mitre_ids"))

        # Tìm case OPEN đang hoạt động hoặc case FP đã đóng gần nhất cùng khóa
        active_case = None
        last_fp_case = None
        for c in cases:
            if not isinstance(c, dict) or c.get("correlation_key") != corr_key:
                continue
            if c.get("status") != "CLOSED":
                active_case = c
                break
            if str(c.get("verdict", "")).upper() == "FALSE POSITIVE" and last_fp_case is None:
                last_fp_case = c

        is_new_case = False
        reopen_note = None
        previous_fp_id = None

        is_empty_hash = is_empty_file_hash(primary_hash)
        is_nonempty_hash = bool(primary_hash and not is_empty_hash)

        if active_case is None and last_fp_case is not None:
            previous_fp_id = last_fp_case["id"]
            reopen_note = f"Tạo Case mới (Case trước {previous_fp_id} đã đóng với verdict FALSE POSITIVE)"

        if active_case is None:
            is_new_case = True
            case_id = _next_sequence_id("CASE", cases)
            initial_victims = []
            for vip in [victim_ip, alert_summary.get("dest_ip"), agent_ip]:
                vip_s = str(vip or "").strip()
                if vip_s and vip_s.lower() not in ["unknown", "none", "n/a", ""] and vip_s not in initial_victims:
                    initial_victims.append(vip_s)

            # Bổ sung danh sách IP đã biết của agent nếu là Endpoint case
            if domain == "ENDPOINT" and agent_id not in ["000", "unknown", "none", ""]:
                for known_ip in resolve_agent_ips(agent_id):
                    if known_ip not in initial_victims:
                        initial_victims.append(known_ip)

            case_title = (
                f"[{domain}] Hoạt động tấn công từ {src_ip}"
                if domain == "NETWORK"
                else f"[{domain}] Sự cố trên Agent {agent_id} ({agent_name or victim_ip})"
            )

            active_case = {
                "id": case_id,
                "domain": domain,
                "correlation_key": corr_key,
                "src_ip": src_ip if domain == "NETWORK" else "unknown",
                "agent_id": agent_id,
                "agent_name": agent_name,
                "victim_ips": initial_victims,
                "title": case_title,
                "status": "OPEN",
                "verdict": "UNKNOWN",
                "verdict_history": [],
                "severity": "HIGH" if level >= 10 else ("MEDIUM" if level >= 7 else "LOW"),
                "escalation_reasons": [f"[{_format_ts(ts)}] {reopen_note}"] if reopen_note else [],
                "alert_count": 0,
                "slm_calls": 0,
                "is_analyzing": False,
                "max_level": level,
                "seen_rule_ids": [],
                "seen_mitre_ids": [],
                "seen_hashes": [],
                "seen_file_paths": [],
                "seen_processes": [],
                "seen_payloads": [],
                "seen_signatures": [],
                "mitre_tags": [],
                "features": {},
                "last_slm_features": {},
                "feature_reanalysis_count": 0,
                "ti_summary": None,
                "ti_entries": [],
                "actions_taken": [],
                "summary": "",
                "summary_verdict_rank": 0,
                "analysis_history": [],
                "analyst_note": "",
                "next_alert_seq": 0,
                "related_case_ids": [],
                "parent_incident_id": None,
                "reopened_from_case_id": previous_fp_id,
                "incident_alerts": [],
                "findings": [],
                "next_finding_seq": 0,
                "pending_finding_queue": [],
                "created_at": _format_ts(ts),
                "updated_at": _format_ts(ts),
                "created_at_ts": ts,
                "last_alert_ts": ts,
                "closed_at": None,
                "close_reason": None,
            }
            cases.insert(0, active_case)
            if len(cases) > MAX_STORED_CASES:
                del cases[MAX_STORED_CASES:]

            log_event("CASE", f"🗂️ Khởi tạo {case_id} ({domain}) cho khóa '{corr_key}' — Alert đầu tiên: {alert_summary.get('title')}")
        else:
            _ensure_case_alert_ids_locked(active_case)
            ensure_case_findings(active_case, live_features_fn=compute_case_features, format_ts_fn=_format_ts)

        seen_rules = active_case.setdefault("seen_rule_ids", [])
        seen_mitres = active_case.setdefault("seen_mitre_ids", [])
        seen_hashes = active_case.setdefault("seen_hashes", [])
        seen_file_paths = active_case.setdefault("seen_file_paths", [])
        seen_processes = active_case.setdefault("seen_processes", [])
        seen_payloads = active_case.setdefault("seen_payloads", [])
        seen_signatures = active_case.setdefault("seen_signatures", [])

        has_new_signature = bool(
            domain == "NETWORK"
            and sig_norm
            and sig_norm not in seen_signatures
        )
        is_malicious_redrop = _is_malicious_redrop_event(
            active_case=active_case,
            domain=domain,
            agent_id=agent_id,
            file_path_norm=file_path_norm,
            primary_hash=primary_hash,
            rule_id=rule_id,
            alert_summary=alert_summary,
            is_new_case=is_new_case,
            is_empty_hash=is_empty_hash,
        )

        for vip in [victim_ip, alert_summary.get("dest_ip"), agent_ip]:
            vip_s = str(vip or "").strip()
            if vip_s and vip_s.lower() not in ["unknown", "none", "n/a", ""] and vip_s not in active_case["victim_ips"]:
                active_case["victim_ips"].append(vip_s)

        if rule_id and rule_id not in seen_rules:
            seen_rules.append(rule_id)
        for m in mitre_codes:
            if m not in seen_mitres:
                seen_mitres.append(m)
        if is_nonempty_hash and primary_hash not in seen_hashes:
            seen_hashes.append(primary_hash)
        if file_path_norm and not is_empty_hash and file_path_norm not in seen_file_paths:
            seen_file_paths.append(file_path_norm)
        if proc_norm and proc_norm not in seen_processes:
            seen_processes.append(proc_norm)
        if encoded_payload and encoded_payload not in seen_payloads:
            seen_payloads.append(encoded_payload)
        if sig_norm and sig_norm not in seen_signatures:
            seen_signatures.append(sig_norm)
            if len(seen_signatures) > 30:
                del seen_signatures[:-30]

        inc_alerts = active_case.setdefault("incident_alerts", [])
        next_seq = max(int(active_case.get("next_alert_seq", 0) or 0), len(inc_alerts)) + 1
        active_case["next_alert_seq"] = next_seq
        new_alert_id = _format_alert_id(active_case["id"], next_seq)
        audit_rec = _build_audit_alert_record(normalized_alert, ts, alert_id=new_alert_id)
        if is_malicious_redrop:
            audit_rec["is_malicious_redrop"] = True
            active_case["redrop_count"] = int(active_case.get("redrop_count", 0) or 0) + 1

        # Tự mở khóa nếu luồng SLM trước đó bị treo quá ngưỡng thời gian
        if active_case.get("is_analyzing"):
            analyzing_since = float(active_case.get("analyzing_since_ts", 0) or 0)
            if analyzing_since <= 0 or (ts - analyzing_since) >= CASE_ANALYZING_TIMEOUT_SECONDS:
                active_case["is_analyzing"] = False
                active_case.pop("analyzing_since_ts", None)

        finding_res = ingest_alert_into_findings(
            active_case,
            audit_rec,
            ts,
            is_new_case=is_new_case,
            is_malicious_redrop=is_malicious_redrop,
            live_features_fn=compute_case_features,
            format_ts_fn=_format_ts,
        )
        active_case["features"] = compute_case_features(
            active_case,
            src_ip=src_ip if domain == "NETWORK" else None,
            now_ts=ts,
        )

        fnd = finding_res["finding"]
        should_call_slm = bool(finding_res["should_call_slm"])
        slm_reason = str(finding_res["reason"])

        if has_new_signature:
            sig_disp = re.sub(r"^suricata nids:\s*", "", sig_norm, flags=re.IGNORECASE)[:70]
            if finding_res.get("queued"):
                queue = active_case.get("pending_finding_queue") or []
                for q_item in queue:
                    if isinstance(q_item, dict) and q_item.get("finding_id") == fnd["id"]:
                        cur_reason = str(q_item.get("reason") or "")
                        if "Chữ ký IDS mới" not in cur_reason:
                            q_item["reason"] = f"Chữ ký IDS mới ({sig_disp}) — {cur_reason}".rstrip(" —")
                if queue:
                    active_case["pending_slm_reason"] = queue[0].get("reason") or active_case.get("pending_slm_reason")
            elif should_call_slm and "Chữ ký IDS mới" not in slm_reason:
                slm_reason = f"Chữ ký IDS mới ({sig_disp}) — {slm_reason}"

        if should_call_slm and not active_case.get("pending_finding_queue"):
            active_case.pop("pending_slm_reason", None)

        findings_list = [f for f in (active_case.get("findings") or []) if isinstance(f, dict)]
        if any(f.get("pending_mitre_refresh") for f in findings_list):
            active_case["pending_mitre_refresh"] = True
        reanalysis_vals = [int(f.get("feature_reanalysis_count", 0) or 0) for f in findings_list]
        if reanalysis_vals:
            active_case["feature_reanalysis_count"] = max(
                int(active_case.get("feature_reanalysis_count", 0) or 0),
                max(reanalysis_vals),
            )

        evaluate_and_escalate_severity(active_case)
        _recompute_case_stats()

        return {
            "case": active_case,
            "alert_id": new_alert_id,
            "finding_id": finding_res["finding_id"],
            "finding_key": finding_res["finding_key"],
            "is_new_finding": finding_res["is_new_finding"],
            "finding": fnd,
            "is_new_case": is_new_case,
            "is_malicious_redrop": is_malicious_redrop,
            "should_call_slm": should_call_slm,
            "reason": slm_reason,
        }


def _is_attack_network_case(net_case: Dict[str, Any]) -> bool:
    mitre_text = " ".join(net_case.get("seen_mitre_ids", []) + net_case.get("mitre_tags", [])).upper()
    if any(code in mitre_text for code in ["T1046", "T1190", "T1110", "T1210", "T1595", "T1059"]):
        return True
    if str(net_case.get("verdict", "")).upper() in ["TRUE POSITIVE", "SUSPICIOUS"]:
        return True
    if int(net_case.get("max_level", 0) or 0) >= 6:
        return True

    text_blob = (
        str(net_case.get("title", "")) + " " +
        " ".join(str(a.get("title", "")) for a in net_case.get("incident_alerts", [])[:5])
    ).lower()
    return any(k in text_blob for k in ["scan", "nmap", "exploit", "rce", "brute", "attack", "sqli", "web"])


def _is_suspicious_endpoint_case(ep_case: Dict[str, Any]) -> bool:
    if ep_case.get("seen_hashes"):
        return True
    mitre_text = " ".join(ep_case.get("seen_mitre_ids", []) + ep_case.get("mitre_tags", [])).upper()
    if any(code in mitre_text for code in ["T1059", "T1021", "T1570", "T1053", "T1505", "T1105"]):
        return True

    for a in ep_case.get("incident_alerts", []):
        if a.get("file_path") or a.get("process_name") or a.get("process_id"):
            return True
        if a.get("event_type") in ["added", "modified"]:
            return True
        src_title = (str(a.get("source", "")) + " " + str(a.get("title", ""))).lower()
        if any(k in src_title for k in ["syscheck", "sysmon", "auditd", "powershell", "shell", "eicar", "malware"]):
            return True
    return False


def correlate_cross_domain_cases(now_ts: Optional[float] = None) -> List[Dict[str, Any]]:
    """
    Liên kết Case Mạng và Case Endpoint thành Related Cases & Incident Cha khi thỏa cả 3 điều kiện:
    1. victim_ip của Case Mạng trùng với IP của agent trong Case Endpoint (có kiểm tra NAT/DMZ).
    2. Case Endpoint bắt đầu sau (hoặc cùng thời điểm) Case Mạng trong vòng 30 phút.
    3. Chuỗi hành vi Kill-Chain hợp lý (Mạng rà quét/khai thác -> Endpoint rơi file/thực thi tiến trình).
    """
    ts = now_ts if now_ts is not None else time.time()
    linked_incidents: List[Dict[str, Any]] = []

    with _CASE_LOCK:
        cases = STATE.get("cases", [])
        parent_incidents = STATE.setdefault("parent_incidents", [])

        net_cases = [c for c in cases if isinstance(c, dict) and c.get("domain") == "NETWORK"]
        ep_cases = [c for c in cases if isinstance(c, dict) and c.get("domain") == "ENDPOINT"]

        for net_c in net_cases:
            if not _is_attack_network_case(net_c):
                continue
            net_victims = [str(v).strip() for v in net_c.get("victim_ips", []) if v and str(v).lower() not in ["unknown", "none"]]
            if not net_victims:
                continue

            for ep_c in ep_cases:
                if not _is_suspicious_endpoint_case(ep_c):
                    continue

                ep_agent = str(ep_c.get("agent_id") or "").strip()
                net_start = float(net_c.get("created_at_ts", 0) or 0)
                ep_start = float(ep_c.get("created_at_ts", 0) or 0)

                # Điều kiện 2: Case Endpoint bắt đầu sau Case Mạng và trong vòng 30 phút
                delta = ep_start - net_start
                if delta < 0 or delta > LINK_TIME_WINDOW_SECONDS:
                    continue

                # Điều kiện 1: Kiểm tra khớp IP nạn nhân với Agent Endpoint (bao gồm NAT/DMZ)
                matched_ip = None
                for nv in net_victims:
                    if is_ip_matching_agent(nv, ep_agent, ep_c) or nv in ep_c.get("victim_ips", []):
                        matched_ip = nv
                        break
                if not matched_ip:
                    continue

                # Ghi nhận quan hệ Related Cases giữa hai Case con
                if ep_c["id"] not in net_c.setdefault("related_case_ids", []):
                    net_c["related_case_ids"].append(ep_c["id"])
                if net_c["id"] not in ep_c.setdefault("related_case_ids", []):
                    ep_c["related_case_ids"].append(net_c["id"])

                # Tự nâng Severity lên CRITICAL cho cả 2 Case con kèm lý do
                evaluate_and_escalate_severity(
                    net_c,
                    extra_reason=f"Liên kết Kill-Chain với Case Endpoint {ep_c['id']} trên nạn nhân {matched_ip}"
                )
                evaluate_and_escalate_severity(
                    ep_c,
                    extra_reason=f"Liên kết Kill-Chain sau Case Mạng {net_c['id']} (Attacker {net_c.get('src_ip')} -> {matched_ip})"
                )

                # Tìm hoặc tạo Incident Cha (INC-xxxx)
                existing_inc = None
                for inc in parent_incidents:
                    if net_c["id"] in inc.get("child_case_ids", []) or ep_c["id"] in inc.get("child_case_ids", []):
                        existing_inc = inc
                        break

                if existing_inc is None:
                    inc_id = _next_sequence_id("INC", parent_incidents)
                    existing_inc = {
                        "id": inc_id,
                        "title": f"Chuỗi tấn công đa miền: {net_c.get('src_ip')} ➔ {matched_ip} (Agent {ep_agent})",
                        "severity": "CRITICAL",
                        "status": "OPEN",
                        "attacker_ips": [net_c.get("src_ip")] if net_c.get("src_ip") != "unknown" else [],
                        "victim_ips": [matched_ip],
                        "child_case_ids": [net_c["id"], ep_c["id"]],
                        "kill_chain_summary": f"Network Attack ({net_c['id']}) ➔ Endpoint Impact ({ep_c['id']})",
                        "combined_timeline": [],
                        "escalation_reasons": [
                            f"Tự động hợp nhất từ {net_c['id']} (NETWORK) và {ep_c['id']} (ENDPOINT) trong cửa sổ {int(delta)}s trên host {matched_ip}"
                        ],
                        "created_at": _format_ts(ts),
                        "updated_at": _format_ts(ts),
                    }
                    parent_incidents.insert(0, existing_inc)
                    if len(parent_incidents) > MAX_STORED_INCIDENTS:
                        del parent_incidents[MAX_STORED_INCIDENTS:]
                    log_event("CASE", f"🔗 Tạo Incident Cha {inc_id}: Liên kết {net_c['id']} (Mạng: {net_c.get('src_ip')}) ↔ {ep_c['id']} (Endpoint Agent {ep_agent}: {matched_ip}) — Nâng mức CRITICAL!")
                else:
                    if net_c["id"] not in existing_inc["child_case_ids"]:
                        existing_inc["child_case_ids"].append(net_c["id"])
                    if ep_c["id"] not in existing_inc["child_case_ids"]:
                        existing_inc["child_case_ids"].append(ep_c["id"])
                    if matched_ip not in existing_inc["victim_ips"]:
                        existing_inc["victim_ips"].append(matched_ip)
                    existing_inc["severity"] = "CRITICAL"
                    existing_inc["updated_at"] = _format_ts(ts)

                net_c["parent_incident_id"] = existing_inc["id"]
                ep_c["parent_incident_id"] = existing_inc["id"]

                # Gộp timeline từ tất cả Case con sắp xếp theo captured_at_ts
                combined = []
                for cid in existing_inc["child_case_ids"]:
                    child_obj = get_case_by_id(cid)
                    if not child_obj:
                        continue
                    for a in child_obj.get("incident_alerts", []):
                        combined.append({
                            "case_id": cid,
                            "domain": child_obj.get("domain"),
                            "time": a.get("captured_at") or child_obj.get("updated_at"),
                            "ts": float(a.get("captured_at_ts", 0) or 0),
                            "title": a.get("title", ""),
                            "rule_id": a.get("rule_id", ""),
                            "level": a.get("level", 0),
                            "src_ip": a.get("src_ip", "unknown"),
                            "victim_ip": a.get("victim_ip", "unknown"),
                            "file_path": a.get("file_path"),
                        })
                combined.sort(key=lambda item: item["ts"])
                existing_inc["combined_timeline"] = combined[-100:]
                linked_incidents.append(existing_inc)

        return linked_incidents


def _normalize_match_path(raw: Any) -> str:
    s = str(raw or "").strip().strip("\"'").strip().replace("\\", "/")
    return re.sub(r"/+", "/", s).lower()


def _resolve_target_finding_id(
    case: Dict[str, Any],
    *,
    finding_id: Optional[str] = None,
    alert_id: Optional[str] = None,
    file_path: Optional[str] = None,
    primary_hash: Optional[str] = None,
    process_name: Optional[str] = None,
    alert_title: Optional[str] = None,
) -> Optional[str]:
    """Xác định Finding đích cho lượt phân tích SLM theo thứ tự ưu tiên rõ ràng."""
    findings = [f for f in (case.get("findings") or []) if isinstance(f, dict)]
    if not findings:
        return None
    by_id = {str(f.get("id") or ""): f for f in findings if f.get("id")}

    clean_fid = str(finding_id or "").strip()
    if clean_fid and clean_fid in by_id:
        return clean_fid

    clean_aid = str(alert_id or "").strip()
    if clean_aid:
        for f in reversed(findings):
            for a in (f.get("alerts") or []):
                if isinstance(a, dict) and str(a.get("alert_id") or "").strip() == clean_aid:
                    return f.get("id")
        for a in reversed(case.get("incident_alerts") or []):
            if isinstance(a, dict) and str(a.get("alert_id") or "").strip() == clean_aid:
                mapped_fid = str(a.get("finding_id") or "").strip()
                if mapped_fid in by_id:
                    return mapped_fid

    fp_norm = _normalize_match_path(file_path)
    hash_low = str(primary_hash or "").strip().lower()
    if fp_norm and hash_low:
        for f in reversed(findings):
            for a in reversed(f.get("alerts") or []):
                if not isinstance(a, dict):
                    continue
                if _normalize_match_path(a.get("file_path")) == fp_norm and str(a.get("primary_hash") or "").strip().lower() == hash_low:
                    return f.get("id")
            if _normalize_match_path(f.get("file_path")) == fp_norm and str(f.get("primary_hash") or "").strip().lower() == hash_low:
                return f.get("id")
    if fp_norm or hash_low:
        for f in reversed(findings):
            for a in reversed(f.get("alerts") or []):
                if not isinstance(a, dict):
                    continue
                a_fp = _normalize_match_path(a.get("file_path"))
                a_hash = str(a.get("primary_hash") or "").strip().lower()
                if (hash_low and a_hash == hash_low) or (fp_norm and a_fp == fp_norm):
                    return f.get("id")
            f_fp = _normalize_match_path(f.get("file_path"))
            f_hash = str(f.get("primary_hash") or "").strip().lower()
            if (hash_low and f_hash == hash_low) or (fp_norm and f_fp == fp_norm):
                return f.get("id")

    if any(str(v or "").strip() for v in (file_path, primary_hash, process_name, alert_title)):
        probe = {
            "file_path": file_path,
            "primary_hash": primary_hash,
            "process_name": process_name,
            "title": alert_title,
        }
        derived_key, _, _ = derive_finding_key(str(case.get("domain") or "ENDPOINT"), probe)
        for f in reversed(findings):
            if f.get("finding_key") == derived_key:
                return f.get("id")

    active_fid = str(case.get("active_finding_id") or "").strip()
    if active_fid and active_fid in by_id:
        return active_fid
    return findings[-1].get("id")


def finalize_case_analysis(
    case_id: str,
    verdict: str,
    mitre_tags: Optional[List[str]] = None,
    ti_summary: Optional[str] = None,
    summary_text: str = "",
    has_blocked_ip: bool = False,
    endpoint_response: Optional[str] = None,
    reset_verdict_history: bool = False,
    reset_mitre_tags: bool = False,
    crosscheck_warning: Optional[str] = None,
    alert_id: Optional[str] = None,
    file_path: Optional[str] = None,
    primary_hash: Optional[str] = None,
    process_name: Optional[str] = None,
    alert_title: Optional[str] = None,
    finding_id: Optional[str] = None,
    reset_case_replay: bool = False,
) -> Optional[Dict[str, Any]]:
    """Cập nhật kết quả phân tích SLM vào Finding đích và tổng hợp rollup lên Case."""
    with _CASE_LOCK:
        case = get_case_by_id(case_id)
        if not case:
            return None

        now_ts = time.time()
        _ensure_case_alert_ids_locked(case)
        ensure_case_findings(case, live_features_fn=compute_case_features, format_ts_fn=_format_ts)

        target_finding_id = _resolve_target_finding_id(
            case,
            finding_id=finding_id,
            alert_id=alert_id,
            file_path=file_path,
            primary_hash=primary_hash,
            process_name=process_name,
            alert_title=alert_title,
        )

        if target_finding_id:
            effective_reset_case_replay = bool(reset_case_replay or (reset_verdict_history and not finding_id))
            record_finding_analysis(
                case,
                target_finding_id,
                {
                    "verdict": verdict,
                    "mitre_tags": mitre_tags,
                    "ti_summary": ti_summary,
                    "summary_text": summary_text,
                    "has_blocked_ip": has_blocked_ip,
                    "endpoint_response": endpoint_response,
                    "reset_verdict_history": reset_verdict_history,
                    "reset_mitre_tags": reset_mitre_tags,
                    "reset_case_replay": effective_reset_case_replay,
                    "crosscheck_warning": crosscheck_warning,
                    "alert_id": alert_id,
                    "file_path": file_path,
                    "primary_hash": primary_hash,
                    "process_name": process_name,
                    "alert_title": alert_title,
                },
                now_ts=now_ts,
                format_ts_fn=_format_ts,
                live_features_fn=compute_case_features,
            )
            findings_list = [f for f in (case.get("findings") or []) if isinstance(f, dict)]
            analyzed_findings = [
                f for f in findings_list
                if int(f.get("slm_calls", 0) or 0) > 0
                or bool(f.get("verdict_history"))
                or str(f.get("verdict") or "UNKNOWN").strip().upper() != "UNKNOWN"
            ]
            if len(analyzed_findings) == 1 and analyzed_findings[0].get("verdict_history"):
                case["verdict_history"] = list(analyzed_findings[0]["verdict_history"])
            if any(f.get("pending_mitre_refresh") for f in findings_list):
                case["pending_mitre_refresh"] = True
            else:
                case.pop("pending_mitre_refresh", None)
            if effective_reset_case_replay or reset_verdict_history:
                case["feature_reanalysis_count"] = max(
                    [int(f.get("feature_reanalysis_count", 0) or 0) for f in findings_list] or [0]
                )
        else:
            case["is_analyzing"] = False
            case.pop("analyzing_since_ts", None)
            case["slm_calls"] = int(case.get("slm_calls", 0) or 0) + 1
            case["updated_at"] = _format_ts(now_ts)
            norm_verdict = str(verdict or "UNKNOWN").strip().upper()
            if reset_verdict_history:
                case["verdict_history"] = [norm_verdict]
            else:
                case.setdefault("verdict_history", []).append(norm_verdict)
            case["verdict"] = compute_worst_verdict(case["verdict_history"])
            actions = case.setdefault("actions_taken", [])
            if has_blocked_ip and case.get("src_ip") and case["src_ip"] != "unknown":
                act_str = f"pfSense Block IP {case['src_ip']}"
                if act_str not in actions:
                    actions.append(act_str)
            if endpoint_response and endpoint_response not in actions:
                actions.append(endpoint_response)

        evaluate_and_escalate_severity(case, allow_downgrade=bool(reset_verdict_history or reset_case_replay))
        correlate_cross_domain_cases(now_ts)
        from core.contingency_room import sync_case_decisions

        sync_case_decisions(case)
        _recompute_case_stats()
        save_persistent_state()
        return case


def get_case_by_id(case_id: str) -> Optional[Dict[str, Any]]:
    for c in STATE.get("cases", []):
        if isinstance(c, dict) and c.get("id") == case_id:
            return c
    return None


def _enrich_alert_view(case: Dict[str, Any], alert: Dict[str, Any]) -> Dict[str, Any]:
    view = dict(alert)
    finding_id = alert.get("finding_id")
    finding_key = alert.get("finding_key")
    if not finding_id or not finding_key:
        aid = str(alert.get("alert_id") or "").strip()
        findings = [f for f in (case.get("findings") or []) if isinstance(f, dict)]
        matched_f = None
        if aid:
            matched_f = next(
                (f for f in findings if any(isinstance(a, dict) and str(a.get("alert_id") or "").strip() == aid for a in (f.get("alerts") or []))),
                None,
            )
        if matched_f is None and findings:
            derived_key, _, _ = derive_finding_key(str(case.get("domain") or "ENDPOINT"), alert)
            matched_f = next((f for f in findings if f.get("finding_key") == derived_key), None)
        if matched_f is not None:
            finding_id = finding_id or matched_f.get("id")
            finding_key = finding_key or matched_f.get("finding_key")
        elif not finding_key:
            finding_key, _, _ = derive_finding_key(str(case.get("domain") or "ENDPOINT"), alert)
    view["finding_id"] = finding_id
    view["finding_key"] = finding_key
    view["case_id"] = case.get("id")
    view["case_title"] = case.get("title")
    view["case_domain"] = case.get("domain")
    view["case_status"] = case.get("status")
    view["case_severity"] = case.get("severity")
    view["case_verdict"] = case.get("verdict")
    view["parent_incident_id"] = case.get("parent_incident_id")
    return view


def list_all_alerts(
    case_id: str = "",
    status: str = "",
    domain: str = "",
    min_level: int = 0,
    query: str = "",
) -> List[Dict[str, Any]]:
    """Trả về danh sách phẳng toàn bộ alert đơn từ mọi Case, sắp xếp mới nhất trước."""
    ensure_all_case_alert_ids()
    case_filter = str(case_id or "").strip()
    status_filter = str(status or "").strip().upper()
    domain_filter = str(domain or "").strip().upper()
    min_lvl = int(min_level or 0)
    q = str(query or "").strip().lower()

    results: List[Dict[str, Any]] = []
    with _CASE_LOCK:
        for c in STATE.get("cases", []):
            if not isinstance(c, dict):
                continue
            cid = str(c.get("id") or "")
            cdom = str(c.get("domain") or "").upper()
            if case_filter and cid != case_filter:
                continue
            if domain_filter and cdom != domain_filter:
                continue

            for a in c.get("incident_alerts", []):
                if not isinstance(a, dict):
                    continue
                triage = str(a.get("triage_status") or "NEW").upper()
                lvl = int(a.get("level", 0) or 0)
                if status_filter and triage != status_filter:
                    continue
                if min_lvl > 0 and lvl < min_lvl:
                    continue
                if q:
                    tags_str = " ".join(str(t) for t in (a.get("tags") or []))
                    hay = " ".join(
                        str(x or "")
                        for x in (
                            a.get("alert_id"),
                            a.get("title"),
                            a.get("rule_id"),
                            a.get("src_ip"),
                            a.get("victim_ip"),
                            a.get("dest_ip"),
                            a.get("agent"),
                            a.get("agent_id"),
                            a.get("file_path"),
                            a.get("primary_hash"),
                            a.get("note"),
                            tags_str,
                            cid,
                        )
                    ).lower()
                    if q not in hay:
                        continue
                results.append(_enrich_alert_view(c, a))

    results.sort(key=lambda item: float(item.get("captured_at_ts", 0) or 0), reverse=True)
    return results


def get_alert_by_id(alert_id: str) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Tìm cặp (case, alert) tương ứng với alert_id (kiểm tra cả projection và finding['alerts'])."""
    target = str(alert_id or "").strip()
    if not target:
        return None, None
    ensure_all_case_alert_ids()
    with _CASE_LOCK:
        for c in STATE.get("cases", []):
            if not isinstance(c, dict):
                continue
            for a in c.get("incident_alerts", []):
                if isinstance(a, dict) and str(a.get("alert_id") or "").strip() == target:
                    return c, a
            for f in c.get("findings", []):
                if not isinstance(f, dict):
                    continue
                for a in f.get("alerts", []):
                    if isinstance(a, dict) and str(a.get("alert_id") or "").strip() == target:
                        return c, a
    return None, None


def update_alert_metadata(
    alert_id: str,
    note: Optional[str] = None,
    tags: Optional[Any] = None,
    triage_status: Optional[str] = None,
) -> Tuple[bool, Optional[Dict[str, Any]], Optional[Dict[str, Any]], str]:
    """Cập nhật note, tags và triage_status cho một alert đơn (đồng bộ incident_alerts & finding['alerts'])."""
    with _CASE_LOCK:
        case, alert = get_alert_by_id(alert_id)
        if not case or not alert:
            return False, None, None, f"Không tìm thấy Alert {alert_id}."

        if triage_status is not None:
            norm_status = str(triage_status or "").strip().upper()
            if norm_status not in ALERT_TRIAGE_STATUSES:
                return (
                    False,
                    None,
                    None,
                    f"Trạng thái triage không hợp lệ: '{triage_status}'. Hợp lệ: {', '.join(ALERT_TRIAGE_STATUSES)}.",
                )
            alert["triage_status"] = norm_status

        if tags is not None:
            alert["tags"] = _normalize_alert_tags(tags)

        if note is not None:
            alert["note"] = str(note or "").strip()[:4000]

        now_ts = time.time()
        ts_str = _format_ts(now_ts)
        alert["updated_at"] = ts_str
        target_aid = str(alert.get("alert_id") or "").strip()
        for alert_list in _iter_case_alert_lists(case):
            for rec in alert_list:
                if isinstance(rec, dict) and str(rec.get("alert_id") or "").strip() == target_aid:
                    rec["note"] = alert.get("note", "")
                    rec["tags"] = list(alert.get("tags") or [])
                    rec["triage_status"] = alert.get("triage_status", "NEW")
                    rec["updated_at"] = ts_str
        case["updated_at"] = ts_str
        log_event(
            "CASE",
            f"📝 Cập nhật thông tin Alert {alert.get('alert_id')} ({case.get('id')}): "
            f"triage={alert.get('triage_status')}, tags={len(alert.get('tags', []))}"
        )
        save_persistent_state()
        return True, _enrich_alert_view(case, alert), case, f"Đã lưu thông tin Alert {alert.get('alert_id')}."


def update_case_note(case_id: str, note: str = "") -> Tuple[bool, Optional[Dict[str, Any]], str]:
    """Lưu ghi chú điều tra của Analyst cho một Case."""
    with _CASE_LOCK:
        ensure_all_case_alert_ids()
        case = get_case_by_id(case_id)
        if not case:
            return False, None, f"Không tìm thấy Case {case_id}."

        case["analyst_note"] = str(note or "").strip()[:8000]
        case["updated_at"] = _format_ts(time.time())
        log_event("CASE", f"📝 Đã cập nhật ghi chú phân tích cho {case_id}.")
        save_persistent_state()
        return True, case, f"Đã lưu ghi chú cho {case_id}."


def update_case_status(case_id: str, new_status: str, reason: str = "") -> Tuple[bool, Optional[Dict[str, Any]], str]:
    clean_status = str(new_status or "").strip().upper()
    if clean_status not in ["OPEN", "CLOSED"]:
        return False, None, f"Trạng thái không hợp lệ: '{new_status}'. Chỉ hỗ trợ OPEN hoặc CLOSED."

    with _CASE_LOCK:
        case = get_case_by_id(case_id)
        if not case:
            return False, None, f"Không tìm thấy Case {case_id}."

        now_ts = time.time()
        case["status"] = clean_status
        case["updated_at"] = _format_ts(now_ts)
        if clean_status == "CLOSED":
            case["is_analyzing"] = False
            case["closed_at"] = _format_ts(now_ts)
            case["closed_at_ts"] = now_ts
            case["close_reason"] = reason or "Người vận hành SOC đóng thủ công"
            log_event("CASE", f"🔒 Đã đóng Case {case_id}: {case['close_reason']}")
        else:
            case["closed_at"] = None
            case["closed_at_ts"] = None
            case["close_reason"] = None
            case["last_alert_ts"] = now_ts
            note = reason or "Mở lại Case thủ công"
            case.setdefault("escalation_reasons", []).append(f"[{_format_ts(now_ts)}] REOPEN: {note}")
            log_event("CASE", f"🔓 Đã mở lại Case {case_id}: {note}")

        _recompute_case_stats()
        save_persistent_state()
        return True, case, f"Đã cập nhật trạng thái {case_id} thành {clean_status}."


def build_and_save_case_graph(case_id: str) -> Tuple[bool, Optional[Dict[str, Any]], str]:
    """
    Dựng Sơ đồ trực quan (Attack Path Graph) cho một Case theo yêu cầu (On-Demand)
    và lưu bền vững vào case['attack_graph'] để không phải vẽ lại real-time.
    """
    with _CASE_LOCK:
        case = get_case_by_id(case_id)
        if not case:
            return False, None, f"Không tìm thấy Case {case_id}."

        nodes: List[Dict[str, Any]] = []
        edges: List[Dict[str, str]] = []
        node_ids = set()
        edge_keys = set()

        def add_node(nid: str, col: int, ntype: str, label: str, sublabel: str = "") -> str:
            if nid not in node_ids:
                node_ids.add(nid)
                nodes.append({
                    "id": nid,
                    "col": col,
                    "type": ntype,
                    "label": str(label)[:42],
                    "sublabel": str(sublabel)[:54],
                })
            return nid

        def add_edge(src: str, dst: str, label: str = "") -> None:
            key = (src, dst, label)
            if src in node_ids and dst in node_ids and key not in edge_keys:
                edge_keys.add(key)
                edges.append({"source": src, "target": dst, "label": label[:26]})

        domain = case.get("domain", "NETWORK")
        src_ip = str(case.get("src_ip") or "unknown").strip()
        agent_id = str(case.get("agent_id") or "000").strip()
        agent_name = str(case.get("agent_name") or "").strip()
        related_ids = list(case.get("related_case_ids", []))
        parent_inc_id = case.get("parent_incident_id")
        inc_alerts = list(case.get("incident_alerts", []))

        # Lớp 0: Nguồn tấn công / Khởi phát
        col0_ids: List[str] = []
        linked_attacker_ip = None
        if src_ip.lower() not in ["unknown", "none", "n/a", ""]:
            linked_attacker_ip = src_ip
            col0_ids.append(add_node(f"ip:{src_ip}", 0, "attacker", src_ip, "Attacker Source IP"))
        else:
            for rel_id in related_ids:
                rel_case = get_case_by_id(rel_id)
                if rel_case and str(rel_case.get("src_ip", "unknown")).lower() not in ["unknown", "none", ""]:
                    rel_src = str(rel_case["src_ip"]).strip()
                    linked_attacker_ip = rel_src
                    col0_ids.append(add_node(f"ip:{rel_src}", 0, "attacker", rel_src, f"Attacker (Linked {rel_id})"))
            if not col0_ids:
                first_src = inc_alerts[0].get("src_ip") if inc_alerts else None
                src_label = inc_alerts[0].get("source", "Wazuh FIM/EDR") if inc_alerts else "Wazuh Endpoint"
                col0_ids.append(add_node(f"trigger:{case_id}", 0, "trigger", "Endpoint Event", str(first_src if first_src not in ["unknown", None, ""] else src_label)))

        # Lớp 1: Kỹ thuật MITRE ATT&CK / Vector tấn công
        col1_ids: List[str] = []
        mitre_sources = list(case.get("mitre_tags") or case.get("seen_mitre_ids") or [])
        for m_item in mitre_sources[:4]:
            m_str = str(m_item).strip()
            codes = _extract_mitre_codes(m_str)
            m_code = codes[0] if codes else m_str
            col1_ids.append(add_node(f"mitre:{m_code}", 1, "vector", m_code, m_str))

        if not col1_ids:
            seen_rules: List[str] = []
            for a in inc_alerts:
                rid = str(a.get("rule_id") or "?").strip()
                if rid not in seen_rules:
                    seen_rules.append(rid)
                    col1_ids.append(add_node(f"rule:{rid}", 1, "vector", f"Rule {rid}", str(a.get("title") or "Security Alert")))
                if len(seen_rules) >= 3:
                    break
            if not col1_ids:
                col1_ids.append(add_node(f"rule:case:{case_id}", 1, "vector", "Alert Vector", case.get("title", "")))

        edge_count_lbl = f"{case.get('alert_count', len(inc_alerts))} alerts"
        for s_id in col0_ids:
            for v_id in col1_ids:
                add_edge(s_id, v_id, edge_count_lbl)

        # Lớp 2: Máy đích / Endpoint bị ảnh hưởng + Related Case
        col2_target_ids: List[str] = []
        victims = [str(v).strip() for v in case.get("victim_ips", []) if v and str(v).lower() not in ["unknown", "none", "n/a"]]
        for vip in victims[:4]:
            sub = f"Agent {agent_id} ({agent_name or 'Endpoint'})" if (domain == "ENDPOINT" and agent_id not in ["000", "unknown", ""]) else "Victim Target Host"
            col2_target_ids.append(add_node(f"host:{vip}", 2, "target", vip, sub))

        if not col2_target_ids:
            ep_lbl = f"Agent {agent_id}" if agent_id not in ["000", "unknown", ""] else "Protected Host"
            col2_target_ids.append(add_node(f"agent:{agent_id}", 2, "target", ep_lbl, agent_name or "Victim Endpoint"))

        target_edge_lbl = "Compromises" if domain == "ENDPOINT" else "Targets"
        for v_id in col1_ids:
            for t_id in col2_target_ids:
                add_edge(v_id, t_id, target_edge_lbl)

        for rel_id in related_ids[:3]:
            rel_node_id = add_node(
                f"rel:{rel_id}",
                2,
                "related_case",
                f"Related {rel_id}",
                f"Parent: {parent_inc_id}" if parent_inc_id else "Kill-Chain Link",
            )
            for t_id in col2_target_ids[:1]:
                add_edge(t_id, rel_node_id, "Kill-Chain")

        # Lớp 3: Artifacts (File, Hash/TI, Process)
        col3_ids: List[str] = []
        seen_files, seen_procs = set(), set()
        primary_target = col2_target_ids[0]

        for a in inc_alerts:
            fp = str(a.get("file_path") or "").strip()
            if fp and fp not in seen_files and len(seen_files) < 3:
                seen_files.add(fp)
                short_name = os.path.basename(fp) or fp
                f_nid = add_node(f"file:{fp}", 3, "artifact_file", short_name, fp)
                col3_ids.append(f_nid)
                add_edge(primary_target, f_nid, str(a.get("event_type") or "File Impact"))

            proc = str(a.get("process_name") or "").strip()
            pid = str(a.get("process_id") or "").strip()
            if (proc or pid) and (proc, pid) not in seen_procs and len(seen_procs) < 3:
                seen_procs.add((proc, pid))
                p_lbl = os.path.basename(proc) if proc else f"PID {pid}"
                p_nid = add_node(f"proc:{proc}:{pid}", 3, "artifact_proc", f"Proc: {p_lbl}", f"PID: {pid or 'N/A'}")
                col3_ids.append(p_nid)
                add_edge(primary_target, p_nid, "Executes")

        ti_text = str(case.get("ti_summary") or "").strip()
        for h in list(case.get("seen_hashes", []))[:2]:
            h_nid = add_node(f"hash:{h}", 3, "artifact_hash", f"Hash: {h[:12]}...", ti_text or "File Hash IOC")
            col3_ids.append(h_nid)
            add_edge(primary_target, h_nid, "IOC Check")

        # Lớp 4: Hành động phòng vệ SOAR (pfSense Firewall & Wazuh AR)
        col4_ids: List[str] = []
        blocked_ips = STATE.get("stats", {}).get("blocked_ips", [])
        actions_text = " ".join(str(x) for x in case.get("actions_taken", []))

        check_block_ip = linked_attacker_ip or (src_ip if src_ip not in ["unknown", "none", ""] else None)
        if check_block_ip and (check_block_ip in blocked_ips or "pfSense Block" in actions_text):
            pf_nid = add_node(f"soar:pfsense:{check_block_ip}", 4, "soar_action", "pfSense Firewall", f"BLOCKED {check_block_ip}")
            col4_ids.append(pf_nid)
            anchor = col0_ids[0] if not col3_ids else col3_ids[0]
            add_edge(primary_target if primary_target else anchor, pf_nid, "SOAR Block")

        ep_rec = STATE.get("endpoint_containment", {}).get(agent_id)
        if isinstance(ep_rec, dict) or "Wazuh" in actions_text or "Phase 1" in actions_text or "Phase 2" in actions_text:
            iso_status = ep_rec.get("isolation_status", "CONTAINED") if isinstance(ep_rec, dict) else "CONTAINED"
            wz_nid = add_node(f"soar:wazuh:{agent_id}", 4, "soar_action", f"Wazuh AR ({agent_id})", iso_status)
            col4_ids.append(wz_nid)
            source_for_wz = col3_ids[0] if col3_ids else primary_target
            add_edge(source_for_wz, wz_nid, "Endpoint Contain")

        src_desc = linked_attacker_ip or "Endpoint Event"
        vec_desc = ", ".join(n["label"] for n in nodes if n["col"] == 1)[:60] or "Alert"
        tgt_desc = ", ".join(n["label"] for n in nodes if n["type"] == "target")[:60] or "Host"
        art_desc = ", ".join(n["label"] for n in nodes if n["col"] == 3)[:60]
        soar_desc = ", ".join(f"{n['label']} ({n['sublabel']})" for n in nodes if n["col"] == 4)[:80]

        path_parts = [f"Nguồn: {src_desc}", f"Kỹ thuật: {vec_desc}", f"Đích: {tgt_desc}"]
        if art_desc:
            path_parts.append(f"Thực thể: {art_desc}")
        if soar_desc:
            path_parts.append(f"Phản ứng SOAR: {soar_desc}")
        attack_path_summary = " ➔ ".join(path_parts)

        now_ts = time.time()
        graph_data = {
            "case_id": case_id,
            "generated_at": _format_ts(now_ts),
            "generated_at_alert_count": int(case.get("alert_count", 0) or 0),
            "nodes": nodes,
            "edges": edges,
            "attack_path_summary": attack_path_summary,
        }
        case["attack_graph"] = graph_data
        case["updated_at"] = _format_ts(now_ts)
        save_persistent_state()

        log_event(
            "CASE",
            f"🕸️ Đã dựng và lưu Sơ đồ tấn công (Graph Visualization) cho {case_id} "
            f"({len(nodes)} thực thể, {len(edges)} liên kết)."
        )
        return True, graph_data, f"Đã tạo và lưu sơ đồ trực quan cho {case_id}."
