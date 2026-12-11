import os
import json
import time
import re
import ipaddress
import threading
from collections import deque
from typing import Optional, List, Tuple, Dict
from core.controller import run_agent_loop
from core.case_manager import (
    register_agent_ip,
    normalize_network_direction,
    is_server_response_flow,
    extract_ports_from_alert,
)
from core.models import AlertEvent, safe_get, normalize_hash
from core.case_features import extract_network_packet_info, record_network_event
from core.network_utils import is_valid_ip
from web.state import log_event

WAZUH_ALERT_FILE = os.getenv("WAZUH_ALERT_FILE", "/var/ossec/logs/alerts/alerts.json")
WAZUH_MIN_ALERT_LEVEL = int(os.getenv("WAZUH_MIN_ALERT_LEVEL", "5"))
ALERT_COOLDOWN_SECONDS = 60

# Bảng theo dõi Cooldown / Deduplication
last_alert_time = {}

# Các đường dẫn file/registry hệ thống thay đổi liên tục tạo nhiễu (OS Background Noise)
IGNORED_FIM_PATHS = [
    "w32time\\securetimelimits",
    "/tmp/gdk-pixbuf-glycin-tmp.",
    ".local/share/gvfs-metadata/",
    "/.cache/",
]

_WAZUH_WIN_AR_PARENT_RE = re.compile(
    r"^[a-z]:\\program files \(x86\)\\ossec-agent\\active-response\\bin\\"
    r"(isolate-endpoint|unisolate-endpoint|quarantine-file|restore-file|kill-process)\.exe$",
    re.IGNORECASE,
)
_WIN_UPDATE_DOWNLOAD_RE = re.compile(
    r"^[a-z]:\\windows\\softwaredistribution\\download\\",
    re.IGNORECASE,
)
_WIN_UPDATE_IMAGES = {
    "svchost.exe",
    "wuauclt.exe",
    "tiworker.exe",
    "usoclient.exe",
    "mousocoreworker.exe",
}


def _clean_win_event_value(val) -> str:
    """Chuẩn hóa chuỗi từ data.win.eventdata (bỏ escape JSON kép \\\" và \\\\)."""
    if val is None or not isinstance(val, str):
        return ""
    s = val.strip().replace('\\"', '"')
    is_unc = s.startswith("\\\\")
    s = re.sub(r"\\{2,}", r"\\", s)
    if is_unc and not s.startswith("\\\\"):
        s = "\\" + s
    return s.strip()


def build_windows_event_full_log(data: dict) -> str:
    """Trích xuất ngữ cảnh Windows Sysmon/EventChannel khi trường full_log bị bỏ trống."""
    eventdata = safe_get(data, "data", "win", "eventdata")
    if isinstance(eventdata, dict):
        field_order = (
            ("Image", "image"),
            ("CommandLine", "commandLine"),
            ("ParentImage", "parentImage"),
            ("ParentCommandLine", "parentCommandLine"),
            ("TargetFilename", "targetFilename"),
            ("User", "user"),
            ("ParentUser", "parentUser"),
        )
        parts = []
        for label, key in field_order:
            cleaned = _clean_win_event_value(eventdata.get(key))
            if cleaned:
                parts.append(f"{label}={cleaned}")
        if parts:
            return "Windows Sysmon/EventChannel: " + " | ".join(parts)

    sys_msg = safe_get(data, "data", "win", "system", "message")
    if isinstance(sys_msg, str) and sys_msg.strip():
        return _clean_win_event_value(sys_msg)[:1500]
    return ""


def is_benign_windows_sysmon_noise(data: dict, rule_id: str, rule_groups: list) -> bool:
    """
    Lọc chặt nhiễu Sysmon Windows tại tầng Ingestion:
    1. Rule 92043/92044 do chính Wazuh Active Response (.exe) chạy dưới quyền SYSTEM -> chống tự kích hoạt lặp lại.
    2. Rule 92217/92219 do tiến trình Windows Update (svchost/wuauclt/...) tải bản vá vào SoftwareDistribution\\Download.
    """
    eventdata = safe_get(data, "data", "win", "eventdata")
    if not isinstance(eventdata, dict):
        return False

    rid = str(rule_id or "").strip()
    groups = set(str(g) for g in (rule_groups or []))

    parent_image = _clean_win_event_value(eventdata.get("parentImage"))
    parent_user = _clean_win_event_value(eventdata.get("parentUser"))
    user = _clean_win_event_value(eventdata.get("user"))
    image = _clean_win_event_value(eventdata.get("image"))
    target_filename = _clean_win_event_value(eventdata.get("targetFilename"))

    if (rid in ("92043", "92044") or "sysmon_eid1_detections" in groups):
        effective_parent_user = (parent_user or user).lower()
        if _WAZUH_WIN_AR_PARENT_RE.match(parent_image) and effective_parent_user == r"nt authority\system":
            return True

    if rid in ("92217", "92219"):
        img_base = image.rsplit("\\", 1)[-1].lower() if image else ""
        if (
            _WIN_UPDATE_DOWNLOAD_RE.match(target_filename)
            and user.lower() == r"nt authority\system"
            and img_base in _WIN_UPDATE_IMAGES
        ):
            return True

    return False

def is_broadcast_or_ignored(ip_str: str) -> bool:
    """Kiểm tra IP có phải địa chỉ Broadcast, Multicast hoặc Host GPU cần bỏ qua không"""
    if not ip_str or ip_str == "unknown":
        return False
    ip_str = ip_str.strip()

    # 1. Bỏ qua Windows Host GPU
    if ip_str == "192.168.63.1":
        return True

    # 2. Bỏ qua Broadcast
    if ip_str.endswith(".255") or ip_str == "255.255.255.255":
        return True

    # 3. Bỏ qua Multicast phổ biến (SSDP, mDNS, etc.)
    if ip_str.startswith("224.0.0.") or ip_str.startswith("239.") or ip_str == "239.255.255.250":
        return True

    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_multicast or ip_obj.is_loopback:
            return True
    except ValueError:
        pass
    return False

def _is_benign_filterlog_packet(full_log: str) -> bool:
    """Bỏ qua gói tin pfSense filterlog out-of-state TCP (ACK/RST/FIN-ACK không có SYN) hoặc telemetry Wazuh (1514/1515)."""
    log_str = full_log or ""
    if "filterlog" not in log_str.lower():
        return False

    m = re.search(r"filterlog(?:\[\d+\])?:\s*(.+)", log_str, re.IGNORECASE)
    csv_part = m.group(1) if m else log_str
    fields = [f.strip() for f in csv_part.split(",")]
    if len(fields) < 22 or fields[8] != "4":
        return False

    proto = fields[16].lower()
    dst_raw = fields[21].split()[0] if fields[21] else ""
    try:
        dst_port = int(dst_raw)
    except ValueError:
        dst_port = 0

    if dst_port in (1514, 1515):
        return True

    if proto == "tcp" and len(fields) >= 24:
        tcp_flags = (fields[23].split()[0] if fields[23] else "").upper()
        if "S" not in tcp_flags and ("A" in tcp_flags or "R" in tcp_flags):
            return True

    return False


def should_ignore_alert(src_ip: str, dest_ip: str, full_log: str) -> bool:
    """Bộ lọc bỏ qua toàn diện các cảnh báo Broadcast, Multicast và gói tin decode nhiễu"""
    if is_broadcast_or_ignored(src_ip) or is_broadcast_or_ignored(dest_ip):
        return True

    log_lower = (full_log or "").lower()
    broadcast_patterns = ["192.168.63.255", "255.255.255.255", "239.255.255.250", "224.0.0."]
    if any(p in log_lower for p in broadcast_patterns):
        return True

    # Bỏ qua các cảnh báo lỗi decode giao thức nội bộ của engine Suricata (không phải signature tấn công)
    noisy_suricata_patterns = [
        "suricata applayer ",
        "suricata http ",
        "suricata stream ",
        "suricata tcp ",
        "suricata pkt ",
    ]
    if any(p in log_lower for p in noisy_suricata_patterns):
        return True

    if _is_benign_filterlog_packet(full_log):
        return True

    return False


def filter_restored_case_alerts(case: dict) -> bool:
    """Làm sạch alert nhiễu trong các Case khôi phục từ disk; trả False nếu Case hoàn toàn rỗng (case rác)."""
    original_alerts = case.get("incident_alerts") or []
    if not original_alerts:
        return True

    zero_slm = int(case.get("slm_calls", 0) or 0) == 0
    kept = []
    for a in original_alerts:
        a_src = str(a.get("src_ip", "") or "")
        a_dst = str(a.get("dest_ip", "") or "")
        title = str(a.get("title", "") or "")
        full_log = str(a.get("full_log", "") or "")

        if should_ignore_alert(a_src, a_dst, f"{title} {full_log}"):
            continue

        if zero_slm:
            src_port, dst_port = extract_ports_from_alert(a, full_log)
            if is_server_response_flow(a_src, a_dst, src_port, dst_port, title=title, full_log=full_log):
                continue

        kept.append(a)

    if not kept:
        return False

    if len(kept) != len(original_alerts):
        case["incident_alerts"] = kept
        orig_count = int(case.get("alert_count", len(original_alerts)) or len(original_alerts))
        if orig_count <= 200:
            removed = len(original_alerts) - len(kept)
            case["alert_count"] = max(len(kept), orig_count - removed)

    return True

def extract_ip(data: dict) -> str:
    """
    Trích xuất IP nguồn mạng thực sự (QUY TẮC 2):
    Tuyệt đối không lấy agent.ip làm src_ip. Với sự kiện FIM nội bộ trả về 'unknown'.
    """
    if safe_get(data, "syscheck") is not None:
        return "unknown"

    src_ip = safe_get(data, "data", "srcip") or safe_get(data, "data", "src_ip") or data.get("srcip") or data.get("src_ip")
    if src_ip and str(src_ip).strip() not in ["unknown", ""]:
        clean = str(src_ip).strip()
        if is_valid_ip(clean):
            return clean

    # Nếu là sự kiện mạng nhưng không có trong data, tìm trong full_log
    full_log = str(data.get("full_log") or "")
    ips = re.findall(r'\b(?:192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)\b', full_log)
    if ips:
        return ips[0]
    return "unknown"

def extract_mitre_info(rule: dict, full_log: str) -> list:
    """Bóc tách mã và kỹ thuật MITRE ATT&CK từ rule hoặc log (QUY TẮC 5)"""
    mitre_data = rule.get("mitre", {})
    mitre_list = []
    if mitre_data:
        ids = mitre_data.get("id", [])
        if isinstance(ids, str):
            ids = [ids]
        techniques = mitre_data.get("technique", [])
        if isinstance(techniques, str):
            techniques = [techniques]
        for i, tid in enumerate(ids):
            tname = techniques[i] if i < len(techniques) else ""
            mitre_list.append(f"{tid} - {tname}".strip(" -"))

    if not mitre_list and full_log:
        found_t = re.findall(r'\b(T1\d{3}(?:\.\d{3})?)\b', full_log)
        for t in set(found_t):
            mitre_list.append(t)
    return mitre_list

def extract_sysmon_hashes(win_hashes: str) -> Dict[str, str]:
    """
    Bóc tách từng cặp ALGO=HASH từ chuỗi ghép của Sysmon Windows (QUY TẮC 3):
    Ví dụ: 'MD5=69630e...,SHA256=131f95...,IMPHASH=...'
    """
    results = {}
    if not win_hashes or not isinstance(win_hashes, str):
        return results

    pairs = re.findall(r'([a-zA-Z0-9]+)=([a-fA-F0-9]+)', win_hashes)
    for algo, val in pairs:
        valid_h = normalize_hash(val)
        if valid_h:
            algo_upper = algo.upper()
            if algo_upper == "SHA256" or len(valid_h) == 64:
                results["sha256"] = valid_h
            elif algo_upper == "SHA1" or len(valid_h) == 40:
                results["sha1"] = valid_h
            elif algo_upper == "MD5" or len(valid_h) == 32:
                results["md5"] = valid_h
    return results

def extract_hashes_and_metadata(data: dict, full_log: str = "") -> Tuple[Optional[str], List[str], Optional[str], Optional[str]]:
    """
    Bóc tách mã hash, đường dẫn file và loại sự kiện theo Rule 3:
    - FIM: syscheck.path, syscheck.event, sha256_after, sha1_after, md5_after
    - Sysmon: data.win.eventdata.hashes
    - Thứ tự ưu tiên primary_hash: SHA256 -> SHA1 -> MD5
    Trả về (primary_hash, file_hashes, file_path, event_type)
    """
    hashes_dict = {}
    file_path = None
    event_type = None

    rule_groups = safe_get(data, "rule", "groups", default=[]) or []
    is_registry_fim = "syscheck_registry" in rule_groups or str(safe_get(data, "rule", "id", default="")) == "750"

    syscheck = safe_get(data, "syscheck")
    if syscheck and isinstance(syscheck, dict):
        file_path = syscheck.get("path")
        event_type = syscheck.get("event")
        # Chỉ trích xuất mã hash để tra cứu VirusTotal nếu là File thực sự (không lấy checksum của giá trị Registry)
        if not is_registry_fim and not syscheck.get("value_name"):
            for k in ["sha256_after", "sha256_before"]:
                h = normalize_hash(syscheck.get(k))
                if h and "sha256" not in hashes_dict:
                    hashes_dict["sha256"] = h
            for k in ["sha1_after", "sha1_before"]:
                h = normalize_hash(syscheck.get(k))
                if h and "sha1" not in hashes_dict:
                    hashes_dict["sha1"] = h
            for k in ["md5_after", "md5_before"]:
                h = normalize_hash(syscheck.get(k))
                if h and "md5" not in hashes_dict:
                    hashes_dict["md5"] = h

    if not file_path:
        win_target_file = _clean_win_event_value(safe_get(data, "data", "win", "eventdata", "targetFilename"))
        if win_target_file:
            file_path = win_target_file

    win_hashes = safe_get(data, "data", "win", "eventdata", "hashes")
    if win_hashes:
        sysmon_parsed = extract_sysmon_hashes(win_hashes)
        for k, v in sysmon_parsed.items():
            if k not in hashes_dict:
                hashes_dict[k] = v

    data_payload = safe_get(data, "data", default={})
    if isinstance(data_payload, dict):
        for k in ["sha256", "file_hash", "hash", "md5"]:
            h = normalize_hash(data_payload.get(k))
            if h:
                if len(h) == 64 and "sha256" not in hashes_dict:
                    hashes_dict["sha256"] = h
                elif len(h) == 40 and "sha1" not in hashes_dict:
                    hashes_dict["sha1"] = h
                elif len(h) == 32 and "md5" not in hashes_dict:
                    hashes_dict["md5"] = h

    if not hashes_dict and full_log and not is_registry_fim:
        sha256_matches = re.findall(r'\b[a-fA-F0-9]{64}\b', full_log)
        for m in sha256_matches:
            h = normalize_hash(m)
            if h and "sha256" not in hashes_dict:
                hashes_dict["sha256"] = h
                break
        if "sha256" not in hashes_dict:
            md5_matches = re.findall(r'\b[a-fA-F0-9]{32}\b', full_log)
            for m in md5_matches:
                h = normalize_hash(m)
                if h and "md5" not in hashes_dict:
                    hashes_dict["md5"] = h
                    break

    # Thứ tự ưu tiên: SHA256 -> SHA1 -> MD5
    primary_hash = hashes_dict.get("sha256") or hashes_dict.get("sha1") or hashes_dict.get("md5")
    file_hashes = [hashes_dict[k] for k in ["sha256", "sha1", "md5"] if k in hashes_dict]

    return primary_hash, file_hashes, file_path, event_type

def process_alert_event(data: dict, is_historical: bool = False, seen_ids: deque = None) -> Optional[AlertEvent]:
    """
    Xử lý chuẩn hóa và điều phối một cảnh báo Wazuh/pfSense/Suricata:
    - Deduplication: kiểm tra seen_ids
    - Bóc tách IP theo đúng ngữ nghĩa (Rule 2)
    - Chuẩn hóa hash (Rule 3)
    - Lọc sự kiện và FIM deleted (Rule 7)
    - Kiểm tra Analysis Cooldown (Rule 7)
    - Kích hoạt run_agent_loop (nếu không phải historical)
    """
    if not data or not isinstance(data, dict):
        return None

    alert_id = data.get("id")
    if alert_id:
        if seen_ids is not None and alert_id in seen_ids:
            return None
        if seen_ids is not None:
            seen_ids.append(alert_id)

    # Nếu là cảnh báo nạp lịch sử lúc khởi động, chỉ ghi nhận seen_id, KHÔNG gọi LLM / Firewall (Rule 7)
    if is_historical:
        return None

    rule = data.get("rule", {})
    rule_id = str(rule.get("id", ""))
    level = int(rule.get("level", 0))
    rule_groups = rule.get("groups", [])

    if is_benign_windows_sysmon_noise(data, rule_id, rule_groups):
        return None

    full_log = str(data.get("full_log") or "")
    if not full_log.strip():
        full_log = build_windows_event_full_log(data)

    # Bóc tách Hash & File Metadata (Rule 3)
    primary_hash, file_hashes, file_path, event_type = extract_hashes_and_metadata(data, full_log)

    agent_id = str(safe_get(data, "agent", "id") or "000")
    agent_name = str(safe_get(data, "agent", "name") or "unknown")
    agent_ip = str(safe_get(data, "agent", "ip") or "unknown")
    syscheck = safe_get(data, "syscheck")

    raw_process_name = (
        safe_get(data, "syscheck", "audit", "process", "name") or
        safe_get(data, "data", "win", "eventdata", "image") or
        safe_get(data, "data", "audit", "exe")
    )
    process_name = _clean_win_event_value(raw_process_name) if isinstance(raw_process_name, str) else raw_process_name
    raw_pid = (
        safe_get(data, "syscheck", "audit", "process", "id") or
        safe_get(data, "data", "win", "eventdata", "processId") or
        safe_get(data, "data", "audit", "pid")
    )
    process_id = str(raw_pid) if raw_pid is not None else None

    is_fim = (syscheck is not None) or ("syscheck" in rule_groups) or (rule_id in ["550", "553", "554", "750"])

    # Lọc các đường dẫn FIM/Registry rác của hệ điều hành (W32Time, gvfs-metadata, gdk-pixbuf tmp)
    if is_fim and file_path:
        fp_lower = file_path.lower()
        if any(ignored in fp_lower for ignored in IGNORED_FIM_PATHS):
            return None

    # Xử lý FIM DELETED (Rule 553 hoặc event == deleted) (Rule 7)
    if rule_id == "553" or event_type == "deleted":
        if file_path:
            fp_del = str(file_path).strip().lower()
            stale_keys = [
                k for k in list(last_alert_time.keys())
                if isinstance(k, tuple) and len(k) >= 3 and k[0] == "fim"
                and k[1] == agent_name and str(k[2]).strip().lower() == fp_del
            ]
            for k in stale_keys:
                last_alert_time.pop(k, None)
        log_event("FIM", f"File đã bị xóa trên {agent_name}: {file_path or 'unknown'}")
        return None

    # Điều kiện kích hoạt phân tích (Rule 7):
    # level >= 6 HOẶC là sự kiện FIM file added/modified có chứa hash (bao gồm Rule 554 ở level 5)
    # HOẶC các nhóm security alert
    is_fim_add_or_mod = (
        is_fim and
        "syscheck_registry" not in rule_groups and
        (event_type in ["added", "modified"] or rule_id in ["550", "554"]) and
        bool(primary_hash)
    )
    is_security_alert = (
        any(g in rule_groups for g in ["firewall_block", "attack", "ids"]) or
        (level >= 6) or
        is_fim_add_or_mod
    )

    if not is_security_alert:
        return None

    # Bóc tách IP theo đúng ngữ nghĩa (Rule 2)
    if is_fim:
        src_ip = "unknown"
        dest_ip = "unknown"
        victim_ip = agent_ip if is_valid_ip(agent_ip) else "unknown"
    else:
        src_ip = extract_ip(data)
        dest_ip = str(safe_get(data, "data", "dstip") or safe_get(data, "data", "dst_ip") or data.get("dstip") or "unknown")
        victim_ip = dest_ip if is_valid_ip(dest_ip) else (agent_ip if is_valid_ip(agent_ip) else "unknown")

    rule_desc = rule.get("description", "Cảnh báo an ninh")

    # Bộ lọc bỏ qua Broadcast / Multicast / Host GPU / Suricata Protocol Decode Noise / filterlog out-of-state
    if should_ignore_alert(src_ip, dest_ip, f"{rule_desc} {full_log}"):
        return None

    # Trích xuất sớm tên Signature Suricata để chuẩn hóa chiều kết nối (Server Response -> Client Attacker)
    title_str = rule_desc
    sig_suffix = ""
    if rule_id == "100200" and full_log:
        m_sig = re.search(
            r'\[\d+:\d+:\d+\]\s*([^\[]+?)\s*(?:\[\*\*\]\s*)?(?:\[Classification:\s*([^\]]+)\])?\s*\[Priority:',
            full_log,
        )
        if m_sig:
            sig_name = m_sig.group(1).strip()
            sig_class = (m_sig.group(2) or "").strip()
            class_suffix = f" [{sig_class}]" if sig_class else ""
            sig_suffix = f"Suricata NIDS: {sig_name}{class_suffix}"

    if not is_fim:
        norm_src, norm_dst, _sp, _dp, was_flipped = normalize_network_direction(
            src_ip,
            dest_ip,
            title=sig_suffix or title_str,
            full_log=full_log,
            data=data,
        )
        if was_flipped:
            src_ip = norm_src
            dest_ip = norm_dst
            victim_ip = dest_ip if is_valid_ip(dest_ip) else (agent_ip if is_valid_ip(agent_ip) else "unknown")

    if sig_suffix:
        title_str = f"{sig_suffix} ({src_ip} -> {dest_ip})"

    # Cơ chế Analysis Cooldown (Rule 7):
    # - Với FIM giữ nguyên cooldown 60s cho cặp (agent, file, hash)
    # - Với cảnh báo mạng dùng ngưỡng 2s để luồng alert hợp lệ đi qua Case Manager gom nhóm & đếm số lượng mà không lặp SLM
    now = time.time()
    if not is_fim and is_valid_ip(src_ip):
        try:
            pkt_info = extract_network_packet_info(data, full_log)
            rec_src_port = _sp or pkt_info.get("src_port", 0)
            rec_dest_port = _dp or pkt_info.get("dest_port", 0)
            rec_dest_ip = dest_ip if is_valid_ip(dest_ip) else pkt_info.get("dest_ip", "")
            record_network_event(
                src_ip=src_ip,
                dest_ip=rec_dest_ip,
                src_port=rec_src_port,
                dest_port=rec_dest_port,
                proto=pkt_info.get("proto", ""),
                tcp_flags=pkt_info.get("tcp_flags", ""),
                is_tcp_syn=pkt_info.get("is_tcp_syn"),
                rule_id=rule_id,
                action=pkt_info.get("action", ""),
                ts=now,
            )
        except Exception:
            pass

    cooldown_window = ALERT_COOLDOWN_SECONDS if is_fim else 2
    if is_fim:
        cooldown_key = ("fim", agent_name, file_path or "unknown", primary_hash or "none")
    else:
        suricata_sid = str(safe_get(data, "data", "id") or "")
        net_rule_key = f"{rule_id}:{suricata_sid}" if suricata_sid else rule_id
        cooldown_key = ("net", net_rule_key, src_ip, dest_ip)

    last_time = last_alert_time.get(cooldown_key, 0)
    if now - last_time < cooldown_window:
        return None
    last_alert_time[cooldown_key] = now

    if agent_id not in ["000", "unknown", "none", ""] and is_valid_ip(agent_ip):
        register_agent_ip(agent_id, agent_ip, agent_name)

    if len(last_alert_time) > 1000:
        last_alert_time.clear()

    mitre_info = extract_mitre_info(rule, full_log)

    source_label = "Wazuh FIM (syscheck)" if is_fim else (
        "pfSense / Suricata Syslog" if any(g in rule_groups for g in ["pfsense", "suricata", "firewall_block"]) else "Wazuh SIEM"
    )

    event = AlertEvent(
        source=source_label,
        rule_id=rule_id,
        level=level,
        title=title_str,
        agent=agent_name,
        agent_id=agent_id,
        src_ip=src_ip,
        dest_ip=dest_ip,
        agent_ip=agent_ip,
        victim_ip=victim_ip,
        full_log=full_log,
        primary_hash=primary_hash,
        file_hashes=file_hashes,
        mitre_ids=mitre_info,
        file_path=file_path,
        event_type=event_type,
        process_name=process_name,
        process_id=process_id
    )

    # Chạy vòng lặp phân tích AI trên thread riêng
    threading.Thread(target=run_agent_loop, args=(event.to_dict(),), daemon=True).start()
    return event

def consume_new_alert_lines(file_obj, seen_ids: deque, on_event=process_alert_event) -> Tuple[int, bool]:
    """
    Đọc tuần tự các dòng JSON hoàn chỉnh (kết thúc bằng '\\n') từ file binary alerts.json.
    Nếu gặp dòng đang ghi dở chưa có '\\n', tự seek ngược về đầu dòng đó và trả has_partial=True
    để tránh cắt nửa dòng JSON và nuốt mất alert kế tiếp.
    """
    processed = 0
    while True:
        pos = file_obj.tell()
        raw_line = file_obj.readline()
        if not raw_line:
            return processed, False
        if not raw_line.endswith(b"\n"):
            file_obj.seek(pos)
            return processed, True

        line_str = raw_line.decode("utf-8", errors="replace").strip()
        if not line_str:
            continue

        try:
            data = json.loads(line_str)
        except json.JSONDecodeError as je:
            log_event("WARNING", f"Bỏ qua dòng JSON lỗi trong alerts.json: {je} | preview={line_str[:120]!r}")
            continue

        try:
            on_event(data, is_historical=False, seen_ids=seen_ids)
        except Exception as ex:
            log_event("ERROR", f"Lỗi xử lý cảnh báo Wazuh: {ex}")
            continue

        processed += 1


def _seed_historical_alerts(file_obj, seen_ids: deque) -> int:
    """Nạp seen_ids từ tối đa 20 dòng hoàn chỉnh cuối cùng khi khởi động và trả về byte offset an toàn."""
    recent_lines = deque(maxlen=20)
    last_complete_pos = 0
    while True:
        pos = file_obj.tell()
        raw_line = file_obj.readline()
        if not raw_line:
            break
        if not raw_line.endswith(b"\n"):
            file_obj.seek(pos)
            last_complete_pos = pos
            break
        last_complete_pos = file_obj.tell()
        recent_lines.append(raw_line)

    for raw_line in recent_lines:
        line_str = raw_line.decode("utf-8", errors="replace").strip()
        if not line_str:
            continue
        try:
            data = json.loads(line_str)
        except json.JSONDecodeError as je:
            log_event("WARNING", f"Bỏ qua dòng JSON lịch sử lỗi trong alerts.json: {je}")
            continue
        try:
            process_alert_event(data, is_historical=True, seen_ids=seen_ids)
        except Exception as ex:
            log_event("ERROR", f"Lỗi nạp cảnh báo lịch sử Wazuh: {ex}")

    return last_complete_pos


def tail_wazuh():
    while not os.path.exists(WAZUH_ALERT_FILE):
        time.sleep(2)

    log_event("SYSTEM", f"Đã kết nối luồng cảnh báo SIEM Wazuh: {WAZUH_ALERT_FILE}")
    seen_ids = deque(maxlen=500)
    first_open = True

    while True:
        try:
            if not os.path.exists(WAZUH_ALERT_FILE):
                time.sleep(1)
                continue

            with open(WAZUH_ALERT_FILE, "rb") as f:
                current_ino = os.fstat(f.fileno()).st_ino

                if first_open:
                    safe_pos = _seed_historical_alerts(f, seen_ids)
                    f.seek(safe_pos)
                    first_open = False

                partial_retries = 0
                while True:
                    processed, has_partial = consume_new_alert_lines(f, seen_ids)

                    if has_partial:
                        partial_retries += 1
                        try:
                            st = os.stat(WAZUH_ALERT_FILE)
                            if st.st_ino != current_ino or st.st_size < f.tell():
                                log_event("SYSTEM", "Phát hiện Wazuh xoay vòng file log alerts.json, tự động kết nối lại...")
                                break
                        except FileNotFoundError:
                            break

                        if partial_retries >= 40:
                            stuck_raw = f.readline()
                            stuck_str = stuck_raw.decode("utf-8", errors="replace").strip()
                            if stuck_str:
                                try:
                                    data = json.loads(stuck_str)
                                    process_alert_event(data, is_historical=False, seen_ids=seen_ids)
                                except Exception as ex:
                                    log_event("WARNING", f"Bỏ qua dòng chưa kết thúc xuống dòng quá 2s: {ex} | preview={stuck_str[:120]!r}")
                            partial_retries = 0
                        else:
                            time.sleep(0.05)
                        continue

                    partial_retries = 0
                    if processed == 0:
                        try:
                            st = os.stat(WAZUH_ALERT_FILE)
                            if st.st_ino != current_ino or st.st_size < f.tell():
                                log_event("SYSTEM", "Phát hiện Wazuh xoay vòng file log alerts.json, tự động kết nối lại...")
                                break
                        except FileNotFoundError:
                            break
                        time.sleep(0.25)
        except Exception as e:
            log_event("ERROR", f"Lỗi luồng đọc Wazuh: {e}")
            time.sleep(2)
