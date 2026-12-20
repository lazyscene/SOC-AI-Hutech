import os
import re
import json
import time
import threading
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from core.llm import call_ollama
from core.case_features import compute_case_features, extract_network_packet_info, format_features_for_prompt
from core.models import is_empty_file_hash
from core.parsers import (
    parse_verdict,
    extract_mitre_tags,
    extract_ti_summary,
    parse_structured_ai_output,
    format_structured_summary,
    _load_mitre_kb,
)
from core.network_utils import is_external_wan_ip
from core.case_manager import (
    _CASE_LOCK,
    _resolve_target_finding_id,
    ingest_alert_into_case,
    finalize_case_analysis,
    correlate_cross_domain_cases,
    get_case_by_id,
)
from core.finding_engine import (
    _finding_feature_view,
    _scoped_src_ip,
    dequeue_next_pending_finding,
    ensure_case_findings,
    get_pending_finding_queue_max,
    select_findings_for_replay,
)
from tools.base import TOOLS_SCHEMA, TOOLS_MAP
from tools.threat_intel_tools import tool_check_file_hash, tool_check_ip_reputation
from tools.firewall_tools import tool_block_firewall_ip
from tools.wazuh_tools import (
    execute_phase1_fast_containment,
    tool_wazuh_endpoint_response,
    validate_target_agent,
)
from tools.firewall_tools import validate_blockable_ip
from core.safety_gate import (
    READ_ONLY_TOOLS,
    check_and_record_rate_limit,
    evaluate_llm_action_safety,
    record_guardrail_event,
    should_allow_auto_phase1,
)
from web.state import STATE, log_event, get_agent_memory_context, save_persistent_state, format_vn_time

_CASE_EXEC_LOCKS_GUARD = threading.Lock()
_CASE_EXEC_LOCKS: Dict[str, threading.RLock] = {}
_ACTIVE_CASE_REPLAYS: set = set()
_MITRE_TAG_ID_RE = re.compile(r"\b(T1\d{3}(?:\.\d{3})?)\b", re.IGNORECASE)
_CONTRADICTED_L3_L4_TACTICS = {
    "lateral movement",
    "credential access",
    "persistence",
    "initial access",
    "execution",
    "command and control",
    "defense evasion",
}
_L7_AUTH_INDICATORS = (
    "http/",
    "get /",
    "post /",
    "put /",
    "ssh",
    "sshd",
    "failed password",
    "accepted password",
    "logon",
    "login",
    "auth",
    "sql",
    "sqli",
    "xss",
    "webshell",
    "rce",
    "exploit",
    "execve",
    "powershell",
    "cmd.exe",
)


def _get_crosscheck_min_dest_ports() -> int:
    try:
        return max(1, int(float(os.getenv("SOC_CROSSCHECK_MIN_DEST_PORTS", "5") or "5")))
    except Exception:
        return 5


def _get_max_crosscheck_retries() -> int:
    try:
        return max(0, int(float(os.getenv("SOC_MAX_CROSSCHECK_RETRIES", "1") or "1")))
    except Exception:
        return 1


def _is_coalesce_enabled() -> bool:
    raw = os.getenv("SOC_COALESCE_ENABLED", "true").strip().lower()
    if not raw:
        return True
    return raw in ("1", "true", "yes", "on")


def _get_coalesce_timeout_seconds() -> float:
    try:
        return max(0.0, float(os.getenv("SOC_COALESCE_TIMEOUT_SECONDS", "2.5") or "2.5"))
    except Exception:
        return 2.5


def _get_coalesce_poll_seconds() -> float:
    try:
        return max(0.01, float(os.getenv("SOC_COALESCE_POLL_SECONDS", "0.15") or "0.15"))
    except Exception:
        return 0.15


def _get_coalesce_early_exit_ports() -> int:
    raw = os.getenv("SOC_COALESCE_EARLY_EXIT_PORTS", "").strip()
    if not raw:
        return _get_crosscheck_min_dest_ports()
    try:
        return max(1, int(float(raw)))
    except Exception:
        return _get_crosscheck_min_dest_ports()


def _maybe_coalesce_initial_filterlog_syn(
    case_obj: Optional[dict],
    alert_summary: Optional[dict],
    src_ip: str,
    is_new_case: bool,
) -> None:
    """
    Micro-coalesce ngắn hạn CHỈ cho gói TCP SYN rule 100101 đầu tiên mở Case mới,
    giúp gom thêm các gói burst trong ~0.15s-2.5s trước lượt phân tích AI đầu tiên.
    """
    if not _is_coalesce_enabled() or not is_new_case:
        return
    if not isinstance(case_obj, dict) or not isinstance(alert_summary, dict):
        return
    if alert_summary.get("_replay_case_id") or alert_summary.get("_followup_slm"):
        return
    if str(alert_summary.get("rule_id") or "").strip() != "100101":
        return

    clean_src = str(src_ip or "").strip()
    if not clean_src or clean_src.lower() in ("unknown", "none", "n/a", ""):
        return

    timeout = _get_coalesce_timeout_seconds()
    if timeout <= 0:
        return

    case_obj["is_coalescing"] = True
    try:
        pkt = extract_network_packet_info(alert_summary, str(alert_summary.get("full_log") or ""))
        if not pkt.get("is_tcp_syn"):
            return

        poll_s = _get_coalesce_poll_seconds()
        early_ports = _get_coalesce_early_exit_ports()
        deadline = time.monotonic() + timeout
        while True:
            feats = compute_case_features(case_obj, src_ip=clean_src)
            if int(feats.get("unique_dest_ports_count", 0) or 0) >= early_ports:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(poll_s, remaining))
    except Exception as ex:
        log_event("WARNING", f"[{case_obj.get('id', '?')}] Lỗi micro-coalesce: {ex}")
    finally:
        case_obj.pop("is_coalescing", None)


def _is_pure_blocked_l3_l4_network_evidence(
    alert_summary: Optional[dict],
    case_obj: Optional[dict],
    finding_obj: Optional[dict] = None,
) -> bool:
    alerts: List[dict] = []
    if isinstance(alert_summary, dict):
        alerts.append(alert_summary)
    if isinstance(finding_obj, dict) and isinstance(finding_obj.get("alerts"), list):
        source_alerts = finding_obj.get("alerts") or []
    elif isinstance(case_obj, dict):
        source_alerts = case_obj.get("incident_alerts") or []
    else:
        source_alerts = []
    for item in source_alerts:
        if isinstance(item, dict):
            alerts.append(item)
    if not alerts:
        return False

    for item in alerts:
        if item.get("process_name") or item.get("file_path") or item.get("encoded_payload"):
            return False
        rid = str(item.get("rule_id") or "").strip()
        full_log_low = str(item.get("full_log") or "").lower()
        title_low = str(item.get("title") or "").lower()
        is_filterlog = "filterlog" in full_log_low
        if rid != "100101" and not is_filterlog:
            return False
        if any(marker in title_low for marker in _L7_AUTH_INDICATORS):
            return False
        if not is_filterlog and any(marker in full_log_low for marker in _L7_AUTH_INDICATORS):
            return False
    return True


def _check_mitre_feature_consistency(
    mitre_tags: Optional[List[str]],
    features: Optional[dict],
    alert_summary: Optional[dict],
    case_obj: Optional[dict],
    finding_obj: Optional[dict] = None,
) -> Optional[str]:
    """
    Đối chiếu logic giữa nhãn MITRE do AI chọn và thống kê đặc trưng thực tế.
    Chỉ phát hiện mâu thuẫn để yêu cầu AI đánh giá lại; KHÔNG BAO GIỜ tự ghi đè nhãn.
    """
    if not isinstance(features, dict):
        return None
    domain = str(
        features.get("domain")
        or (finding_obj.get("domain") if isinstance(finding_obj, dict) else "")
        or (case_obj.get("domain") if isinstance(case_obj, dict) else "")
        or ""
    ).upper()
    if domain != "NETWORK":
        return None

    min_ports = _get_crosscheck_min_dest_ports()
    port_count = int(features.get("unique_dest_ports_count", 0) or 0)
    if port_count < min_ports:
        return None
    if not _is_pure_blocked_l3_l4_network_evidence(alert_summary, case_obj, finding_obj=finding_obj):
        return None

    tag_ids: List[str] = []
    for tag in (mitre_tags or []):
        for tid in _MITRE_TAG_ID_RE.findall(str(tag)):
            tid_u = tid.upper()
            if tid_u not in tag_ids:
                tag_ids.append(tid_u)

    alert_mitre_ids = set()
    if isinstance(alert_summary, dict):
        raw_am = alert_summary.get("mitre") or alert_summary.get("mitre_ids") or []
        if isinstance(raw_am, str):
            raw_am = [raw_am]
        if isinstance(raw_am, list):
            for m in raw_am:
                for tid in _MITRE_TAG_ID_RE.findall(str(m)):
                    alert_mitre_ids.add(tid.upper())

    kb = _load_mitre_kb()
    has_discovery = False
    contradicted_ids: List[str] = []
    unknown_kb_ids: List[str] = []
    for tid in tag_ids:
        if tid not in kb and tid not in alert_mitre_ids:
            unknown_kb_ids.append(tid)
        tactic_raw = str((kb.get(tid) or {}).get("tactic") or "")
        tactics = [t.strip().lower() for t in tactic_raw.split(",") if t.strip()]
        if any("discovery" in t for t in tactics):
            has_discovery = True
        if any(t in _CONTRADICTED_L3_L4_TACTICS for t in tactics):
            contradicted_ids.append(tid)

    if tag_ids and has_discovery and not contradicted_ids and not unknown_kb_ids:
        return None

    ip_count = int(features.get("unique_dest_ips_count", 0) or 0)
    syn_pct = round(float(features.get("syn_ratio", 0.0) or 0.0) * 100.0, 1)
    pps = float(features.get("packets_per_second", 0.0) or 0.0)
    tags_disp = ", ".join(mitre_tags) if mitre_tags else "rỗng"
    reasons: List[str] = []
    if unknown_kb_ids:
        reasons.append(
            f"mã MITRE {', '.join(unknown_kb_ids)} không tồn tại trong cơ sở tri thức MITRE ATT&CK KB của hệ thống "
            f"(vui lòng chỉ chọn mã kỹ thuật hợp lệ từ kết quả tra cứu KB / tool_lookup_mitre_attack)"
        )
    if not tag_ids or not has_discovery or contradicted_ids:
        reasons.append(
            f"toàn bộ cảnh báo hiện có chỉ là lưu lượng tầng mạng L3/L4 bị firewall chặn (không có payload L7 hay bằng chứng xác thực/đăng nhập), "
            f"nhưng thống kê ghi nhận {port_count} cổng đích khác nhau trên {ip_count} IP đích "
            f"(tỉ lệ TCP SYN: {syn_pct:.1f}%, tốc độ: {pps:.2f} gói/s)"
        )
    return (
        f"Phát hiện mâu thuẫn giữa nhãn MITRE ATT&CK ({tags_disp}) và dữ liệu thống kê / KB thực tế: "
        + "; ".join(reasons)
        + ". Vui lòng đánh giá lại dựa trên đặc trưng hành vi tầng mạng thực tế và các kỹ thuật hợp lệ trong KB."
    )


def _get_case_exec_lock(case_id: str) -> threading.RLock:
    """Trả về RLock riêng theo case_id để tuần tự hóa phân tích và replay trên cùng 1 Case."""
    clean_id = str(case_id or "UNKNOWN").strip() or "UNKNOWN"
    with _CASE_EXEC_LOCKS_GUARD:
        lock = _CASE_EXEC_LOCKS.get(clean_id)
        if lock is None:
            lock = threading.RLock()
            _CASE_EXEC_LOCKS[clean_id] = lock
        return lock


def is_case_busy(case_id: str) -> bool:
    """Kiểm tra Case đang trong luồng phân tích AI hoặc Replay hay không."""
    clean_id = str(case_id or "").strip()
    if not clean_id:
        return False
    exec_lock = _get_case_exec_lock(clean_id)
    if not exec_lock.acquire(blocking=False):
        return True
    try:
        with _CASE_LOCK:
            case_obj = get_case_by_id(clean_id)
            with _CASE_EXEC_LOCKS_GUARD:
                if clean_id in _ACTIVE_CASE_REPLAYS:
                    return True
                return bool(case_obj and case_obj.get("is_analyzing"))
    finally:
        exec_lock.release()


def try_start_case_replay(case_id: str, finding_id: Optional[str] = None) -> Tuple[bool, bool, str]:
    """
    Kiểm tra đồng thời và khởi chạy Replay kiểm toán ở background thread một cách nguyên tử.
    Trả về (success, busy, message).
    """
    clean_id = str(case_id or "").strip()
    clean_finding_id = str(finding_id or "").strip() or None
    with _CASE_LOCK:
        case_obj = get_case_by_id(clean_id)
    if not case_obj:
        return False, False, f"Không tìm thấy Case {case_id}."

    exec_lock = _get_case_exec_lock(clean_id)
    if not exec_lock.acquire(blocking=False):
        return (
            False,
            True,
            f"Case {clean_id} đang được AI phân tích/replay ở luồng khác. Vui lòng đợi hoàn tất rồi thử lại.",
        )

    try:
        with _CASE_LOCK:
            case_obj = get_case_by_id(clean_id)
            if not case_obj:
                return False, False, f"Không tìm thấy Case {case_id}."
            with _CASE_EXEC_LOCKS_GUARD:
                if clean_id in _ACTIVE_CASE_REPLAYS or case_obj.get("is_analyzing"):
                    return (
                        False,
                        True,
                        f"Case {clean_id} đang được AI phân tích/replay ở luồng khác. Vui lòng đợi hoàn tất rồi thử lại.",
                    )

            alerts = case_obj.get("incident_alerts") or []
            if not alerts and not (case_obj.get("findings") or []):
                return False, False, f"Case {clean_id} chưa có alert gốc để replay."

            ensure_case_findings(case_obj, live_features_fn=compute_case_features, format_ts_fn=format_vn_time)
            if clean_finding_id is not None:
                findings = [f for f in (case_obj.get("findings") or []) if isinstance(f, dict)]
                if not any(f.get("id") == clean_finding_id for f in findings):
                    return False, False, f"Không tìm thấy Finding {clean_finding_id} trong Case {clean_id}."

            selected = select_findings_for_replay(case_obj, finding_id=clean_finding_id)
            runnable = [
                item for item in selected
                if isinstance(item, dict) and isinstance(item.get("alert_snapshot") or item.get("alert"), dict)
            ]
            if not runnable:
                return False, False, f"Case {clean_id} chưa có alert gốc để replay."

            case_obj["is_analyzing"] = True
            case_obj["analyzing_since_ts"] = time.time()
            with _CASE_EXEC_LOCKS_GUARD:
                _ACTIVE_CASE_REPLAYS.add(clean_id)

        def _worker():
            replay_case_alerts(clean_id, finding_id=clean_finding_id)

        try:
            threading.Thread(target=_worker, daemon=True).start()
        except Exception:
            with _CASE_LOCK:
                case_obj["is_analyzing"] = False
                case_obj.pop("analyzing_since_ts", None)
                with _CASE_EXEC_LOCKS_GUARD:
                    _ACTIVE_CASE_REPLAYS.discard(clean_id)
            raise

        scope_desc = f"Finding {clean_finding_id}" if clean_finding_id else f"{len(runnable)} Finding"
        return (
            True,
            False,
            f"Đã kích hoạt Replay kiểm toán (chỉ đọc) cho {clean_id} ({scope_desc}).",
        )
    finally:
        exec_lock.release()

def run_agent_loop(alert_summary: dict):
    replay_case_id = alert_summary.get("_replay_case_id")
    is_followup_slm = bool(alert_summary.get("_followup_slm"))
    is_manual_replay = bool(replay_case_id) and not is_followup_slm
    reset_verdict_history = bool(alert_summary.get("_reset_verdict_history"))
    reset_case_replay = bool(alert_summary.get("_reset_case_replay"))
    followup_depth = int(alert_summary.get("_followup_depth", 0) or 0)
    if not replay_case_id:
        STATE["stats"]["total_alerts"] += 1

    src_ip = alert_summary.get("src_ip", "unknown")
    agent_id = str(alert_summary.get("agent_id") or "000")
    agent_name = str(alert_summary.get("agent") or "endpoint")
    agent_ip = alert_summary.get("agent_ip", "unknown")
    victim_ip = alert_summary.get("victim_ip", "unknown")
    file_path = alert_summary.get("file_path")
    process_name = alert_summary.get("process_name")
    process_id = alert_summary.get("process_id")
    primary_hash = alert_summary.get("primary_hash")
    if not primary_hash and alert_summary.get("file_hashes"):
        primary_hash = alert_summary.get("file_hashes")[0]

    # =========================================================================
    # QUẢN LÝ CASE & GIẢM TẢI SLM (CORRELATION & SMART RE-EVALUATION)
    # =========================================================================
    if replay_case_id and get_case_by_id(replay_case_id):
        case_obj = get_case_by_id(replay_case_id)
        is_new_case = False
        should_call_slm = True
        slm_reason = alert_summary.get("_followup_reason") or f"Replay kiểm toán {replay_case_id}"
        current_alert_id = alert_summary.get("alert_id")
        is_malicious_redrop = bool(alert_summary.get("is_malicious_redrop"))
        target_finding_id = alert_summary.get("_target_finding_id") or alert_summary.get("finding_id")
    else:
        case_info = ingest_alert_into_case(alert_summary)
        case_obj = case_info["case"]
        is_new_case = bool(case_info.get("is_new_case"))
        should_call_slm = case_info["should_call_slm"]
        slm_reason = case_info["reason"]
        current_alert_id = case_info.get("alert_id")
        is_malicious_redrop = bool(case_info.get("is_malicious_redrop"))
        target_finding_id = case_info.get("finding_id") or alert_summary.get("_target_finding_id")

    if not should_call_slm:
        log_event(
            "CASE",
            f"📥 Đã gộp cảnh báo '{alert_summary.get('title')}' vào {case_obj['id']} "
            f"(Tổng: {case_obj['alert_count']} alerts) — Bỏ qua gọi lặp SLM ({slm_reason})."
        )
        correlate_cross_domain_cases()
        save_persistent_state()
        return

    managed_by_replay = bool(alert_summary.get("_managed_by_replay"))
    followup_alert = None
    with _get_case_exec_lock(case_obj["id"]):
        with _CASE_LOCK:
            case_obj["is_analyzing"] = True
            case_obj["analyzing_since_ts"] = time.time()
            if target_finding_id:
                case_obj["active_finding_id"] = target_finding_id
        try:
            _maybe_coalesce_initial_filterlog_syn(
                case_obj=case_obj,
                alert_summary=alert_summary,
                src_ip=src_ip,
                is_new_case=is_new_case,
            )
            _execute_case_analysis_step(
                alert_summary=alert_summary,
                case_obj=case_obj,
                current_alert_id=current_alert_id,
                slm_reason=slm_reason,
                replay_case_id=replay_case_id,
                reset_verdict_history=reset_verdict_history,
                managed_by_replay=managed_by_replay,
                is_malicious_redrop=is_malicious_redrop,
                target_finding_id=target_finding_id,
                reset_case_replay=reset_case_replay,
            )
        finally:
            with _CASE_LOCK:
                if managed_by_replay:
                    case_obj["is_analyzing"] = True
                elif not is_manual_replay:
                    legacy_pending_reason = case_obj.pop("pending_slm_reason", None)
                    max_followups = max(1, get_pending_finding_queue_max())
                    if followup_depth < max_followups and case_obj.get("status", "OPEN") == "OPEN":
                        next_item = dequeue_next_pending_finding(case_obj)
                        if next_item is not None:
                            snap = next_item.get("alert_snapshot")
                            if not isinstance(snap, dict):
                                incident_alerts = case_obj.get("incident_alerts") or []
                                snap = dict(incident_alerts[-1]) if incident_alerts else None
                            if isinstance(snap, dict):
                                followup_alert = dict(snap)
                                followup_alert["_replay_case_id"] = case_obj["id"]
                                followup_alert["_target_finding_id"] = next_item.get("finding_id")
                                followup_alert["_followup_slm"] = True
                                followup_alert["_followup_reason"] = (
                                    next_item.get("reason")
                                    or f"Phân tích Finding tiếp theo ({next_item.get('finding_id')})"
                                )
                                followup_alert["_pending_mitre_refresh"] = bool(next_item.get("pending_mitre_refresh"))
                                followup_alert["_followup_depth"] = followup_depth + 1
                        elif not is_followup_slm:
                            needs_catchup = bool(legacy_pending_reason) or (int(case_obj.get("slm_calls", 0) or 0) == 0)
                            incident_alerts = case_obj.get("incident_alerts") or []
                            if needs_catchup and incident_alerts:
                                followup_alert = dict(incident_alerts[-1])
                                followup_alert["_replay_case_id"] = case_obj["id"]
                                followup_alert["_followup_slm"] = True
                                followup_alert["_followup_reason"] = (
                                    legacy_pending_reason or f"SLM tự động phân tích bù {case_obj['id']} (slm_calls=0)"
                                )
                                followup_alert["_followup_depth"] = followup_depth + 1

                    if followup_alert is not None:
                        case_obj["is_analyzing"] = True
                        case_obj["analyzing_since_ts"] = time.time()
                        if followup_alert.get("_target_finding_id"):
                            case_obj["active_finding_id"] = followup_alert["_target_finding_id"]
                        elif target_finding_id and case_obj.get("active_finding_id") == target_finding_id:
                            case_obj.pop("active_finding_id", None)
                    else:
                        case_obj["is_analyzing"] = False
                        case_obj.pop("analyzing_since_ts", None)
                        if target_finding_id and case_obj.get("active_finding_id") == target_finding_id:
                            case_obj.pop("active_finding_id", None)
                else:
                    case_obj["is_analyzing"] = False
                    case_obj.pop("analyzing_since_ts", None)
                    if target_finding_id and case_obj.get("active_finding_id") == target_finding_id:
                        case_obj.pop("active_finding_id", None)

    if followup_alert is not None:
        try:
            threading.Thread(
                target=run_agent_loop,
                args=(followup_alert,),
                daemon=True,
            ).start()
        except Exception:
            with _CASE_LOCK:
                case_obj["is_analyzing"] = False
                case_obj.pop("analyzing_since_ts", None)
                if case_obj.get("active_finding_id") == followup_alert.get("_target_finding_id"):
                    case_obj.pop("active_finding_id", None)
            raise


_EXEC_EVIDENCE_MARKERS = ("powershell", "sysmon", "encodedcommand", "reverse shell", "execve")


def _alerts_have_execution_evidence(alerts: List[dict]) -> bool:
    for item in alerts or []:
        if not isinstance(item, dict):
            continue
        if item.get("process_name") or item.get("process_id"):
            return True
        blob = f"{item.get('source', '')} {item.get('title', '')} {item.get('full_log', '')}".lower()
        if any(m in blob for m in _EXEC_EVIDENCE_MARKERS):
            return True
    return False


def _finding_has_execution_evidence(finding: dict) -> bool:
    if not isinstance(finding, dict):
        return False
    if finding.get("process_name") or finding.get("process_id"):
        return True
    return _alerts_have_execution_evidence(finding.get("alerts") or [])


def _resolve_target_finding(
    case_obj: dict,
    *,
    finding_id: Optional[str] = None,
    alert_id: Optional[str] = None,
    file_path: Optional[str] = None,
    primary_hash: Optional[str] = None,
    process_name: Optional[str] = None,
    alert_title: Optional[str] = None,
) -> Optional[dict]:
    if not isinstance(case_obj, dict):
        return None
    findings = [f for f in (case_obj.get("findings") or []) if isinstance(f, dict)]
    if not findings:
        return None
    resolved_id = _resolve_target_finding_id(
        case_obj,
        finding_id=finding_id,
        alert_id=alert_id,
        file_path=file_path,
        primary_hash=primary_hash,
        process_name=process_name,
        alert_title=alert_title,
    )
    if not resolved_id:
        return None
    return next((f for f in findings if f.get("id") == resolved_id), None)


def _case_has_execution_evidence(
    case_obj: dict,
    target_finding: Optional[dict] = None,
    *,
    allow_sibling_ep_proc: bool = False,
) -> bool:
    """Kiểm tra Finding mục tiêu (và tùy chọn sibling EP_PROC đang OPEN) hoặc Case chưa có Finding đã có bằng chứng thực thi hay chưa."""
    if not isinstance(case_obj, dict):
        return False
    findings = [f for f in (case_obj.get("findings") or []) if isinstance(f, dict)]
    if target_finding is not None or findings:
        if target_finding is not None and _finding_has_execution_evidence(target_finding):
            return True
        if allow_sibling_ep_proc:
            target_id = target_finding.get("id") if target_finding is not None else None
            for fnd in findings:
                if target_finding is not None:
                    if target_id is not None and fnd.get("id") == target_id:
                        continue
                    if fnd is target_finding:
                        continue
                if str(fnd.get("status") or "OPEN").strip().upper() != "OPEN":
                    continue
                if not str(fnd.get("finding_key") or "").startswith("EP_PROC:"):
                    continue
                if _finding_has_execution_evidence(fnd):
                    return True
        return False

    if case_obj.get("seen_processes"):
        return True
    return _alerts_have_execution_evidence(case_obj.get("incident_alerts") or [])


def _execute_case_analysis_step(
    *,
    alert_summary: dict,
    case_obj: dict,
    current_alert_id,
    slm_reason: str,
    replay_case_id,
    reset_verdict_history: bool,
    managed_by_replay: bool,
    is_malicious_redrop: bool = False,
    target_finding_id: Optional[str] = None,
    reset_case_replay: bool = False,
):
    is_manual_replay = bool(replay_case_id) and not bool(alert_summary.get("_followup_slm"))
    case_pending_mitre = bool(case_obj.pop("pending_mitre_refresh", False))
    src_ip = alert_summary.get("src_ip", "unknown")
    agent_id = str(alert_summary.get("agent_id") or "000")
    agent_name = str(alert_summary.get("agent") or "endpoint")
    agent_ip = alert_summary.get("agent_ip", "unknown")
    victim_ip = alert_summary.get("victim_ip", "unknown")
    file_path = alert_summary.get("file_path")
    process_name = alert_summary.get("process_name")
    process_id = alert_summary.get("process_id")
    primary_hash = alert_summary.get("primary_hash")
    if not primary_hash and alert_summary.get("file_hashes"):
        primary_hash = alert_summary.get("file_hashes")[0]

    target_finding = _resolve_target_finding(
        case_obj,
        finding_id=target_finding_id or alert_summary.get("_target_finding_id") or alert_summary.get("finding_id"),
        alert_id=current_alert_id,
        file_path=file_path,
        primary_hash=primary_hash,
        process_name=process_name,
        alert_title=alert_summary.get("title"),
    )
    if isinstance(target_finding, dict) and target_finding.get("id"):
        case_obj["active_finding_id"] = target_finding["id"]
    pending_mitre_refresh = bool(
        alert_summary.get("_pending_mitre_refresh")
        or (target_finding.get("pending_mitre_refresh") if isinstance(target_finding, dict) else False)
        or (case_pending_mitre and (target_finding is None or len(case_obj.get("findings") or []) <= 1))
    )

    is_fim = ("syscheck" in str(alert_summary.get("source", "")).lower() or
              bool(file_path) or
              str(alert_summary.get("rule_id")) in ["550", "554", "750"])
    is_empty_hash = is_empty_file_hash(primary_hash)
    has_exec_initial = _case_has_execution_evidence(case_obj, target_finding, allow_sibling_ep_proc=False)
    is_pure_static_fim_base = (
        is_fim
        and (alert_summary.get("event_type") in ["added", "modified"])
        and not (process_name or process_id)
        and not is_malicious_redrop
    )
    is_pure_static_fim = is_pure_static_fim_base and not has_exec_initial

    ip_display = f"SRC: {src_ip}" if (src_ip and src_ip != "unknown") else f"Host: {victim_ip}"
    log_event("ALERT", f"[{case_obj['id']}] Nhận cảnh báo mới ({slm_reason}): {alert_summary.get('title')} ({ip_display})")

    # =========================================================================
    # QUY TẮC 4: DETERMINISTIC ORCHESTRATION BẰNG PYTHON (TI PRE-ENRICHMENT)
    # =========================================================================
    tool_history = []
    pre_enriched_hash_result = None

    if primary_hash:
        if is_empty_file_hash(primary_hash):
            pre_enriched_hash_result = "[TI Hash] Tep rong 0 byte (empty file hash) — bo qua tra cuu VirusTotal/MISP. Verdict: UNKNOWN"
        else:
            try:
                pre_enriched_hash_result = tool_check_file_hash(primary_hash)
                tool_history.append({
                    "role": "tool",
                    "content": str(pre_enriched_hash_result),
                    "name": "tool_check_file_hash"
                })
            except Exception as ex:
                pre_enriched_hash_result = f"[TI Hash] Lỗi khi tra cứu hash {primary_hash}: {ex}. Status: TI_ERROR / UNKNOWN"
                log_event("ERROR", pre_enriched_hash_result)

    # =========================================================================
    # GIAI ĐOẠN 1 (FAST CONTAINMENT): PHẢN ỨNG TỨC THÌ TẠI MÁY TRẠM QUA WAZUH AR
    # =========================================================================
    is_endpoint_event = is_fim or (src_ip in ["unknown", None, ""])
    valid_agent, validated_agent_id = validate_target_agent(agent_id)
    clean_agent_id = validated_agent_id if valid_agent else agent_id.strip()
    is_malicious_ti = bool(
        pre_enriched_hash_result and "VERDICT: MALICIOUS" in str(pre_enriched_hash_result).upper()
    )
    alert_level = int(alert_summary.get("level", 0) or 0)

    phase1_info = None
    if not is_manual_replay and is_endpoint_event and valid_agent:
        allow_phase1, _phase1_reason = should_allow_auto_phase1(
            agent_id=clean_agent_id,
            file_path=file_path,
            alert_level=alert_level,
            is_malicious_ti=is_malicious_ti,
            pre_enriched_hash_result=pre_enriched_hash_result,
            case_id=case_obj["id"],
        )
        if allow_phase1:
            phase1_info = execute_phase1_fast_containment(
                agent_id=clean_agent_id,
                agent_name=agent_name,
                victim_ip=victim_ip,
                file_path=file_path,
                process_name=process_name,
                process_id=process_id,
                reason=alert_summary.get("title", "Phát hiện tệp/tiến trình độc hại trên Endpoint"),
                case_id=case_obj["id"],
            )

    if is_endpoint_event:
        system_prompt = (
            "Ban la AI SOC Analyst tu hanh cap cao. Day la su kien giam sat FIM / Endpoint EDR tren may tram:\n"
            "1. Su dung ket qua Threat Intel ma hash da duoc cung cap san (TUYET DOI KHONG tu bia dat so luong engine VirusTotal).\n"
            "2. Neu co chuoi Base64 hoac command ma hoa, goi tool_decode_base64 de giai ma.\n"
            "3. AN TOAN FIREWALL: Day la su kien Endpoint noi bo (src_ip la 'unknown'), TUYET DOI KHONG goi tool_block_firewall_ip.\n"
            "4. TIEU CHI PHAN LOAI KHACH QUAN DUA TREN BANG CHUNG (EVIDENCE-BASED RUBRIC):\n"
            "   - TRUE POSITIVE: CHI ket luan khi Threat Intel (VirusTotal/MISP) xac nhan MALICIOUS HOAC co bang chung thuc thi / duy tri truy cap doc hai ro rang (reverse shell, ket noi C2, chay lenh/script doc hai, webshell, khai thac xac thuc).\n"
            "   - UNKNOWN: Canh bao FIM thay doi/them tep don le (ke ca mac dinh Wazuh Rule 550 / MITRE T1565.001) ma hash la 404 Not Found / TI_ERROR / UNKNOWN / 0-byte rong VA KHONG co tien trinh bat thuong (process_name rong/null) hay payload doc hai — TUYET DOI KHONG suy dien TRUE POSITIVE chi tu Rule 550, T1565.001 hay su co cu cua tep khac tren cung may.\n"
            "   - FALSE POSITIVE: Khi Threat Intel xac nhan CLEAN hoac bang chung the hien hoat dong he dieu hanh / runtime ung dung hop le.\n"
            "   - SUSPICIOUS: Khi co dau hieu bat thuong ve vi tri tep thuc thi/script hoac hanh vi nghi van nhung chua du ket luan.\n"
            "5. PHAN UNG MAY TRAM 2 GIAI DOAN (Wazuh Active Response tool_wazuh_endpoint_response — CHI KHI Giai doan 1 da kich hoat va da co bang chung doc hai/co lap):\n"
            "   - Neu Giai doan 1 da kich hoat va tep doc hai CHUA DUOC THUC THI hoac KHONG CO KHA NANG LAY LAN NGANG, goi tool_wazuh_endpoint_response(action='release_isolation') de MO TICKET DE XUAT GO CO LAP MANG (Pending Revert Proposal) cho SOC Commander xac nhan trong Controls & Approvals, VAN GIU CACH LY FILE.\n"
            "   - Neu ma doc DA DUOC THUC THI (co tien trinh Sysmon/Auditd/PowerShell/Reverse shell) VA CO NGUY CO LAY LAN / KET NOI C2 (T1021, T1570, T1059), goi tool_wazuh_endpoint_response(action='keep_isolated') de GIU CO LAP MANG.\n"
            "6. Cuoi cung, tra ve DUY NHAT mot doi tuong JSON hop le (khong kem van ban ngoai JSON) theo cau truc:\n"
            '   {"verdict": "<1 nhan ket luan>", "mitre": ["T1xxx"], "threat_intelligence": "<ket qua TI Hash>", "reasoning": "<nguyen nhan & bien phap bang tieng Viet>"}\n'
            '   - "verdict" CHI duoc la 1 trong 4 gia tri: "TRUE POSITIVE", "FALSE POSITIVE", "SUSPICIOUS", "UNKNOWN".\n'
            '   - "mitre" la mang JSON cac ma ky thuat ATT&CK co bang chung truc tiep trong su kien nay (neu khong co hoac khong xac nhan thi de []).'
        )
    else:
        system_prompt = (
            "Ban la AI SOC Analyst tu hanh cap cao. Day la canh bao TAN CONG MANG (Network IDS / Firewall) tu pfSense/Suricata/Wazuh:\n"
            "1. Kiem tra danh tieng IP nguon tan cong (src_ip) bang tool_check_ip_reputation va tool_check_ip_context.\n"
            "2. Neu co chuoi Base64 hoac command ma hoa, goi tool_decode_base64 de giai ma.\n"
            "3. Chon ky thuat MITRE ATT&CK DUA TREN thong ke dac trung ky thuat thuc te (so cong dich, so IP dich, ti le TCP SYN, toc do goi/s) va bang chung log goc; co the dung tool_lookup_mitre_attack de xac minh mo ta ky thuat.\n"
            "   - QUY TAC BANG CHUNG TANG MANG (L3/L4 vs L7): Neu chi co goi tin tang mang L3/L4 bi firewall chan (nhu filterlog TCP/UDP) ma KHONG co payload ung dung L7, URI HTTP, tien trinh endpoint hay log xac thuc/dang nhap, TUYET DOI KHONG suy dien cac ky thuat tang ung dung L7, chiem quyen he thong, hay xac thuc/dang nhap.\n"
            "4. HANH DONG CHAN FIREWALL BAT BUOC: Neu canh bao la hanh vi quet mang (Nmap/Scan/RDP Probe), tan cong Web, Brute-force, hoac ket noi trai phep tu IP thuoc mang WAN ben ngoai (192.168.63.x) hoac Internet (va IP nguon co Verdict MALICIOUS hoac SUSPICIOUS / ATTACKER), BAT BUOC goi ngay tool_block_firewall_ip de chan src_ip tren pfSense va ket luan TRUE POSITIVE!\n"
            "5. AN TOAN FIREWALL: Chi chan src_ip cua ke tan cong, TUYET DOI KHONG chan victim_ip/dest_ip.\n"
            "6. Cuoi cung, tra ve DUY NHAT mot doi tuong JSON hop le (khong kem van ban ngoai JSON) theo cau truc:\n"
            '   {"verdict": "<1 nhan ket luan>", "mitre": ["T1xxx"], "threat_intelligence": "<ket qua TI IP/Hash>", "reasoning": "<nguyen nhan & bien phap bang tieng Viet>"}\n'
            '   - "verdict" CHI duoc la 1 trong 4 gia tri: "TRUE POSITIVE", "FALSE POSITIVE", "SUSPICIOUS", "UNKNOWN".\n'
            '   - "mitre" la mang JSON cac ma ky thuat ATT&CK co bang chung thuc te trong su kien nay; KHONG dua vao "mitre" cac ma bi loai tru hoac chua du bang chung.'
        )

    # Làm gọn payload gửi cho LLM để tránh hiểu nhầm agent_ip="unknown" của Syslog là sự kiện FIM
    prompt_payload = dict(alert_summary)
    prompt_payload.pop("_replay_case_id", None)
    prompt_payload.pop("_followup_slm", None)
    prompt_payload.pop("_followup_reason", None)
    prompt_payload.pop("_reset_verdict_history", None)
    prompt_payload.pop("_managed_by_replay", None)
    prompt_payload.pop("_target_finding_id", None)
    prompt_payload.pop("_reset_case_replay", None)
    prompt_payload.pop("_followup_depth", None)
    prompt_payload.pop("_pending_mitre_refresh", None)
    if not is_fim and src_ip not in ["unknown", None, ""]:
        prompt_payload.pop("file_path", None)
        prompt_payload.pop("event_type", None)
        if prompt_payload.get("agent_ip") == "unknown":
            prompt_payload.pop("agent_ip", None)
        if not prompt_payload.get("primary_hash"):
            prompt_payload.pop("primary_hash", None)
            prompt_payload.pop("file_hashes", None)

    user_prompt = f"Phan tich canh bao SOC thuoc Case {case_obj['id']} ({slm_reason}): {json.dumps(prompt_payload, ensure_ascii=False)}"
    memory_ctx = get_agent_memory_context(
        src_ip=src_ip,
        agent_id=agent_id,
        file_path=file_path,
        primary_hash=primary_hash,
        case_id=case_obj["id"],
        finding_id=(target_finding or {}).get("id") or target_finding_id,
    )
    if memory_ctx:
        user_prompt += f"\n{memory_ctx}"

    if isinstance(target_finding, dict):
        finding_view = _finding_feature_view(case_obj, target_finding)
        scoped_src = _scoped_src_ip(case_obj, target_finding)
        if not scoped_src and not is_endpoint_event and str(alert_summary.get("rule_id") or "").strip() == "100101":
            clean_src = str(src_ip or "").strip()
            if clean_src and clean_src.lower() not in ("unknown", "none", "n/a", ""):
                scoped_src = clean_src
        finding_features = compute_case_features(
            finding_view,
            src_ip=scoped_src if not is_endpoint_event else None,
        )
        target_finding["features"] = finding_features
    else:
        finding_features = compute_case_features(
            case_obj,
            src_ip=src_ip if (not is_endpoint_event and str(alert_summary.get("rule_id") or "").strip() == "100101") else None,
        )
        case_obj["features"] = finding_features
    features_ctx = format_features_for_prompt(finding_features)
    if features_ctx:
        user_prompt += f"\n[Thong ke dac trung ky thuat (Facts Only)]:\n{features_ctx}"

    if is_manual_replay:
        user_prompt += (
            "\n[Che do Replay Kiem toan Khach quan]: Hay danh gia lai KHACH QUAN toan bo bang chung goc "
            "va thong ke dac trung ky thuat cua Case. TUYET DOI KHONG ket luan FALSE POSITIVE "
            "chi vi IP nguon da nam trong danh sach chan SOC_BLOCKLIST hay da duoc xu ly truoc do."
        )
    if is_endpoint_event and not reset_verdict_history and case_obj.get("analysis_history"):
        prior_artifacts = []
        seen_prior = set()
        cur_fp_low = str(file_path or "").strip().lower()
        cur_proc_low = str(process_name or "").strip().lower()
        for hist_item in case_obj.get("analysis_history", []):
            if not isinstance(hist_item, dict):
                continue
            h_aid = str(hist_item.get("alert_id") or "").strip()
            if current_alert_id and h_aid == str(current_alert_id).strip():
                continue
            h_fp = str(hist_item.get("file_path") or "").strip()
            h_proc = str(hist_item.get("process_name") or "").strip()
            h_title = str(hist_item.get("title") or "").strip()
            if not current_alert_id and h_fp.lower() == cur_fp_low and h_proc.lower() == cur_proc_low:
                continue
            desc = ", ".join(p for p in [f"file={h_fp}" if h_fp else "", f"proc={h_proc}" if h_proc else ""] if p) or h_title
            if not desc:
                continue
            label = f"{h_aid} ({desc})" if h_aid else desc
            if label not in seen_prior:
                seen_prior.add(label)
                prior_artifacts.append(label)
            if len(prior_artifacts) >= 3:
                break
        if prior_artifacts:
            target_artifact = file_path or process_name or alert_summary.get("title") or "canh bao hien tai"
            user_prompt += (
                f"\n[Pham vi phan tich doc lap trong {case_obj['id']}]: Luot nay CHI danh gia rieng cho "
                f"'{target_artifact}' (Alert ID: {current_alert_id or 'N/A'}). "
                f"Cac thuc the da ghi nhan truoc do trong cung Case: {'; '.join(prior_artifacts)}. "
                f"Hay phan tich DOC LAP theo bang chung cua rieng canh bao nay (KHONG suy dien tu thuc the khac neu khong co bang chung lien ket tien trinh/lenh/hash) va ghi ro ten tep/tien trinh dang danh gia trong tieu de ket luan."
            )
    if is_malicious_redrop:
        redrop_cnt = int(case_obj.get("redrop_count", 1) or 1)
        user_prompt += (
            f"\n[Canh bao Persistence / Tai xuat hien tep doc hai (Re-drop #{redrop_cnt})]: "
            f"Tệp '{file_path or 'unknown'}' (hash={primary_hash or 'N/A'}) ĐÃ TỪNG BỊ CÁCH LY / xác nhận độc hại trước đó "
            f"nhưng vừa tái xuất hiện (Tái xuất hiện tệp độc hại — nghi ngờ Dropper/Persistence đang hoạt động trên Agent {agent_id}). "
            f"Bắt buộc xem xét nâng mức cô lập lên 'keep_isolated' nếu nguy cơ còn tồn tại."
        )
    if pre_enriched_hash_result:
        user_prompt += f"\n[Ket qua Threat Intelligence kiem tra ma hash {primary_hash}]: {pre_enriched_hash_result}"
    if phase1_info and phase1_info.get("executed"):
        user_prompt += (
            f"\n[Phan ung nhanh Giai doan 1 da thuc thi tren Agent {agent_id}]: "
            f"Da cach ly file '{phase1_info.get('quarantined_file') or 'N/A'}', "
            f"dung tien trinh '{phase1_info.get('killed_process') or 'N/A'}' va CO LAP MANG TAM THOI. "
            f"Hay dieu tra xem ma doc da thuc thi va co nguy co lay lan khong de goi tool_wazuh_endpoint_response (release_isolation hoac keep_isolated)."
        )

    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt}
    ]

    final_text = ""
    has_blocked_ip = False
    phase2_action_taken = None

    for step in range(5):
        # Ở bước cuối cùng (step == 4), không gửi tools nữa để ép Qwen phải ra kết luận văn bản
        current_tools = TOOLS_SCHEMA if step < 4 else None
        try:
            resp = call_ollama(messages, current_tools)
        except Exception as e:
            log_event("ERROR", f"Không kết nối được Ollama: {e}")
            final_text = f"Lỗi kết nối bộ não AI Ollama ({e}). Cảnh báo đã được ghi nhận."
            break

        msg = resp.get("message", {})
        messages.append(msg)

        tool_calls = msg.get("tool_calls", [])
        if not tool_calls or step == 4:
            content_val = msg.get("content", "").strip()
            thinking_val = msg.get("thinking", "").strip()
            final_text = content_val or thinking_val

            if not content_val:
                messages.append({
                    "role": "user",
                    "content": (
                        "Hay tong hop cac ket qua tra cuu TI & Tool o tren va tra ve DUY NHAT mot doi tuong JSON hop le:\n"
                        '{"verdict": "<1 nhan: TRUE POSITIVE | FALSE POSITIVE | SUSPICIOUS | UNKNOWN>", "mitre": ["<ma MITRE co bang chung>"], "threat_intelligence": "<ket qua TI>", "reasoning": "<nguyen nhan & bien phap bang tieng Viet>"}'
                    ),
                })
                try:
                    summary_resp = call_ollama(messages, None)
                    s_msg = summary_resp.get("message", {})
                    s_content = s_msg.get("content", "").strip()
                    s_thinking = s_msg.get("thinking", "").strip()
                    if s_content:
                        final_text = s_content
                    elif s_thinking:
                        final_text = s_thinking
                except Exception as ex:
                    log_event("WARNING", f"Lỗi tổng hợp kết luận: {ex}")

            if not final_text:
                final_text = "Đã hoàn tất phân tích và thực thi các biện pháp phòng vệ."
            break

        for call in tool_calls:
            fn_name = call["function"]["name"]
            fn_args = call["function"]["arguments"]
            if isinstance(fn_args, str):
                try:
                    fn_args = json.loads(fn_args)
                except Exception:
                    fn_args = {}
            log_event("THOUGHT", f"Qwen gọi hàm: {fn_name}({json.dumps(fn_args)})")

            # SAFETY POLICY GATE TẬP TRUNG (Chặn IP bảo vệ/victim, restore_file tự động, OS path traversal, lệch trạng thái & rate-limit)
            if is_manual_replay and fn_name not in READ_ONLY_TOOLS:
                result = (
                    f"[REPLAY AUDIT MODE] Bỏ qua thực thi lệnh '{fn_name}' xuống Firewall/Endpoint "
                    f"vì đang ở chế độ Replay kiểm toán chỉ đọc."
                )
            else:
                has_exec_llm = _case_has_execution_evidence(
                    case_obj,
                    target_finding,
                    allow_sibling_ep_proc=is_malicious_ti,
                )
                safety_ctx = {
                    "case_id": case_obj["id"],
                    "is_fim": is_fim,
                    "is_empty_hash": is_empty_hash,
                    "is_pure_static_fim": is_pure_static_fim_base and not has_exec_llm,
                    "src_ip": src_ip,
                    "agent_ip": agent_ip,
                    "victim_ip": victim_ip,
                    "phase1_executed": bool(phase1_info and phase1_info.get("executed")),
                    "pre_enriched_hash_result": pre_enriched_hash_result,
                }
                gate_allowed, gate_deny_msg = evaluate_llm_action_safety(fn_name, fn_args, safety_ctx)
                if not gate_allowed:
                    result = gate_deny_msg

                # AN TOÀN FIREWALL (QUY TẮC 2 & 6):
                elif fn_name == "tool_block_firewall_ip":
                    if fn_name in TOOLS_MAP:
                        result = TOOLS_MAP[fn_name](**fn_args)
                        if "Thành công" in str(result) or "đã nằm trong danh sách chặn" in str(result):
                            has_blocked_ip = True
                    else:
                        result = f"Ham {fn_name} khong ton tai."

                # DETERMINISTIC PRE-ENRICHMENT AVOIDANCE (QUY TẮC 4):
                elif fn_name == "tool_check_file_hash" and pre_enriched_hash_result:
                    arg_hash = str(fn_args.get("file_hash", "")).strip().lower()
                    if primary_hash and arg_hash == primary_hash.lower():
                        result = pre_enriched_hash_result
                    else:
                        result = TOOLS_MAP[fn_name](**fn_args) if fn_name in TOOLS_MAP else "Ham khong ton tai."
                else:
                    if fn_name in TOOLS_MAP:
                        call_args = dict(fn_args or {})
                        if fn_name == "tool_wazuh_endpoint_response":
                            from core.contingency_room import (
                                clear_pending_isolation_revert_proposal,
                                propose_phase2_release_isolation,
                            )

                            chosen_act = str(call_args.get("action", "")).strip().lower()
                            target_aid = str(call_args.get("agent_id", "") or agent_id).strip()
                            if chosen_act == "release_isolation":
                                prop_reason = (
                                    str(call_args.get("reason") or "").strip()
                                    or "Tệp độc hại chưa thực thi / không có hành vi lây lan -> Đề xuất gỡ cô lập mạng (giữ cách ly file), chờ SOC Commander xác nhận"
                                )
                                ok_prop, prop_res, prop_msg = propose_phase2_release_isolation(
                                    agent_id=target_aid,
                                    reason=prop_reason,
                                    case_id=case_obj["id"],
                                    proposed_by="AI_SOAR",
                                )
                                result = prop_msg
                                if ok_prop:
                                    phase2_action_taken = "propose_release_isolation"
                                    dec_id_str = str(((prop_res or {}).get("decision") or {}).get("id") or "")
                                    log_event(
                                        "ACTION",
                                        f"⏳ [PHASE 2 - PROPOSE RELEASE] Agent {target_aid}: Đã tạo đề xuất gỡ cô lập mạng ({dec_id_str}) — "
                                        "chờ SOC Commander xác nhận tại Controls & Approvals (giữ cách ly file).",
                                    )
                            else:
                                call_args.setdefault("case_id", case_obj["id"])
                                call_args["caller"] = "llm_auto"
                                result = TOOLS_MAP[fn_name](**call_args)
                                if chosen_act == "keep_isolated":
                                    if not (str(result).startswith("Lỗi") or str(result).startswith("Từ chối")):
                                        phase2_action_taken = "keep_isolated"
                                        clear_pending_isolation_revert_proposal(
                                            target_aid,
                                            reason=str(call_args.get("reason") or "Nâng mức cô lập lên ISOLATED (LOCKED)"),
                                        )
                                elif chosen_act == "fast_contain" and not phase1_info:
                                    phase1_info = STATE.get("endpoint_containment", {}).get(target_aid)
                        else:
                            result = TOOLS_MAP[fn_name](**call_args)
                    else:
                        result = f"Ham {fn_name} khong ton tai."

            tool_msg = {"role": "tool", "content": str(result), "name": fn_name}
            messages.append(tool_msg)
            tool_history.append(tool_msg)

    if not final_text:
        final_text = "Đã hoàn tất quá trình điều tra sự cố."

    # Nếu là sự kiện mạng có src_ip hợp lệ mà Qwen chưa kịp gọi tool_check_ip_reputation, tự động bổ sung TI cho src_ip
    if not is_fim and src_ip and src_ip != "unknown":
        checked_src_ti = any(
            item.get("name") == "tool_check_ip_reputation" and src_ip in str(item.get("content", ""))
            for item in tool_history
        )
        if not checked_src_ti:
            try:
                ip_ti_res = tool_check_ip_reputation(src_ip)
                tool_history.insert(0, {"role": "tool", "content": str(ip_ti_res), "name": "tool_check_ip_reputation"})
            except Exception:
                pass

    mitre_tags = extract_mitre_tags(final_text, alert_summary.get("mitre"), tool_history)
    ti_summary = extract_ti_summary(tool_history, preferred_ip=src_ip if not is_fim else None)

    verdict = parse_verdict(
        final_text,
        has_blocked_ip=has_blocked_ip,
        is_fim=is_fim,
        ti_summary=ti_summary,
        primary_hash=primary_hash
    )

    max_crosscheck_retries = _get_max_crosscheck_retries()
    crosscheck_warning = _check_mitre_feature_consistency(
        mitre_tags,
        finding_features,
        alert_summary,
        case_obj,
        finding_obj=target_finding,
    )
    crosscheck_reasked = False
    retry_idx = 0
    while crosscheck_warning and retry_idx < max_crosscheck_retries:
        retry_idx += 1
        crosscheck_reasked = True
        log_event("WARNING", f"[{case_obj['id']}] Cross-check lần {retry_idx}: {crosscheck_warning}")
        kb_tool_evidence: List[str] = []
        for item in tool_history:
            if item.get("name") == "tool_lookup_mitre_attack":
                kb_out = str(item.get("content", "")).strip()
                if "[MITRE ATT&CK] [" in kb_out and "Không tìm thấy" not in kb_out and kb_out not in kb_tool_evidence:
                    kb_tool_evidence.append(kb_out)
        kb_block = ""
        if kb_tool_evidence:
            kb_block = (
                "\n[Ket qua tra cuu MITRE ATT&CK KB hop le da co trong phien nay]:\n"
                + "\n".join(f"- {entry}" for entry in kb_tool_evidence)
                + "\n"
            )
        retry_prompt = (
            f"[Kiem tra tinh nhat quan bang chung (Cross-Check #{retry_idx})]: {crosscheck_warning}\n"
            f"{features_ctx}\n"
            f"{kb_block}"
            "Hay danh gia lai khach quan dua tren thong ke thuc te va bang chung log goc (L3/L4 vs L7), "
            "giu suy luan ngan gon va tra ve DUY NHAT mot doi tuong JSON hop le:\n"
            '{"verdict": "<1 nhan: TRUE POSITIVE | FALSE POSITIVE | SUSPICIOUS | UNKNOWN>", "mitre": ["<ma MITRE hop le trong KB>"], "threat_intelligence": "<ket qua TI>", "reasoning": "<ly do bang tieng Viet>"}'
        )
        messages.append({"role": "user", "content": retry_prompt})
        try:
            retry_resp = call_ollama(messages, None)
            r_msg = retry_resp.get("message", {})
            messages.append(r_msg)
            r_text = (r_msg.get("content") or r_msg.get("thinking") or "").strip()
            if r_text:
                final_text = r_text
                mitre_tags = extract_mitre_tags(final_text, alert_summary.get("mitre"), tool_history)
                verdict = parse_verdict(
                    final_text,
                    has_blocked_ip=has_blocked_ip,
                    is_fim=is_fim,
                    ti_summary=ti_summary,
                    primary_hash=primary_hash,
                )
        except Exception as ex:
            log_event("WARNING", f"[{case_obj['id']}] Lỗi khi re-ask cross-check: {ex}")
            break
        crosscheck_warning = _check_mitre_feature_consistency(
            mitre_tags,
            finding_features,
            alert_summary,
            case_obj,
            finding_obj=target_finding,
        )

    if crosscheck_warning:
        log_event("WARNING", f"[{case_obj['id']}] {crosscheck_warning}")

    # Cơ chế đảm bảo thực thi chặn tự động (Deterministic SOAR Enforcement) khi phát hiện tấn công mạng từ WAN Attacker
    if (not is_manual_replay and not is_fim and not has_blocked_ip and
            src_ip and src_ip != "unknown" and
            src_ip not in [agent_ip, victim_ip] and
            is_external_wan_ip(src_ip) and
            verdict in ["TRUE POSITIVE", "SUSPICIOUS"]):
        title_lower = (str(alert_summary.get("title", "")) + " " + str(alert_summary.get("full_log", ""))).lower()
        is_attack_traffic = (
            verdict == "TRUE POSITIVE" or
            any(k in title_lower for k in [
                "scan", "nmap", "exploit", "attack", "blocked traffic", "brute",
                "sql", "sqli", "rce", "shell", "terminal server",
                "/etc/passwd", "web_server", "web application", "information leak",
                "traversal", "nikto", "disclosure", "injection", "xss", "lfi", "rfi",
                "et web", "et scan", "et exploit",
            ])
        )
        if is_attack_traffic:
            ip_ok, ip_chk_msg = validate_blockable_ip(src_ip)
            if not ip_ok:
                record_guardrail_event(
                    rule_code="GRD_PROTECTED_OR_VICTIM_IP",
                    tool="tool_block_firewall_ip",
                    action="auto_block_ip",
                    target=src_ip,
                    reason=ip_chk_msg,
                    caller="system_soar",
                    case_id=case_obj["id"],
                )
            else:
                already_blocked = src_ip in (STATE.get("stats", {}).get("blocked_ips") or [])
                rl_ok, rl_msg = check_and_record_rate_limit("firewall_block", already_recorded=already_blocked)
                if not rl_ok:
                    record_guardrail_event(
                        rule_code="GRD_BLAST_RADIUS_RATE_LIMIT",
                        tool="tool_block_firewall_ip",
                        action="auto_block_ip",
                        target=src_ip,
                        reason=f"Từ chối chặn [SAFETY GATE]: {rl_msg}",
                        caller="system_soar",
                        case_id=case_obj["id"],
                    )
                else:
                    reason_str = alert_summary.get("title", "Network Attack from External WAN")
                    log_event("THOUGHT", f"Kích hoạt SOAR tự động chặn IP tấn công ngoại vi: tool_block_firewall_ip({{\"ip\": \"{src_ip}\"}})")
                    block_res = tool_block_firewall_ip(ip=src_ip, reason=reason_str)
                    if "Thành công" in str(block_res) or "đã nằm trong danh sách chặn" in str(block_res):
                        has_blocked_ip = True
                        verdict = "TRUE POSITIVE"

    # =========================================================================
    # GIAI ĐOẠN 2 (POST-INVESTIGATION ENFORCEMENT): GIỮ HOẶC MỞ CÔ LẬP MÁY TRẠM
    # =========================================================================
    endpoint_response_summary = None
    if not is_manual_replay and valid_agent and is_endpoint_event and (phase1_info or verdict == "TRUE POSITIVE"):
        if not phase1_info:
            rl_ok, rl_msg = check_and_record_rate_limit("endpoint_contain", already_recorded=False)
            if rl_ok:
                phase1_info = execute_phase1_fast_containment(
                    agent_id=clean_agent_id,
                    agent_name=agent_name,
                    victim_ip=victim_ip,
                    file_path=file_path,
                    process_name=process_name,
                    process_id=process_id,
                    reason=alert_summary.get("title", "Phát hiện mối đe dọa TRUE POSITIVE trên Endpoint"),
                    case_id=case_obj["id"],
                )
            else:
                record_guardrail_event(
                    rule_code="GRD_BLAST_RADIUS_RATE_LIMIT",
                    tool="execute_phase1_fast_containment",
                    action="fast_contain",
                    target=clean_agent_id,
                    reason=f"Từ chối Wazuh AR [SAFETY GATE]: {rl_msg}",
                    caller="system_phase2",
                    case_id=case_obj["id"],
                )

        if phase1_info and not phase2_action_taken:
            has_exec_final = _case_has_execution_evidence(
                case_obj,
                target_finding,
                allow_sibling_ep_proc=(is_malicious_ti or verdict == "TRUE POSITIVE"),
            )
            is_pure_static_fim_final = is_pure_static_fim_base and not has_exec_final
            text_corpus = (
                str(alert_summary.get("source", "")) + " " +
                str(alert_summary.get("title", "")) + " " +
                str(alert_summary.get("full_log", "")) + " " +
                " ".join(mitre_tags or [])
            ).lower()
            has_process_evidence = bool(process_name or process_id) or has_exec_final or any(
                k in text_corpus
                for k in ["sysmon", "execve", "command_line", "powershell", "reverse shell", "worm", "ransomware", "lateral movement"]
            )
            has_spreading_mitre = any(
                tid in " ".join(mitre_tags or []).upper()
                for tid in ["T1021", "T1570", "T1059", "T1071", "T1053"]
            )
            is_executed_and_spreading = (has_process_evidence or has_spreading_mitre or is_malicious_redrop) and not is_pure_static_fim_final
            host_locked = (
                str(((STATE.get("endpoint_containment") or {}).get(clean_agent_id) or {}).get("isolation_status") or "")
                .strip()
                .upper()
                == "ISOLATED (LOCKED)"
            )

            from core.contingency_room import (
                clear_pending_isolation_revert_proposal,
                propose_phase2_release_isolation,
            )

            if is_executed_and_spreading:
                keep_reason = (
                    "Tệp độc hại tái xuất hiện sau khi đã cách ly (nghi ngờ cơ chế Persistence/Dropper đang hoạt động)"
                    if is_malicious_redrop
                    else "Mã độc đã thực thi và có nguy cơ lây lan mạng / C2"
                )
                res_p2 = str(
                    tool_wazuh_endpoint_response(
                        agent_id=clean_agent_id,
                        action="keep_isolated",
                        file_path=file_path or "",
                        reason=keep_reason,
                        case_id=case_obj["id"],
                        caller="system",
                    )
                )
                if not (res_p2.startswith("Lỗi") or res_p2.startswith("Từ chối")):
                    phase2_action_taken = "keep_isolated"
                    clear_pending_isolation_revert_proposal(clean_agent_id, reason=keep_reason)
            elif host_locked:
                log_event(
                    "ACTION",
                    f"🔒 [PHASE 2 - MONOTONIC LOCK] Agent {clean_agent_id} đã ở trạng thái ISOLATED (LOCKED) — giữ nguyên khóa cô lập mạng, bỏ qua release_isolation.",
                )
                phase2_action_taken = "keep_isolated"
            else:
                phase1_iso_ok = (
                    bool((phase1_info or {}).get("executed"))
                    and str((phase1_info or {}).get("isolation_status") or "").upper() != "FAILED"
                )
                if not phase1_iso_ok:
                    log_event(
                        "WARNING",
                        f"⚠️ [PHASE 2] Bỏ qua đề xuất gỡ cô lập trên Agent {clean_agent_id} vì Phase 1 chưa cô lập thành công.",
                    )
                else:
                    ok_prop, prop_res, prop_msg = propose_phase2_release_isolation(
                        agent_id=clean_agent_id,
                        reason="Tệp độc hại chưa thực thi / không có hành vi lây lan -> Đề xuất gỡ cô lập mạng (giữ cách ly file), chờ SOC Commander xác nhận",
                        case_id=case_obj["id"],
                        proposed_by="AI_SOAR",
                    )
                    if ok_prop:
                        phase2_action_taken = "propose_release_isolation"
                        dec_id_str = str(((prop_res or {}).get("decision") or {}).get("id") or "")
                        log_event(
                            "ACTION",
                            f"⏳ [PHASE 2 - PROPOSE RELEASE] Agent {clean_agent_id}: Đã tạo đề xuất gỡ cô lập mạng ({dec_id_str}) — "
                            "chờ SOC Commander xác nhận tại Controls & Approvals (giữ cách ly file).",
                        )
                    else:
                        log_event("WARNING", f"⚠️ [PHASE 2] Không thể tạo đề xuất gỡ cô lập cho Agent {clean_agent_id}: {prop_msg}")

    if phase2_action_taken == "keep_isolated":
        target_ep = clean_agent_id if valid_agent else "endpoint"
        endpoint_response_summary = f"⚡ Phase 1: Cách ly & Cô lập tạm thời Agent {target_ep} -> 🔒 Phase 2: Giữ khóa cô lập mạng"
    elif phase2_action_taken == "propose_release_isolation":
        target_ep = clean_agent_id if valid_agent else "endpoint"
        endpoint_response_summary = (
            f"⚡ Phase 1: Cách ly & Cô lập tạm thời Agent {target_ep} -> "
            f"⏳ Phase 2: Đã tạo đề xuất gỡ cô lập mạng (Chờ xác nhận tại Controls & Approvals · Giữ cách ly file)"
        )
    elif phase2_action_taken == "release_isolation":
        target_ep = clean_agent_id if valid_agent else "endpoint"
        endpoint_response_summary = f"⚡ Phase 1: Cách ly & Cô lập tạm thời Agent {target_ep} -> 🔓 Phase 2: Đã mở cô lập mạng (Vẫn giữ cách ly file)"

    # Cập nhật thống kê STATE (QUY TẮC 8)
    if not replay_case_id:
        if verdict == "TRUE POSITIVE":
            STATE["stats"]["true_positives"] += 1
        elif verdict == "FALSE POSITIVE":
            STATE["stats"]["false_positives"] += 1
        elif verdict == "SUSPICIOUS":
            STATE["stats"]["suspicious"] += 1
        elif verdict == "UNKNOWN":
            STATE["stats"]["unknown"] += 1

    parsed_output = parse_structured_ai_output(final_text)
    summary_payload = dict(parsed_output) if isinstance(parsed_output, dict) else None
    if summary_payload is not None:
        if verdict and (not summary_payload.get("verdict") or (has_blocked_ip and verdict == "TRUE POSITIVE")):
            summary_payload["verdict"] = verdict
        if mitre_tags:
            summary_payload["mitre"] = mitre_tags
    formatted_summary = format_structured_summary(summary_payload, final_text)

    replace_mitre = pending_mitre_refresh or (crosscheck_reasked and not crosscheck_warning)

    effective_finding_id = target_finding["id"] if isinstance(target_finding, dict) else target_finding_id
    effective_finding_key = (
        target_finding.get("finding_key")
        if isinstance(target_finding, dict)
        else alert_summary.get("finding_key")
    )

    # Cập nhật Case Management & Liên kết đa miền
    with _CASE_LOCK:
        finalize_case_analysis(
            case_obj["id"],
            verdict=verdict,
            mitre_tags=mitre_tags,
            ti_summary=ti_summary,
            summary_text=formatted_summary,
            has_blocked_ip=has_blocked_ip,
            endpoint_response=endpoint_response_summary,
            reset_verdict_history=reset_verdict_history,
            reset_mitre_tags=replace_mitre,
            crosscheck_warning=crosscheck_warning or "",
            alert_id=current_alert_id,
            file_path=file_path,
            primary_hash=primary_hash,
            process_name=process_name,
            alert_title=alert_summary.get("title"),
            finding_id=effective_finding_id,
            reset_case_replay=bool(reset_case_replay or (reset_verdict_history and not alert_summary.get("_target_finding_id"))),
        )
        # Giữ is_analyzing=True trong suốt phần còn lại của _execute_case_analysis_step (bao gồm save_persistent_state)
        # cho tới khi finally trong run_agent_loop / replay_case_alerts dọn dẹp.
        case_obj["is_analyzing"] = True
        case_obj["analyzing_since_ts"] = time.time()

    log_event("VERDICT", f"[{case_obj['id']}][{verdict}] {formatted_summary[:120]}...")
    STATE["decisions"].appendleft({
        "case_id": case_obj["id"],
        "finding_id": effective_finding_id,
        "finding_key": effective_finding_key,
        "time": format_vn_time(),
        "source": alert_summary.get("source", "pfSense / Wazuh SIEM"),
        "title": alert_summary.get("title", "Cảnh báo an ninh"),
        "src_ip": src_ip,
        "agent_id": agent_id,
        "agent_ip": agent_ip,
        "victim_ip": victim_ip,
        "primary_hash": primary_hash,
        "file_path": file_path,
        "verdict": verdict,
        "mitre": mitre_tags,
        "ti_summary": ti_summary,
        "endpoint_response": endpoint_response_summary,
        "summary": formatted_summary
    })
    save_persistent_state()


def replay_case_alerts(case_id: str, finding_id: Optional[str] = None) -> int:
    """Replay kiểm toán (chỉ đọc) Case hoặc 1 Finding bằng cách phân tích lại các cảnh báo đại diện tuần tự dưới khóa per-case."""
    clean_id = str(case_id or "").strip()
    clean_finding_id = str(finding_id or "").strip() or None
    if not clean_id:
        return 0

    with _get_case_exec_lock(clean_id):
        case_obj = None
        try:
            with _CASE_LOCK:
                case_obj = get_case_by_id(clean_id)
                if not case_obj:
                    return 0

                ensure_case_findings(case_obj, live_features_fn=compute_case_features, format_ts_fn=format_vn_time)
                if clean_finding_id is not None:
                    findings = [f for f in (case_obj.get("findings") or []) if isinstance(f, dict)]
                    if not any(f.get("id") == clean_finding_id for f in findings):
                        return 0

                selected = select_findings_for_replay(case_obj, finding_id=clean_finding_id)
                runnable = [
                    item for item in selected
                    if isinstance(item, dict) and isinstance(item.get("alert_snapshot") or item.get("alert"), dict)
                ]
                if not runnable:
                    return 0

                case_obj["is_analyzing"] = True
                case_obj["analyzing_since_ts"] = time.time()
                raw_count = len(case_obj.get("incident_alerts") or [])

            log_event(
                "CASE",
                f"🔄 Bắt đầu Replay kiểm toán {clean_id} ({len(runnable)} Finding đại diện từ {raw_count} alerts gốc)...",
            )
            for idx, item in enumerate(runnable):
                alert = item.get("alert_snapshot") or item.get("alert")
                payload = dict(alert)
                payload["_replay_case_id"] = clean_id
                payload["_target_finding_id"] = item["finding_id"]
                payload["_reset_verdict_history"] = True
                payload["_reset_case_replay"] = (clean_finding_id is None and idx == 0)
                payload["_managed_by_replay"] = True
                run_agent_loop(payload)
            return len(runnable)
        finally:
            with _CASE_LOCK:
                target_case = case_obj or get_case_by_id(clean_id)
                if target_case is not None:
                    target_case["is_analyzing"] = False
                    target_case.pop("analyzing_since_ts", None)
                    target_case.pop("active_finding_id", None)
                with _CASE_EXEC_LOCKS_GUARD:
                    _ACTIVE_CASE_REPLAYS.discard(clean_id)
