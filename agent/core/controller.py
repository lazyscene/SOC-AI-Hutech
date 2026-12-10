import os
import json
import time
import threading
from datetime import datetime
from typing import Dict, Tuple
from core.llm import call_ollama
from core.models import is_empty_file_hash
from core.parsers import parse_verdict, extract_mitre_tags, extract_ti_summary
from core.network_utils import is_external_wan_ip
from core.case_manager import (
    ingest_alert_into_case,
    finalize_case_analysis,
    correlate_cross_domain_cases,
    get_case_by_id,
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
    case_obj = get_case_by_id(clean_id)
    with _CASE_EXEC_LOCKS_GUARD:
        if clean_id in _ACTIVE_CASE_REPLAYS:
            return True
        return bool(case_obj and case_obj.get("is_analyzing"))


def try_start_case_replay(case_id: str) -> Tuple[bool, bool, str]:
    """
    Kiểm tra đồng thời và khởi chạy Replay kiểm toán ở background thread một cách nguyên tử.
    Trả về (success, busy, message).
    """
    clean_id = str(case_id or "").strip()
    case_obj = get_case_by_id(clean_id)
    if not case_obj:
        return False, False, f"Không tìm thấy Case {case_id}."
    alerts = case_obj.get("incident_alerts") or []
    if not alerts:
        return False, False, f"Case {clean_id} chưa có alert gốc để replay."

    with _CASE_EXEC_LOCKS_GUARD:
        if clean_id in _ACTIVE_CASE_REPLAYS or case_obj.get("is_analyzing"):
            return (
                False,
                True,
                f"Case {clean_id} đang được AI phân tích/replay ở luồng khác. Vui lòng đợi hoàn tất rồi thử lại.",
            )
        case_obj["is_analyzing"] = True
        case_obj["analyzing_since_ts"] = time.time()
        _ACTIVE_CASE_REPLAYS.add(clean_id)

    def _worker():
        try:
            replay_case_alerts(clean_id)
        finally:
            with _CASE_EXEC_LOCKS_GUARD:
                _ACTIVE_CASE_REPLAYS.discard(clean_id)
            case_obj["is_analyzing"] = False
            case_obj.pop("analyzing_since_ts", None)

    threading.Thread(target=_worker, daemon=True).start()
    return (
        True,
        False,
        f"Đã kích hoạt Replay kiểm toán (chỉ đọc) cho {clean_id} từ {len(alerts)} alerts gốc.",
    )

def run_agent_loop(alert_summary: dict):
    replay_case_id = alert_summary.get("_replay_case_id")
    reset_verdict_history = bool(alert_summary.get("_reset_verdict_history"))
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
        should_call_slm = True
        slm_reason = alert_summary.get("_followup_reason") or f"Replay kiểm toán {replay_case_id}"
        current_alert_id = alert_summary.get("alert_id")
        is_malicious_redrop = bool(alert_summary.get("is_malicious_redrop"))
    else:
        case_info = ingest_alert_into_case(alert_summary)
        case_obj = case_info["case"]
        should_call_slm = case_info["should_call_slm"]
        slm_reason = case_info["reason"]
        current_alert_id = case_info.get("alert_id")
        is_malicious_redrop = bool(case_info.get("is_malicious_redrop"))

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
        case_obj["is_analyzing"] = True
        case_obj["analyzing_since_ts"] = time.time()
        try:
            _execute_case_analysis_step(
                alert_summary=alert_summary,
                case_obj=case_obj,
                current_alert_id=current_alert_id,
                slm_reason=slm_reason,
                replay_case_id=replay_case_id,
                reset_verdict_history=reset_verdict_history,
                managed_by_replay=managed_by_replay,
                is_malicious_redrop=is_malicious_redrop,
            )
        finally:
            if managed_by_replay:
                case_obj["is_analyzing"] = True
            else:
                case_obj["is_analyzing"] = False
                case_obj.pop("analyzing_since_ts", None)
            pending_reason = case_obj.pop("pending_slm_reason", None)
            if not replay_case_id and not alert_summary.get("_followup_slm"):
                needs_catchup = bool(pending_reason) or (int(case_obj.get("slm_calls", 0) or 0) == 0)
                incident_alerts = case_obj.get("incident_alerts") or []
                if needs_catchup and incident_alerts and case_obj.get("status", "OPEN") == "OPEN":
                    followup_alert = dict(incident_alerts[-1])
                    followup_alert["_replay_case_id"] = case_obj["id"]
                    followup_alert["_followup_slm"] = True
                    followup_alert["_followup_reason"] = (
                        pending_reason or f"SLM tự động phân tích bù {case_obj['id']} (slm_calls=0)"
                    )

    if followup_alert is not None:
        threading.Thread(
            target=run_agent_loop,
            args=(followup_alert,),
            daemon=True,
        ).start()


def _case_has_execution_evidence(case_obj: dict) -> bool:
    """Kiểm tra Case đã có bằng chứng tiến trình/command thực thi từ các alert trước đó hay chưa."""
    if not isinstance(case_obj, dict):
        return False
    if case_obj.get("seen_processes"):
        return True
    exec_markers = ("powershell", "sysmon", "encodedcommand", "reverse shell", "execve")
    for item in case_obj.get("incident_alerts", []) or []:
        if not isinstance(item, dict):
            continue
        if item.get("process_name") or item.get("process_id"):
            return True
        blob = f"{item.get('source', '')} {item.get('title', '')} {item.get('full_log', '')}".lower()
        if any(m in blob for m in exec_markers):
            return True
    return False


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
):
    is_manual_replay = bool(replay_case_id) and not bool(alert_summary.get("_followup_slm"))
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

    is_fim = ("syscheck" in str(alert_summary.get("source", "")).lower() or
              bool(file_path) or
              str(alert_summary.get("rule_id")) in ["550", "554", "750"])
    is_empty_hash = is_empty_file_hash(primary_hash)
    is_pure_static_fim = (
        is_fim
        and (alert_summary.get("event_type") in ["added", "modified"])
        and not (process_name or process_id)
        and not _case_has_execution_evidence(case_obj)
        and not is_malicious_redrop
    )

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
    valid_agent, _ = validate_target_agent(agent_id)
    is_malicious_ti = bool(
        pre_enriched_hash_result and "VERDICT: MALICIOUS" in str(pre_enriched_hash_result).upper()
    )
    alert_level = int(alert_summary.get("level", 0) or 0)

    phase1_info = None
    if not is_manual_replay and is_endpoint_event and valid_agent:
        allow_phase1, _phase1_reason = should_allow_auto_phase1(
            agent_id=agent_id,
            file_path=file_path,
            alert_level=alert_level,
            is_malicious_ti=is_malicious_ti,
            pre_enriched_hash_result=pre_enriched_hash_result,
            case_id=case_obj["id"],
        )
        if allow_phase1:
            phase1_info = execute_phase1_fast_containment(
                agent_id=agent_id,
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
            "   - Neu Giai doan 1 da kich hoat va tep doc hai CHUA DUOC THUC THI hoac KHONG CO KHA NANG LAY LAN NGANG, goi tool_wazuh_endpoint_response(action='release_isolation') de MO CO LAP MANG nhung VAN GIU CACH LY FILE.\n"
            "   - Neu ma doc DA DUOC THUC THI (co tien trinh Sysmon/Auditd/PowerShell/Reverse shell) VA CO NGUY CO LAY LAN / KET NOI C2 (T1021, T1570, T1059), goi tool_wazuh_endpoint_response(action='keep_isolated') de GIU CO LAP MANG.\n"
            "6. Cuoi cung, ket luan bang tieng Viet theo dinh dang ro rang:\n"
            "   - Phan quyet: <chi ghi DUNG 1 nhan: TRUE POSITIVE hoac FALSE POSITIVE hoac SUSPICIOUS hoac UNKNOWN; dat tren 1 dong rieng, KHONG dat trong bang Markdown va KHONG kem nhan khac trong ngoac>\n"
            "   - MITRE ATT&CK: [Ma & Ten ky thuat neu co bang chung ro rang]\n"
            "   - Threat Intelligence: [Ket qua TI Hash]\n"
            "   - Nguyen nhan & Bien phap: ..."
        )
    else:
        system_prompt = (
            "Ban la AI SOC Analyst tu hanh cap cao. Day la canh bao TAN CONG MANG (Network IDS / Firewall) tu pfSense/Suricata/Wazuh:\n"
            "1. Kiem tra danh tieng IP nguon tan cong (src_ip) bang tool_check_ip_reputation va tool_check_ip_context.\n"
            "2. Neu co chuoi Base64 hoac command ma hoa, goi tool_decode_base64 de giai ma.\n"
            "3. Chu dong tra cuu ky thuat MITRE ATT&CK bang tool_lookup_mitre_attack (vi du: T1046 cho Scan/Nmap, T1110 cho Brute Force, T1190 cho Web Attack/RCE).\n"
            "4. HANH DONG CHAN FIREWALL BAT BUOC: Neu canh bao la hanh vi quet mang (Nmap/Scan/RDP Probe), tan cong Web, Brute-force, hoac ket noi trai phep tu IP thuoc mang WAN ben ngoai (192.168.63.x) hoac Internet (va IP nguon co Verdict MALICIOUS hoac SUSPICIOUS / ATTACKER), BAT BUOC goi ngay tool_block_firewall_ip de chan src_ip tren pfSense va ket luan TRUE POSITIVE!\n"
            "5. AN TOAN FIREWALL: Chi chan src_ip cua ke tan cong, TUYET DOI KHONG chan victim_ip/dest_ip.\n"
            "6. Cuoi cung, ket luan bang tieng Viet theo dinh dang ro rang:\n"
            "   - Phan quyet: <chi ghi DUNG 1 nhan: TRUE POSITIVE hoac FALSE POSITIVE hoac SUSPICIOUS hoac UNKNOWN; dat tren 1 dong rieng, KHONG dat trong bang Markdown va KHONG kem nhan khac trong ngoac>\n"
            "   - MITRE ATT&CK: [Ma & Ten ky thuat]\n"
            "   - Threat Intelligence: [Ket qua TI IP/Hash]\n"
            "   - Nguyen nhan & Bien phap: ..."
        )

    # Làm gọn payload gửi cho LLM để tránh hiểu nhầm agent_ip="unknown" của Syslog là sự kiện FIM
    prompt_payload = dict(alert_summary)
    prompt_payload.pop("_replay_case_id", None)
    prompt_payload.pop("_followup_slm", None)
    prompt_payload.pop("_followup_reason", None)
    prompt_payload.pop("_reset_verdict_history", None)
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
    )
    if memory_ctx:
        user_prompt += f"\n{memory_ctx}"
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
    has_blocked_ip = (
        not is_fim and
        bool(src_ip) and
        src_ip != "unknown" and
        src_ip not in [agent_ip, victim_ip] and
        src_ip in STATE.get("stats", {}).get("blocked_ips", [])
    )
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
                    "content": "Hãy tổng hợp các kết quả tra cứu TI & Tool ở trên và đưa ra kết luận theo định dạng:\n- Phan quyet: [TRUE POSITIVE | FALSE POSITIVE | SUSPICIOUS | UNKNOWN]\n- MITRE ATT&CK: [Mã & Tên]\n- Threat Intelligence: [Kết quả TI]\n- Nguyen nhan & Bien phap: ..."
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
                safety_ctx = {
                    "case_id": case_obj["id"],
                    "is_fim": is_fim,
                    "is_empty_hash": is_empty_hash,
                    "is_pure_static_fim": is_pure_static_fim,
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
                            call_args.setdefault("case_id", case_obj["id"])
                            call_args["caller"] = "llm_auto"
                        result = TOOLS_MAP[fn_name](**call_args)
                        if fn_name == "tool_wazuh_endpoint_response":
                            chosen_act = str(call_args.get("action", "")).strip().lower()
                            if chosen_act in ["release_isolation", "keep_isolated"]:
                                phase2_action_taken = chosen_act
                            elif chosen_act == "fast_contain" and not phase1_info:
                                phase1_info = STATE.get("endpoint_containment", {}).get(str(call_args.get("agent_id", agent_id)).strip())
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
                    agent_id=agent_id,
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
                    target=agent_id,
                    reason=f"Từ chối Wazuh AR [SAFETY GATE]: {rl_msg}",
                    caller="system_phase2",
                    case_id=case_obj["id"],
                )

        if phase1_info and not phase2_action_taken:
            text_corpus = (
                str(alert_summary.get("source", "")) + " " +
                str(alert_summary.get("title", "")) + " " +
                str(alert_summary.get("full_log", "")) + " " +
                " ".join(mitre_tags or [])
            ).lower()
            has_process_evidence = bool(process_name or process_id) or any(
                k in text_corpus
                for k in ["sysmon", "execve", "command_line", "powershell", "reverse shell", "worm", "ransomware", "lateral movement"]
            )
            has_spreading_mitre = any(
                tid in " ".join(mitre_tags or []).upper()
                for tid in ["T1021", "T1570", "T1059", "T1071", "T1053"]
            )
            is_executed_and_spreading = (has_process_evidence or has_spreading_mitre or is_malicious_redrop) and not is_pure_static_fim

            if is_executed_and_spreading:
                keep_reason = (
                    "Tệp độc hại tái xuất hiện sau khi đã cách ly (nghi ngờ cơ chế Persistence/Dropper đang hoạt động)"
                    if is_malicious_redrop
                    else "Mã độc đã thực thi và có nguy cơ lây lan mạng / C2"
                )
                tool_wazuh_endpoint_response(
                    agent_id=agent_id,
                    action="keep_isolated",
                    file_path=file_path or "",
                    reason=keep_reason,
                    case_id=case_obj["id"],
                    caller="system",
                )
                phase2_action_taken = "keep_isolated"
            else:
                tool_wazuh_endpoint_response(
                    agent_id=agent_id,
                    action="release_isolation",
                    file_path=file_path or "",
                    reason="Tệp độc hại chưa thực thi / không có hành vi lây lan -> Mở cô lập mạng, giữ cách ly file",
                    case_id=case_obj["id"],
                    caller="system",
                )
                phase2_action_taken = "release_isolation"

    if phase2_action_taken == "keep_isolated":
        target_ep = agent_id if valid_agent else "endpoint"
        endpoint_response_summary = f"⚡ Phase 1: Cách ly & Cô lập tạm thời Agent {target_ep} -> 🔒 Phase 2: Giữ khóa cô lập mạng"
    elif phase2_action_taken == "release_isolation":
        target_ep = agent_id if valid_agent else "endpoint"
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

    # Cập nhật Case Management & Liên kết đa miền
    finalize_case_analysis(
        case_obj["id"],
        verdict=verdict,
        mitre_tags=mitre_tags,
        ti_summary=ti_summary,
        summary_text=final_text,
        has_blocked_ip=has_blocked_ip,
        endpoint_response=endpoint_response_summary,
        reset_verdict_history=reset_verdict_history,
        alert_id=current_alert_id,
        file_path=file_path,
        primary_hash=primary_hash,
        process_name=process_name,
        alert_title=alert_summary.get("title"),
    )
    if managed_by_replay:
        case_obj["is_analyzing"] = True

    log_event("VERDICT", f"[{case_obj['id']}][{verdict}] {final_text[:120]}...")
    STATE["decisions"].appendleft({
        "case_id": case_obj["id"],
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
        "summary": final_text
    })
    save_persistent_state()


def replay_case_alerts(case_id: str) -> int:
    """Replay kiểm toán (chỉ đọc) Case bằng cách phân tích lại các cảnh báo đại diện tuần tự dưới khóa per-case."""
    clean_id = str(case_id or "").strip()
    case_obj = get_case_by_id(clean_id)
    if not case_obj:
        return 0

    with _get_case_exec_lock(clean_id):
        raw_alerts = list(case_obj.get("incident_alerts", []))
        if not raw_alerts:
            return 0

        case_obj["is_analyzing"] = True
        case_obj["analyzing_since_ts"] = time.time()
        try:
            # Chọn các alert đại diện theo (rule_id, primary_hash, title), tối đa 3 lượt gần nhất
            representatives = {}
            for item in raw_alerts:
                key = (str(item.get("rule_id", "")), str(item.get("primary_hash", "")), str(item.get("title", "")))
                representatives[key] = item

            selected = list(representatives.values())[-3:]
            log_event("CASE", f"🔄 Bắt đầu Replay kiểm toán {clean_id} ({len(selected)} cảnh báo đại diện từ {len(raw_alerts)} alerts gốc)...")
            for idx, alert in enumerate(selected):
                payload = dict(alert)
                payload["_replay_case_id"] = clean_id
                payload["_reset_verdict_history"] = (idx == 0)
                payload["_managed_by_replay"] = True
                run_agent_loop(payload)
            return len(selected)
        finally:
            case_obj["is_analyzing"] = False
            case_obj.pop("analyzing_since_ts", None)
            with _CASE_EXEC_LOCKS_GUARD:
                _ACTIVE_CASE_REPLAYS.discard(clean_id)
