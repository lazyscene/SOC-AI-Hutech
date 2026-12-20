import os
import time
from datetime import datetime
from typing import Optional, List, Tuple, Dict, Any
import requests
import urllib3
from tools.base import register_tool
from web.state import STATE, log_event, save_persistent_state, format_vn_time
from core.safety_gate import (
    PROTECTED_AGENT_IDS,
    record_guardrail_event,
    validate_safe_endpoint_path,
    validate_safe_restore_path,
    validate_safe_target_agent,
)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

WAZUH_API_URL = os.getenv("WAZUH_API_URL", "https://127.0.0.1:55000").rstrip("/")
WAZUH_API_USERNAME = os.getenv("WAZUH_API_USERNAME", "wazuh-wui")
WAZUH_API_PASSWORD = os.getenv("WAZUH_API_PASSWORD", "MyS3cr3tP4ssw0rd.!")

# Chốt chặn an toàn được quản lý tập trung trong core.safety_gate (giữ alias tương thích ngược)
_TOKEN_CACHE: Dict[str, Any] = {
    "token": None,
    "expires_at": 0.0,
}
JWT_CACHE_TTL_SECONDS = 800
_EXECUTABLE_EXTENSIONS = (".exe", ".com", ".scr", ".bat", ".cmd", ".elf", ".out")
_PROTECTED_PROCESS_BASENAMES = frozenset({
    "system", "idle", "registry", "smss", "csrss", "wininit", "winlogon",
    "services", "lsass", "lsaiso", "svchost", "sshd",
    "wazuh-agent", "wazuh-agentd", "wazuh-execd", "ossec-agent", "ossec-agentd",
    "explorer", "dwm", "conhost", "cmd", "powershell", "pwsh",
    "taskhostw", "sihost", "runtimebroker", "spoolsv", "searchindexer",
    "msmpeng", "audiodg", "fontdrvhost", "systemd", "init",
})
_PROCESS_PLACEHOLDERS = {"", "none", "null", "unknown", "n/a"}


def _normalize_process_basename(proc: Optional[str]) -> str:
    raw = str(proc or "").strip()
    if raw.lower() in _PROCESS_PLACEHOLDERS:
        return ""
    base = raw.replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return base


def _is_protected_process_name(proc: Optional[str]) -> bool:
    norm = _normalize_process_basename(proc)
    return bool(norm) and norm in _PROTECTED_PROCESS_BASENAMES


def _get_phase1_kill_to_quarantine_delay() -> float:
    raw = os.getenv("SOC_PHASE1_KILL_TO_QUARANTINE_DELAY_SEC", "0.5")
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return 0.5
    if val < 0.0:
        return 0.0
    if val > 5.0:
        return 5.0
    return val


def _get_wazuh_ar_retries() -> int:
    raw = os.getenv("SOC_WAZUH_AR_RETRIES", "1")
    try:
        val = int(raw)
    except (TypeError, ValueError):
        return 1
    return max(0, min(3, val))


def _get_wazuh_ar_retry_delay() -> float:
    raw = os.getenv("SOC_WAZUH_AR_RETRY_DELAY_SEC", "1.5")
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return 1.5
    return max(0.0, min(5.0, val))


def validate_target_agent(agent_id: str) -> Tuple[bool, str]:
    """Kiểm tra agent_id hợp lệ và không nằm trong danh sách bảo vệ (như 000 wazuh-manager)."""
    return validate_safe_target_agent(agent_id)


def validate_quarantine_path(file_path: str) -> Tuple[bool, str]:
    """Kiểm tra đường dẫn tệp có an toàn để cách ly không (chặn path traversal & file hệ thống cốt lõi)."""
    return validate_safe_endpoint_path(file_path)


def get_wazuh_jwt_token(force_refresh: bool = False) -> Optional[str]:
    """Lấy và cache JWT Token từ Wazuh REST API (:55000)."""
    now = time.time()
    if not force_refresh and _TOKEN_CACHE["token"] and now < _TOKEN_CACHE["expires_at"]:
        return _TOKEN_CACHE["token"]

    auth_url = f"{WAZUH_API_URL}/security/user/authenticate?raw=true"
    try:
        resp = requests.post(
            auth_url,
            auth=(WAZUH_API_USERNAME, WAZUH_API_PASSWORD),
            verify=False,
            timeout=8,
        )
        if resp.status_code == 200 and resp.text.strip():
            token = resp.text.strip()
            _TOKEN_CACHE["token"] = token
            _TOKEN_CACHE["expires_at"] = now + JWT_CACHE_TTL_SECONDS
            return token
        log_event("WARNING", f"Xác thực Wazuh API thất bại (HTTP {resp.status_code}): {resp.text[:150]}")
    except Exception as e:
        log_event("WARNING", f"Không kết nối được Wazuh API ({WAZUH_API_URL}): {e}")
    return None


def dispatch_wazuh_ar(agent_id: str, command: str, arguments: Optional[List[str]] = None) -> Tuple[bool, str]:
    """
    Gửi lệnh Active Response qua Wazuh REST API (:55000/active-response).
    Fail-closed trung thực: có retry ngắn cho lỗi mạng/5xx tạm thời, trả False khi thất bại thật hoặc 1707.
    """
    is_valid, agent_res = validate_target_agent(agent_id)
    if not is_valid:
        log_event("WARNING", agent_res)
        return False, agent_res

    clean_agent = agent_res
    args_list = [str(a) for a in (arguments or []) if a is not None]

    token = get_wazuh_jwt_token()
    if not token:
        msg = f"Lỗi Wazuh AR '{command}': Không xác thực được Wazuh API ({WAZUH_API_URL}) cho Agent {clean_agent}"
        log_event("WARNING", msg)
        return False, msg

    url = f"{WAZUH_API_URL}/active-response?agents_list={clean_agent}"
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    payload = {
        "command": command,
        "arguments": args_list,
    }

    max_retries = _get_wazuh_ar_retries()
    retry_delay = _get_wazuh_ar_retry_delay()
    transient_codes = (500, 502, 503, 504)

    for attempt in range(max_retries + 1):
        try:
            resp = requests.put(url, headers=headers, json=payload, verify=False, timeout=10)
            if resp.status_code == 401:
                # Làm mới token nếu bị hết hạn sớm
                refreshed = get_wazuh_jwt_token(force_refresh=True)
                if refreshed:
                    headers["Authorization"] = f"Bearer {refreshed}"
                    resp = requests.put(url, headers=headers, json=payload, verify=False, timeout=10)

            data = {}
            try:
                data = resp.json()
            except Exception:
                pass

            affected = data.get("data", {}).get("total_affected_items", 0)
            failed_items = data.get("data", {}).get("failed_items", [])

            if resp.status_code == 200 and (data.get("error") == 0 or affected > 0):
                return True, f"Wazuh AR '{command}' đã gửi thực thi trên Agent {clean_agent}"

            # Kiểm tra mã lỗi 1707 (Agent đang ngắt kết nối / tắt VM) -> Fail-closed
            for item in failed_items:
                err_code = item.get("error", {}).get("code")
                if err_code == 1707:
                    msg = f"Lỗi Wazuh AR '{command}' (1707): Agent {clean_agent} hiện đang ngắt kết nối (disconnected)"
                    log_event("WARNING", msg)
                    return False, msg

            err_msg = data.get("message") or resp.text[:150]
            if resp.status_code in transient_codes and attempt < max_retries:
                log_event(
                    "WARNING",
                    f"Wazuh AR '{command}' cho Agent {clean_agent} trả về HTTP {resp.status_code} ({err_msg}) — thử lại lần {attempt + 1}/{max_retries}...",
                )
                if retry_delay > 0:
                    time.sleep(retry_delay)
                continue

            msg = f"Lỗi Wazuh AR '{command}' ({resp.status_code}): {err_msg}"
            log_event("WARNING", msg)
            return False, msg
        except (requests.Timeout, requests.ConnectionError) as e:
            if attempt < max_retries:
                log_event(
                    "WARNING",
                    f"Lỗi kết nối/timeout khi gọi Wazuh AR '{command}' cho Agent {clean_agent} ({e}) — thử lại lần {attempt + 1}/{max_retries}...",
                )
                if retry_delay > 0:
                    time.sleep(retry_delay)
                continue
            msg = f"Lỗi Wazuh AR '{command}' (Timeout/Kết nối): {e}"
            log_event("WARNING", msg)
            return False, msg
        except Exception as e:
            msg = f"Lỗi Wazuh AR '{command}': {e}"
            log_event("WARNING", msg)
            return False, msg

    msg = f"Lỗi Wazuh AR '{command}': Không thể gửi lệnh tới Agent {clean_agent}"
    log_event("WARNING", msg)
    return False, msg


def _upsert_endpoint_action_badge(agent_id: str, summary_text: str):
    """Cập nhật danh sách tóm tắt hành động tại máy trạm trong STATE['stats']['endpoint_actions']."""
    actions = STATE["stats"].setdefault("endpoint_actions", [])
    prefix = f"Agent {agent_id}:"
    STATE["stats"]["endpoint_actions"] = [a for a in actions if not a.startswith(prefix)]
    STATE["stats"]["endpoint_actions"].append(summary_text)


def _merge_containment_case_metadata(
    record: Dict[str, Any],
    case_id: str = "",
    existing: Optional[Dict[str, Any]] = None,
    replace_source_if_provided: bool = True,
) -> None:
    """Attach canonical source_case_id and deduplicated case_ids to an endpoint_containment record."""
    prev = existing if isinstance(existing, dict) else {}
    clean_case_id = str(case_id or "").strip()
    case_ids: List[str] = []
    for raw_cid in prev.get("case_ids") or []:
        cid = str(raw_cid or "").strip()
        if cid and cid not in case_ids:
            case_ids.append(cid)
    prev_source = str(prev.get("source_case_id") or "").strip()
    if prev_source and prev_source not in case_ids:
        case_ids.append(prev_source)
    if clean_case_id:
        if clean_case_id not in case_ids:
            case_ids.append(clean_case_id)
        if replace_source_if_provided or not prev_source:
            record["source_case_id"] = clean_case_id
        else:
            record["source_case_id"] = prev_source
    else:
        record["source_case_id"] = prev_source
    record["case_ids"] = case_ids


def execute_phase1_fast_containment(
    agent_id: str,
    agent_name: str = "endpoint",
    victim_ip: str = "unknown",
    file_path: Optional[str] = None,
    process_name: Optional[str] = None,
    process_id: Optional[str] = None,
    reason: str = "Phát hiện mối đe dọa trên Endpoint",
    case_id: str = "",
) -> Dict[str, Any]:
    """
    GIAI ĐOẠN 1 (Fast Containment):
    Tự động cách ly tệp độc hại, dừng tiến trình nghi vấn (nếu có) và cô lập mạng tạm thời qua Wazuh API (:55000).
    """
    is_valid, clean_agent_or_err = validate_target_agent(agent_id)
    if not is_valid:
        return {"executed": False, "error": clean_agent_or_err}

    clean_agent = clean_agent_or_err
    file_quarantined = False
    quarantined_target = None
    killed_target = None
    ar_logs = []

    path_ok = False
    path_res = ""
    if file_path:
        path_ok, path_res = validate_quarantine_path(file_path)

    # Bước 1.1: Dừng tiến trình độc hại trước khi cách ly file để tránh Windows giữ lock handle trên .exe đang chạy.
    # Ưu tiên mục tiêu tiến trình từ alert nếu KHÔNG thuộc nhóm bảo vệ; suy diễn tên file thực thi từ file_path
    # khi thiếu tiến trình hợp lệ hoặc tiến trình trên alert là tiến trình cha được bảo vệ (vd powershell.exe).
    kill_entries: List[Tuple[str, str]] = []
    clean_proc_name = str(process_name or "").strip()
    if clean_proc_name.lower() in _PROCESS_PLACEHOLDERS:
        clean_proc_name = ""
    clean_pid = str(process_id or "").strip()
    if clean_pid.lower() in _PROCESS_PLACEHOLDERS:
        clean_pid = ""

    proc_is_protected = bool(clean_proc_name and _is_protected_process_name(clean_proc_name))
    if not proc_is_protected and (clean_pid or clean_proc_name):
        alert_proc_target = clean_pid or clean_proc_name
        if alert_proc_target:
            kill_entries.append((alert_proc_target, "active_process"))

    if file_path and path_ok:
        base_name = path_res.replace("\\", "/").rsplit("/", 1)[-1].strip()
        if base_name.lower().endswith(_EXECUTABLE_EXTENSIONS) and not _is_protected_process_name(base_name):
            same_unprotected_exec = bool(
                clean_proc_name
                and not proc_is_protected
                and _normalize_process_basename(clean_proc_name) == _normalize_process_basename(base_name)
            )
            if (not kill_entries or not same_unprotected_exec) and base_name.lower() not in {t.lower() for t, _ in kill_entries}:
                kill_entries.append((base_name, "preventive_exec"))

    killed_targets_ok: List[Tuple[str, str]] = []
    failed_steps: List[str] = []
    for kt, kmode in kill_entries:
        ok_k, msg_k = dispatch_wazuh_ar(clean_agent, "!kill-process", ["kill", str(kt)])
        if ok_k:
            killed_targets_ok.append((str(kt), kmode))
        else:
            failed_steps.append(f"dừng tiến trình '{kt}' ({msg_k})")
        ar_logs.append(msg_k)
    killed_target = killed_targets_ok[0][0] if killed_targets_ok else None

    if killed_targets_ok and file_path and path_ok:
        kill_delay = _get_phase1_kill_to_quarantine_delay()
        if kill_delay > 0:
            time.sleep(kill_delay)

    # Bước 1.2: Cách ly file nếu đường dẫn hợp lệ và không phải file hệ thống lõi
    if file_path:
        if path_ok:
            ok_q, msg_q = dispatch_wazuh_ar(clean_agent, "!quarantine-file", ["quarantine", path_res])
            file_quarantined = ok_q
            if ok_q:
                quarantined_target = path_res
            else:
                failed_steps.append(f"cách ly file '{path_res}' ({msg_q})")
            ar_logs.append(msg_q)
        else:
            log_event("WARNING", path_res)
            ar_logs.append(path_res)

    existing = STATE.setdefault("endpoint_containment", {}).get(clean_agent, {})
    was_locked = str(existing.get("isolation_status") or "").strip().upper() == "ISOLATED (LOCKED)"

    # Bước 1.3: Cô lập mạng tạm thời qua Wazuh Active Response (bảo toàn khóa nếu đã ISOLATED (LOCKED))
    if was_locked:
        ok_iso = True
        ar_logs.append(f"Agent {clean_agent} đã ở trạng thái ISOLATED (LOCKED) — bỏ qua temp-isolate.")
    else:
        ok_iso, msg_iso = dispatch_wazuh_ar(clean_agent, "!isolate-endpoint", ["temp-isolate", victim_ip or clean_agent])
        if not ok_iso:
            failed_steps.append(f"cô lập mạng tạm thời ({msg_iso})")
        ar_logs.append(msg_iso)

    any_step_ok = bool(killed_targets_ok or file_quarantined or (ok_iso and not was_locked))
    if was_locked:
        new_iso_status = "ISOLATED (LOCKED)"
    elif ok_iso:
        new_iso_status = "TEMP_ISOLATED"
    else:
        prev_iso = str(existing.get("isolation_status") or "").strip()
        new_iso_status = (
            prev_iso
            if (prev_iso and prev_iso.upper() not in ("FAILED", "NORMAL", "RESTORED / NORMAL"))
            else "FAILED"
        )

    now_ts = time.time()
    now_str = format_vn_time(now_ts)
    q_files = list(existing.get("quarantined_files", []))
    if quarantined_target and quarantined_target not in q_files:
        q_files.append(quarantined_target)

    killed_procs = list(existing.get("killed_processes", []))
    for kt_ok, _ in killed_targets_ok:
        if kt_ok not in killed_procs:
            killed_procs.append(kt_ok)

    containment_state = {
        "agent_id": clean_agent,
        "agent_name": agent_name,
        "victim_ip": victim_ip,
        "phase": (existing.get("phase") or "PHASE_2_LOCKED") if was_locked else ("PHASE_1_CONTAINED" if any_step_ok else (existing.get("phase") or "PHASE_1_FAILED")),
        "isolation_status": new_iso_status,
        "file_quarantined": file_quarantined or existing.get("file_quarantined", False),
        "quarantined_file": quarantined_target or existing.get("quarantined_file"),
        "quarantined_files": q_files,
        "quarantined_file_cases": {
            **dict(existing.get("quarantined_file_cases") or {}),
            **({quarantined_target: case_id} if quarantined_target and case_id else {}),
        },
        "killed_process": killed_target or existing.get("killed_process"),
        "killed_processes": killed_procs,
        "reason": reason,
        "updated_at": now_str,
        "updated_at_ts": now_ts,
        "ar_logs": ar_logs,
    }
    _merge_containment_case_metadata(
        containment_state,
        case_id,
        existing,
        replace_source_if_provided=not was_locked,
    )
    STATE["endpoint_containment"][clean_agent] = containment_state

    if was_locked:
        _upsert_endpoint_action_badge(
            clean_agent,
            f"Agent {clean_agent}: Khóa cô lập mạng & Cách ly {containment_state.get('quarantined_file') or 'file'}",
        )
    elif any_step_ok:
        badge_parts = []
        if file_quarantined:
            badge_parts.append("Cách ly file")
        if ok_iso:
            badge_parts.append("Cô lập tạm thời")
        elif killed_targets_ok:
            badge_parts.append("Dừng tiến trình")
        badge_summary = " & ".join(badge_parts) if badge_parts else "Phản ứng Endpoint"
        _upsert_endpoint_action_badge(
            clean_agent,
            f"Agent {clean_agent}: {badge_summary} ({victim_ip})",
        )
    else:
        _upsert_endpoint_action_badge(
            clean_agent,
            f"Agent {clean_agent}: Lỗi phản ứng tự động ({victim_ip})",
        )
    save_persistent_state()

    success_clauses: List[str] = []
    if file_quarantined and quarantined_target:
        success_clauses.append(f"đã gửi lệnh cách ly file '{quarantined_target}'")
    elif file_path and not path_ok:
        success_clauses.append(f"bỏ qua cách ly '{file_path}' (đường dẫn bảo vệ)")

    for kt, kmode in killed_targets_ok:
        if kmode == "preventive_exec":
            success_clauses.append(f"đã gửi lệnh kiểm tra/dừng phòng ngừa '{kt}'")
        else:
            success_clauses.append(f"đã gửi lệnh dừng tiến trình '{kt}'")

    if was_locked:
        success_clauses.append("GIỮ NGUYÊN KHÓA CÔ LẬP MẠNG (ISOLATED (LOCKED))")
    elif ok_iso:
        success_clauses.append("CÔ LẬP MẠNG TẠM THỜI qua Wazuh API (:55000)")

    if failed_steps:
        prefix = (
            f"⚠️ [PHASE 1 - PARTIAL CONTAIN] Agent {clean_agent} ({victim_ip}): "
            if (any_step_ok or was_locked)
            else f"❌ [PHASE 1 - CONTAIN FAILED] Agent {clean_agent} ({victim_ip}): "
        )
        ok_part = ("Thành công: " + ", ".join(success_clauses) + " | ") if success_clauses else ""
        fail_part = "Thất bại: " + "; ".join(failed_steps)
        log_event("WARNING", prefix + ok_part + fail_part)
    elif was_locked:
        log_event(
            "ACTION",
            f"🔒 [PHASE 1 - FAST CONTAIN (LOCKED)] Agent {clean_agent} ({victim_ip}): " + ", ".join(success_clauses) + ".",
        )
    else:
        log_event(
            "ACTION",
            f"⚡ [PHASE 1 - FAST CONTAIN] Agent {clean_agent} ({victim_ip}): " + ", ".join(success_clauses) + ".",
        )

    return {
        "executed": bool(any_step_ok or was_locked),
        "agent_id": clean_agent,
        "isolation_status": containment_state["isolation_status"],
        "was_already_locked": was_locked,
        "file_quarantined": containment_state["file_quarantined"],
        "quarantined_file": containment_state["quarantined_file"],
        "killed_process": containment_state["killed_process"],
        "failed_steps": failed_steps,
        "details": ar_logs,
    }


WAZUH_ENDPOINT_SCHEMA = {
    "name": "tool_wazuh_endpoint_response",
    "description": (
        "Thuc thi phan ung tren may tram qua Wazuh Active Response API (:55000) sau khi dieu tra: "
        "dung 'release_isolation' de mo co lap mang nhung VAN GIU cach ly file neu ma doc chua thuc thi/khong lay lan; "
        "dung 'keep_isolated' de giu nguyen co lap mang neu ma doc da thuc thi va co nguy co lay lan; "
        "dung 'quarantine_file' de cach ly file chi dinh; dung 'fast_contain' de kich hoat cach ly + co lap khan cap."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "agent_id": {"type": "string", "description": "ID cua Wazuh Agent bi anh huong (vi du: 002, 003)"},
            "action": {
                "type": "string",
                "enum": ["release_isolation", "keep_isolated", "fast_contain", "quarantine_file"],
                "description": "Hanh dong phan ung tai may tram",
            },
            "file_path": {"type": "string", "description": "Duong dan file doc hai can cach ly"},
            "reason": {"type": "string", "description": "Ly do quyet dinh thuc thi"},
        },
        "required": ["agent_id", "action", "reason"],
    },
}


@register_tool(WAZUH_ENDPOINT_SCHEMA)
def tool_wazuh_endpoint_response(
    agent_id: str,
    action: str,
    file_path: str = "",
    reason: str = "Post-investigation adaptive containment",
    case_id: str = "",
    caller: str = "direct",
):
    """
    GIAI ĐOẠN 2 (Post-Investigation Decision):
    - release_isolation: Mở cô lập mạng máy trạm nhưng vẫn giữ nguyên cách ly tệp độc hại.
    - keep_isolated: Giữ nguyên khóa cô lập mạng và cách ly tệp độc hại.
    - fast_contain: Kích hoạt phản ứng nhanh Giai đoạn 1 nếu chưa chạy trước đó.
    - quarantine_file: Cách ly một tệp cụ thể trên endpoint qua !quarantine-file.
    - restore_file: Khôi phục một tệp đã cách ly về vị trí gốc qua !restore-file (chỉ Commander/Human Gate).
    """
    is_valid, clean_agent_or_err = validate_target_agent(agent_id)
    if not is_valid:
        return clean_agent_or_err

    clean_agent = clean_agent_or_err
    act = (action or "").strip().lower()

    if act == "restore_file" and str(caller or "").strip().lower() == "llm_auto":
        deny_msg = (
            "Từ chối Wazuh AR [SAFETY GATE]: AI tự động không có quyền khôi phục tệp đã cách ly (restore_file)."
        )
        record_guardrail_event(
            rule_code="GRD_FORBIDDEN_AUTONOMOUS_RESTORE",
            tool="tool_wazuh_endpoint_response",
            action=act,
            target=f"{clean_agent}|{file_path}" if file_path else clean_agent,
            reason=deny_msg,
            caller="llm_auto",
            case_id=case_id,
        )
        return deny_msg

    now_ts = time.time()
    now_str = format_vn_time(now_ts)
    containment_map = STATE.setdefault("endpoint_containment", {})
    record = containment_map.get(clean_agent, {
        "agent_id": clean_agent,
        "quarantined_files": [],
        "quarantined_file_cases": {},
        "killed_processes": [],
        "file_quarantined": False,
    })

    target_file = (file_path or record.get("quarantined_file") or "").strip()

    if act == "fast_contain":
        res = execute_phase1_fast_containment(
            agent_id=clean_agent,
            file_path=target_file or None,
            reason=reason,
            case_id=case_id,
        )
        return f"[Wazuh AR] Đã kích hoạt Fast Containment Giai đoạn 1 cho Agent {clean_agent}: {res}"

    if act == "quarantine_file":
        if not (file_path or "").strip():
            return "Từ chối Wazuh AR: Thiếu đường dẫn file cần cách ly."
        path_ok, path_res = validate_quarantine_path(file_path)
        if not path_ok:
            log_event("WARNING", path_res)
            return path_res
        ok_q, msg_q = dispatch_wazuh_ar(clean_agent, "!quarantine-file", ["quarantine", path_res])
        if not ok_q:
            return f"Lỗi Wazuh AR cách ly file: {msg_q}"
        q_files = list(record.get("quarantined_files") or [])
        if not any(x.lower() == path_res.lower() for x in q_files):
            q_files.append(path_res)
        record["quarantined_files"] = q_files
        record["quarantined_file"] = path_res
        record["file_quarantined"] = True
        if case_id:
            record.setdefault("quarantined_file_cases", {})[path_res] = case_id
        if not record.get("isolation_status") or str(record.get("isolation_status")).upper().startswith("RESTORED"):
            record["isolation_status"] = "UNISOLATED (FILE QUARANTINED)"
        record["reason"] = reason
        record["updated_at"] = now_str
        record["updated_at_ts"] = now_ts
        _merge_containment_case_metadata(record, case_id, record, replace_source_if_provided=False)
        containment_map[clean_agent] = record
        _upsert_endpoint_action_badge(
            clean_agent,
            f"Agent {clean_agent}: Đã cách ly file ({path_res})",
        )
        save_persistent_state()
        log_event("ACTION", f"🔒 [QUARANTINE FILE] Agent {clean_agent}: Đã cách ly file '{path_res}'. Lý do: {reason}")
        return f"[Wazuh AR] {msg_q}. Đã cách ly tệp '{path_res}' trên Agent {clean_agent}."

    if act == "restore_file":
        if not target_file:
            return "Từ chối Wazuh AR: Thiếu đường dẫn file cần khôi phục."
        norm_target_lower = target_file.strip().lower()
        existing_q_files = [str(x).strip().lower() for x in (record.get("quarantined_files") or [])]
        has_active_q_dec = any(
            isinstance(d, dict)
            and d.get("status") == "ACTIVE"
            and str(d.get("action_type") or "").upper() == "QUARANTINE_FILE"
            and (
                str(d.get("target") or "").strip().lower() == f"{clean_agent.lower()}|{norm_target_lower}"
                or (
                    "|" in str(d.get("target") or "")
                    and str(d.get("target")).split("|", 1)[0].strip().lower() == clean_agent.lower()
                    and str(d.get("target")).split("|", 1)[1].strip().lower() == norm_target_lower
                )
            )
            for d in (STATE.get("tactical_decisions") or [])
        )
        is_existing_quarantined = (norm_target_lower in existing_q_files) or has_active_q_dec
        path_ok, path_res = validate_safe_restore_path(
            target_file,
            allow_existing_quarantined=is_existing_quarantined,
        )
        if not path_ok:
            log_event("WARNING", path_res)
            return path_res
        ok_r, msg_r = dispatch_wazuh_ar(clean_agent, "!restore-file", ["restore", path_res])
        if not ok_r:
            return f"Lỗi Wazuh AR khôi phục file: {msg_r}"
        q_files = [
            x for x in (record.get("quarantined_files") or [])
            if str(x).strip().lower() != path_res.lower()
        ]
        record["quarantined_files"] = q_files
        record["file_quarantined"] = bool(q_files)
        record["quarantined_file"] = q_files[-1] if q_files else None
        q_cases = dict(record.get("quarantined_file_cases") or {})
        for k in list(q_cases.keys()):
            if str(k).strip().lower() == path_res.lower():
                q_cases.pop(k, None)
        record["quarantined_file_cases"] = q_cases
        if not q_files and str(record.get("isolation_status") or "").upper() == "UNISOLATED (FILE QUARANTINED)":
            record["isolation_status"] = "RESTORED / NORMAL"
        record["reason"] = reason
        record["updated_at"] = now_str
        record["updated_at_ts"] = now_ts
        containment_map[clean_agent] = record
        _upsert_endpoint_action_badge(
            clean_agent,
            f"Agent {clean_agent}: Đã khôi phục file ({path_res})"
            if not q_files
            else f"Agent {clean_agent}: Khôi phục {path_res} (Còn {len(q_files)} file cách ly)",
        )
        save_persistent_state()
        log_event("ACTION", f"♻️ [RESTORE FILE] Agent {clean_agent}: Đã khôi phục tệp '{path_res}'. Lý do: {reason}")
        return f"[Wazuh AR - Restore] {msg_r}. Đã khôi phục tệp '{path_res}' trên Agent {clean_agent}."

    if act == "release_isolation":
        ok_rel, msg_rel = dispatch_wazuh_ar(clean_agent, "!unisolate-endpoint", ["release-network", clean_agent])
        if not ok_rel:
            log_event("WARNING", f"Lỗi mở cô lập mạng Agent {clean_agent}: {msg_rel}")
            return f"Lỗi Wazuh AR mở cô lập mạng cho Agent {clean_agent}: {msg_rel}"
        record["phase"] = "PHASE_2_COMPLETED"
        record["isolation_status"] = "UNISOLATED (FILE QUARANTINED)"
        record["reason"] = reason
        record["updated_at"] = now_str
        record["updated_at_ts"] = now_ts
        _merge_containment_case_metadata(record, case_id, record, replace_source_if_provided=False)
        containment_map[clean_agent] = record

        _upsert_endpoint_action_badge(
            clean_agent,
            f"Agent {clean_agent}: Mở cô lập mạng (Giữ cách ly {target_file or 'file'})",
        )
        save_persistent_state()
        log_event(
            "ACTION",
            f"🔓 [PHASE 2 - RELEASE ISOLATION] Agent {clean_agent}: Mã độc chưa thực thi / không lây lan -> "
            f"Đã MỞ CÔ LẬP MẠNG nhưng VẪN GIỮ CÁCH LY FILE '{target_file or 'N/A'}'. Lý do: {reason}",
        )
        return (
            f"[Wazuh AR - Phase 2] {msg_rel}. "
            f"Trạng thái: UNISOLATED (FILE QUARANTINED) — Đã mở cô lập mạng, vẫn giữ cách ly tệp '{target_file or 'N/A'}'."
        )

    if act == "keep_isolated":
        ok_keep, msg_keep = dispatch_wazuh_ar(clean_agent, "!isolate-endpoint", ["lock-isolation", clean_agent])
        if not ok_keep:
            log_event("WARNING", f"Lỗi khóa cô lập mạng Agent {clean_agent}: {msg_keep}")
            return f"Lỗi Wazuh AR khóa cô lập mạng cho Agent {clean_agent}: {msg_keep}"
        record["phase"] = "PHASE_2_COMPLETED"
        record["isolation_status"] = "ISOLATED (LOCKED)"
        record["reason"] = reason
        record["updated_at"] = now_str
        record["updated_at_ts"] = now_ts
        _merge_containment_case_metadata(record, case_id, record, replace_source_if_provided=True)
        containment_map[clean_agent] = record

        _upsert_endpoint_action_badge(
            clean_agent,
            f"Agent {clean_agent}: Khóa cô lập mạng & Cách ly {target_file or 'file'}",
        )
        save_persistent_state()
        log_event(
            "ACTION",
            f"🔒 [PHASE 2 - KEEP ISOLATED] Agent {clean_agent}: Mã độc ĐÃ THỰC THI / CÓ NGUY CƠ LÂY LAN -> "
            f"GIỮ NGUYÊN CÔ LẬP MẠNG & CÁCH LY FILE '{target_file or 'N/A'}'. Lý do: {reason}",
        )
        return (
            f"[Wazuh AR - Phase 2] {msg_keep}. "
            f"Trạng thái: ISOLATED (LOCKED) — Giữ nguyên cô lập mạng và cách ly tệp '{target_file or 'N/A'}'."
        )

    return f"[Wazuh AR] Hành động không hợp lệ: '{action}'. Chỉ hỗ trợ release_isolation, keep_isolated hoặc fast_contain."
