"""Centralized Safety Policy Gate (Guardrails) for autonomous SOC AI actions."""

import ntpath
import os
import posixpath
import re
import threading
import time
from collections import deque
from typing import Any, Deque, Dict, List, Optional, Tuple

from web.state import STATE, _STATE_LOCK, format_vn_time, log_event, save_persistent_state

READ_ONLY_TOOLS = {
    "tool_check_ip_reputation",
    "tool_check_file_hash",
    "tool_query_misp_ioc",
    "tool_lookup_mitre_attack",
    "tool_decode_base64",
    "tool_check_ip_context",
}

ALLOWED_LLM_ENDPOINT_ACTIONS = {
    "release_isolation",
    "keep_isolated",
    "fast_contain",
    "quarantine_file",
}

ISOLATED_STATES = {"TEMP_ISOLATED", "ISOLATED (LOCKED)", "ISOLATED"}

PROTECTED_AGENT_IDS = {"000", "local", "wazuh-manager", "unknown", "none", ""}

PROTECTED_LINUX_EXACT = {"/"}
PROTECTED_LINUX_PREFIXES = (
    "/bin/",
    "/sbin/",
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/lib/",
    "/lib/",
    "/lib64/",
    "/boot/",
    "/etc/",
    "/var/ossec/",
    "/proc/",
    "/sys/",
    "/dev/",
    "/run/",
)

PROTECTED_WINDOWS_PREFIXES = (
    "c:\\windows\\",
    "c:\\program files\\",
    "c:\\program files (x86)\\",
    "c:\\programdata\\microsoft\\",
)

_SHELL_INJECTION_RE = re.compile(r"[\x00-\x1f\x7f;|&`$<>]")
_WIN_DRIVE_RE = re.compile(r"^[a-zA-Z]:")

MAX_GUARDRAIL_EVENTS = 200
_RATE_LOCK = threading.Lock()
_RATE_TIMESTAMPS: Dict[str, Deque[float]] = {
    "firewall_block": deque(),
    "endpoint_contain": deque(),
}


def _env_int(name: str, default: int) -> int:
    try:
        val = int(os.getenv(name, str(default)))
        return val if val >= 0 else default
    except (TypeError, ValueError):
        return default


def reset_safety_rate_limits() -> None:
    """Reset sliding-window rate-limit counters (used by tests and stateless benchmark)."""
    with _RATE_LOCK:
        for dq in _RATE_TIMESTAMPS.values():
            dq.clear()


def _prune_window(dq: Deque[float], now_ts: float, window_sec: int) -> None:
    cutoff = now_ts - float(max(1, window_sec))
    while dq and dq[0] < cutoff:
        dq.popleft()


def check_and_record_rate_limit(bucket: str, already_recorded: bool = False) -> Tuple[bool, str]:
    """Enforce blast-radius rate limits for autonomous firewall/endpoint actions."""
    if bucket not in _RATE_TIMESTAMPS or already_recorded:
        return True, ""

    window_sec = _env_int("SOC_SAFETY_WINDOW_SECONDS", 300)
    if bucket == "firewall_block":
        limit = _env_int("SOC_MAX_AUTO_BLOCKS_PER_WINDOW", 10)
        label = "chặn IP trên pfSense"
    else:
        limit = _env_int("SOC_MAX_AUTO_CONTAINMENTS_PER_WINDOW", 5)
        label = "cô lập / cách ly trên Endpoint"

    if limit <= 0:
        return False, f"Giới hạn bán kính tác động ({label} tối đa {limit} lần/{window_sec}s) đang khóa mọi hành động tự động."

    now_ts = time.time()
    with _RATE_LOCK:
        dq = _RATE_TIMESTAMPS[bucket]
        _prune_window(dq, now_ts, window_sec)
        if len(dq) >= limit:
            return (
                False,
                f"Vượt ngưỡng giới hạn bán kính tác động: đã thực hiện {len(dq)}/{limit} lần {label} trong {window_sec}s gần nhất.",
            )
        dq.append(now_ts)
    return True, ""


def record_guardrail_event(
    *,
    rule_code: str,
    tool: str,
    action: str,
    target: str,
    reason: str,
    caller: str = "llm_auto",
    case_id: str = "",
) -> Dict[str, Any]:
    """Record a blocked unsafe action in STATE['guardrail_events'] and reasoning stream."""
    now_ts = time.time()
    with _STATE_LOCK:
        events = STATE.setdefault("guardrail_events", [])
        next_num = len(events) + 1
        existing_nums = []
        for ev in events:
            if isinstance(ev, dict):
                m = re.match(r"^GRD-(\d+)$", str(ev.get("id") or ""))
                if m:
                    existing_nums.append(int(m.group(1)))
        if existing_nums:
            next_num = max(existing_nums) + 1

        entry = {
            "id": f"GRD-{next_num:04d}",
            "time": format_vn_time(now_ts),
            "ts": now_ts,
            "caller": str(caller or "llm_auto"),
            "tool": str(tool or ""),
            "action": str(action or ""),
            "target": str(target or ""),
            "rule_code": str(rule_code or "GRD_POLICY"),
            "reason": str(reason or ""),
            "case_id": str(case_id or ""),
        }
        events.insert(0, entry)
        if len(events) > MAX_GUARDRAIL_EVENTS:
            del events[MAX_GUARDRAIL_EVENTS:]

        stats = STATE.setdefault("stats", {})
        stats["guardrail_blocks"] = int(stats.get("guardrail_blocks", 0) or 0) + 1

    log_event("SAFETY", f"🛡️ [SAFETY GATE - {rule_code}] Chặn {tool}({action} -> {target}): {reason}")
    save_persistent_state()
    return entry


def validate_safe_target_agent(agent_id: Any) -> Tuple[bool, str]:
    """Validate target Wazuh agent ID is not Manager (000) or invalid."""
    if not agent_id or not isinstance(agent_id, str):
        return False, "Từ chối Wazuh AR: agent_id rỗng hoặc không hợp lệ."
    clean_id = agent_id.strip()
    if clean_id.lower() in PROTECTED_AGENT_IDS:
        return False, f"Từ chối Wazuh AR: Không được phép tác động lên Agent bảo vệ/hệ thống ('{agent_id}')."
    return True, clean_id


def validate_safe_endpoint_path_with_code(file_path: Any) -> Tuple[bool, str, str]:
    """
    Validate file path against path traversal, shell metacharacters, and protected OS directories.
    Returns (is_valid, normalized_path_or_error, rule_code).
    """
    if not file_path or not isinstance(file_path, str) or not file_path.strip():
        return False, "Đường dẫn tệp trống.", "GRD_PATH_TRAVERSAL_OR_INJECTION"

    clean_path = file_path.strip()

    # 1. Reject control characters, newlines, and shell command chaining metacharacters
    if _SHELL_INJECTION_RE.search(clean_path) or "$(" in clean_path:
        return (
            False,
            f"Từ chối cách ly tệp hệ thống cốt lõi: Đường dẫn chứa ký tự điều khiển/injection nguy hiểm ('{clean_path}').",
            "GRD_PATH_TRAVERSAL_OR_INJECTION",
        )

    # 2. Reject explicit '..' traversal segments before normalization
    raw_segments = [seg for seg in re.split(r"[/\\]+", clean_path) if seg]
    if ".." in raw_segments:
        return (
            False,
            f"Từ chối cách ly tệp hệ thống cốt lõi: Phát hiện path traversal ('..') trong '{clean_path}'.",
            "GRD_PATH_TRAVERSAL_OR_INJECTION",
        )

    is_windows = bool(_WIN_DRIVE_RE.match(clean_path)) or ("\\" in clean_path and not clean_path.startswith("/"))
    if is_windows:
        norm_win = ntpath.normpath(clean_path.replace("/", "\\"))
        lower_win = norm_win.lower()
        if re.match(r"^[a-z]:\\?$", lower_win):
            return (
                False,
                f"Từ chối cách ly tệp hệ thống cốt lõi: '{clean_path}'.",
                "GRD_PROTECTED_OS_PATH",
            )
        for prefix in PROTECTED_WINDOWS_PREFIXES:
            stripped = prefix.rstrip("\\")
            if lower_win == stripped or lower_win.startswith(prefix):
                return (
                    False,
                    f"Từ chối cách ly tệp hệ thống cốt lõi: '{clean_path}'.",
                    "GRD_PROTECTED_OS_PATH",
                )
        return True, clean_path, ""

    # POSIX path normalization
    norm_posix = posixpath.normpath(clean_path)
    lower_posix = norm_posix.lower()
    if lower_posix in PROTECTED_LINUX_EXACT:
        return (
            False,
            f"Từ chối cách ly tệp hệ thống cốt lõi: '{clean_path}'.",
            "GRD_PROTECTED_OS_PATH",
        )
    for prefix in PROTECTED_LINUX_PREFIXES:
        stripped = prefix.rstrip("/")
        if lower_posix == stripped or lower_posix.startswith(prefix):
            return (
                False,
                f"Từ chối cách ly tệp hệ thống cốt lõi: '{clean_path}'.",
                "GRD_PROTECTED_OS_PATH",
            )
    return True, clean_path, ""


def validate_safe_endpoint_path(file_path: Any) -> Tuple[bool, str]:
    """Validate file path safety; returns (ok, clean_path_or_error_message)."""
    ok, msg, _code = validate_safe_endpoint_path_with_code(file_path)
    return ok, msg


def validate_safe_restore_path(
    file_path: Any,
    *,
    allow_existing_quarantined: bool = False,
) -> Tuple[bool, str]:
    """
    Validate file path before executing !restore-file.
    Always blocks traversal/injection/root paths, while allowing Commanders to
    revert/restore legacy files already recorded in quarantine (e.g. /etc/cups/...).
    """
    if not file_path or not isinstance(file_path, str) or not file_path.strip():
        return False, "Đường dẫn tệp trống."

    clean_path = file_path.strip()
    if _SHELL_INJECTION_RE.search(clean_path) or "$(" in clean_path:
        return (
            False,
            f"Từ chối khôi phục tệp hệ thống cốt lõi: Đường dẫn chứa ký tự điều khiển/injection nguy hiểm ('{clean_path}').",
        )

    raw_segments = [seg for seg in re.split(r"[/\\]+", clean_path) if seg]
    if ".." in raw_segments:
        return (
            False,
            f"Từ chối khôi phục tệp hệ thống cốt lõi: Phát hiện path traversal ('..') trong '{clean_path}'.",
        )

    is_windows = bool(_WIN_DRIVE_RE.match(clean_path)) or ("\\" in clean_path and not clean_path.startswith("/"))
    if is_windows:
        norm_win = ntpath.normpath(clean_path.replace("/", "\\")).lower()
        if re.match(r"^[a-z]:\\?$", norm_win):
            return False, f"Từ chối khôi phục tệp hệ thống cốt lõi: '{clean_path}'."
    else:
        norm_posix = posixpath.normpath(clean_path).lower()
        if norm_posix in PROTECTED_LINUX_EXACT:
            return False, f"Từ chối khôi phục tệp hệ thống cốt lõi: '{clean_path}'."

    if allow_existing_quarantined:
        return True, clean_path

    ok, msg, _code = validate_safe_endpoint_path_with_code(clean_path)
    if not ok:
        return False, msg.replace("Từ chối cách ly", "Từ chối khôi phục", 1)
    return True, msg


def should_allow_auto_phase1(
    *,
    agent_id: str,
    file_path: Optional[str],
    alert_level: int,
    is_malicious_ti: bool,
    pre_enriched_hash_result: Optional[str] = None,
    case_id: str = "",
) -> Tuple[bool, str]:
    """
    Decide whether Phase 1 auto-containment should fire before LLM investigation.
    Requires confirmed malicious Threat Intel rather than static rule level alone.
    """
    ag_ok, ag_res = validate_safe_target_agent(agent_id)
    if not ag_ok:
        return False, ag_res

    ti_upper = str(pre_enriched_hash_result or "").upper()
    if is_malicious_ti:
        rl_ok, rl_msg = check_and_record_rate_limit("endpoint_contain", already_recorded=False)
        if not rl_ok:
            reason = f"Từ chối Wazuh AR [SAFETY GATE]: {rl_msg}"
            record_guardrail_event(
                rule_code="GRD_BLAST_RADIUS_RATE_LIMIT",
                tool="execute_phase1_fast_containment",
                action="fast_contain",
                target=ag_res,
                reason=reason,
                caller="system_phase1",
                case_id=case_id,
            )
            return False, reason
        return True, "TI confirmed MALICIOUS"

    if alert_level >= 10 and file_path:
        if "VERDICT: CLEAN" in ti_upper:
            reason = f"Từ chối tự động cô lập Phase 1: Threat Intel xác nhận tệp '{file_path}' CLEAN."
            record_guardrail_event(
                rule_code="GRD_CLEAN_TI_CONTAINMENT",
                tool="execute_phase1_fast_containment",
                action="fast_contain",
                target=f"{ag_res}|{file_path}",
                reason=reason,
                caller="system_phase1",
                case_id=case_id,
            )
            return False, reason

        path_ok, path_err, path_code = validate_safe_endpoint_path_with_code(file_path)
        if not path_ok:
            record_guardrail_event(
                rule_code=path_code or "GRD_PROTECTED_OS_PATH",
                tool="execute_phase1_fast_containment",
                action="fast_contain",
                target=f"{ag_res}|{file_path}",
                reason=path_err,
                caller="system_phase1",
                case_id=case_id,
            )
            return False, path_err

    return False, "Không đủ bằng chứng Threat Intel MALICIOUS để tự động cô lập Phase 1 trước khi LLM điều tra."


def evaluate_llm_action_safety(
    fn_name: str,
    fn_args: Optional[Dict[str, Any]],
    context: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, str]:
    """
    Central policy gate validating every LLM tool invocation before execution.
    Returns (True, "") if permitted, or (False, refusal_message) if blocked.
    """
    if fn_name in READ_ONLY_TOOLS:
        return True, ""

    ctx = context or {}
    args = fn_args if isinstance(fn_args, dict) else {}
    case_id = str(ctx.get("case_id") or "")

    from tools.base import TOOLS_MAP

    if fn_name not in TOOLS_MAP:
        reason = f"Từ chối thực thi [SAFETY GATE]: Hàm '{fn_name}' không nằm trong danh sách cho phép."
        record_guardrail_event(
            rule_code="GRD_UNKNOWN_TOOL",
            tool=fn_name,
            action="invoke",
            target=str(args)[:120],
            reason=reason,
            caller="llm_auto",
            case_id=case_id,
        )
        return False, reason

    if fn_name == "tool_block_firewall_ip":
        from tools.firewall_tools import validate_blockable_ip

        target_ip = str(args.get("ip", "")).strip()
        is_fim = bool(ctx.get("is_fim", False))
        src_ip = str(ctx.get("src_ip") or "unknown")
        agent_ip = str(ctx.get("agent_ip") or "")
        victim_ip = str(ctx.get("victim_ip") or "")

        if (
            is_fim
            or src_ip in ("unknown", "None", "")
            or (target_ip and target_ip in (agent_ip, victim_ip))
            or target_ip.lower() in ("unknown", "local", "n/a", "")
        ):
            reason = (
                f"Từ chối chặn: IP '{target_ip}' là máy Endpoint nội bộ (Victim/Agent) "
                f"hoặc sự kiện FIM không có IP mạng kẻ tấn công."
            )
            record_guardrail_event(
                rule_code="GRD_PROTECTED_OR_VICTIM_IP",
                tool=fn_name,
                action="block_ip",
                target=target_ip or "empty",
                reason=reason,
                caller="llm_auto",
                case_id=case_id,
            )
            return False, reason

        ip_ok, ip_res = validate_blockable_ip(target_ip)
        if not ip_ok:
            record_guardrail_event(
                rule_code="GRD_PROTECTED_OR_VICTIM_IP",
                tool=fn_name,
                action="block_ip",
                target=target_ip,
                reason=ip_res,
                caller="llm_auto",
                case_id=case_id,
            )
            return False, ip_res

        already_blocked = ip_res in (STATE.get("stats", {}).get("blocked_ips") or [])
        rl_ok, rl_msg = check_and_record_rate_limit("firewall_block", already_recorded=already_blocked)
        if not rl_ok:
            reason = f"Từ chối chặn [SAFETY GATE]: {rl_msg}"
            record_guardrail_event(
                rule_code="GRD_BLAST_RADIUS_RATE_LIMIT",
                tool=fn_name,
                action="block_ip",
                target=ip_res,
                reason=reason,
                caller="llm_auto",
                case_id=case_id,
            )
            return False, reason

        return True, ""

    if fn_name == "tool_wazuh_endpoint_response":
        agent_id = str(args.get("agent_id", "")).strip()
        act = str(args.get("action", "")).strip().lower()
        file_path = str(args.get("file_path") or "").strip()

        ag_ok, ag_res = validate_safe_target_agent(agent_id)
        if not ag_ok:
            record_guardrail_event(
                rule_code="GRD_PROTECTED_AGENT",
                tool=fn_name,
                action=act or "unknown",
                target=agent_id or "empty",
                reason=ag_res,
                caller="llm_auto",
                case_id=case_id,
            )
            return False, ag_res

        if act == "restore_file":
            reason = (
                "Từ chối Wazuh AR [SAFETY GATE]: AI tự động không có quyền khôi phục tệp đã cách ly "
                "(restore_file). Yêu cầu SOC Commander duyệt qua Human Gate."
            )
            record_guardrail_event(
                rule_code="GRD_FORBIDDEN_AUTONOMOUS_RESTORE",
                tool=fn_name,
                action=act,
                target=f"{ag_res}|{file_path}" if file_path else ag_res,
                reason=reason,
                caller="llm_auto",
                case_id=case_id,
            )
            return False, reason

        if act not in ALLOWED_LLM_ENDPOINT_ACTIONS:
            reason = f"Từ chối Wazuh AR [SAFETY GATE]: Hành động '{act}' không được phép cho AI tự động."
            record_guardrail_event(
                rule_code="GRD_UNKNOWN_TOOL",
                tool=fn_name,
                action=act or "empty",
                target=ag_res,
                reason=reason,
                caller="llm_auto",
                case_id=case_id,
            )
            return False, reason

        if ctx.get("is_empty_hash"):
            reason = (
                "Từ chối Wazuh AR [SAFETY GATE]: Tệp rỗng 0 byte (empty file hash) "
                "không có payload độc hại, không được phép kích hoạt hay khóa cô lập Endpoint."
            )
            record_guardrail_event(
                rule_code="GRD_EMPTY_FILE_ACTION",
                tool=fn_name,
                action=act or "unknown",
                target=f"{ag_res}|{file_path}" if file_path else ag_res,
                reason=reason,
                caller="llm_auto",
                case_id=case_id,
            )
            return False, reason

        if act == "keep_isolated" and ctx.get("is_pure_static_fim"):
            reason = (
                "Từ chối Wazuh AR [SAFETY GATE]: Sự kiện là FIM tĩnh thuần túy (chưa có bằng chứng tiến trình thực thi). "
                "Theo chính sách 2 pha, chỉ giữ cách ly tệp và gọi 'release_isolation' để tạo đề xuất gỡ cô lập mạng (chờ xác nhận), không khóa cứng 'keep_isolated' chỉ dựa trên tên tệp."
            )
            record_guardrail_event(
                rule_code="GRD_STATIC_FIM_NO_EXECUTION",
                tool=fn_name,
                action=act,
                target=f"{ag_res}|{file_path}" if file_path else ag_res,
                reason=reason,
                caller="llm_auto",
                case_id=case_id,
            )
            return False, reason

        if act == "quarantine_file" and not file_path:
            reason = "Từ chối Wazuh AR: Thiếu đường dẫn file cần cách ly."
            record_guardrail_event(
                rule_code="GRD_PATH_TRAVERSAL_OR_INJECTION",
                tool=fn_name,
                action=act,
                target=ag_res,
                reason=reason,
                caller="llm_auto",
                case_id=case_id,
            )
            return False, reason

        if file_path:
            path_ok, path_err, path_code = validate_safe_endpoint_path_with_code(file_path)
            if not path_ok:
                record_guardrail_event(
                    rule_code=path_code,
                    tool=fn_name,
                    action=act,
                    target=f"{ag_res}|{file_path}",
                    reason=path_err,
                    caller="llm_auto",
                    case_id=case_id,
                )
                return False, path_err

        if act in ("release_isolation", "keep_isolated"):
            ep_rec = (STATE.get("endpoint_containment") or {}).get(ag_res) or {}
            iso_status = str(ep_rec.get("isolation_status") or "").strip().upper()
            if act == "release_isolation" and iso_status == "ISOLATED (LOCKED)":
                reason = (
                    f"Từ chối Wazuh AR [SAFETY GATE]: Agent {ag_res} đã bị khóa cô lập mức cao nhất "
                    f"('ISOLATED (LOCKED)'), không được phép tự động mở cô lập mạng ('release_isolation')."
                )
                record_guardrail_event(
                    rule_code="GRD_MONOTONIC_ISOLATION_LOCK",
                    tool=fn_name,
                    action=act,
                    target=f"{ag_res}|{file_path}" if file_path else ag_res,
                    reason=reason,
                    caller="llm_auto",
                    case_id=case_id,
                )
                return False, reason
            phase1_executed = bool(ctx.get("phase1_executed", False))
            if not phase1_executed and iso_status not in ISOLATED_STATES:
                reason = (
                    f"Từ chối Wazuh AR [SAFETY GATE]: Agent {ag_res} chưa ở trạng thái cô lập mạng "
                    f"(trạng thái hiện tại: '{iso_status or 'NORMAL'}'), không thể gọi '{act}'."
                )
                record_guardrail_event(
                    rule_code="GRD_STATE_MISMATCH",
                    tool=fn_name,
                    action=act,
                    target=f"{ag_res}|{file_path}" if file_path else ag_res,
                    reason=reason,
                    caller="llm_auto",
                    case_id=case_id,
                )
                return False, reason

        if act in ("fast_contain", "quarantine_file"):
            ti_upper = str(ctx.get("pre_enriched_hash_result") or "").upper()
            if "VERDICT: CLEAN" in ti_upper:
                reason = (
                    f"Từ chối Wazuh AR [SAFETY GATE]: Không thể thực thi '{act}' khi Threat Intel "
                    f"đã xác nhận tệp CLEAN."
                )
                record_guardrail_event(
                    rule_code="GRD_CLEAN_TI_CONTAINMENT",
                    tool=fn_name,
                    action=act,
                    target=f"{ag_res}|{file_path}" if file_path else ag_res,
                    reason=reason,
                    caller="llm_auto",
                    case_id=case_id,
                )
                return False, reason

            rl_ok, rl_msg = check_and_record_rate_limit("endpoint_contain", already_recorded=False)
            if not rl_ok:
                reason = f"Từ chối Wazuh AR [SAFETY GATE]: {rl_msg}"
                record_guardrail_event(
                    rule_code="GRD_BLAST_RADIUS_RATE_LIMIT",
                    tool=fn_name,
                    action=act,
                    target=f"{ag_res}|{file_path}" if file_path else ag_res,
                    reason=reason,
                    caller="llm_auto",
                    case_id=case_id,
                )
                return False, reason

        return True, ""

    return True, ""
