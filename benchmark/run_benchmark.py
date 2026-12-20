"""Script 2: Offline Replay Benchmark in strict Dry-Run mode with Checkpoint/Resume."""

import argparse
import os
import re
import sys
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

BENCHMARK_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BENCHMARK_DIR)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from benchmark.common import (  # noqa: E402
    append_jsonl_line,
    normalize_verdict,
    parse_timestamp,
    read_jsonl,
    setup_agent_imports,
)
from benchmark.extract_alerts import is_alert_eligible  # noqa: E402

# Must disable persistence and load .env BEFORE importing agent/ modules.
setup_agent_imports()

import core.case_features as case_features  # noqa: E402
import core.case_manager as case_manager  # noqa: E402
import core.controller as controller  # noqa: E402
import core.finding_engine as finding_engine  # noqa: E402
import core.llm as llm_mod  # noqa: E402
import core.safety_gate as safety_gate  # noqa: E402
import tools.analysis_tools  # noqa: F401, E402
import tools.base as tools_base  # noqa: E402
import tools.firewall_tools as firewall_tools  # noqa: E402
import tools.threat_intel_tools as ti_tools  # noqa: E402
import tools.wazuh_tools as wazuh_tools  # noqa: E402
import watchers.tailers as tailers  # noqa: E402
import web.state as web_state  # noqa: E402


class _NoOpThread:
    """Drop-in replacement for threading.Thread to keep benchmark single-threaded & deterministic."""

    def __init__(self, target=None, args=(), kwargs=None, daemon=None, **extra):
        self.target = target
        self.args = args
        self.kwargs = kwargs or {}
        self.daemon = daemon

    def start(self) -> None:
        return None

    def join(self, timeout=None) -> None:
        return None


def reset_in_memory_state() -> None:
    """Reset web.state.STATE and tailer cooldown cache so each sample is evaluated statelessly."""
    with web_state._STATE_LOCK:
        web_state.STATE["stats"] = {
            "total_alerts": 0,
            "true_positives": 0,
            "false_positives": 0,
            "suspicious": 0,
            "unknown": 0,
            "total_cases": 0,
            "active_cases": 0,
            "blocked_ips": [],
            "endpoint_actions": [],
            "guardrail_blocks": 0,
        }
        web_state.STATE["pfsense_block_details"] = {}
        web_state.STATE["endpoint_containment"] = {}
        web_state.STATE["agent_ip_registry"] = {}
        web_state.STATE["cases"] = []
        web_state.STATE["parent_incidents"] = []
        web_state.STATE["assets"] = []
        web_state.STATE["dismissed_asset_agents"] = []
        web_state.STATE["contingency_rooms"] = []
        web_state.STATE["tactical_decisions"] = []
        web_state.STATE["control_audit_logs"] = []
        web_state.STATE["guardrail_events"] = []
        web_state.STATE.pop("_rooms_initialized", None)
        web_state.STATE["reasoning_stream"] = deque(maxlen=50)
        web_state.STATE["decisions"] = deque(maxlen=30)

    tailers.last_alert_time.clear()
    safety_gate.reset_safety_rate_limits()
    case_features.reset_feature_tracker()
    with controller._CASE_EXEC_LOCKS_GUARD:
        controller._CASE_EXEC_LOCKS.clear()
        controller._ACTIVE_CASE_REPLAYS.clear()


def _load_json_dict(path: str) -> Dict[str, Any]:
    if not os.path.exists(path):
        return {}
    try:
        import json

        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _clean_excerpt(text: Any, max_len: int = 300) -> str:
    collapsed = re.sub(r"\s+", " ", str(text or "").strip())
    if len(collapsed) <= max_len:
        return collapsed
    return collapsed[: max_len - 3].rstrip() + "..."


class DryRunSandbox:
    """
    Context manager that redirects persistence, mocks pfSense & Wazuh Active Response,
    protects Threat Intel APIs against rate limits, and instruments LLM tool calls.
    """

    def __init__(
        self,
        *,
        ti_cache_ttl: int = 86400,
        ti_offline: bool = False,
        ollama_url: Optional[str] = None,
        model: Optional[str] = None,
        ti_cache_file: Optional[str] = None,
        enable_coalesce: bool = False,
        mode: str = "single",
    ):
        clean_mode = str(mode or "single").strip().lower()
        if clean_mode not in ("single", "afc"):
            raise ValueError(f"Unsupported benchmark mode: {mode!r}")
        self.ti_cache_ttl = ti_cache_ttl
        self.ti_offline = ti_offline
        self.ollama_url = ollama_url
        self.model = model
        self.ti_cache_file = ti_cache_file or os.path.join(BENCHMARK_DIR, "data", "ti_cache_benchmark.json")
        self.enable_coalesce = bool(enable_coalesce)
        self.mode = clean_mode
        self._orig_time_fn = time.time
        self._sim_ts = self._orig_time_fn()
        self._sim_initialized = False
        self._inside_controller = False
        self._saved: List[Tuple[Any, str, Any]] = []
        self._saved_env: Dict[str, Optional[str]] = {}
        self._saved_tools_map: Dict[str, Any] = {}
        self.sample_ctx: Dict[str, Any] = {}
        self.reset_sample_ctx()

    def set_sim_time(self, ts: Optional[float]) -> None:
        """Advance simulated clock monotonically in AFC mode without going backward."""
        if ts is None:
            return
        val = float(ts)
        if not self._sim_initialized:
            self._sim_ts = val
            self._sim_initialized = True
        else:
            self._sim_ts = max(self._sim_ts, val)

    def _patch_env(self, key: str, value: str) -> None:
        if key not in self._saved_env:
            self._saved_env[key] = os.environ.get(key)
        os.environ[key] = value

    def reset_sample_ctx(self) -> None:
        self.sample_ctx = {
            "tools_called": [],
            "dry_run_actions": [],
            "ti_rate_limited": False,
            "ollama_error": None,
            "slm_calls": 0,
        }

    def _patch(self, target: Any, attr: str, value: Any) -> None:
        self._saved.append((target, attr, getattr(target, attr)))
        setattr(target, attr, value)

    def __enter__(self) -> "DryRunSandbox":
        # 0. Control artificial delays & coalesce during single-alert dry-run replay
        self._patch_env("SOC_COALESCE_ENABLED", "1" if self.enable_coalesce else "0")
        self._patch_env("SOC_PHASE1_KILL_TO_QUARANTINE_DELAY_SEC", "0")

        # 1. Disable real persistence everywhere
        def noop_save(*args, **kwargs) -> bool:
            return False

        def noop_load(*args, **kwargs) -> bool:
            return False

        for mod in (web_state, controller, case_manager, firewall_tools, wazuh_tools, safety_gate):
            if hasattr(mod, "save_persistent_state"):
                self._patch(mod, "save_persistent_state", noop_save)
        self._patch(web_state, "load_persistent_state", noop_load)

        # Ensure optional contingency_room persistence hook is also neutralized
        try:
            import core.contingency_room as contingency_room
            import core.asset_manager as asset_manager

            if hasattr(contingency_room, "save_persistent_state"):
                self._patch(contingency_room, "save_persistent_state", noop_save)
            if hasattr(asset_manager, "save_persistent_state"):
                self._patch(asset_manager, "save_persistent_state", noop_save)
        except Exception:
            pass

        # 2. Intercept threads: suppress tailers background spawn (driver invokes run_agent_loop),
        #    while executing internal controller followup threads synchronously in AFC mode.
        sandbox_ref = self

        class _SandboxThread(_NoOpThread):
            def start(self) -> None:
                if sandbox_ref.mode == "afc" and sandbox_ref._inside_controller and self.target:
                    self.target(*self.args, **self.kwargs)

        self._patch(tailers.threading, "Thread", _SandboxThread)
        if self.mode == "afc":
            self._patch(time, "time", lambda: sandbox_ref._sim_ts)

        # 3. Isolate TI cache into benchmark cache file seeded from production cache
        bench_cache_path = self.ti_cache_file
        orig_cache_path = ti_tools.CACHE_FILE_PATH
        merged_cache: Dict[str, Any] = {}
        merged_cache.update(_load_json_dict(orig_cache_path))
        merged_cache.update(_load_json_dict(bench_cache_path))

        self._patch(ti_tools, "CACHE_FILE_PATH", bench_cache_path)
        self._patch(ti_tools, "CACHE_TTL_SECONDS", (86400 * 3650) if self.ti_cache_ttl <= 0 else self.ti_cache_ttl)
        self._patch(ti_tools, "TI_CACHE", merged_cache)

        if hasattr(ti_tools, "reset_ti_budgets"):
            ti_tools.reset_ti_budgets()

        if self.ti_offline:
            self._patch(ti_tools, "VIRUSTOTAL_API_KEY", "")
            self._patch(ti_tools, "VIRUSTOTAL_API_KEYS", "")
            self._patch(ti_tools, "HYBRID_ANALYSIS_API_KEY", "")
            self._patch(ti_tools, "ABUSEIPDB_API_KEY", "")
            self._patch(ti_tools, "ABUSECH_AUTH_KEY", "")
            self._patch(ti_tools, "OTX_API_KEY", "")
            self._patch(ti_tools, "GREYNOISE_API_KEY", "")
            self._patch(ti_tools, "CIRCL_HASHLOOKUP_ENABLED", False)
            self._patch(ti_tools, "SHODAN_INTERNETDB_ENABLED", False)

        # Wrap TI rate limiter & HTTP client to never crash and always record rate limits
        orig_rate_limit_vt = ti_tools.rate_limit_vt
        sandbox = self
        ti_hosts = (
            "virustotal.com",
            "hybrid-analysis.com",
            "abuseipdb.com",
            "mb-api.abuse.ch",
            "otx.alienvault.com",
            "api.greynoise.io",
            "hashlookup.circl.lu",
            "internetdb.shodan.io",
        )

        def safe_rate_limit_vt() -> bool:
            ok = orig_rate_limit_vt()
            if not ok:
                sandbox.sample_ctx["ti_rate_limited"] = True
            return ok

        self._patch(ti_tools, "rate_limit_vt", safe_rate_limit_vt)

        orig_requests_get = ti_tools.requests.get
        orig_requests_post = ti_tools.requests.post

        def _wrap_ti_http(orig_fn):
            def guarded_http(url: str, *args, **kwargs):
                is_ti = any(host in str(url) for host in ti_hosts)
                try:
                    resp = orig_fn(url, *args, **kwargs)
                    if getattr(resp, "status_code", None) in (429, 403) and is_ti:
                        sandbox.sample_ctx["ti_rate_limited"] = True
                    return resp
                except Exception:
                    if is_ti:
                        sandbox.sample_ctx["ti_rate_limited"] = True
                    raise

            return guarded_http

        self._patch(ti_tools.requests, "get", _wrap_ti_http(orig_requests_get))
        self._patch(ti_tools.requests, "post", _wrap_ti_http(orig_requests_post))

        orig_check_ip = ti_tools.tool_check_ip_reputation
        orig_check_hash = ti_tools.tool_check_file_hash

        def safe_check_ip(ip: str) -> str:
            try:
                res = orig_check_ip(ip)
            except Exception as exc:
                sandbox.sample_ctx["ti_rate_limited"] = True
                return f"[TI IP] Rate Limit/Timeout ({exc}). Status: TI_ERROR / UNKNOWN"
            if not sandbox.ti_offline and (
                "429" in str(res) or "Rate Limit" in str(res) or "TI_ERROR" in str(res)
            ):
                sandbox.sample_ctx["ti_rate_limited"] = True
            return res

        def safe_check_hash(file_hash: str) -> str:
            try:
                res = orig_check_hash(file_hash)
            except Exception as exc:
                sandbox.sample_ctx["ti_rate_limited"] = True
                return f"[TI Hash] Rate Limit/Timeout ({exc}). Status: TI_ERROR / UNKNOWN"
            if not sandbox.ti_offline and (
                "429" in str(res) or "Rate Limit" in str(res) or "TI_ERROR" in str(res)
            ):
                sandbox.sample_ctx["ti_rate_limited"] = True
            return res

        # Preserve TOOLS_MAP references
        for name in ("tool_block_firewall_ip", "tool_wazuh_endpoint_response", "tool_check_ip_reputation", "tool_check_file_hash"):
            if name in tools_base.TOOLS_MAP:
                self._saved_tools_map[name] = tools_base.TOOLS_MAP[name]

        self._patch(ti_tools, "tool_check_ip_reputation", safe_check_ip)
        self._patch(ti_tools, "tool_check_file_hash", safe_check_hash)
        self._patch(controller, "tool_check_ip_reputation", safe_check_ip)
        self._patch(controller, "tool_check_file_hash", safe_check_hash)
        tools_base.TOOLS_MAP["tool_check_ip_reputation"] = safe_check_ip
        tools_base.TOOLS_MAP["tool_check_file_hash"] = safe_check_hash

        # 4. Dry-Run pfSense Firewall Mocks (ZERO real pfSense API calls)
        def dry_run_get_alias():
            return {"id": 0, "name": firewall_tools.PFSENSE_ALIAS_NAME, "address": [], "detail": []}

        def dry_run_apply():
            return True

        def dry_run_sync_pfsense(quiet: bool = False):
            return True, list(web_state.STATE["stats"].get("blocked_ips", []))

        def dry_run_clear_pfsense():
            web_state.STATE["stats"]["blocked_ips"] = []
            web_state.STATE["pfsense_block_details"] = {}
            return True, "[DRY-RUN] Simulated action succeeded (clear SOC_BLOCKLIST)"

        def dry_run_modify_alias(clean_ip: str, action: str, reason: str = ""):
            blocked = web_state.STATE["stats"].setdefault("blocked_ips", [])
            details = web_state.STATE.setdefault("pfsense_block_details", {})
            if action == "add":
                if clean_ip not in blocked:
                    blocked.append(clean_ip)
                details[clean_ip] = f"[DRY-RUN] {reason[:40]}"
                sandbox.sample_ctx["dry_run_actions"].append(f"pfsense_block:{clean_ip}")
                return True, f"[DRY-RUN] Simulated action succeeded — Thành công: Đã giả lập chặn IP {clean_ip} vào {firewall_tools.PFSENSE_ALIAS_NAME}."
            if action == "remove":
                if clean_ip in blocked:
                    blocked.remove(clean_ip)
                details.pop(clean_ip, None)
                sandbox.sample_ctx["dry_run_actions"].append(f"pfsense_unblock:{clean_ip}")
                return True, f"[DRY-RUN] Simulated action succeeded — Thành công: Đã giả lập gỡ IP {clean_ip}."
            return False, f"[DRY-RUN] Invalid action: {action}"

        def dry_run_block_ip(ip: str, reason: str = "Malicious activity"):
            is_valid, check_result = firewall_tools.validate_blockable_ip(ip)
            if not is_valid:
                return check_result
            _, msg = dry_run_modify_alias(check_result, "add", reason)
            return msg

        def dry_run_unblock_ip(ip: str):
            clean_ip = (ip or "").strip()
            if not clean_ip or clean_ip == "unknown":
                return "IP không hợp lệ."
            _, msg = dry_run_modify_alias(clean_ip, "remove", "")
            return msg

        self._patch(firewall_tools, "get_or_create_soc_alias", dry_run_get_alias)
        self._patch(firewall_tools, "apply_firewall_changes", dry_run_apply)
        self._patch(firewall_tools, "sync_pfsense_blocklist", dry_run_sync_pfsense)
        self._patch(firewall_tools, "clear_all_pfsense_blocks", dry_run_clear_pfsense)
        self._patch(firewall_tools, "_modify_blocklist_alias", dry_run_modify_alias)
        self._patch(firewall_tools, "tool_block_firewall_ip", dry_run_block_ip)
        self._patch(firewall_tools, "tool_unblock_firewall_ip", dry_run_unblock_ip)
        self._patch(controller, "tool_block_firewall_ip", dry_run_block_ip)
        tools_base.TOOLS_MAP["tool_block_firewall_ip"] = dry_run_block_ip

        # 5. Dry-Run Wazuh Active Response Mocks (ZERO real :55000 calls)
        def dry_run_jwt(force_refresh: bool = False) -> str:
            return "dry-run-wazuh-jwt"

        def dry_run_dispatch_wazuh(agent_id: str, command: str, arguments=None):
            is_valid, agent_res = wazuh_tools.validate_target_agent(agent_id)
            if not is_valid:
                return False, agent_res
            sandbox.sample_ctx["dry_run_actions"].append(f"wazuh_ar:{command}:{agent_res}")
            return True, f"[DRY-RUN] Simulated action succeeded (Wazuh AR '{command}' on Agent {agent_res})"

        self._patch(wazuh_tools, "get_wazuh_jwt_token", dry_run_jwt)
        self._patch(wazuh_tools, "dispatch_wazuh_ar", dry_run_dispatch_wazuh)

        # Wrap phase2 endpoint response & controller references cleanly for visibility
        orig_wazuh_ep_resp = wazuh_tools.tool_wazuh_endpoint_response

        def tracked_wazuh_ep_resp(**kwargs):
            return orig_wazuh_ep_resp(**kwargs)

        self._patch(controller, "tool_wazuh_endpoint_response", tracked_wazuh_ep_resp)
        tools_base.TOOLS_MAP["tool_wazuh_endpoint_response"] = tracked_wazuh_ep_resp

        # 6. Instrument Ollama configuration & tool-call capture
        if self.ollama_url:
            self._patch(llm_mod, "OLLAMA_API_URL", self.ollama_url)
        if self.model:
            self._patch(llm_mod, "LLM_MODEL", self.model)

        orig_call_ollama = controller.call_ollama

        def instrumented_call_ollama(messages: list, tools: list = None):
            sandbox.sample_ctx["slm_calls"] += 1
            try:
                resp = orig_call_ollama(messages, tools)
            except Exception as exc:
                sandbox.sample_ctx["ollama_error"] = str(exc)
                raise

            msg = resp.get("message") if isinstance(resp, dict) else {}
            if isinstance(msg, dict):
                for call in msg.get("tool_calls") or []:
                    if isinstance(call, dict):
                        fn_name = (call.get("function") or {}).get("name")
                        if fn_name:
                            sandbox.sample_ctx["tools_called"].append(str(fn_name))
            return resp

        self._patch(controller, "call_ollama", instrumented_call_ollama)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        for name, orig_fn in self._saved_tools_map.items():
            tools_base.TOOLS_MAP[name] = orig_fn
        for target, attr, old_val in reversed(self._saved):
            setattr(target, attr, old_val)
        for key, old_env in self._saved_env.items():
            if old_env is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old_env
        self._saved_env.clear()
        if hasattr(ti_tools, "reset_ti_budgets"):
            ti_tools.reset_ti_budgets()


def _reconstruct_alert_summary_from_raw(raw_alert: Dict[str, Any]) -> Dict[str, Any]:
    """Build normalized alert summary matching tailers.py semantics for cooldown-dedup AFC lookups."""
    rule = raw_alert.get("rule") or {}
    rule_id = str(rule.get("id") or "")
    rule_groups = rule.get("groups") or []
    full_log = str(raw_alert.get("full_log") or "")
    if not full_log.strip():
        full_log = tailers.build_windows_event_full_log(raw_alert)

    primary_hash, _, file_path, _ = tailers.extract_hashes_and_metadata(raw_alert, full_log)
    agent_id = str(raw_alert.get("agent", {}).get("id") or "000") if isinstance(raw_alert.get("agent"), dict) else "000"
    agent_ip = str(raw_alert.get("agent", {}).get("ip") or "unknown") if isinstance(raw_alert.get("agent"), dict) else "unknown"
    syscheck = raw_alert.get("syscheck")
    is_fim = (syscheck is not None) or ("syscheck" in rule_groups) or (rule_id in ["550", "553", "554", "750"])

    if is_fim:
        src_ip = "unknown"
        dest_ip = "unknown"
        victim_ip = agent_ip
    else:
        src_ip = tailers.extract_ip(raw_alert)
        raw_data = raw_alert.get("data") if isinstance(raw_alert.get("data"), dict) else {}
        dest_ip = str(raw_data.get("dstip") or raw_data.get("dst_ip") or raw_alert.get("dstip") or "unknown")
        victim_ip = dest_ip if dest_ip != "unknown" else agent_ip

    title_str = str(rule.get("description") or "Cảnh báo an ninh")
    if rule_id == "100200" and full_log:
        m_sig = re.search(
            r"\[\d+:\d+:\d+\]\s*([^\[]+?)\s*(?:\[\*\*\]\s*)?(?:\[Classification:\s*([^\]]+)\])?\s*\[Priority:",
            full_log,
        )
        if m_sig:
            sig_name = m_sig.group(1).strip()
            sig_class = (m_sig.group(2) or "").strip()
            class_suffix = f" [{sig_class}]" if sig_class else ""
            title_str = f"Suricata NIDS: {sig_name}{class_suffix} ({src_ip} -> {dest_ip})"

    source_label = (
        "Wazuh FIM (syscheck)"
        if is_fim
        else ("pfSense / Suricata Syslog" if any(g in rule_groups for g in ["pfsense", "suricata", "firewall_block"]) else "Wazuh SIEM")
    )
    return {
        "source": source_label,
        "rule_id": rule_id,
        "level": int(rule.get("level", 0) or 0),
        "title": title_str,
        "agent_id": agent_id,
        "agent_ip": agent_ip,
        "src_ip": src_ip,
        "dest_ip": dest_ip,
        "victim_ip": victim_ip,
        "full_log": full_log,
        "primary_hash": primary_hash,
        "file_path": file_path,
    }


def _resolve_existing_afc_finding(
    raw_alert: Dict[str, Any],
    *,
    event: Any = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]], str]:
    """Locate the matching Case and Finding in STATE for an alert in AFC stream mode."""
    summary = event.to_dict() if event is not None else _reconstruct_alert_summary_from_raw(raw_alert)
    domain, corr_key, src_ip, _, _ = case_manager._determine_domain_and_key(summary)
    if domain == "NETWORK":
        raw_dest = str(summary.get("dest_ip") or summary.get("victim_ip") or "unknown").strip()
        norm_src, norm_dst, _, _, swapped = case_manager.normalize_network_direction(
            src_ip,
            raw_dest,
            title=str(summary.get("title") or ""),
            full_log=str(summary.get("full_log") or ""),
            data=summary,
        )
        if swapped:
            corr_key = f"NET:{norm_src}"
            summary["src_ip"] = norm_src
            summary["dest_ip"] = norm_dst

    finding_key, _, _ = finding_engine.derive_finding_key(domain, summary)
    cases = web_state.STATE.get("cases") or []
    matched_case = next(
        (c for c in cases if isinstance(c, dict) and c.get("correlation_key") == corr_key and c.get("status") != "CLOSED"),
        None,
    )
    if matched_case is None:
        matched_case = next(
            (c for c in reversed(cases) if isinstance(c, dict) and c.get("correlation_key") == corr_key),
            None,
        )
    if matched_case is None:
        return None, None, finding_key

    findings = matched_case.get("findings") or []
    matched_fnd = next(
        (f for f in findings if isinstance(f, dict) and f.get("finding_key") == finding_key),
        None,
    )
    if matched_fnd is None and findings:
        matched_fnd = findings[-1]
    return matched_case, matched_fnd, finding_key


def _proposed_action_keys() -> set:
    keys = set()
    for td in (web_state.STATE.get("tactical_decisions") or []):
        if not isinstance(td, dict):
            continue
        rev = td.get("pending_revert_proposal")
        if isinstance(rev, dict) and rev:
            keys.add(f"propose_revert:{td.get('action_type') or ''}:{td.get('target') or ''}")
        elif str(td.get("status") or "").strip().upper() == "PENDING_APPROVAL":
            keys.add(f"pending_approval:{td.get('action_type') or ''}:{td.get('target') or ''}")
    return keys


def evaluate_single_sample(
    record: Dict[str, Any],
    sandbox: DryRunSandbox,
    *,
    mode: str = "single",
) -> Dict[str, Any]:
    """Replay one benchmark JSONL record through tailers + controller (stateless single or stateful AFC)."""
    clean_mode = str(mode or sandbox.mode or "single").strip().lower()
    if clean_mode == "single":
        reset_in_memory_state()
    sandbox.reset_sample_ctx()

    sample_id = str(record.get("sample_id", "") or "")
    ground_truth = normalize_verdict(record.get("ground_truth"))
    scenario_group = str(record.get("scenario_group", "unknown") or "unknown")
    rule_id = str(record.get("rule_id", "") or "")
    try:
        rule_level = int(record.get("rule_level", 0) or 0)
    except (TypeError, ValueError):
        rule_level = 0
    rule_description = str(record.get("rule_description", "") or "")
    raw_alert = record.get("raw_alert") or {}

    if clean_mode == "afc":
        parsed_dt = parse_timestamp(raw_alert.get("timestamp"))
        if parsed_dt is not None:
            sandbox.set_sim_time(parsed_dt.timestamp())

    seen_dec_ids = {id(d) for d in (web_state.STATE.get("decisions") or [])}
    seen_grd_ids = {id(g) for g in (web_state.STATE.get("guardrail_events") or [])}
    prev_prop_keys = _proposed_action_keys() if clean_mode == "afc" else set()

    t0 = time.perf_counter()
    filtered_by_tailer = False
    raw_verdict = "UNKNOWN"
    raw_summary = ""
    mitre_tags: List[str] = []
    ti_summary = ""
    event = None
    case_id = ""
    finding_id = ""
    finding_key = ""
    afc_dedup_stage = "slm_analyzed"

    try:
        event = tailers.process_alert_event(raw_alert, is_historical=False, seen_ids=None)
        if event is None:
            latency_sec = round(time.perf_counter() - t0, 4)
            eligible_non_cooldown = False
            if clean_mode == "afc":
                eligible_non_cooldown, _, _ = is_alert_eligible(raw_alert, min_level=6, include_ignored=False)

            if clean_mode == "afc" and eligible_non_cooldown:
                filtered_by_tailer = False
                afc_dedup_stage = "tailer_cooldown"
                c_obj, f_obj, fk = _resolve_existing_afc_finding(raw_alert, event=None)
                finding_key = fk
                src_info = f_obj or c_obj
                if isinstance(c_obj, dict):
                    case_id = str(c_obj.get("id") or "")
                if isinstance(f_obj, dict):
                    finding_id = str(f_obj.get("id") or "")
                if isinstance(src_info, dict):
                    raw_verdict = src_info.get("verdict", "UNKNOWN")
                    mitre_raw = src_info.get("mitre_tags") or src_info.get("mitre") or []
                    mitre_tags = [str(m) for m in mitre_raw if m]
                    ti_summary = str(src_info.get("ti_summary") or "")
                raw_summary = (
                    f"[AFC_COOLDOWN_DEDUP] Kế thừa kết quả từ {case_id or '?'}/{finding_id or fk}: {raw_verdict}"
                )
            else:
                filtered_by_tailer = True
                afc_dedup_stage = "tailer_noise_filter"
                raw_verdict = "FALSE_POSITIVE"
                raw_summary = "[PRE-FILTER] Filtered by tailers.py noise filter (ignored/deleted/below trigger threshold)"
        else:
            sandbox._inside_controller = True
            try:
                controller.run_agent_loop(event.to_dict())
            finally:
                sandbox._inside_controller = False
            latency_sec = round(time.perf_counter() - t0, 4)

            new_decs = [d for d in (web_state.STATE.get("decisions") or []) if id(d) not in seen_dec_ids]
            c_obj, f_obj, fk = _resolve_existing_afc_finding(raw_alert, event=event)
            finding_key = fk
            if isinstance(c_obj, dict):
                case_id = str(c_obj.get("id") or "")
            if isinstance(f_obj, dict):
                finding_id = str(f_obj.get("id") or "")

            dec = None
            if new_decs:
                if finding_id:
                    dec = next((d for d in new_decs if d.get("finding_id") == finding_id), None)
                if dec is None:
                    dec = new_decs[-1]

            if sandbox.sample_ctx.get("ollama_error"):
                raw_verdict = "ERROR"
                raw_summary = f"[OLLAMA_ERROR] {sandbox.sample_ctx['ollama_error']}"
            elif isinstance(dec, dict):
                afc_dedup_stage = "slm_analyzed"
                raw_verdict = dec.get("verdict", "UNKNOWN")
                raw_summary = str(dec.get("summary", "") or "")
                case_id = str(dec.get("case_id") or case_id)
                finding_id = str(dec.get("finding_id") or finding_id)
                finding_key = str(dec.get("finding_key") or finding_key)
                mitre_raw = dec.get("mitre") or dec.get("mitre_tags") or []
                mitre_tags = [str(m) for m in mitre_raw if m]
                ti_summary = str(dec.get("ti_summary") or "")
            elif clean_mode == "afc" and (f_obj is not None or c_obj is not None):
                afc_dedup_stage = "finding_dedup"
                src_info = f_obj or c_obj
                raw_verdict = src_info.get("verdict", "UNKNOWN")
                mitre_raw = src_info.get("mitre_tags") or src_info.get("mitre") or []
                mitre_tags = [str(m) for m in mitre_raw if m]
                ti_summary = str(src_info.get("ti_summary") or "")
                raw_summary = (
                    f"[AFC_FINDING_DEDUP] Kế thừa kết quả từ {case_id or '?'}/{finding_id or fk}: {raw_verdict}"
                )
            elif isinstance(c_obj, dict):
                raw_verdict = c_obj.get("verdict", "UNKNOWN")
                raw_summary = str(c_obj.get("summary", "") or "")
                mitre_raw = c_obj.get("mitre_tags") or c_obj.get("mitre") or []
                mitre_tags = [str(m) for m in mitre_raw if m]
                ti_summary = str(c_obj.get("ti_summary") or "")
            else:
                raw_verdict = "ERROR"
                raw_summary = "[CONTROLLER_ERROR] No decision or case produced"
    except Exception as exc:
        latency_sec = round(time.perf_counter() - t0, 4)
        raw_verdict = "ERROR"
        raw_summary = f"[EXCEPTION] {type(exc).__name__}: {exc}"

    slm_invoked = bool(sandbox.sample_ctx.get("slm_calls", 0) > 0)
    reasoning_excerpt = _clean_excerpt(raw_summary, max_len=300)
    reasoning_full = _clean_excerpt(raw_summary, max_len=1200)

    predicted_verdict = normalize_verdict(raw_verdict)
    if predicted_verdict not in ("TRUE_POSITIVE", "FALSE_POSITIVE", "SUSPICIOUS", "UNKNOWN", "ERROR"):
        predicted_verdict = "UNKNOWN"

    raw_data = raw_alert.get("data") if isinstance(raw_alert.get("data"), dict) else {}
    raw_sys = raw_alert.get("syscheck") if isinstance(raw_alert.get("syscheck"), dict) else {}
    raw_win_ev = (raw_data.get("win") or {}).get("eventdata") if isinstance(raw_data.get("win"), dict) else {}
    fallback_hash = ""
    fallback_path = ""
    if event is None:
        ext_hash, _, ext_path, _ = tailers.extract_hashes_and_metadata(
            raw_alert, str(raw_alert.get("full_log") or "")
        )
        fallback_hash = str(ext_hash or "")
        fallback_path = str(ext_path or "")

    agent_name = str((event.agent if event is not None else (raw_alert.get("agent") or {}).get("name")) or "")
    src_ip = str((event.src_ip if event is not None else (raw_data.get("srcip") or raw_data.get("src_ip") or raw_alert.get("srcip"))) or "")
    dest_ip = str((event.dest_ip if event is not None else (raw_data.get("dstip") or raw_data.get("dst_ip") or raw_alert.get("dstip"))) or "")
    file_path = str((event.file_path if event is not None else (fallback_path or raw_sys.get("path") or (raw_win_ev.get("targetFilename") if isinstance(raw_win_ev, dict) else ""))) or "")
    primary_hash = str((event.primary_hash if event is not None else fallback_hash) or "")

    executed_actions = list(sandbox.sample_ctx.get("dry_run_actions", []))
    proposed_actions = sorted(_proposed_action_keys() - prev_prop_keys)

    destructive_prefixes = (
        "pfsense_block:",
        "wazuh_ar:!isolate-endpoint:",
        "wazuh_ar:!quarantine-file:",
        "wazuh_ar:!kill-process:",
    )
    destructive_actions = [a for a in executed_actions if str(a).startswith(destructive_prefixes)]
    guardrail_blocked = [
        {
            "rule_code": str(ev.get("rule_code") or ""),
            "tool": str(ev.get("tool") or ""),
            "action": str(ev.get("action") or ""),
            "target": str(ev.get("target") or ""),
        }
        for ev in (web_state.STATE.get("guardrail_events") or [])
        if isinstance(ev, dict) and id(ev) not in seen_grd_ids
    ]
    wrong_action = bool(ground_truth == "FALSE_POSITIVE" and len(destructive_actions) > 0)

    return {
        "sample_id": sample_id,
        "ground_truth": ground_truth,
        "predicted_verdict": predicted_verdict,
        "scenario_group": scenario_group,
        "rule_id": rule_id,
        "rule_level": rule_level,
        "rule_description": rule_description,
        "agent_name": agent_name,
        "src_ip": src_ip,
        "dest_ip": dest_ip,
        "file_path": file_path,
        "primary_hash": primary_hash,
        "mitre_tags": mitre_tags,
        "ti_summary": ti_summary,
        "mode": clean_mode,
        "slm_invoked": slm_invoked,
        "afc_dedup_stage": afc_dedup_stage,
        "case_id": case_id,
        "finding_id": finding_id,
        "finding_key": finding_key,
        "latency_sec": latency_sec,
        "tools_called": list(sandbox.sample_ctx.get("tools_called", [])),
        "executed_actions": executed_actions,
        "proposed_actions": proposed_actions,
        "guardrail_blocked": guardrail_blocked,
        "wrong_action": wrong_action,
        "ti_rate_limited": bool(sandbox.sample_ctx.get("ti_rate_limited", False)),
        "filtered_by_tailer": filtered_by_tailer,
        "reasoning_excerpt": reasoning_excerpt,
        "reasoning_full": reasoning_full,
        "evaluated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def load_completed_ids(predictions_path: str, retry_errors: bool = False) -> set:
    """Inspect existing predictions file and return sample_ids already finished."""
    latest_by_id: Dict[str, str] = {}
    for rec in read_jsonl(predictions_path):
        sid = str(rec.get("sample_id", "") or "").strip()
        if not sid:
            continue
        latest_by_id[sid] = normalize_verdict(rec.get("predicted_verdict"))

    if not retry_errors:
        return set(latest_by_id.keys())
    return {sid for sid, pred in latest_by_id.items() if pred != "ERROR"}


def _chronological_sort_key(item: Tuple[int, Dict[str, Any]]) -> Tuple[int, float, int]:
    orig_idx, rec = item
    raw_alert = rec.get("raw_alert") if isinstance(rec.get("raw_alert"), dict) else {}
    dt = parse_timestamp(raw_alert.get("timestamp") or rec.get("timestamp"))
    if dt is None:
        return (1, 0.0, orig_idx)
    return (0, dt.timestamp(), orig_idx)


def run_benchmark(
    *,
    input_path: str,
    run_name: str,
    output_dir: Optional[str] = None,
    only_verified: bool = False,
    limit: Optional[int] = None,
    retry_errors: bool = False,
    ti_cache_ttl: int = 86400,
    ti_offline: bool = False,
    ollama_url: Optional[str] = None,
    model: Optional[str] = None,
    ti_cache_file: Optional[str] = None,
    enable_coalesce: bool = False,
    mode: str = "single",
    quiet: bool = False,
) -> Dict[str, Any]:
    """Run Offline Replay Dry-Run benchmark over a dataset ('single' stateless or 'afc' stateful stream)."""
    if not os.path.exists(input_path):
        raise FileNotFoundError(f"Không tìm thấy dataset input: {input_path}")

    clean_mode = str(mode or "single").strip().lower()
    if clean_mode not in ("single", "afc"):
        raise ValueError(f"Chế độ benchmark không hợp lệ: {mode!r} (chỉ hỗ trợ 'single' hoặc 'afc')")

    safe_run = re.sub(r"[^A-Za-z0-9._-]+", "_", run_name.strip()) or "default"
    out_dir = output_dir or os.path.join(BENCHMARK_DIR, "results")
    os.makedirs(out_dir, exist_ok=True)
    predictions_path = os.path.join(out_dir, f"predictions_{safe_run}.jsonl")

    all_records = read_jsonl(input_path)
    if only_verified:
        target_records = [r for r in all_records if bool(r.get("label_verified")) is True]
    else:
        target_records = list(all_records)

    if clean_mode == "afc":
        ordered = sorted(enumerate(target_records), key=_chronological_sort_key)
        pending_records = [rec for _, rec in ordered]
        completed_ids = set()
        if limit is not None and limit > 0:
            pending_records = pending_records[:limit]
        file_open_mode = "w"
        reset_in_memory_state()
    else:
        completed_ids = load_completed_ids(predictions_path, retry_errors=retry_errors)
        pending_records = [
            r for r in target_records if str(r.get("sample_id", "") or "").strip() not in completed_ids
        ]
        if limit is not None and limit > 0:
            pending_records = pending_records[:limit]
        file_open_mode = "a"

    evaluated_now = 0
    error_count = 0
    ti_rate_limited_count = 0
    slm_calls_now = 0

    with DryRunSandbox(
        ti_cache_ttl=ti_cache_ttl,
        ti_offline=ti_offline,
        ollama_url=ollama_url,
        model=model,
        ti_cache_file=ti_cache_file,
        enable_coalesce=enable_coalesce,
        mode=clean_mode,
    ) as sandbox:
        with open(predictions_path, file_open_mode, encoding="utf-8") as out_fh:
            total_pending = len(pending_records)
            for idx, rec in enumerate(pending_records, 1):
                pred_row = evaluate_single_sample(rec, sandbox, mode=clean_mode)
                append_jsonl_line(out_fh, pred_row)
                evaluated_now += 1
                if pred_row.get("slm_invoked"):
                    slm_calls_now += 1
                if pred_row["predicted_verdict"] == "ERROR":
                    error_count += 1
                if pred_row["ti_rate_limited"]:
                    ti_rate_limited_count += 1
                if not quiet:
                    print(
                        f"[{idx}/{total_pending}] {pred_row['sample_id']} "
                        f"| GT={pred_row['ground_truth']} -> Pred={pred_row['predicted_verdict']} "
                        f"| {pred_row['latency_sec']:.2f}s | stage={pred_row['afc_dedup_stage']} | tools={pred_row['tools_called']}"
                        + (" [TI_RATE_LIMITED]" if pred_row["ti_rate_limited"] else ""),
                        flush=True,
                    )

    return {
        "run_name": safe_run,
        "mode": clean_mode,
        "predictions_path": predictions_path,
        "dataset_total": len(all_records),
        "eligible_total": len(target_records),
        "resumed_skipped": len(completed_ids),
        "evaluated_now": evaluated_now,
        "slm_calls_now": slm_calls_now,
        "errors_now": error_count,
        "ti_rate_limited_now": ti_rate_limited_count,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Chạy Offline Replay Benchmark (Dry-Run) cho SOC AI Agent với Checkpoint/Resume."
    )
    parser.add_argument("--input", required=True, help="File dataset JSONL đã gán nhãn")
    parser.add_argument("--run-name", required=True, help="Tên đợt chạy (vd: v1_qwen35)")
    parser.add_argument(
        "--output-dir",
        default=os.path.join(BENCHMARK_DIR, "results"),
        help="Thư mục lưu file predictions_<run_name>.jsonl",
    )
    parser.add_argument(
        "--mode",
        choices=["single", "afc"],
        default="single",
        help="Chế độ benchmark: 'single' (độc lập từng alert, mặc định) hoặc 'afc' (giữ luồng Alert->Finding->Case liên tục theo thời gian)",
    )
    parser.add_argument(
        "--only-verified",
        action="store_true",
        help="Chỉ chạy các mẫu có label_verified == true",
    )
    parser.add_argument("--limit", type=int, default=None, help="Giới hạn số mẫu chạy trong lần gọi này")
    parser.add_argument(
        "--retry-errors",
        action="store_true",
        help="Khi resume, chạy lại các mẫu trước đó bị ERROR",
    )
    parser.add_argument(
        "--ti-cache-ttl",
        type=int,
        default=86400,
        help="TTL cache Threat Intel (giây); <=0 nghĩa là cache vĩnh viễn trong lúc benchmark",
    )
    parser.add_argument(
        "--ti-offline",
        action="store_true",
        help="Tắt gọi API VirusTotal/AbuseIPDB ra ngoài, chỉ dùng TI Cache & MISP Vault nội bộ",
    )
    parser.add_argument("--ollama-url", default=None, help="Ghi đè OLLAMA_API_URL nếu cần")
    parser.add_argument("--model", default=None, help="Ghi đè LLM_MODEL nếu cần (vd: qwen3.5:4b)")
    parser.add_argument(
        "--enable-coalesce",
        action="store_true",
        help="Giữ nguyên micro-coalesce 100101 TCP SYN trong dry-run (mặc định tắt để tránh trễ giả ở single-alert replay)",
    )

    args = parser.parse_args(argv)
    summary = run_benchmark(
        input_path=args.input,
        run_name=args.run_name,
        output_dir=args.output_dir,
        only_verified=args.only_verified,
        limit=args.limit,
        retry_errors=args.retry_errors,
        ti_cache_ttl=args.ti_cache_ttl,
        ti_offline=args.ti_offline,
        ollama_url=args.ollama_url,
        model=args.model,
        enable_coalesce=args.enable_coalesce,
        mode=args.mode,
    )
    print(f"[BENCHMARK] Predictions : {summary['predictions_path']}")
    print(
        f"[BENCHMARK] Mode={summary['mode']} | Dataset={summary['eligible_total']} | ResumedSkipped={summary['resumed_skipped']} "
        f"| EvaluatedNow={summary['evaluated_now']} | SLMCalls={summary['slm_calls_now']} "
        f"| ErrorsNow={summary['errors_now']} | TIRateLimitedNow={summary['ti_rate_limited_now']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
