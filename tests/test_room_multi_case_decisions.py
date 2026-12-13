"""Regression tests for multi-case Contingency Room Decisions sync, stale Decision filtering, and Web attack SOAR triggers."""

import os
import sys
import unittest
from unittest.mock import patch

os.environ["SOC_DISABLE_STATE_PERSISTENCE"] = "1"

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
AGENT_DIR = os.path.join(REPO_ROOT, "agent")
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)

from core.asset_manager import ensure_default_assets  # noqa: E402
from core.case_manager import close_expired_cases, finalize_case_analysis, ingest_alert_into_case  # noqa: E402
from core.contingency_room import (  # noqa: E402
    attach_case_to_room,
    create_contingency_room,
    delete_contingency_room,
    ensure_default_rooms,
    get_contingency_rooms_overview,
    reconcile_active_controls_locked,
)
from core.controller import run_agent_loop  # noqa: E402
from core.safety_gate import reset_safety_rate_limits  # noqa: E402
from web.state import STATE  # noqa: E402


def _reset_soc_state():
    reset_safety_rate_limits()
    STATE["stats"] = {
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
    STATE["pfsense_block_details"] = {}
    STATE["endpoint_containment"] = {}
    STATE["agent_ip_registry"] = {}
    STATE["cases"] = []
    STATE["parent_incidents"] = []
    STATE["assets"] = []
    STATE["dismissed_asset_agents"] = []
    STATE["contingency_rooms"] = []
    STATE.pop("_rooms_initialized", None)
    STATE["tactical_decisions"] = []
    STATE["control_audit_logs"] = []
    STATE["guardrail_events"] = []
    STATE["decisions"].clear()
    STATE["reasoning_stream"].clear()


class TestMultiCaseRoomDecisions(unittest.TestCase):
    def setUp(self):
        _reset_soc_state()

    def tearDown(self):
        _reset_soc_state()

    def test_attach_two_network_and_endpoint_cases_surfaces_all_decisions_and_rebinds_archived_room(self):
        ensure_default_rooms()
        ensure_default_assets()

        ok_arch, arch_room, _ = create_contingency_room({"name": "Old Archived Room", "stage": "Containment"})
        self.assertTrue(ok_arch)
        arch_room_ref = next(r for r in STATE["contingency_rooms"] if r["id"] == arch_room["id"])
        arch_room_ref["status"] = "ARCHIVED"

        c1 = ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100200",
                "level": 7,
                "title": "Suricata NIDS: ET SCAN Nmap Scripting Engine (192.168.63.143 -> 192.168.214.10)",
                "src_ip": "192.168.63.143",
                "victim_ip": "192.168.214.10",
            },
            now_ts=7000000.0,
        )["case"]
        STATE["stats"]["blocked_ips"].append("192.168.63.143")
        STATE["pfsense_block_details"]["192.168.63.143"] = "AI SOC blocked: Nmap scan"
        finalize_case_analysis(c1["id"], verdict="TRUE POSITIVE", has_blocked_ip=True)

        c2 = ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100200",
                "level": 7,
                "title": "Suricata NIDS: ET WEB_SERVER /etc/passwd Detected in URI (192.168.63.149 -> 192.168.214.10)",
                "src_ip": "192.168.63.149",
                "victim_ip": "192.168.214.10",
            },
            now_ts=7000020.0,
        )["case"]
        STATE["stats"]["blocked_ips"].append("192.168.63.149")
        STATE["pfsense_block_details"]["192.168.63.149"] = "AI SOC blocked: /etc/passwd LFI"
        finalize_case_analysis(c2["id"], verdict="TRUE POSITIVE", has_blocked_ip=True)

        # Simulate c2's decision initially pointing to an ARCHIVED room
        dec2 = next(d for d in STATE["tactical_decisions"] if d.get("target") == "192.168.63.149")
        dec2["room_id"] = arch_room["id"]

        c_ep = ingest_alert_into_case(
            {
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 10,
                "title": "File added to the system.",
                "agent": "victim-linux-server",
                "agent_id": "002",
                "agent_ip": "192.168.214.10",
                "victim_ip": "192.168.214.10",
                "file_path": "/tmp/payload.bin",
            },
            now_ts=7000040.0,
        )["case"]
        STATE["endpoint_containment"]["002"] = {
            "agent_id": "002",
            "isolation_status": "ISOLATED (LOCKED)",
            "source_case_id": c_ep["id"],
            "reason": "Confirmed malware execution",
            "updated_at": "19:00:00",
            "updated_at_ts": 7000045.0,
        }
        finalize_case_analysis(c_ep["id"], verdict="TRUE POSITIVE", endpoint_response="Phase 2: Giữ khóa cô lập mạng")

        ok_r, target_room, _ = create_contingency_room({"name": "Multi-Case Incident", "case_ids": [c1["id"]]})
        self.assertTrue(ok_r)
        ok_att2, _, _ = attach_case_to_room(target_room["id"], c2["id"])
        self.assertTrue(ok_att2)
        ok_att3, _, _ = attach_case_to_room(target_room["id"], c_ep["id"])
        self.assertTrue(ok_att3)

        overview = get_contingency_rooms_overview()
        room_out = next(r for r in overview["rooms"] if r["id"] == target_room["id"])
        room_dec_targets = {d["target"] for d in room_out["room_decisions"] if d["status"] == "ACTIVE"}
        self.assertEqual(room_dec_targets, {"192.168.63.143", "192.168.63.149", "002"})

        rebound_dec2 = next(d for d in room_out["room_decisions"] if d["target"] == "192.168.63.149")
        self.assertEqual(rebound_dec2["room_id"], target_room["id"])

        # Decision referencing deleted room also rebinds cleanly when attached to a new open room
        ok_tmp, tmp_room, _ = create_contingency_room({"name": "Temp Deleted Room"})
        self.assertTrue(ok_tmp)
        dec2["room_id"] = tmp_room["id"]
        delete_contingency_room(tmp_room["id"])
        attach_case_to_room(target_room["id"], c2["id"])
        self.assertEqual(dec2["room_id"], target_room["id"])

    def test_stale_reverted_decisions_from_reused_case_id_are_filtered_out(self):
        ensure_default_rooms()

        new_case = ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100200",
                "level": 7,
                "title": "Suricata NIDS: ET WEB_SERVER /etc/passwd (192.168.63.149 -> 192.168.214.10)",
                "src_ip": "192.168.63.149",
                "victim_ip": "192.168.214.10",
            },
            now_ts=8000000.0,
        )["case"]
        finalize_case_analysis(new_case["id"], verdict="TRUE POSITIVE")

        ok_r, room, _ = create_contingency_room({"name": "Room Stale Guard", "case_ids": [new_case["id"]]})
        self.assertTrue(ok_r)

        ghost_dec = {
            "id": "DEC-0068",
            "control_key": "FIREWALL_BLOCK:217.59.235.159",
            "room_id": room["id"],
            "case_id": new_case["id"],
            "source_case_id": new_case["id"],
            "control_cases": [new_case["id"]],
            "action_type": "BLOCK_IP",
            "target": "217.59.235.159",
            "source": "AI_SOAR",
            "status": "REVERTED",
            "created_at_ts": 7990000.0,
            "audit_trail": [{"action": "CONTROL_CREATED", "actor": "AI_SOAR"}],
        }
        STATE["tactical_decisions"].append(ghost_dec)

        reconcile_active_controls_locked()
        overview = get_contingency_rooms_overview()
        room_out = next(r for r in overview["rooms"] if r["id"] == room["id"])

        self.assertFalse(any(d["id"] == "DEC-0068" for d in room_out["room_decisions"]))
        self.assertEqual(ghost_dec["room_id"], "")
        rc_enriched = room_out["board"]["room_cases_enriched"][0]
        self.assertEqual(rc_enriched["decisions_total"], 0)
        self.assertEqual(rc_enriched["decisions_reverted"], 0)

    def test_deterministic_soar_blocks_wan_etc_passwd_and_slm_detects_new_suricata_signature(self):
        ensure_default_rooms()

        mock_llm_reply = {
            "message": {
                "role": "assistant",
                "content": (
                    "- Phan quyet: SUSPICIOUS\n"
                    "- MITRE ATT&CK: T1190 - Exploit Public-Facing Application\n"
                    "- Threat Intelligence: IP WAN 192.168.63.149\n"
                    "- Nguyen nhan & Bien phap: Phat hien /etc/passwd traversal."
                ),
            }
        }
        alert_lfi = {
            "source": "pfSense / Suricata Syslog",
            "rule_id": "100200",
            "level": 7,
            "title": "Suricata NIDS: ET WEB_SERVER /etc/passwd Detected in URI [Attempted Information Leak] (192.168.63.149 -> 192.168.214.10)",
            "agent": "wazuh-manager",
            "agent_id": "000",
            "src_ip": "192.168.63.149",
            "dest_ip": "192.168.214.10",
            "victim_ip": "192.168.214.10",
            "full_log": "192.168.63.149 -> 192.168.214.10 ET WEB_SERVER /etc/passwd Detected in URI",
        }
        with patch("core.controller.call_ollama", return_value=mock_llm_reply), \
             patch("core.controller.tool_check_ip_reputation", return_value="IP WAN nghi van"), \
             patch("core.controller.tool_block_firewall_ip", return_value="Thành công: Đã chặn 192.168.63.149") as mock_block:
            run_agent_loop(alert_lfi)
            self.assertTrue(mock_block.called)
            self.assertEqual(mock_block.call_args.kwargs.get("ip"), "192.168.63.149")

        # Same rule_id="100200" with a different Suricata signature while busy -> sets pending_slm_reason
        case_info_1 = ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100200",
                "level": 7,
                "title": "Suricata NIDS: ET WEB_SERVER /etc/passwd Detected in URI (192.168.63.150 -> 192.168.214.10)",
                "src_ip": "192.168.63.150",
                "victim_ip": "192.168.214.10",
            },
            now_ts=8100000.0,
        )
        c_busy = case_info_1["case"]
        c_busy["is_analyzing"] = True
        c_busy["analyzing_since_ts"] = 8100000.0
        c_busy["slm_calls"] = 1

        # Exact duplicate signature -> should NOT set pending_slm_reason
        dup_info = ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100200",
                "level": 7,
                "title": "Suricata NIDS: ET WEB_SERVER /etc/passwd Detected in URI (192.168.63.150 -> 192.168.214.10)",
                "src_ip": "192.168.63.150",
                "victim_ip": "192.168.214.10",
            },
            now_ts=8100001.0,
        )
        self.assertFalse(dup_info["should_call_slm"])
        self.assertFalse(c_busy.get("pending_slm_reason"))

        # Distinct signature on same rule_id="100200" -> MUST queue pending_slm_reason
        sqli_info = ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100200",
                "level": 7,
                "title": "Suricata NIDS: ET SCAN Sqlmap SQL Injection Scan [Attempted Information Leak] (192.168.63.150 -> 192.168.214.10)",
                "src_ip": "192.168.63.150",
                "victim_ip": "192.168.214.10",
            },
            now_ts=8100002.0,
        )
        self.assertFalse(sqli_info["should_call_slm"])
        self.assertIn("Chữ ký IDS mới", c_busy.get("pending_slm_reason", ""))

    def test_llm_num_ctx_defaults_to_16384_and_reads_env(self):
        from core import llm

        clean_env = dict(os.environ)
        clean_env.pop("OLLAMA_NUM_CTX", None)
        with patch.dict(os.environ, clean_env, clear=True):
            self.assertEqual(llm._get_ollama_num_ctx(), 16384)

        captured_payload = {}

        class _FakeResp:
            def raise_for_status(self):
                return None

            def json(self):
                return {"message": {"content": "{}"}}

        def fake_post(url, json=None, timeout=None):
            captured_payload.clear()
            captured_payload.update(json or {})
            return _FakeResp()

        with patch.dict(os.environ, {"OLLAMA_NUM_CTX": "24576"}), patch("core.llm.requests.post", side_effect=fake_post):
            llm.call_ollama([{"role": "user", "content": "hi"}])
        self.assertEqual(captured_payload["options"]["num_ctx"], 24576)

        with patch.dict(os.environ, {"OLLAMA_NUM_CTX": "512"}), patch("core.llm.requests.post", side_effect=fake_post):
            llm.call_ollama([{"role": "user", "content": "hi"}])
        self.assertEqual(captured_payload["options"]["num_ctx"], 2048)

    def test_room_llm_messages_trims_long_history_and_deduplicates_global_controls(self):
        from core.contingency_room import (
            _build_room_llm_messages,
            _get_room_by_id,
            create_and_execute_decision,
        )

        ensure_default_rooms()
        c_in = ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100200",
                "level": 7,
                "title": "Scan in room",
                "src_ip": "198.51.100.10",
                "victim_ip": "192.168.214.10",
            },
            now_ts=8200000.0,
        )["case"]
        c_out = ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100200",
                "level": 7,
                "title": "Scan out of room",
                "src_ip": "198.51.100.20",
                "victim_ip": "192.168.214.10",
            },
            now_ts=8200005.0,
        )["case"]
        ok_r, room, _ = create_contingency_room({"name": "Room Context Trim", "case_ids": [c_in["id"]]})
        self.assertTrue(ok_r)

        with patch("tools.firewall_tools.tool_block_firewall_ip", return_value="Thành công"):
            ok1, res1, _ = create_and_execute_decision(
                room["id"],
                {"action_type": "BLOCK_IP", "target": "198.51.100.10", "reason": "In room", "case_id": c_in["id"]},
            )
            ok2, res2, _ = create_and_execute_decision(
                "",
                {"action_type": "BLOCK_IP", "target": "198.51.100.20", "reason": "Global only", "case_id": c_out["id"]},
            )
        self.assertTrue(ok1 and ok2)
        in_dec_id = res1["decision"]["id"]
        out_dec_id = res2["decision"]["id"]

        live_room = _get_room_by_id(room["id"])
        for i in range(4):
            live_room["messages"].append({
                "id": f"MSG-U-{i}",
                "role": "COMMANDER",
                "sender": "SOC Commander",
                "text": f"Cau hoi {i}: " + ("A" * 900),
            })
            live_room["messages"].append({
                "id": f"MSG-A-{i}",
                "role": "AI_AGENT",
                "sender": "Qwen AI",
                "text": f"Bao cao {i}: " + ("B" * 2500),
            })

        msgs = _build_room_llm_messages(live_room, "khoi phuc lai 2 file")
        # 1 system + <=6 trimmed history + 1 current user
        history_msgs = msgs[1:-1]
        self.assertLessEqual(len(history_msgs), 6)
        for hm in history_msgs:
            if hm["role"] == "assistant":
                self.assertLessEqual(len(hm["content"]), 530)
                self.assertIn("[đã rút gọn]", hm["content"])
            else:
                self.assertLessEqual(len(hm["content"]), 420)

        sys_prompt = msgs[0]["content"]
        global_marker = "GLOBAL ACTIVE CONTROLS TOAN HE THONG (SINGLE SOURCE OF TRUTH):\n"
        global_idx = sys_prompt.index(global_marker) + len(global_marker)
        global_section = sys_prompt[global_idx:].split("\n\nASSET MANAGER:", 1)[0]
        self.assertNotIn(in_dec_id, global_section)
        self.assertIn(out_dec_id, global_section)

    def _setup_room_with_active_quarantine(self):
        from core.contingency_room import create_and_execute_decision, _get_room_by_id

        ensure_default_rooms()
        c_ep = ingest_alert_into_case(
            {
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 10,
                "title": "File added to the system.",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "agent_ip": "192.168.63.133",
                "victim_ip": "192.168.63.133",
                "file_path": r"c:\users\victim2\desktop\nc.exe",
            },
            now_ts=8300000.0,
        )["case"]
        ok_r, room, _ = create_contingency_room({"name": "Quarantine Revert Test", "case_ids": [c_ep["id"]]})
        self.assertTrue(ok_r)

        def fake_wazuh_ar(**kwargs):
            STATE["endpoint_containment"]["003"] = {
                "agent_id": "003",
                "isolation_status": "UNISOLATED (FILE QUARANTINED)",
                "file_quarantined": True,
                "quarantined_file": r"c:\users\victim2\desktop\nc.exe",
                "quarantined_files": [r"c:\users\victim2\desktop\nc.exe"],
                "quarantined_file_cases": {r"c:\users\victim2\desktop\nc.exe": c_ep["id"]},
                "source_case_id": c_ep["id"],
                "case_ids": [c_ep["id"]],
                "updated_at": "11:25:00",
                "updated_at_ts": 8300001.0,
            }
            return "[Wazuh AR] Quarantined OK"

        with patch("tools.wazuh_tools.tool_wazuh_endpoint_response", side_effect=fake_wazuh_ar):
            ok_d, res_d, _ = create_and_execute_decision(
                room["id"],
                {
                    "action_type": "QUARANTINE_FILE",
                    "target": r"003|c:\users\victim2\desktop\nc.exe",
                    "reason": "Malicious nc.exe",
                    "case_id": c_ep["id"],
                    "source": "AI_SOAR",
                },
            )
        self.assertTrue(ok_d)
        return _get_room_by_id(room["id"]), res_d["decision"]

    def test_room_ai_hallucinated_revert_proposal_triggers_retry_and_creates_real_proposal(self):
        from core.contingency_room import post_room_message

        room, dec = self._setup_room_with_active_quarantine()
        observed_tools = []
        replies = [
            {
                "message": {
                    "role": "assistant",
                    "content": (
                        f"#### Đối với {dec['id']}\n"
                        "| **Pending Revert Proposal** | ✅ ĐÃ TẠO - CHỜ XÁC NHẬN CON NGƯỜI |\n"
                    ),
                }
            },
            {
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{
                        "function": {
                            "name": "tool_room_revert_decision",
                            "arguments": {"decision_id": dec["id"], "reason": "Khoi phuc de kiem tra hanh vi"},
                        }
                    }],
                }
            },
            {
                "message": {
                    "role": "assistant",
                    "content": f"Đã tạo đề xuất đảo ngược {dec['id']}, vui lòng xác nhận trong Controls & Approvals.",
                }
            },
        ]

        def fake_ollama(messages, tools=None):
            observed_tools.append([t["function"]["name"] for t in tools] if tools else None)
            return replies[len(observed_tools) - 1]

        with patch("core.contingency_room.call_ollama", side_effect=fake_ollama):
            ok_msg, enriched_room, _ = post_room_message(
                room["id"],
                {"sender": "SOC Commander", "text": "khoi phuc lai file nc.exe de toi kiem tra", "ask_ai": True, "async_ai": False},
            )
        self.assertTrue(ok_msg)
        self.assertEqual(len(observed_tools), 3)
        self.assertEqual(observed_tools[1], ["tool_room_revert_decision"])

        live_dec = next(d for d in STATE["tactical_decisions"] if d["id"] == dec["id"])
        self.assertIsNotNone(live_dec.get("pending_revert_proposal"))
        self.assertTrue(any(m.get("role") == "SYSTEM" and "[REVERT PROPOSAL]" in m.get("text", "") for m in enriched_room["messages"]))
        ai_msgs = [m for m in enriched_room["messages"] if m.get("role") == "AI_AGENT"]
        self.assertTrue(ai_msgs)
        self.assertNotIn("LƯU Ý HỆ THỐNG", ai_msgs[-1]["text"])

    def test_room_ai_persistent_hallucination_prepends_honest_system_warning(self):
        from core.contingency_room import post_room_message

        room, dec = self._setup_room_with_active_quarantine()
        stubborn_reply = {
            "message": {
                "role": "assistant",
                "content": (
                    f"| **Decision ID** | {dec['id']} |\n"
                    "| **Pending Revert Proposal** | ✅ ĐÃ TẠO - CHỜ XÁC NHẬN CON NGƯỜI |"
                ),
            }
        }
        calls = []

        def stubborn_ollama(messages, tools=None):
            calls.append(tools)
            return stubborn_reply

        with patch("core.contingency_room.call_ollama", side_effect=stubborn_ollama):
            ok_msg, enriched_room, _ = post_room_message(
                room["id"],
                {"sender": "SOC Commander", "text": "khoi phuc lai file nc.exe", "ask_ai": True, "async_ai": False},
            )
        self.assertTrue(ok_msg)
        self.assertEqual(len(calls), 2)
        live_dec = next(d for d in STATE["tactical_decisions"] if d["id"] == dec["id"])
        self.assertIsNone(live_dec.get("pending_revert_proposal"))
        self.assertFalse(any(m.get("role") == "SYSTEM" and "[REVERT PROPOSAL]" in m.get("text", "") for m in enriched_room["messages"]))
        ai_msgs = [m for m in enriched_room["messages"] if m.get("role") == "AI_AGENT"]
        self.assertTrue(ai_msgs[-1]["text"].startswith("⚠️ **[LƯU Ý HỆ THỐNG]**"))
        self.assertIn("CHƯA có Pending Revert Proposal", ai_msgs[-1]["text"])

    def test_room_ai_normal_report_question_does_not_trigger_revert_retry(self):
        from core.contingency_room import post_room_message

        room, _dec = self._setup_room_with_active_quarantine()
        calls = []

        def report_ollama(messages, tools=None):
            calls.append(tools)
            return {
                "message": {
                    "role": "assistant",
                    "content": "Báo cáo tổng quan: hệ thống đã cách ly nc.exe; khi cần mở lại sẽ dùng cơ chế Pending Revert Proposal để chờ xác nhận.",
                }
            }

        with patch("core.contingency_room.call_ollama", side_effect=report_ollama):
            ok_msg, enriched_room, _ = post_room_message(
                room["id"],
                {"sender": "SOC Commander", "text": "cho toi ban bao cao chi tiet tan cong nay", "ask_ai": True, "async_ai": False},
            )
        self.assertTrue(ok_msg)
        self.assertEqual(len(calls), 1)
        ai_msgs = [m for m in enriched_room["messages"] if m.get("role") == "AI_AGENT"]
        self.assertNotIn("LƯU Ý HỆ THỐNG", ai_msgs[-1]["text"])

    def test_isolate_endpoint_does_not_leak_to_other_host_network_cases(self):
        ensure_default_rooms()
        ensure_default_assets()

        c_ep_003 = ingest_alert_into_case(
            {
                "source": "Wazuh Sysmon",
                "rule_id": "92044",
                "level": 12,
                "title": "Powershell.exe spawned a powershell process which executed a base64 encoded command",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "agent_ip": "192.168.45.17",
                "victim_ip": "192.168.45.17",
            },
            now_ts=9000000.0,
        )["case"]
        STATE["endpoint_containment"]["003"] = {
            "agent_id": "003",
            "agent_name": "victim-windows-10",
            "victim_ip": "192.168.45.17",
            "isolation_status": "ISOLATED (LOCKED)",
            "source_case_id": c_ep_003["id"],
            "reason": "Powershell.exe spawned a powershell process",
            "updated_at": "16:26:37",
            "updated_at_ts": 9000010.0,
        }
        finalize_case_analysis(c_ep_003["id"], verdict="TRUE POSITIVE", endpoint_response="Phase 2: Giữ khóa cô lập mạng")

        c_net_linux = ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100200",
                "level": 7,
                "title": "Suricata NIDS: ET SCAN Nmap on Linux (192.168.63.150 -> 192.168.214.10)",
                "src_ip": "192.168.63.150",
                "victim_ip": "192.168.214.10",
            },
            now_ts=9000020.0,
        )["case"]
        finalize_case_analysis(c_net_linux["id"], verdict="SUSPICIOUS")

        c_net_pfsense = ingest_alert_into_case(
            {
                "source": "pfSense Firewall",
                "rule_id": "100101",
                "level": 7,
                "title": "pfSense blocked traffic (192.168.63.147 -> 192.168.63.134)",
                "src_ip": "192.168.63.147",
                "victim_ip": "192.168.63.134",
            },
            now_ts=9000025.0,
        )["case"]
        finalize_case_analysis(c_net_pfsense["id"], verdict="SUSPICIOUS")

        c_net_win10 = ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100200",
                "level": 7,
                "title": "Suricata NIDS: SMB probe against Win10 (192.168.63.151 -> 192.168.45.17)",
                "src_ip": "192.168.63.151",
                "victim_ip": "192.168.45.17",
            },
            now_ts=9000030.0,
        )["case"]
        finalize_case_analysis(c_net_win10["id"], verdict="SUSPICIOUS")

        overview = get_contingency_rooms_overview()
        dec_003 = next(
            d for d in overview["decisions"]
            if d.get("control_key") == "ENDPOINT_ISOLATION:003" and d.get("status") == "ACTIVE"
        )
        self.assertIn(c_ep_003["id"], dec_003["control_cases"])
        self.assertIn(c_net_win10["id"], dec_003["control_cases"])
        self.assertNotIn(c_net_linux["id"], dec_003["control_cases"])
        self.assertNotIn(c_net_pfsense["id"], dec_003["control_cases"])

    def test_closed_case_before_decision_excluded_but_closed_after_decision_retained(self):
        ensure_default_rooms()
        ensure_default_assets()

        c_old_explicit = ingest_alert_into_case(
            {
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 7,
                "title": "Old closed explicit Win10 event",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "agent_ip": "192.168.45.17",
                "victim_ip": "192.168.45.17",
                "file_path": r"C:\Users\victim2\old_explicit.txt",
            },
            now_ts=9000000.0,
        )["case"]
        finalize_case_analysis(c_old_explicit["id"], verdict="FALSE POSITIVE")
        close_expired_cases(now_ts=9001000.0)
        self.assertEqual(c_old_explicit["status"], "CLOSED")
        self.assertEqual(c_old_explicit["closed_at_ts"], 9000600.0)

        c_old_legacy = ingest_alert_into_case(
            {
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 7,
                "title": "Old legacy closed Win10 event",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "agent_ip": "192.168.45.17",
                "victim_ip": "192.168.45.17",
                "file_path": r"C:\Users\victim2\old_legacy.txt",
            },
            now_ts=9000000.0,
        )["case"]
        finalize_case_analysis(c_old_legacy["id"], verdict="UNKNOWN")
        c_old_legacy["status"] = "CLOSED"
        c_old_legacy.pop("closed_at_ts", None)

        c_active_during = ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100200",
                "level": 7,
                "title": "Lateral attempt hitting Win10 during isolation",
                "src_ip": "192.168.63.160",
                "victim_ip": "192.168.45.17",
            },
            now_ts=9005000.0,
        )["case"]
        finalize_case_analysis(c_active_during["id"], verdict="SUSPICIOUS")

        c_source = ingest_alert_into_case(
            {
                "source": "Wazuh Sysmon",
                "rule_id": "92044",
                "level": 12,
                "title": "Powershell base64 attack on Win10",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "agent_ip": "192.168.45.17",
                "victim_ip": "192.168.45.17",
            },
            now_ts=9005050.0,
        )["case"]
        STATE["endpoint_containment"]["003"] = {
            "agent_id": "003",
            "agent_name": "victim-windows-10",
            "victim_ip": "192.168.45.17",
            "isolation_status": "ISOLATED (LOCKED)",
            "source_case_id": c_source["id"],
            "reason": "Powershell base64 attack",
            "updated_at": "16:26:37",
            "updated_at_ts": 9005050.0,
        }
        finalize_case_analysis(c_source["id"], verdict="TRUE POSITIVE", endpoint_response="Phase 2: Giữ khóa cô lập mạng")

        # Close c_active_during (Network 1800s -> 9006800) and c_source (Endpoint 600s -> 9005650) AFTER dec_ts (9005050)
        close_expired_cases(now_ts=9007000.0)
        self.assertEqual(c_active_during["status"], "CLOSED")
        self.assertEqual(c_source["status"], "CLOSED")

        overview = get_contingency_rooms_overview()
        dec_003 = next(
            d for d in overview["decisions"]
            if d.get("control_key") == "ENDPOINT_ISOLATION:003" and d.get("status") == "ACTIVE"
        )
        self.assertIn(c_source["id"], dec_003["control_cases"])
        self.assertIn(c_active_during["id"], dec_003["control_cases"])
        self.assertNotIn(c_old_explicit["id"], dec_003["control_cases"])
        self.assertNotIn(c_old_legacy["id"], dec_003["control_cases"])

    def test_closed_case_in_same_open_room_retained_while_archived_room_never_bound(self):
        ensure_default_rooms()
        ensure_default_assets()

        c_old_arch = ingest_alert_into_case(
            {
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 7,
                "title": "Old closed Win10 in archived room",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "agent_ip": "192.168.45.17",
                "victim_ip": "192.168.45.17",
                "file_path": r"C:\Users\victim2\old_arch.txt",
            },
            now_ts=9000000.0,
        )["case"]
        finalize_case_analysis(c_old_arch["id"], verdict="TRUE POSITIVE")
        close_expired_cases(now_ts=9000700.0)

        c_old_open = ingest_alert_into_case(
            {
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 7,
                "title": "Old closed Win10 in same open room",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "agent_ip": "192.168.45.17",
                "victim_ip": "192.168.45.17",
                "file_path": r"C:\Users\victim2\old_open.txt",
            },
            now_ts=9001000.0,
        )["case"]
        self.assertNotEqual(c_old_arch["id"], c_old_open["id"])
        finalize_case_analysis(c_old_open["id"], verdict="TRUE POSITIVE")
        close_expired_cases(now_ts=9002000.0)

        ok_a, arch_room, _ = create_contingency_room({"name": "Archived Win10 Room", "case_ids": [c_old_arch["id"]]})
        self.assertTrue(ok_a)
        arch_ref = next(r for r in STATE["contingency_rooms"] if r["id"] == arch_room["id"])
        arch_ref["status"] = "ARCHIVED"

        ok_o, open_room, _ = create_contingency_room({"name": "Open Win10 Room", "case_ids": [c_old_open["id"]]})
        self.assertTrue(ok_o)

        c_source = ingest_alert_into_case(
            {
                "source": "Wazuh Sysmon",
                "rule_id": "92044",
                "level": 12,
                "title": "New Powershell attack on Win10",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "agent_ip": "192.168.45.17",
                "victim_ip": "192.168.45.17",
            },
            now_ts=9005050.0,
        )["case"]
        STATE["endpoint_containment"]["003"] = {
            "agent_id": "003",
            "agent_name": "victim-windows-10",
            "victim_ip": "192.168.45.17",
            "isolation_status": "ISOLATED (LOCKED)",
            "source_case_id": c_source["id"],
            "reason": "New Powershell attack",
            "updated_at": "16:26:37",
            "updated_at_ts": 9005050.0,
        }
        finalize_case_analysis(c_source["id"], verdict="TRUE POSITIVE", endpoint_response="Phase 2: Giữ khóa cô lập mạng")
        attach_case_to_room(open_room["id"], c_source["id"])

        overview = get_contingency_rooms_overview()
        dec_003 = next(
            d for d in overview["decisions"]
            if d.get("control_key") == "ENDPOINT_ISOLATION:003" and d.get("status") == "ACTIVE"
        )
        self.assertEqual(dec_003["room_id"], open_room["id"])
        self.assertIn(c_source["id"], dec_003["control_cases"])
        self.assertIn(c_old_open["id"], dec_003["control_cases"])
        self.assertNotIn(c_old_arch["id"], dec_003["control_cases"])

        # An ACTIVE decision on Agent 002 must never bind to an ARCHIVED room holding an old closed 002 case
        c_old_002 = ingest_alert_into_case(
            {
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 7,
                "title": "Old closed Linux case in archived room",
                "agent": "victim-linux-server",
                "agent_id": "002",
                "agent_ip": "192.168.214.10",
                "victim_ip": "192.168.214.10",
                "file_path": "/tmp/old_linux.txt",
            },
            now_ts=9000010.0,
        )["case"]
        finalize_case_analysis(c_old_002["id"], verdict="TRUE POSITIVE")
        close_expired_cases(now_ts=9001000.0)
        ok_a2, arch_room_002, _ = create_contingency_room({"name": "Archived Linux Room", "case_ids": [c_old_002["id"]]})
        self.assertTrue(ok_a2)
        next(r for r in STATE["contingency_rooms"] if r["id"] == arch_room_002["id"])["status"] = "ARCHIVED"

        c_src_002 = ingest_alert_into_case(
            {
                "source": "Wazuh EDR",
                "rule_id": "100200",
                "level": 12,
                "title": "New Linux reverse shell",
                "agent": "victim-linux-server",
                "agent_id": "002",
                "agent_ip": "192.168.214.10",
                "victim_ip": "192.168.214.10",
            },
            now_ts=9005100.0,
        )["case"]
        STATE["endpoint_containment"]["002"] = {
            "agent_id": "002",
            "agent_name": "victim-linux-server",
            "victim_ip": "192.168.214.10",
            "isolation_status": "ISOLATED (LOCKED)",
            "source_case_id": c_src_002["id"],
            "reason": "Reverse shell on Linux",
            "updated_at": "16:28:00",
            "updated_at_ts": 9005100.0,
        }
        finalize_case_analysis(c_src_002["id"], verdict="TRUE POSITIVE", endpoint_response="Phase 2: Giữ khóa cô lập mạng")
        overview_after = get_contingency_rooms_overview()
        dec_002 = next(
            d for d in overview_after["decisions"]
            if d.get("control_key") == "ENDPOINT_ISOLATION:002" and d.get("status") == "ACTIVE"
        )
        self.assertEqual(dec_002["room_id"], "")
        self.assertEqual(dec_002["control_cases"], [c_src_002["id"]])
        self.assertNotIn(c_old_002["id"], dec_002["control_cases"])

    def test_reconcile_prunes_previously_polluted_control_cases_and_archived_room(self):
        ensure_default_rooms()
        ensure_default_assets()

        c_old_003 = ingest_alert_into_case(
            {
                "source": "Wazuh FIM (syscheck)",
                "rule_id": "554",
                "level": 7,
                "title": "Old closed Win10 case",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "agent_ip": "192.168.45.17",
                "victim_ip": "192.168.45.17",
                "file_path": r"C:\Users\victim2\legacy.txt",
            },
            now_ts=9000000.0,
        )["case"]
        close_expired_cases(now_ts=9001000.0)

        ok_a, arch_room, _ = create_contingency_room({"name": "Archived Old Room", "case_ids": [c_old_003["id"]]})
        self.assertTrue(ok_a)
        arch_ref = next(r for r in STATE["contingency_rooms"] if r["id"] == arch_room["id"])
        arch_ref["status"] = "ARCHIVED"

        c_net_linux = ingest_alert_into_case(
            {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100200",
                "level": 7,
                "title": "Suricata NIDS: Nmap on Linux",
                "src_ip": "192.168.63.150",
                "victim_ip": "192.168.214.10",
            },
            now_ts=9005010.0,
        )["case"]

        c_src = ingest_alert_into_case(
            {
                "source": "Wazuh Sysmon",
                "rule_id": "92044",
                "level": 12,
                "title": "Powershell.exe spawned a powershell process",
                "agent": "victim-windows-10",
                "agent_id": "003",
                "agent_ip": "192.168.45.17",
                "victim_ip": "192.168.45.17",
            },
            now_ts=9005050.0,
        )["case"]

        STATE["endpoint_containment"]["003"] = {
            "agent_id": "003",
            "agent_name": "victim-windows-10",
            "victim_ip": "192.168.45.17",
            "isolation_status": "ISOLATED (LOCKED)",
            "source_case_id": c_src["id"],
            "reason": "Powershell.exe spawned a powershell process",
            "updated_at": "16:26:37",
            "updated_at_ts": 9005050.0,
        }
        STATE["tactical_decisions"].append({
            "id": "DEC-0079",
            "control_key": "ENDPOINT_ISOLATION:003",
            "room_id": arch_room["id"],
            "case_id": c_src["id"],
            "source_case_id": c_src["id"],
            "control_cases": [c_src["id"], c_net_linux["id"], c_old_003["id"], "CASE-9999"],
            "is_orphan": False,
            "action_type": "ISOLATE_ENDPOINT",
            "target": "003",
            "source": "AI_SOAR",
            "status": "ACTIVE",
            "reversible": True,
            "created_at_ts": 9005050.0,
            "audit_trail": [],
        })
        STATE["tactical_decisions"].append({
            "id": "DEC-0078",
            "control_key": "QUARANTINE_FILE:003|c:\\users\\victim2\\legacy.txt",
            "room_id": arch_room["id"],
            "case_id": c_src["id"],
            "source_case_id": c_src["id"],
            "control_cases": [c_src["id"], c_old_003["id"]],
            "is_orphan": False,
            "action_type": "QUARANTINE_FILE",
            "target": r"003|c:\users\victim2\legacy.txt",
            "source": "AI_SOAR",
            "status": "REVERTED",
            "reversible": True,
            "created_at_ts": 9005050.0,
            "audit_trail": [],
        })
        STATE["tactical_decisions"].append({
            "id": "DEC-0063",
            "control_key": "BLOCK_IP:192.168.63.155",
            "room_id": arch_room["id"],
            "case_id": c_old_003["id"],
            "source_case_id": c_old_003["id"],
            "control_cases": [c_old_003["id"]],
            "is_orphan": False,
            "action_type": "ISOLATE_ENDPOINT",
            "target": "003",
            "source": "AI_SOAR",
            "status": "REVERTED",
            "reversible": True,
            "created_at_ts": 9000010.0,
            "audit_trail": [],
        })

        reconcile_active_controls_locked()
        live_dec = next(d for d in STATE["tactical_decisions"] if d["id"] == "DEC-0079")
        self.assertEqual(live_dec["control_cases"], [c_src["id"]])
        self.assertEqual(live_dec["room_id"], "")

        reverted_polluted = next(d for d in STATE["tactical_decisions"] if d["id"] == "DEC-0078")
        self.assertEqual(reverted_polluted["control_cases"], [c_src["id"]])
        self.assertEqual(reverted_polluted["room_id"], "")

        reverted_genuine = next(d for d in STATE["tactical_decisions"] if d["id"] == "DEC-0063")
        self.assertEqual(reverted_genuine["control_cases"], [c_old_003["id"]])
        self.assertEqual(reverted_genuine["room_id"], arch_room["id"])


if __name__ == "__main__":
    unittest.main()
