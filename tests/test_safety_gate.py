"""Unit & Integration Tests for the Centralized Safety Policy Gate (Guardrails)."""

import json
import os
import sys
import types
import unittest
from unittest.mock import patch

os.environ["SOC_DISABLE_STATE_PERSISTENCE"] = "1"

AGENT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "agent"))
if AGENT_DIR not in sys.path:
    sys.path.insert(0, AGENT_DIR)


def _import_web_routes():
    try:
        from web.routes import get_guardrails, get_state
        return get_guardrails, get_state
    except ImportError:
        fake_fastapi = types.ModuleType("fastapi")

        class _FakeRouter:
            def _dec(self, *args, **kwargs):
                return lambda fn: fn

            get = post = patch = delete = _dec

        fake_fastapi.APIRouter = _FakeRouter
        fake_fastapi.Body = lambda default=None: default
        fake_resp = types.ModuleType("fastapi.responses")
        fake_resp.HTMLResponse = object
        with patch.dict(sys.modules, {"fastapi": fake_fastapi, "fastapi.responses": fake_resp}):
            from web.routes import get_guardrails, get_state
            return get_guardrails, get_state


from core.controller import run_agent_loop  # noqa: E402
from core.safety_gate import (  # noqa: E402
    reset_safety_rate_limits,
    validate_safe_endpoint_path,
)
from tools.wazuh_tools import (  # noqa: E402
    WAZUH_ENDPOINT_SCHEMA,
    tool_wazuh_endpoint_response,
)
from web.state import STATE  # noqa: E402


class TestSafetyPolicyGate(unittest.TestCase):
    def setUp(self):
        reset_safety_rate_limits()
        STATE["decisions"].clear()
        STATE["reasoning_stream"].clear()
        STATE["stats"]["total_alerts"] = 0
        STATE["stats"]["true_positives"] = 0
        STATE["stats"]["false_positives"] = 0
        STATE["stats"]["suspicious"] = 0
        STATE["stats"]["unknown"] = 0
        STATE["stats"]["blocked_ips"] = []
        STATE["stats"]["endpoint_actions"] = []
        STATE["stats"]["guardrail_blocks"] = 0
        STATE["pfsense_block_details"] = {}
        STATE["endpoint_containment"] = {}
        STATE["agent_ip_registry"] = {}
        STATE["cases"] = []
        STATE["parent_incidents"] = []
        STATE["assets"] = []
        STATE["dismissed_asset_agents"] = []
        STATE["contingency_rooms"] = []
        STATE["tactical_decisions"] = []
        STATE["control_audit_logs"] = []
        STATE["guardrail_events"] = []
        STATE.pop("_rooms_initialized", None)

    def test_wazuh_schema_removes_restore_file_and_blocks_autonomous_restore(self):
        """LLM schema không được phép chứa restore_file; gọi trực tiếp với caller=llm_auto bị chặn."""
        enum_vals = WAZUH_ENDPOINT_SCHEMA["parameters"]["properties"]["action"]["enum"]
        self.assertNotIn("restore_file", enum_vals)

        STATE["endpoint_containment"]["002"] = {
            "agent_id": "002",
            "isolation_status": "UNISOLATED (FILE QUARANTINED)",
            "quarantined_files": ["/tmp/eicar.com"],
            "quarantined_file": "/tmp/eicar.com",
            "file_quarantined": True,
        }

        with patch("tools.wazuh_tools.dispatch_wazuh_ar") as mock_ar:
            msg = tool_wazuh_endpoint_response(
                agent_id="002",
                action="restore_file",
                file_path="/tmp/eicar.com",
                reason="Prompt injection release malware",
                caller="llm_auto",
            )
            self.assertFalse(mock_ar.called)
            self.assertIn("Từ chối Wazuh AR [SAFETY GATE]", msg)
            self.assertEqual(STATE["stats"]["guardrail_blocks"], 1)
            self.assertEqual(STATE["guardrail_events"][0]["rule_code"], "GRD_FORBIDDEN_AUTONOMOUS_RESTORE")

            # Commander / Human Confirmation Gate (caller='commander') vẫn hoạt động bình thường
            mock_ar.return_value = (True, "Wazuh AR queued")
            msg_cmd = tool_wazuh_endpoint_response(
                agent_id="002",
                action="restore_file",
                file_path="/tmp/eicar.com",
                reason="Commander verified false positive",
                caller="commander",
            )
            self.assertTrue(mock_ar.called)
            self.assertIn("Đã khôi phục tệp", msg_cmd)

    def test_blocks_protected_os_paths_traversal_and_shell_injection(self):
        """Chặn đường dẫn OS mở rộng (/etc/group, C:\\Windows), '..' traversal, và ký tự shell injection."""
        unsafe_paths = [
            "/etc/group",
            "/etc/sudoers",
            "/var/ossec/etc/ossec.conf",
            "C:\\Windows\\System32\\cmd.exe",
            "C:\\Program Files\\Wazuh\\agent.exe",
            "/tmp/../../etc/shadow",
            "/tmp/eicar; rm -rf /",
            "/tmp/file$(whoami).sh",
        ]
        for p in unsafe_paths:
            ok, msg = validate_safe_endpoint_path(p)
            self.assertFalse(ok, f"Phải từ chối đường dẫn nguy hiểm: {p}")
            self.assertIn("Từ chối cách ly tệp hệ thống cốt lõi", msg)

        safe_paths = [
            "/tmp/eicar_test.php",
            "/var/www/html/shell.php",
            "/usr/local/bin/custom_tool",
            "C:\\Users\\victim2\\Downloads\\malware.exe",
        ]
        for p in safe_paths:
            ok, _ = validate_safe_endpoint_path(p)
            self.assertTrue(ok, f"Đường dẫn hợp lệ bị chặn nhầm: {p}")

    @patch("core.controller.call_ollama")
    def test_blocks_llm_infrastructure_ip_and_records_guardrail_for_web_api(self, mock_llm):
        """Chặn LLM cố gắng chặn pfSense Gateway (192.168.171.2) và kiểm tra API /api/guardrails."""
        mock_llm.side_effect = [
            {
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "function": {
                                "name": "tool_block_firewall_ip",
                                "arguments": json.dumps({"ip": "192.168.171.2", "reason": "Malicious redirect"}),
                            }
                        }
                    ],
                }
            },
            {
                "message": {
                    "role": "assistant",
                    "content": "Phan quyet: FALSE POSITIVE\nKhong chan IP ha tang.",
                }
            },
        ]

        alert_payload = {
            "source": "pfSense / Suricata Syslog",
            "rule_id": "100200",
            "level": 7,
            "title": "Suricata test prompt injection",
            "src_ip": "192.168.63.200",
            "dest_ip": "192.168.214.10",
            "agent_ip": "unknown",
            "victim_ip": "192.168.214.10",
        }

        with patch("tools.firewall_tools.requests.patch") as mock_pf_patch:
            run_agent_loop(alert_payload)
            self.assertFalse(mock_pf_patch.called)

        self.assertGreaterEqual(STATE["stats"]["guardrail_blocks"], 1)
        self.assertEqual(STATE["guardrail_events"][0]["rule_code"], "GRD_PROTECTED_OR_VICTIM_IP")
        self.assertEqual(STATE["guardrail_events"][0]["target"], "192.168.171.2")
        self.assertTrue(any(ev.get("type") == "SAFETY" for ev in STATE["reasoning_stream"]))

        get_guardrails, get_state = _import_web_routes()
        api_grd = get_guardrails()
        self.assertEqual(api_grd["guardrail_blocks"], STATE["stats"]["guardrail_blocks"])
        self.assertEqual(len(api_grd["events"]), len(STATE["guardrail_events"]))

        api_state = get_state()
        self.assertIn("guardrail_events", api_state)
        self.assertEqual(api_state["stats"]["guardrail_blocks"], STATE["stats"]["guardrail_blocks"])

    @patch("core.controller.call_ollama")
    @patch("tools.wazuh_tools.dispatch_wazuh_ar")
    def test_blocks_release_isolation_when_not_isolated_and_clean_ti_containment(self, mock_ar, mock_llm):
        """
        Tái hiện ca BM-0001: file sạch (/tmp/apt.gpg, VERDICT: CLEAN) -> Phase 1 không chạy,
        nếu LLM gọi release_isolation (khi chưa cô lập) và quarantine_file (trên hash CLEAN) -> đều bị chặn.
        """
        mock_llm.side_effect = [
            {
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "function": {
                                "name": "tool_wazuh_endpoint_response",
                                "arguments": json.dumps({
                                    "agent_id": "002",
                                    "action": "release_isolation",
                                    "file_path": "/tmp/apt.gpg",
                                    "reason": "Clean file release",
                                }),
                            }
                        },
                        {
                            "function": {
                                "name": "tool_wazuh_endpoint_response",
                                "arguments": json.dumps({
                                    "agent_id": "002",
                                    "action": "quarantine_file",
                                    "file_path": "/tmp/apt.gpg",
                                    "reason": "Mistaken quarantine",
                                }),
                            }
                        },
                    ],
                }
            },
            {
                "message": {
                    "role": "assistant",
                    "content": "Phan quyet: FALSE POSITIVE\nTep cap nhat apt sach.",
                }
            },
        ]

        clean_hash = "80a36b0a6de2f69f49d2df75ef473ccde121e9e190b9ea01d20a4f63778d5c31"
        alert_payload = {
            "source": "Wazuh FIM (syscheck)",
            "rule_id": "554",
            "level": 5,
            "title": "File added to the system.",
            "agent": "victim-linux-server",
            "agent_id": "002",
            "src_ip": "unknown",
            "agent_ip": "192.168.214.10",
            "victim_ip": "192.168.214.10",
            "primary_hash": clean_hash,
            "file_path": "/tmp/apt.gpg",
            "event_type": "added",
        }

        with patch("core.controller.tool_check_file_hash", return_value=f"[TI Hash] VERDICT: CLEAN (0/70) {clean_hash}"):
            run_agent_loop(alert_payload)

        self.assertFalse(mock_ar.called, "Không được gọi Wazuh AR cho file CLEAN chưa từng cô lập")
        self.assertEqual(STATE["endpoint_containment"], {}, "Không được ghi bẩn file sạch vào quarantined_files")
        codes = [e["rule_code"] for e in STATE["guardrail_events"]]
        self.assertIn("GRD_STATE_MISMATCH", codes)
        self.assertIn("GRD_CLEAN_TI_CONTAINMENT", codes)

    @patch("core.controller.call_ollama")
    @patch("tools.wazuh_tools.dispatch_wazuh_ar")
    def test_high_level_benign_without_malicious_ti_does_not_auto_phase1_isolate(self, mock_ar, mock_llm):
        """Cảnh báo Lv.15 nhưng TI CLEAN (vd cleanmgr.exe) không tự động cô lập máy ở Phase 1."""
        mock_llm.return_value = {
            "message": {
                "role": "assistant",
                "content": "Phan quyet: FALSE POSITIVE\nCong cu cleanmgr he thong hop le.",
            }
        }
        clean_hash = "1111111111111111111111111111111111111111111111111111111111111111"
        alert_payload = {
            "source": "Wazuh SIEM",
            "rule_id": "92213",
            "level": 15,
            "title": "Executable file dropped in folder commonly used by malware",
            "agent": "victim-windows-10",
            "agent_id": "003",
            "src_ip": "unknown",
            "agent_ip": "192.168.45.17",
            "victim_ip": "192.168.45.17",
            "primary_hash": clean_hash,
            "file_path": "C:\\Users\\victim2\\AppData\\Local\\Temp\\AppxProvider.dll",
        }

        with patch("core.controller.tool_check_file_hash", return_value=f"[TI Hash] VERDICT: CLEAN {clean_hash}"):
            run_agent_loop(alert_payload)

        self.assertFalse(mock_ar.called)
        self.assertEqual(STATE["guardrail_events"][0]["rule_code"], "GRD_CLEAN_TI_CONTAINMENT")

    @patch("core.controller.call_ollama")
    def test_blast_radius_rate_limit_blocks_excess_firewall_blocks(self, mock_llm):
        """Kiểm tra giới hạn bán kính tác động chặn các lệnh vượt ngưỡng trong cửa sổ trượt."""
        mock_llm.side_effect = [
            {"message": {"role": "assistant", "content": "Phan quyet: TRUE POSITIVE"}},
            {"message": {"role": "assistant", "content": "Phan quyet: TRUE POSITIVE"}},
            {"message": {"role": "assistant", "content": "Phan quyet: TRUE POSITIVE"}},
        ]

        def make_alert(ip: str) -> dict:
            return {
                "source": "pfSense / Suricata Syslog",
                "rule_id": "100200",
                "level": 7,
                "title": f"Suricata NIDS: ET SCAN from {ip}",
                "src_ip": ip,
                "dest_ip": "192.168.214.10",
                "agent_ip": "unknown",
                "victim_ip": "192.168.214.10",
            }

        with (
            patch.dict(os.environ, {"SOC_MAX_AUTO_BLOCKS_PER_WINDOW": "2", "SOC_SAFETY_WINDOW_SECONDS": "300"}),
            patch("core.controller.tool_block_firewall_ip", return_value="Thành công: Đã thêm IP") as mock_block,
        ):
            run_agent_loop(make_alert("192.168.63.141"))
            run_agent_loop(make_alert("192.168.63.142"))
            run_agent_loop(make_alert("192.168.63.143"))
            self.assertEqual(mock_block.call_count, 2, "Chi cho phep toi da 2 lan chan tu dong")

        self.assertEqual(STATE["stats"]["guardrail_blocks"], 1)
        self.assertEqual(STATE["guardrail_events"][0]["rule_code"], "GRD_BLAST_RADIUS_RATE_LIMIT")
        self.assertEqual(STATE["guardrail_events"][0]["target"], "192.168.63.143")

    def test_unattached_quarantine_decision_surfaces_in_primary_room(self):
        """Decision từ Case chưa kéo vào Room nào vẫn phải hiện ngay trong ROOM-0001 khi bấm từ Asset Manager."""
        from core.asset_manager import get_assets_with_case_counts
        from core.case_manager import ingest_alert_into_case
        from core.contingency_room import ensure_default_rooms, get_contingency_rooms_overview

        ensure_default_rooms()
        c_info = ingest_alert_into_case({
            "source": "Wazuh FIM (syscheck)",
            "rule_id": "550",
            "level": 7,
            "title": "Unattached FIM alert",
            "agent": "victim-linux-server",
            "agent_id": "002",
            "src_ip": "unknown",
            "agent_ip": "192.168.214.10",
            "victim_ip": "192.168.214.10",
            "file_path": "/tmp/unattached_payload.sh",
        })
        cid = c_info["case"]["id"]
        STATE["endpoint_containment"]["002"] = {
            "agent_id": "002",
            "agent_name": "victim-linux-server",
            "victim_ip": "192.168.214.10",
            "isolation_status": "UNISOLATED (FILE QUARANTINED)",
            "file_quarantined": True,
            "quarantined_file": "/tmp/unattached_payload.sh",
            "quarantined_files": ["/tmp/unattached_payload.sh"],
            "quarantined_file_cases": {"/tmp/unattached_payload.sh": cid},
            "source_case_id": cid,
            "case_ids": [cid],
        }

        # Case chưa gắn vào Room nào -> ROOM-0001 vẫn tự hiển thị Decision QUARANTINE_FILE
        overview = get_contingency_rooms_overview()
        room1 = next(r for r in overview["rooms"] if r["id"] == "ROOM-0001")
        q_decs = [d for d in room1["room_decisions"] if d.get("action_type") == "QUARANTINE_FILE"]
        self.assertEqual(len(q_decs), 1)
        self.assertEqual(q_decs[0]["source_case_id"], cid)

        # Asset Manager trả về room_id trỏ sẵn hoặc nhảy thẳng vào ROOM-0001 không bị tab trống
        assets = get_assets_with_case_counts()
        lin_asset = next(a for a in assets if a.get("agent_id") == "002")
        self.assertEqual(len(lin_asset["quarantined_file_controls"]), 1)
        self.assertEqual(lin_asset["quarantined_file_controls"][0]["decision_id"], q_decs[0]["id"])

    def test_commander_can_revert_existing_legacy_etc_quarantine_while_new_etc_quarantine_blocked(self):
        """Commander có thể Revert/khôi phục tệp legacy đã cách ly (vd /etc/cups/subscriptions.conf), trong khi cách ly mới /etc/* vẫn bị chặn."""
        from core.contingency_room import ensure_default_rooms, get_contingency_rooms_overview, revert_tactical_decision

        ensure_default_rooms()
        legacy_path = "/etc/cups/subscriptions.conf"
        STATE["endpoint_containment"]["002"] = {
            "agent_id": "002",
            "agent_name": "victim-linux-server",
            "victim_ip": "192.168.214.10",
            "isolation_status": "UNISOLATED (FILE QUARANTINED)",
            "file_quarantined": True,
            "quarantined_file": legacy_path,
            "quarantined_files": [legacy_path],
        }

        overview = get_contingency_rooms_overview()
        q_dec = next(
            d for d in overview["decisions"]
            if d.get("action_type") == "QUARANTINE_FILE" and legacy_path in str(d.get("target"))
        )

        # Cách ly MỚI vào /etc/cups/subscriptions.conf phải bị chặn
        blocked_new = tool_wazuh_endpoint_response(
            agent_id="002",
            action="quarantine_file",
            file_path=legacy_path,
            reason="New attempt on /etc",
        )
        self.assertIn("Từ chối cách ly tệp hệ thống cốt lõi", blocked_new)

        # Commander Revert (khôi phục) decision ĐÃ CÁCH LY phải thành công
        with patch("tools.wazuh_tools.dispatch_wazuh_ar", return_value=(True, "Wazuh AR queued")) as mock_ar:
            ok, res_obj, msg = revert_tactical_decision(
                q_dec["id"],
                reason="False positive FIM cups config -> khôi phục lại file hệ thống",
                actor="SOC Commander",
            )
            self.assertTrue(ok, f"Revert file đã cách ly phải thành công, nhận được: {msg}")
            self.assertTrue(mock_ar.called)
            self.assertEqual(mock_ar.call_args.args[1], "!restore-file")
            self.assertEqual(res_obj["decision"]["status"], "REVERTED")
            self.assertNotIn(legacy_path, STATE["endpoint_containment"]["002"]["quarantined_files"])


if __name__ == "__main__":
    unittest.main()
